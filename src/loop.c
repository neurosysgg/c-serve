/* The loop (loop.h). One rule keeps it safe: only the entry points an
 * event lands in -- accept, a connection's readiness, the pool's fd, a
 * deadline -- do I/O or close a connection, and each returns at once
 * after closing one. What moves a connection from one state to the next
 * (got_head(), dispatch(), refuse(), start_reply()) never does either:
 * it sets the state, the deadline and the events it waits for, and the
 * loop comes back to it. */
#include "loop.h"

#include "conn.h"
#include "heap.h"
#include "log.h"
#include "pool.h"
#include "wake.h"

#include <errno.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <unistd.h>

#include "loop_conn.h"

static void work(void *job, void *ctx) {
  const CSERVE_LOOP *loop = ctx;
  CONN *conn = job;

  memset(&conn->rep, 0, sizeof conn->rep);
  loop->cfg.handler(&conn->req, conn->body, &conn->rep, loop->cfg.ud);

  if (conn->rep.status == 0) {
    cserve_httpd_release(&conn->rep);
    cserve_httpd_text(&conn->rep, 500, "text/plain; charset=utf-8",
                      "no answer\n", 10);
  }
}

/* --- a connection's bookkeeping --- */

void cserve_loop_wait_for(CSERVE_LOOP *loop, CONN *conn, uint32_t events) {
  if (conn->events == events || conn->fd < 0) {
    return;
  }

  struct epoll_event event = {.events = events,
                              .data.u64 = TAG(K_CONN, conn->gen, conn->slot)};
  epoll_ctl(loop->ep, EPOLL_CTL_MOD, conn->fd, &event);
  conn->events = events;
}

/* the events a WANT from a read or write waits for */
static uint32_t wanted(long want) {
  return want == CSERVE_TLS_WANT_WRITE ? EPOLLOUT : EPOLLIN;
}

void cserve_loop_due(CSERVE_LOOP *loop, CONN *conn, long ms) {
  (void)cserve_heap_set(&loop->heap, &conn->timer, cserve_net_now() + ms);
}

void cserve_loop_close(CSERVE_LOOP *loop, CONN *conn) {
  cserve_heap_remove(&loop->heap, &conn->timer);
  loop->streams -= conn->streaming;
  conn->streaming = 0;

  if (conn->fd >= 0) {
    epoll_ctl(loop->ep, EPOLL_CTL_DEL, conn->fd, NULL);
    cserve_tls_close(conn->tls);
    conn->tls = NULL;
    close(conn->fd);
    conn->fd = -1;

    if (loop->resting) {
      loop->rest_until = 0; /* an fd for the next one */
    }
  }

  if (conn->state == S_WORK) {
    conn->dead = 1; /* the pool has it: its body and reply are a worker's */
    return;
  }

  if (conn->state == S_PARKED) {
    loop->parked--;
  }

  loop->unheard -= conn->state == S_RELAY;
  cserve_httpd_release(&conn->rep);
  free(conn->body);
  free(conn->pull_buf);
  loop->conns[conn->slot] = NULL;
  loop->free_slots[loop->nfree++] = conn->slot;
  loop->live--;
  free(conn);
}

static const char *family_text(int family) {
  return family == 4 ? "v4" : family == 6 ? "v6" : "?";
}

long cserve_loop_recv(CONN *conn, char *buf, size_t cap) {
  if (conn->tls) {
    char err[200];
    long got = cserve_tls_recv(conn->tls, buf, cap, err, sizeof err);
    return got;
  }

  for (;;) {
    ssize_t got = recv(conn->fd, buf, cap, 0);
    if (got >= 0) {
      return (long)got;
    }

    if (errno != EINTR) {
      return errno == EAGAIN || errno == EWOULDBLOCK ? CSERVE_TLS_WANT_READ
                                                     : -1;
    }
  }
}

static long io_send(CONN *conn, const char *buf, size_t len) {
  if (conn->tls) {
    char err[200];
    return cserve_tls_send(conn->tls, buf, len, err, sizeof err);
  }

  for (;;) {
    ssize_t sent = send(conn->fd, buf, len, MSG_NOSIGNAL);
    if (sent >= 0) {
      return (long)sent;
    }

    if (errno != EINTR) {
      return errno == EAGAIN || errno == EWOULDBLOCK ? CSERVE_TLS_WANT_WRITE
                                                     : -1;
    }
  }
}

/* The last reply is out and the connection is to close. Closing a socket
 * with bytes it hasn't read makes the kernel answer with a reset, which
 * throws away whatever of the reply the client hasn't received yet -- a
 * request pipelined behind this one, a TLS record the client sent after
 * its request. So the TLS side says close_notify, the writing side is
 * shut (the client sees the end), and what still comes is read and
 * dropped, for LINGER_MS or LINGER_MAX bytes, until the client closes
 * too. */
static void linger(CSERVE_LOOP *loop, CONN *conn) {
  cserve_tls_close(conn->tls);
  conn->tls = NULL;
  shutdown(conn->fd, SHUT_WR);
  conn->state = S_LINGER;
  cserve_loop_due(loop, conn, LINGER_MS);
  cserve_loop_wait_for(loop, conn, EPOLLIN);
}

static void do_linger(CSERVE_LOOP *loop, CONN *conn) {
  char buf[4096];
  for (;;) {
    ssize_t got = recv(conn->fd, buf, sizeof buf, 0);
    if (got > 0 && (conn->lingered += (size_t)got) <= LINGER_MAX) {
      continue;
    }

    if (got < 0 && errno == EINTR) {
      continue;
    }

    if (got < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
      return;
    }

    cserve_loop_close(loop,
                      conn); /* the client's end, an error, or enough of it */
    return;
  }
}

/* --- moving between states (no I/O, no closing: see the top) --- */

/* the reply in conn->rep on its way: req the request it answers (NULL: one
 * refused before it was understood) */
static void refuse(CSERVE_LOOP *loop, CONN *conn, int status, const char *why,
                   const CSERVE_HTTPD_REQ *req);

/* bytes more of a body or a reply moved; a byte now and then is no pace */
static void pace(CONN *conn, size_t bytes) {
  conn->paced += bytes;
  if (conn->paced >= PACE_BYTES) {
    conn->paced = 0;
    conn->paced_at = cserve_net_now();
  }
}

/* a new wait on the client: its pace counted from now */
static void pace_anew(CONN *conn) {
  conn->paced = 0;
  conn->paced_at = cserve_net_now();
}

static void start_reply(CSERVE_LOOP *loop, CONN *conn,
                        const CSERVE_HTTPD_REQ *req, int keep) {
  int head_len =
      cserve_httpd_head(loop->cfg.server, req, &conn->rep, keep, conn->ohead,
                        sizeof conn->ohead, &conn->chunked, &conn->has_body);
  if (head_len < 0) {
    cserve_logf(CSERVE_LOG_WARN, "a reply's head is too long");
    cserve_httpd_release(&conn->rep);
    refuse(loop, conn, 500, "the reply's head is too long", req);

    return;
  }

  conn->keep = keep;
  conn->phase = P_HEAD;
  conn->seg = conn->ohead;
  conn->seg_len = (size_t)head_len;
  conn->seg_off = 0;
  conn->pulled = conn->sent = 0;
  conn->state = S_WRITE;
  pace_anew(conn);
  cserve_loop_due(loop, conn, loop->cfg.timeout_ms);
  cserve_loop_wait_for(loop, conn, EPOLLOUT);
}

static void refuse(CSERVE_LOOP *loop, CONN *conn, int status, const char *why,
                   const CSERVE_HTTPD_REQ *req) {
  cserve_httpd_release(&conn->rep);
  memset(&conn->rep, 0, sizeof conn->rep);
  int len = snprintf(conn->refusal, sizeof conn->refusal, "%d %s: %s\n", status,
                     cserve_httpd_reason(status), why);

  conn->rep.status = status;
  conn->rep.type = "text/plain; charset=utf-8";
  conn->rep.body = conn->refusal;
  conn->rep.len = len < 0 ? 0
                  : (size_t)len >= sizeof conn->refusal
                      ? sizeof conn->refusal - 1
                      : (size_t)len;

  /* too busy for a request that was read to its end: the connection stays,
   * since a client that has to dial again costs the loop a TLS handshake,
   * more than the page it was refused */
  int keep = 0;

  if (status == 503) {
    snprintf(conn->rep.headers, sizeof conn->rep.headers, "Retry-After: 1\r\n");
    keep = req && !loop->stopping &&
           cserve_httpd_keep(req, &conn->rep,
                             conn->requests + 1 < loop->cfg.max_requests);
  }

  conn->understood = req != NULL;
  start_reply(loop, conn, req, keep);
}

/* the slow lane's room: half the workers, at least one */
static int slow_max(const CSERVE_LOOP *loop) {
  return loop->cfg.workers / 2 > 0 ? loop->cfg.workers / 2 : 1;
}

static void dispatch(CSERVE_LOOP *loop, CONN *conn) {
  conn->state = S_WORK;
  cserve_heap_remove(&loop->heap, &conn->timer);
  cserve_loop_wait_for(loop, conn, 0);
  /* a request the handler will spend long on (a password checked) may
   * hold at most half the workers, queued or running: past that it's told
   * to come back, so the rest -- the pages -- never wait behind a flood */
  conn->slow = loop->cfg.slow && loop->cfg.slow(&conn->req, loop->cfg.ud);

  if (conn->slow && loop->slow_out >= slow_max(loop)) {
    conn->state = S_WRITE;
    conn->slow = 0;
    free(conn->body);
    conn->body = NULL;
    refuse(loop, conn, 503, "busy with logins", &conn->req);

    return;
  }

  if (cserve_pool_submit(loop->pool, conn) != 0) {
    conn->state = S_WRITE; /* never was the pool's */
    conn->slow = 0;
    free(conn->body);
    conn->body = NULL;
    refuse(loop, conn, 503, "the server is busy", &conn->req);

    return;
  }

  loop->slow_out += conn->slow;
}

/* conn->head holds a whole head: parsed, its body (some of it, maybe all)
 * taken from what's been read, what follows it kept for the next one */
static void got_head(CSERVE_LOOP *loop, CONN *conn) {
  char err[256];
  size_t used = conn->frame.pos;

  conn->t0 = cserve_net_now();
  conn->frame = (CSERVE_HTTPD_FRAME){0};
  int status = cserve_httpd_parse(conn->head, &conn->req, err, sizeof err);

  if (status) {
    refuse(loop, conn, status, err, NULL);
    return;
  }

  conn->req.peer = conn->peer;
  conn->req.conn = NULL;
  conn->req.peer_family = conn->family;
  conn->req.tls = conn->tls != NULL;
  memcpy(conn->req.peer_net, conn->net, sizeof conn->net);
  conn->understood = 0;

  if (conn->req.length > loop->cfg.body_max) {
    refuse(loop, conn, 413, "the body is too large", NULL);
    return;
  }

  size_t extra = conn->in_len - used;
  if (conn->req.length > 0) {
    size_t length = (size_t)conn->req.length;
    conn->body = malloc(length + 1);

    if (!conn->body) {
      refuse(loop, conn, 500, "out of memory", NULL);
      return;
    }

    conn->body[length] = '\0';
    conn->body_got = extra < length ? extra : length;
    memcpy(conn->body, conn->in + used, conn->body_got);
    used += conn->body_got;
  }

  memmove(conn->in, conn->in + used, conn->in_len - used);
  conn->in_len -= used;

  if (conn->req.length > 0 && conn->body_got < (size_t)conn->req.length) {
    conn->state = S_BODY;
    pace_anew(conn);
    cserve_loop_due(loop, conn, loop->cfg.timeout_ms);
    cserve_loop_wait_for(loop, conn, EPOLLIN);

    return;
  }

  dispatch(loop, conn);
}

/* --- the entry points' work --- */

static void do_read(CSERVE_LOOP *loop, CONN *conn) {
  while (conn->state == S_HEAD || conn->state == S_BODY) {
    long got;
    if (conn->state == S_HEAD) {
      int status = 0;
      char err[200];
      int framed =
          cserve_httpd_frame(&conn->frame, conn->in, conn->in_len, conn->head,
                             sizeof conn->head, &status, err, sizeof err);

      if (framed == 1) {
        got_head(loop, conn);
        continue;
      }

      if (framed < 0) {
        if (status) {
          refuse(loop, conn, status, err, NULL);
        }

        else {
          cserve_loop_close(loop, conn);
        }

        return;
      }

      if (conn->in_len == sizeof conn->in) {
        refuse(loop, conn, 431, "the head is too long", NULL);
        return;
      }

      got = cserve_loop_recv(conn, conn->in + conn->in_len,
                             sizeof conn->in - conn->in_len);
      if (got > 0) {
        conn->in_len += (size_t)got;
        continue;
      }

      /* the client gone in the middle of a head: refused, as the threaded
       * server does (it may only have stopped sending) */
      if (got == 0 && conn->frame.len > 0) {
        refuse(loop, conn, 400, "the client stopped in its head", NULL);
        return;
      }
    }

    else {
      size_t need = (size_t)conn->req.length - conn->body_got;
      got = cserve_loop_recv(conn, conn->body + conn->body_got, need);

      if (got > 0) {
        conn->body_got += (size_t)got;
        pace(conn, (size_t)got);
        if (conn->body_got == (size_t)conn->req.length) {
          dispatch(loop, conn);
        }

        continue;
      }
    }

    if (got == 0 || got == -1) {
      cserve_loop_close(loop, conn);
      return;
    }

    cserve_loop_wait_for(loop, conn, wanted(got));
    return;
  }
}

/* the next piece of the reply set going: 1, or 0 when the reply is all
 * out, 2 when a stream has nothing now, -1 when its pulled body failed */
static int next_piece(CONN *conn) {
  long long length = conn->rep.stream_length;
  switch (conn->phase) {
  case P_HEAD:
    if (!conn->has_body) {
      return 0;
    }

    if (!conn->rep.pull) {
      conn->phase = P_BODY;
      conn->seg = conn->rep.body;
      conn->seg_len = conn->rep.len;
      conn->seg_off = 0;

      return conn->rep.len ? 1 : 0;
    }

    conn->phase = P_PULL;
    /* fall through */
  case P_PULL: {
    if (!conn->pull_buf &&
        !(conn->pull_buf = malloc(PULL_ROOM + PULL_CAP + 2))) {
      return -1;
    }

    char *data = conn->pull_buf + PULL_ROOM;
    long got = conn->rep.pull(conn->rep.pull_ud, data, PULL_CAP);

    if (got == CSERVE_PULL_WAIT && conn->streaming) {
      return 2; /* nothing now: the stream waits */
    }

    if (got < 0 || (length > 0 && conn->pulled + got > length) ||
        (got == 0 && length > 0 && conn->pulled != length)) {
      return -1;
    }

    if (got == 0) {
      if (!conn->chunked) {
        return 0;
      }

      conn->phase = P_END;
      conn->seg = "0\r\n\r\n";
      conn->seg_len = 5;
      conn->seg_off = 0;

      return 1;
    }

    conn->pulled += got;
    conn->seg = data;
    conn->seg_len = (size_t)got;

    if (conn->chunked) {
      char size[PULL_ROOM];
      int size_len = snprintf(size, sizeof size, "%lx\r\n", (unsigned long)got);

      memcpy(data - size_len, size, (size_t)size_len);
      memcpy(data + got, "\r\n", 2);
      conn->seg = data - size_len;
      conn->seg_len += (size_t)size_len + 2;
    }

    conn->seg_off = 0;
    return 1;
  }

  default:
    return 0;
  }
}

static void access_line(const CONN *conn) {
  const char *target = conn->understood ? conn->req.target : "-";
  int path = (int)strcspn(target, "?");

  cserve_logf(CSERVE_LOG_INFO, "%s %.*s %d %lld %ldms %s",
              conn->understood ? conn->req.method : "-", path, target,
              conn->rep.status, conn->sent, cserve_net_now() - conn->t0,
              family_text(conn->family));
}

void cserve_loop_write(CSERVE_LOOP *loop, CONN *conn) {
  for (;;) {
    if (conn->seg_off == conn->seg_len) {
      int more = next_piece(conn);
      if (more < 0) {
        cserve_logf(CSERVE_LOG_WARN, "a pulled body failed part-way");
        cserve_loop_close(loop, conn);
        return;
      }

      if (more == 0) {
        break;
      }

      if (more == 2) {
        /* all it had is out: it waits for news, or the heartbeat */
        conn->state = S_STREAM;
        cserve_loop_due(loop, conn, loop->cfg.heartbeat_ms);
        cserve_loop_wait_for(loop, conn, EPOLLIN);

        return;
      }

      continue; /* a piece may be empty: a body of length 0 */
    }

    long sent =
        io_send(conn, conn->seg + conn->seg_off, conn->seg_len - conn->seg_off);
    if (sent == -1) {
      cserve_loop_close(loop, conn);
      return;
    }

    if (sent < 0) {
      cserve_loop_wait_for(loop, conn, wanted(sent));
      return;
    }

    conn->seg_off += (size_t)sent;
    pace(conn, (size_t)sent);
    if (conn->phase != P_HEAD) {
      conn->sent += sent;
    }

    cserve_loop_due(loop, conn, loop->cfg.timeout_ms);
  }

  /* all of it out */
  access_line(conn);
  cserve_httpd_release(&conn->rep);
  memset(&conn->rep, 0, sizeof conn->rep);

  if (!conn->keep || loop->stopping) {
    linger(loop, conn);
    return;
  }

  conn->requests++;
  conn->understood = 0;
  conn->t0 = cserve_net_now();
  conn->state = S_HEAD;
  pace_anew(conn);
  cserve_loop_due(loop, conn, loop->cfg.idle_ms);
  cserve_loop_wait_for(loop, conn, EPOLLIN);
  do_read(loop, conn); /* a request may be waiting already (pipelined) */
}

static void do_handshake(CSERVE_LOOP *loop, CONN *conn) {
  char err[256];
  int rc = cserve_tls_step(conn->tls, err, sizeof err);

  if (rc == -1) {
    cserve_logf_limited(&loop->bad_handshakes, cserve_net_now(),
                        "a TLS handshake (%s) refused: %s",
                        family_text(conn->family), err);
    cserve_loop_close(loop, conn);
    return;
  }

  if (rc != 0) {
    cserve_loop_wait_for(loop, conn, wanted(rc));
    return;
  }

  conn->state = S_HEAD;
  cserve_loop_wait_for(loop, conn, EPOLLIN);
  do_read(loop, conn);
}

static void on_conn(CSERVE_LOOP *loop, CONN *conn, uint32_t events) {
  /* a hang-up while nothing is read or written: no one to answer */
  if ((events & EPOLLERR) ||
      ((events & EPOLLHUP) &&
       (conn->state == S_WORK || conn->state == S_PARKED ||
        conn->state == S_STREAM))) {
    cserve_loop_close(loop, conn);
    return;
  }

  switch (conn->state) {
  case S_RELAY:
    cserve_loop_relay(loop, conn);
    break;
  case S_HANDSHAKE:
    do_handshake(loop, conn);
    break;
  case S_HEAD:
  case S_BODY:
    do_read(loop, conn);
    break;
  case S_WRITE:
    cserve_loop_write(loop, conn);
    break;
  case S_STREAM:
    cserve_loop_stream_read(loop, conn);
    break;
  case S_LINGER:
    do_linger(loop, conn);
    break;
  default:
    break;
  }
}

/* the handler's reply on its way */
static void send_reply(CSERVE_LOOP *loop, CONN *conn) {
  int keep = !loop->stopping && !conn->streaming &&
             cserve_httpd_keep(&conn->req, &conn->rep,
                               conn->requests + 1 < loop->cfg.max_requests);
  start_reply(loop, conn, &conn->req, keep);
}

static void on_pool(CSERVE_LOOP *loop) {
  for (CONN *conn; (conn = cserve_pool_take(loop->pool));) {
    loop->slow_out -= conn->slow;
    conn->slow = 0;
    free(conn->body);
    conn->body = NULL;
    conn->state = S_WRITE; /* the pool's no longer */

    if (conn->dead) {
      cserve_loop_close(loop, conn);
      continue;
    }

    conn->understood = 1;
    if (conn->rep.stream) {
      if (!conn->rep.pull || loop->stopping ||
          loop->streams >= loop->cfg.streams_max) {
        refuse(loop, conn, 503, "no room for another stream", &conn->req);
        continue;
      }

      conn->streaming = 1;
      loop->streams++;

      if (conn->rep.opened) {
        conn->rep.opened(conn->rep.pull_ud, (CSERVE_STREAM){.loop = loop,
                                                            .slot = conn->slot,
                                                            .gen = conn->gen});
      }
    }

    if (conn->rep.delay_ms > 0 && !loop->stopping) {
      if (loop->parked >= loop->cfg.parked_max) {
        cserve_loop_close(loop, conn);
        continue;
      }

      /* held back: the connection waits, nothing else does */
      conn->state = S_PARKED;
      loop->parked++;
      cserve_loop_due(loop, conn, conn->rep.delay_ms);
      cserve_loop_wait_for(loop, conn, 0);
      continue;
    }

    send_reply(loop, conn);
  }
}

static void on_deadline(CSERVE_LOOP *loop, CONN *conn) {
  if (conn->state == S_STREAM) {
    cserve_loop_resume(
        loop, conn); /* the heartbeat: the pull says something, or nothing */
    return;
  }

  if (conn->state == S_PARKED) {
    loop->parked--;
    conn->state = S_WRITE;
    send_reply(loop, conn);

    return;
  }

  if (conn->state == S_HEAD && conn->frame.len > 0) {
    refuse(loop, conn, 400, "the head took too long", NULL);
    cserve_loop_due(loop, conn, REFUSAL_MS);
    return;
  }

  cserve_loop_close(loop, conn);
}

/* stop_fd turned readable: no more connections, and the idle ones go --
 * a held-back reply's too, which is closed rather than answered early */
static void begin_stop(CSERVE_LOOP *loop, int stop_fd) {
  loop->stopping = 1;
  loop->resting = 0;
  epoll_ctl(loop->ep, EPOLL_CTL_DEL, stop_fd, NULL);

  for (int i = 0; i < loop->nls; i++) {
    epoll_ctl(loop->ep, EPOLL_CTL_DEL, loop->ls[i].fd, NULL);
    close(loop->ls[i].fd);
    loop->ls[i].fd = -1;
  }

  for (int i = 0; i < loop->cfg.max_conns; i++) {
    CONN *conn = loop->conns[i];
    if (conn && (conn->state == S_RELAY || conn->state == S_HANDSHAKE ||
                 conn->state == S_PARKED || conn->state == S_STREAM ||
                 (conn->state == S_HEAD && conn->in_len == 0))) {
      cserve_loop_close(loop, conn);
    }
  }
}

/* --- the loop --- */

CSERVE_LOOP *cserve_loop_new(const CSERVE_LOOP_CONFIG *config, char *err,
                             size_t err_cap) {
  CSERVE_LOOP *loop = calloc(1, sizeof *loop);
  if (!loop) {
    snprintf(err, err_cap, "out of memory");
    return NULL;
  }

  loop->cfg = *config;
  CSERVE_LOOP_CONFIG *settings = &loop->cfg;

  settings->body_max = settings->body_max > 0 ? settings->body_max : 1 << 20;
  settings->idle_ms = settings->idle_ms > 0 ? settings->idle_ms : 10000;
  settings->timeout_ms =
      settings->timeout_ms > 0 ? settings->timeout_ms : 30000;
  settings->pace_ms = settings->pace_ms > 0 ? settings->pace_ms : 4000;
  settings->max_requests =
      settings->max_requests > 0 ? settings->max_requests : 100;
  settings->workers = settings->workers > 0 ? settings->workers : 4;
  settings->queue = settings->queue > 0 ? settings->queue : 256;
  settings->max_conns = settings->max_conns > 0 ? settings->max_conns : 1024;
  settings->per_addr = settings->per_addr > 0 ? settings->per_addr : 32;
  settings->parked_max = settings->parked_max > 0 ? settings->parked_max : 256;
  settings->streams_max =
      settings->streams_max > 0 ? settings->streams_max : 256;
  settings->heartbeat_ms =
      settings->heartbeat_ms > 0 ? settings->heartbeat_ms : 25000;
  settings->relay_ms = settings->relay_ms > 0 ? settings->relay_ms : 5000;
  loop->ep = -1;
  loop->has_relay = settings->relay != NULL;

  if (settings->relay &&
      cserve_relay_addr(settings->relay, &loop->relay, err, err_cap) != 0) {
    cserve_loop_free(loop);
    return NULL;
  }

  settings->relay = NULL; /* the caller's string, not kept */
  /* every connection is an fd, and a second one while a file is pulled
   * for it; so there's room for both, or the loop doesn't start. (Should
   * they run out all the same -- an app's own, the system's -- accept.c
   * lets the listeners rest.) */
  struct rlimit limit;
  rlim_t need = (rlim_t)settings->max_conns * 2 + 64;

  if (getrlimit(RLIMIT_NOFILE, &limit) == 0 && limit.rlim_cur < need) {
    limit.rlim_cur = limit.rlim_max < need ? limit.rlim_max : need;
    if (setrlimit(RLIMIT_NOFILE, &limit) != 0 || limit.rlim_cur < need) {
      snprintf(err, err_cap,
               "%d connections need %lu open files, and the limit is %lu",
               settings->max_conns, (unsigned long)need,
               (unsigned long)limit.rlim_cur);
      cserve_loop_free(loop);
      return NULL;
    }
  }

  loop->conns = calloc((size_t)settings->max_conns, sizeof *loop->conns);
  loop->free_slots =
      calloc((size_t)settings->max_conns, sizeof *loop->free_slots);
  loop->ep = epoll_create1(EPOLL_CLOEXEC);

  if (!loop->conns || !loop->free_slots || loop->ep < 0 ||
      cserve_heap_init(&loop->heap, settings->max_conns) != 0) {
    snprintf(err, err_cap, "%s",
             loop->ep < 0 ? strerror(errno) : "out of memory");
    cserve_loop_free(loop);
    return NULL;
  }

  for (int i = settings->max_conns - 1; i >= 0; i--) {
    loop->free_slots[loop->nfree++] = i;
  }

  if (!(loop->pool = cserve_pool_new(settings->workers, settings->queue, work,
                                     loop, err, err_cap))) {
    cserve_loop_free(loop);
    return NULL;
  }

  struct epoll_event event = {.events = EPOLLIN, .data.u64 = TAG(K_POOL, 0, 0)};
  if (epoll_ctl(loop->ep, EPOLL_CTL_ADD, cserve_pool_fd(loop->pool), &event) !=
      0) {
    snprintf(err, err_cap, "epoll: %s", strerror(errno));
    cserve_loop_free(loop);
    return NULL;
  }

  /* a wake per connection twice over before the ring says it overflowed */
  struct epoll_event wake_event = {.events = EPOLLIN,
                                   .data.u64 = TAG(K_WAKE, 0, 0)};
  if (!(loop->wake =
            cserve_wake_new((size_t)settings->max_conns * 2, err, err_cap)) ||
      epoll_ctl(loop->ep, EPOLL_CTL_ADD, cserve_wake_fd(loop->wake),
                &wake_event) != 0) {
    if (loop->wake) {
      snprintf(err, err_cap, "epoll: %s", strerror(errno));
    }

    cserve_loop_free(loop);
    return NULL;
  }

  return loop;
}

int cserve_loop_listen(CSERVE_LOOP *loop, int fd, CSERVE_TLS_SERVER *tls,
                       char *err, size_t err_cap) {
  if (loop->nls == LISTEN_MAX) {
    snprintf(err, err_cap, "more than %d listeners", LISTEN_MAX);
    return -1;
  }

  struct epoll_event event = {.events = EPOLLIN,
                              .data.u64 = TAG(K_LISTEN, 0, loop->nls)};
  if (epoll_ctl(loop->ep, EPOLL_CTL_ADD, fd, &event) != 0) {
    snprintf(err, err_cap, "epoll: %s", strerror(errno));
    return -1;
  }

  loop->ls[loop->nls].fd = fd;
  loop->ls[loop->nls].tls = tls;
  loop->nls++;

  return 0;
}

int cserve_loop_watch(CSERVE_LOOP *loop, int fd, void (*fn)(void *ctx),
                      void *ctx, char *err, size_t err_cap) {
  if (loop->nws == WATCH_MAX) {
    snprintf(err, err_cap, "more than %d watched fds", WATCH_MAX);
    return -1;
  }

  loop->ws[loop->nws].fn = fn;
  loop->ws[loop->nws].ud = ctx;
  struct epoll_event event = {.events = EPOLLIN,
                              .data.u64 = TAG(K_WATCH, 0, loop->nws)};

  if (epoll_ctl(loop->ep, EPOLL_CTL_ADD, fd, &event) != 0) {
    snprintf(err, err_cap, "epoll: %s", strerror(errno));
    return -1;
  }

  loop->nws++;
  return 0;
}

int cserve_loop_run(CSERVE_LOOP *loop, int stop_fd, int grace_ms, char *err,
                    size_t err_cap) {
  struct epoll_event event = {.events = EPOLLIN, .data.u64 = TAG(K_STOP, 0, 0)};
  if (epoll_ctl(loop->ep, EPOLL_CTL_ADD, stop_fd, &event) != 0) {
    snprintf(err, err_cap, "epoll: %s", strerror(errno));
    return -1;
  }

  grace_ms = grace_ms > 0 ? grace_ms : 5000;
  long grace_until = 0;
  int ret = 0;

  for (;;) {
    long now = cserve_net_now();
    if (loop->stopping && (loop->live == 0 || now >= grace_until)) {
      break;
    }

    const CSERVE_HEAP_NODE *first = cserve_heap_min(&loop->heap);
    long until = first ? first->at : -1;

    if (loop->stopping && (until < 0 || grace_until < until)) {
      until = grace_until;
    }

    if (loop->resting && (until < 0 || loop->rest_until < until)) {
      until = loop->rest_until;
    }

    int wait = until < 0             ? -1
               : until <= now        ? 0
               : until - now > 60000 ? 60000
                                     : (int)(until - now);
    struct epoll_event ready[EVENTS];
    int nready = epoll_wait(loop->ep, ready, EVENTS, wait);

    if (nready < 0) {
      if (errno == EINTR) {
        continue;
      }

      snprintf(err, err_cap, "epoll: %s", strerror(errno));
      ret = -1;
      break;
    }

    for (int i = 0; i < nready; i++) {
      uint64_t tag = ready[i].data.u64;
      int kind = TAG_KIND(tag);
      int which = TAG_INDEX(tag);

      if (kind == K_STOP && !loop->stopping) {
        begin_stop(loop, stop_fd);
        grace_until = cserve_net_now() + grace_ms;
      }

      else if (kind == K_LISTEN && !loop->stopping) {
        cserve_loop_accept(loop, which);
      }

      else if (kind == K_POOL) {
        on_pool(loop);
      }

      else if (kind == K_WAKE) {
        cserve_loop_on_wake(loop);
      }

      else if (kind == K_WATCH && which < loop->nws) {
        loop->ws[which].fn(loop->ws[which].ud);
      }

      else if (kind == K_CONN && which < loop->cfg.max_conns) {
        CONN *conn = loop->conns[which];
        if (conn && conn->fd >= 0 && (conn->gen & 0xffffff) == TAG_GEN(tag)) {
          on_conn(loop, conn, ready[i].events);
        }
      }
    }

    now = cserve_net_now();
    for (CSERVE_HEAP_NODE *due;
         (due = cserve_heap_min(&loop->heap)) && due->at <= now;) {
      cserve_heap_remove(&loop->heap, due);
      on_deadline(loop, (CONN *)due);
    }

    if (loop->resting && now >= loop->rest_until) {
      cserve_loop_rest(loop, 0);
    }
  }

  /* the grace is over: whatever's left is cut */
  for (int i = 0; i < loop->cfg.max_conns; i++) {
    if (loop->conns[i] && loop->conns[i]->fd >= 0) {
      cserve_loop_close(loop, loop->conns[i]);
    }
  }

  return ret;
}

void cserve_loop_free(CSERVE_LOOP *loop) {
  if (!loop) {
    return;
  }

  /* the pool runs what it holds, then hands back every connection it
   * had: all of them dead by now */
  cserve_pool_free(loop->pool);
  loop->pool = NULL;

  for (int i = 0; loop->conns && i < loop->cfg.max_conns; i++) {
    CONN *conn = loop->conns[i];
    if (conn) {
      conn->state = S_WRITE;
      cserve_loop_close(loop, conn);
    }
  }

  for (int i = 0; i < loop->nls; i++) {
    if (loop->ls[i].fd >= 0) {
      close(loop->ls[i].fd);
    }
  }

  cserve_heap_free(&loop->heap);
  cserve_wake_free(loop->wake);
  free(loop->conns);
  free(loop->free_slots);

  if (loop->ep >= 0) {
    close(loop->ep);
  }

  free(loop);
}

int cserve_loop_conns(const CSERVE_LOOP *loop) {
  return atomic_load(&loop->live);
}
