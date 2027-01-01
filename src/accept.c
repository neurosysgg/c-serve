/* A loop's new connections (loop.h): accepted, their relay's header read,
 * and given a slot or refused by whose network they come from. The rest
 * of the loop is loop.c, whose rule holds here too: cserve_loop_accept()
 * and cserve_loop_relay() are entry points, and close; what they call
 * doesn't, but for make_room(), whose connection is never the caller's. */
#define _GNU_SOURCE /* accept4() */
#include "loop_conn.h"

#include "conn.h"
#include "listen.h"
#include "log.h"
#include "tls.h"

#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <unistd.h>

/* an IPv6 /48 in a /64's bytes: a site, or one customer of a host, and
 * whoever has one has its 65536 /64s */
#define SITE_BYTES 6

/* the address's network (an IPv4 address, an IPv6 /64) into net: its
 * family, 4 or 6; 0 for anything else */
static int addr_net(const struct sockaddr_storage *addr,
                    unsigned char net[16]) {
  memset(net, 0, 16);
  if (addr->ss_family == AF_INET) {
    memcpy(net, &((const struct sockaddr_in *)addr)->sin_addr, 4);
    return 4;
  }

  if (addr->ss_family == AF_INET6) {
    const struct in6_addr *ipv6 =
        &((const struct sockaddr_in6 *)addr)->sin6_addr;
    if (IN6_IS_ADDR_V4MAPPED(ipv6)) {
      memcpy(net, ipv6->s6_addr + 12, 4);
      return 4;
    }

    memcpy(net, ipv6->s6_addr, 8);
    return 6;
  }

  return 0;
}

/* whether net has room for one more: under per_addr, and an IPv6 one's
 * /48 under a quarter of max_conns (never less than per_addr) */
static int has_room(const CSERVE_LOOP *loop, int family,
                    const unsigned char net[16]) {
  int own = 0;
  int site = 0;
  int quarter = loop->cfg.max_conns / 4;
  int site_max = quarter > loop->cfg.per_addr ? quarter : loop->cfg.per_addr;

  for (int i = 0; i < loop->cfg.max_conns; i++) {
    const CONN *conn = loop->conns[i];
    if (conn && conn->family == family) {
      own += !memcmp(conn->net, net, 16);
      site += family == 6 && !memcmp(conn->net, net, SITE_BYTES);
    }
  }

  return own < loop->cfg.per_addr && site < site_max;
}

/* conn is addr's, if its network has room: 0, or -1. (conn itself isn't
 * counted: its family is still 0.) */
static int belongs_to(const CSERVE_LOOP *loop, CONN *conn,
                      const struct sockaddr_storage *addr) {
  unsigned char net[16];
  int family = addr_net(addr, net);

  if (!has_room(loop, family, net)) {
    return -1;
  }

  conn->family = family;
  memcpy(conn->net, net, sizeof net);
  cserve_listen_peer(addr, conn->peer, sizeof conn->peer);

  return 0;
}

/* whether conn waits for its client to send: a relay's header, a handshake,
 * a head (but not an idle one's next), a body */
static int is_sending(const CONN *conn) {
  return conn->state == S_RELAY || conn->state == S_HANDSHAKE ||
         conn->state == S_BODY ||
         (conn->state == S_HEAD && (conn->requests == 0 || conn->in_len > 0));
}

/* the one of the two (most may be NULL) that has waited longer */
static CONN *longer(CONN *most, CONN *conn) {
  return !most || conn->paced_at < most->paced_at ? conn : most;
}

/* A slot, when the host is full. Closed for it, the first there is of:
 *   the connection longest behind the pace (pace_ms), sending a request or
 *     taking its reply,
 *   the one that has been sending a request longest,
 *   the one longest idle since its last reply.
 * So whoever fills the host with silence, with bodies never sent or with
 * replies never read loses it to whoever comes to ask; and whoever just came
 * is the last to go for the next, however the others wait. A reply that is
 * being taken at a pace is never cut. 0, or -1 when every connection is
 * busy. */
static int make_room(CSERVE_LOOP *loop) {
  if (loop->live < loop->cfg.max_conns && loop->nfree > 0) {
    return 0;
  }

  CONN *behind = NULL;
  CONN *sending = NULL;
  CONN *idle = NULL;
  long now = cserve_net_now();

  for (int i = 0; i < loop->cfg.max_conns; i++) {
    CONN *conn = loop->conns[i];
    if (!conn || conn->fd < 0) {
      continue;
    }

    int sends = is_sending(conn);
    if ((sends || conn->state == S_WRITE) &&
        now - conn->paced_at >= loop->cfg.pace_ms) {
      behind = longer(behind, conn);
    }

    else if (sends) {
      sending = longer(sending, conn);
    }

    else if (conn->state == S_HEAD) {
      idle = longer(idle, conn);
    }
  }

  CONN *out = behind ? behind : sending ? sending : idle;
  if (!out) {
    return -1;
  }

  cserve_loop_close(loop, out);
  return 0;
}

/* whose it is is known: its first bytes of TLS or HTTP waited for. 0, or
 * -1 (no memory for its TLS) */
static int begin(CSERVE_LOOP *loop, CONN *conn) {
  CSERVE_TLS_SERVER *tls = loop->ls[conn->ls].tls;
  char err[200];

  if (tls &&
      !(conn->tls = cserve_tls_server_start(conn->fd, tls, err, sizeof err))) {
    return -1;
  }

  conn->state = tls ? S_HANDSHAKE : S_HEAD;
  cserve_loop_due(loop, conn, loop->cfg.timeout_ms);
  return 0;
}

/* The relay's header, and not a byte past it: the next is the visitor's.
 * Then the connection is theirs, counted under their network. */
void cserve_loop_relay(CSERVE_LOOP *loop, CONN *conn) {
  char err[200];
  size_t want = CSERVE_RELAY_FIXED;

  for (;;) {
    if (conn->in_len >= CSERVE_RELAY_FIXED) {
      long size = cserve_relay_size(conn->in, err, sizeof err);
      if (size < 0) {
        cserve_logf_limited(&loop->bad_headers, cserve_net_now(),
                            "from the relay: %s", err);
        cserve_loop_close(loop, conn);
        return;
      }

      want = (size_t)size;
    }

    if (conn->in_len == want) {
      break;
    }

    long got =
        cserve_loop_recv(conn, conn->in + conn->in_len, want - conn->in_len);
    if (got == CSERVE_TLS_WANT_READ) {
      return;
    }

    if (got <= 0) {
      cserve_loop_close(loop, conn);
      return;
    }

    conn->in_len += (size_t)got;
  }

  struct sockaddr_storage addr;
  int rc = cserve_relay_read(conn->in, conn->in_len, &addr, err, sizeof err);

  if (rc < 0) {
    cserve_logf_limited(&loop->bad_headers, cserve_net_now(),
                        "from the relay: %s", err);
  }

  /* 0: the relay's own health check, answered by having been accepted */
  if (rc <= 0 || belongs_to(loop, conn, &addr) != 0) {
    cserve_loop_close(loop, conn);
    return;
  }

  conn->in_len = 0;
  loop->unheard--;
  conn->state = S_HEAD; /* no longer counted as waiting, if begin() fails */

  if (begin(loop, conn) != 0) {
    cserve_loop_close(loop, conn);
  }
}

/* how many of the relay's connections may wait for their header at once */
static int unheard_max(const CSERVE_LOOP *loop) {
  return loop->cfg.max_conns / 4 > 0 ? loop->cfg.max_conns / 4 : 1;
}

/* The listeners watched no longer (on), or again. One that can't accept
 * for want of an fd stays readable, and watched it would spin the loop;
 * so they rest until a connection closes (cserve_loop_close()) or
 * REST_MS are over, and the callers wait in the kernel's queue. */
void cserve_loop_rest(CSERVE_LOOP *loop, int on) {
  loop->resting = on;
  loop->rest_until = cserve_net_now() + REST_MS;

  for (int i = 0; i < loop->nls; i++) {
    struct epoll_event event = {.events = on ? 0 : EPOLLIN,
                                .data.u64 = TAG(K_LISTEN, 0, i)};
    epoll_ctl(loop->ep, EPOLL_CTL_MOD, loop->ls[i].fd, &event);
  }
}

/* accept4() failed: with error for want of an fd or of memory, a rest */
static void no_accept(CSERVE_LOOP *loop, int error) {
  if (error != EMFILE && error != ENFILE && error != ENOBUFS &&
      error != ENOMEM) {
    return; /* none left (or the next readiness tries again) */
  }

  if (!loop->starved) {
    loop->starved = 1;
    cserve_logf(CSERVE_LOG_WARN, "can't accept a connection: %s",
                strerror(error));
  }

  cserve_loop_rest(loop, 1);
}

void cserve_loop_accept(CSERVE_LOOP *loop, int which) {
  /* another listener's event, from before the rest */
  while (!loop->resting) {
    struct sockaddr_storage addr = {0};
    socklen_t len = sizeof addr;
    int fd = accept4(loop->ls[which].fd, (struct sockaddr *)&addr, &len,
                     SOCK_NONBLOCK | SOCK_CLOEXEC);

    if (fd < 0) {
      no_accept(loop, errno);
      return;
    }

    loop->starved = 0;
    int relayed = loop->has_relay && cserve_relay_is(&loop->relay, &addr);
    CONN *conn = NULL;

    /* room is made last, so one refused anyway costs nobody theirs */
    if ((relayed && loop->unheard >= unheard_max(loop)) ||
        !(conn = calloc(1, sizeof *conn)) ||
        (!relayed && belongs_to(loop, conn, &addr) != 0) ||
        make_room(loop) != 0) {
      free(conn);
      close(fd);
      continue;
    }

    int on = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof on);
    conn->timer = (CSERVE_HEAP_NODE)CSERVE_HEAP_NODE_INIT;
    conn->fd = fd;
    conn->ls = which;
    conn->slot = loop->free_slots[--loop->nfree];
    conn->gen = ++loop->gen;
    loop->conns[conn->slot] = conn;
    loop->live++;
    conn->state = S_HEAD;
    conn->events = EPOLLIN;
    conn->t0 = conn->paced_at = cserve_net_now();
    struct epoll_event event = {.events = EPOLLIN,
                                .data.u64 = TAG(K_CONN, conn->gen, conn->slot)};

    if (epoll_ctl(loop->ep, EPOLL_CTL_ADD, fd, &event) != 0) {
      cserve_loop_close(loop, conn);
      continue;
    }

    if (relayed) {
      conn->state = S_RELAY;
      loop->unheard++;
      cserve_loop_due(loop, conn, loop->cfg.relay_ms);
      /* mostly it's here already: read now, so a burst of accepts doesn't
       * count as so many waiting */
      cserve_loop_relay(loop, conn);
    }

    else if (begin(loop, conn) != 0) {
      cserve_loop_close(loop, conn);
    }
  }
}
