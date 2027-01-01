/* src/loop.c: the loop served in-process on port 0, with short deadlines,
 * and spoken to over raw sockets -- keep-alive and pipelining, a body in
 * pieces, pulled bodies (chunked, sized, cut short, under HEAD and
 * HTTP/1.0), the limits (413, 431, the pool's 503, per network), every
 * deadline (a head sent too slowly, an idle connection), a client gone
 * while the pool has its request, TLS with a client that reads slowly, a
 * stop with a request in flight, a relay's PROXY header (in pieces,
 * missing, too long, from the wrong address, ahead of TLS) and the limits
 * by what it says, and the access log, which never names an address. ASan (make
 * check) watches every connection's memory. */
#define _GNU_SOURCE

#include "listen.h"
#include "log.h"
#include "loop.h"

#include "test.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define BIG (1 << 20)
#define HUGE (8 << 20) /* past what the kernel buffers: the loop must wait */

/* --- the handler --- */

static pthread_mutex_t g_gate_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_gate_cond = PTHREAD_COND_INITIALIZER;
static int g_gate_open = 1;

static void gate(int open) {
  pthread_mutex_lock(&g_gate_lock);
  g_gate_open = open;
  pthread_cond_broadcast(&g_gate_cond);
  pthread_mutex_unlock(&g_gate_lock);
}

typedef struct {
  long long at, end; /* the pattern's bytes so far, and where it ends */
} PULLED;

static long pattern(void *ctx, char *buf, size_t cap) {
  PULLED *state = ctx;
  size_t len = 0;

  while (len < cap && state->at < state->end) {
    buf[len++] = (char)('a' + state->at++ % 26);
  }

  return (long)len;
}

static void pulled(CSERVE_HTTPD_REPLY *reply, long long end, long long length) {
  PULLED *state = calloc(1, sizeof *state);
  state->end = end;
  reply->status = 200;
  reply->type = "text/plain";
  reply->pull = pattern;
  reply->done = free;
  reply->pull_ud = state;
  reply->stream_length = length;
}

static void handler(const CSERVE_HTTPD_REQ *req, const char *body,
                    CSERVE_HTTPD_REPLY *reply, void *ctx) {
  (void)ctx;
  if (!strcmp(req->path, "/hi")) {
    cserve_httpd_text(reply, 200, "text/plain", "hi there", 8);
  }

  else if (!strcmp(req->path, "/echo")) {
    cserve_httpd_text(reply, 200, "text/plain", body ? body : "",
                      body ? (size_t)req->length : 0);
  }

  else if (!strcmp(req->path, "/big")) {
    pulled(reply, BIG, 0);
  }

  else if (!strcmp(req->path, "/huge")) {
    pulled(reply, HUGE, 0);
  }

  else if (!strcmp(req->path, "/sized")) {
    pulled(reply, 300000, 300000);
  }

  else if (!strcmp(req->path, "/short")) {
    pulled(reply, 50, 100);
  }

  else if (!strcmp(req->path, "/block")) {
    pthread_mutex_lock(&g_gate_lock);
    while (!g_gate_open) {
      pthread_cond_wait(&g_gate_cond, &g_gate_lock);
    }

    pthread_mutex_unlock(&g_gate_lock);
    cserve_httpd_text(reply, 200, "text/plain", "let through", 11);
  }

  else if (!strcmp(req->path, "/slow")) {
    struct timespec now = {0, 200 * 1000000L};
    nanosleep(&now, NULL);
    cserve_httpd_text(reply, 200, "text/plain", "slowly", 6);
  }

  else if (!strcmp(req->path, "/peer")) {
    char text[64];
    int text_len = snprintf(
        text, sizeof text, "%d %d.%d.%d.%d", req->peer_family, req->peer_net[0],
        req->peer_net[1], req->peer_net[2], req->peer_net[3]);

    cserve_httpd_text(reply, 200, "text/plain", text, (size_t)text_len);
  }

  else {
    cserve_httpd_text(reply, 404, "text/plain", "nope", 4);
  }
}

/* --- the access log, caught --- */

static pthread_mutex_t g_log_lock = PTHREAD_MUTEX_INITIALIZER;
static char g_log[16384];
static size_t g_log_len;

static void catch_log(CSERVE_LOG_LEVEL level, const char *line, void *ctx) {
  (void)ctx;
  if (level != CSERVE_LOG_INFO) {
    fprintf(stderr, "    (the loop: %s)\n", line);
    return;
  }

  pthread_mutex_lock(&g_log_lock);
  int added =
      snprintf(g_log + g_log_len, sizeof g_log - g_log_len, "%s\n", line);

  if (added > 0 && g_log_len + (size_t)added < sizeof g_log) {
    g_log_len += (size_t)added;
  }

  pthread_mutex_unlock(&g_log_lock);
}

/* --- a loop on a thread of its own --- */

typedef struct {
  CSERVE_LOOP *loop;
  pthread_t thread;
  int stop[2];
  int port;
  int rc;
} RUN;

static void *run_loop(void *arg) {
  RUN *run = arg;
  char err[200];

  run->rc = cserve_loop_run(run->loop, run->stop[0], 2000, err, sizeof err);
  return NULL;
}

static int start(RUN *run, CSERVE_LOOP_CONFIG config, CSERVE_TLS_SERVER *tls) {
  char err[200];
  config.handler = handler;
  config.server = "test";
  memset(run, 0, sizeof *run);
  run->loop = cserve_loop_new(&config, err, sizeof err);
  int fd = run->loop ? cserve_listen_socket("127.0.0.1", 0, &run->port, err,
                                            sizeof err)
                     : -1;

  if (fd < 0 || cserve_loop_listen(run->loop, fd, tls, err, sizeof err) != 0 ||
      pipe(run->stop) != 0) {
    printf("    the loop: %s\n", err);
    return -1;
  }

  return pthread_create(&run->thread, NULL, run_loop, run);
}

static void stop(RUN *run) {
  (void)!write(run->stop[1], "x", 1);
  pthread_join(run->thread, NULL);
  cserve_loop_free(run->loop);
  close(run->stop[0]);
  close(run->stop[1]);
}

/* --- a client --- */

/* from 127.0.0.last */
static int dial_from(int last, int port) {
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  struct sockaddr_in from = {.sin_family = AF_INET,
                             .sin_addr.s_addr =
                                 htonl(INADDR_LOOPBACK - 1 + (uint32_t)last)};

  if (fd >= 0 && bind(fd, (struct sockaddr *)&from, sizeof from) != 0) {
    close(fd);
    return -1;
  }

  struct sockaddr_in addr = {.sin_family = AF_INET,
                             .sin_port = htons((uint16_t)port),
                             .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
  if (fd >= 0 && connect(fd, (struct sockaddr *)&addr, sizeof addr) != 0) {
    close(fd);
    return -1;
  }

  return fd;
}

static int dial(int port) { return dial_from(1, port); }

static void say(int fd, const char *text) {
  (void)!send(fd, text, strlen(text), MSG_NOSIGNAL);
}

/* everything until the server closes, or ms of quiet: the bytes
 * (malloc'd, NUL-terminated), their count in *len, and whether it closed
 * in *closed */
static char *drain(int fd, int ms, size_t *len, int *closed) {
  size_t cap = BIG + 65536;
  char *buf = malloc(cap + 1);

  *len = 0;
  *closed = 0;
  struct pollfd polled = {.fd = fd, .events = POLLIN};

  while (*len < cap && poll(&polled, 1, ms) > 0) {
    ssize_t got = recv(fd, buf + *len, cap - *len, 0);
    if (got <= 0) {
      *closed = 1;
      break;
    }

    *len += (size_t)got;
  }

  buf[*len] = '\0';
  return buf;
}

static int count(const char *text, const char *needle) {
  int found = 0;
  for (const char *cur = text; (cur = strstr(cur, needle));
       cur += strlen(needle)) {
    found++;
  }

  return found;
}

/* a chunked body after the head decoded in place: its length, or -1 */
static long dechunk(const char *reply, char *out, size_t cap) {
  const char *cur = strstr(reply, "\r\n\r\n");
  size_t len = 0;

  if (!cur) {
    return -1;
  }

  for (cur += 4;;) {
    char *end;
    unsigned long size = strtoul(cur, &end, 16);

    if (end == cur || strncmp(end, "\r\n", 2) != 0) {
      return -1;
    }

    cur = end + 2;
    if (size == 0) {
      return strncmp(cur, "\r\n", 2) == 0 ? (long)len : -1;
    }

    if (len + size > cap) {
      return -1;
    }

    memcpy(out + len, cur, size);
    len += size;
    cur += size;

    if (strncmp(cur, "\r\n", 2) != 0) {
      return -1;
    }

    cur += 2;
  }
}

static int is_pattern(const char *body, long long len) {
  for (long long i = 0; i < len; i++) {
    if (body[i] != (char)('a' + i % 26)) {
      return 0;
    }
  }

  return 1;
}

/* --- the cases --- */

static void test_http(int port) {
  size_t len;
  int closed;
  int fd = dial(port);
  say(fd, "GET /hi HTTP/1.1\r\nHost: x\r\n\r\n"
          "GET /hi HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
  char *got = drain(fd, 2000, &len, &closed);

  CSERVE_TEST_ASSERT(count(got, "hi there") == 2 && closed &&
                         count(got, "Connection: keep-alive") == 1,
                     "two requests in one write: both answered, in turn");
  free(got);
  close(fd);

  fd = dial(port);
  say(fd, "POST /echo HTTP/1.1\r\nHost: x\r\nContent-Length: 11\r\n"
          "Connection: close\r\n\r\nhello");
  struct timespec now = {0, 50 * 1000000L};

  nanosleep(&now, NULL);
  say(fd, " world");
  got = drain(fd, 2000, &len, &closed);
  CSERVE_TEST_ASSERT(strstr(got, " 200 ") && strstr(got, "\r\n\r\nhello world"),
                     "a body sent in two pieces, read whole");
  free(got);
  close(fd);

  fd = dial(port);
  say(fd, "GET /big HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
  got = drain(fd, 2000, &len, &closed);
  char *body = malloc(BIG);
  long body_len = dechunk(got, body, BIG);

  CSERVE_TEST_ASSERT(strstr(got, "Transfer-Encoding: chunked\r\n") &&
                         body_len == BIG && is_pattern(body, BIG),
                     "a pulled body: chunked, a MiB of it, every byte right");
  free(got);
  free(body);
  close(fd);

  /* a small window and a slow reader: the loop's writes wait, and go on */
  fd = dial(port);
  int small = 4096;

  setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &small, sizeof small);
  say(fd, "GET /big HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
  size_t slow_cap = BIG + 65536;
  char *slow = malloc(slow_cap + 1);
  len = 0;
  struct pollfd polled = {.fd = fd, .events = POLLIN};

  for (int k = 0; len < slow_cap && poll(&polled, 1, 3000) > 0; k++) {
    if (k % 64 == 0) {
      struct timespec pause = {0, 2 * 1000000L};
      nanosleep(&pause, NULL);
    }

    ssize_t nread = recv(fd, slow + len, 4096, 0);
    if (nread <= 0) {
      break;
    }

    len += (size_t)nread;
  }

  slow[len] = '\0';
  body = malloc(BIG);
  body_len = dechunk(slow, body, BIG);
  CSERVE_TEST_ASSERT(body_len == BIG && is_pattern(body, BIG),
                     "to a slow reader with a small window: a MiB, every byte "
                     "(%zu came)",
                     len);
  free(slow);
  free(body);
  close(fd);

  fd = dial(port);
  say(fd, "GET /sized HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
  got = drain(fd, 2000, &len, &closed);
  const char *at = strstr(got, "\r\n\r\n");

  CSERVE_TEST_ASSERT(strstr(got, "Content-Length: 300000\r\n") && at &&
                         len - (size_t)(at + 4 - got) == 300000 &&
                         is_pattern(at + 4, 300000),
                     "a sized pull: Content-Length, no chunks");
  free(got);
  close(fd);

  fd = dial(port);
  say(fd, "GET /short HTTP/1.1\r\nHost: x\r\n\r\n");
  got = drain(fd, 2000, &len, &closed);
  at = strstr(got, "\r\n\r\n");
  CSERVE_TEST_ASSERT(closed && at && len - (size_t)(at + 4 - got) < 100,
                     "a sized pull that comes out short: cut off, closed");
  free(got);
  close(fd);

  fd = dial(port);
  say(fd, "HEAD /big HTTP/1.1\r\nHost: x\r\n\r\n");
  got = drain(fd, 2000, &len, &closed);
  at = strstr(got, "\r\n\r\n");
  CSERVE_TEST_ASSERT(closed && at && at[4] == '\0' &&
                         strstr(got, "Connection: close\r\n") &&
                         !strstr(got, "Transfer-Encoding"),
                     "HEAD of a pulled body: no framing, no body, closed");
  free(got);
  close(fd);

  fd = dial(port);
  say(fd, "GET /big HTTP/1.0\r\nConnection: keep-alive\r\n\r\n");
  got = drain(fd, 2000, &len, &closed);
  at = strstr(got, "\r\n\r\n");
  CSERVE_TEST_ASSERT(closed && at && len - (size_t)(at + 4 - got) == BIG &&
                         !strstr(got, "chunked"),
                     "HTTP/1.0: the pulled body to the end, then closed");
  free(got);
  close(fd);

  fd = dial(port);
  say(fd, "POST /echo HTTP/1.1\r\nHost: x\r\nContent-Length: 2000000\r\n\r\n");
  got = drain(fd, 2000, &len, &closed);
  CSERVE_TEST_ASSERT(strstr(got, " 413 ") && closed, "a body past the limit: "
                                                     "413");
  free(got);
  close(fd);

  fd = dial(port);
  char *huge = malloc(20100);

  memcpy(huge, "GET / HTTP/1.1\r\nX: ", 19);
  memset(huge + 19, 'a', 20000);
  memcpy(huge + 20019, "\r\n\r\n", 5);
  say(fd, huge);
  free(huge);
  got = drain(fd, 2000, &len, &closed);
  CSERVE_TEST_ASSERT(strstr(got, " 431 ") && closed, "a head past the limit: "
                                                     "431");
  free(got);
  close(fd);

  fd = dial(port);
  say(fd, "GET /peer HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
  got = drain(fd, 2000, &len, &closed);
  CSERVE_TEST_ASSERT(strstr(got, "\r\n\r\n4 127.0.0.1"),
                     "the request knows the peer's family and network");
  free(got);
  close(fd);
}

static void test_deadlines(void) {
  RUN run;
  CSERVE_LOOP_CONFIG config = {.timeout_ms = 300, .idle_ms = 200};

  if (start(&run, config, NULL) != 0) {
    CSERVE_TEST_ASSERT(0, "a loop with short deadlines started");
    return;
  }

  size_t len;
  int closed;
  long begin = cserve_net_now();
  int fd = dial(run.port);
  say(fd, "GET /hi HTTP/1.1\r\nHost: x\r\n");
  char *got = drain(fd, 3000, &len, &closed);
  long took = cserve_net_now() - begin;

  CSERVE_TEST_ASSERT(strstr(got, " 400 ") && closed && took >= 250 &&
                         took < 2000,
                     "a head cut off by its deadline: 400, then closed (%ld "
                     "ms)",
                     took);
  free(got);
  close(fd);

  fd = dial(run.port);
  got = drain(fd, 3000, &len, &closed);
  CSERVE_TEST_ASSERT(len == 0 && closed, "nothing sent: closed without a word");
  free(got);
  close(fd);

  begin = cserve_net_now();
  fd = dial(run.port);
  say(fd, "GET /hi HTTP/1.1\r\nHost: x\r\n\r\n");
  got = drain(fd, 3000, &len, &closed);
  took = cserve_net_now() - begin;
  CSERVE_TEST_ASSERT(strstr(got, "hi there") && closed && took >= 150,
                     "kept alive, then closed once idle (%ld ms)", took);
  free(got);
  close(fd);
  /* the loop sees each client's close as it comes: a moment for that */
  int left = cserve_loop_conns(run.loop);

  for (int i = 0; i < 50 && left; i++) {
    struct timespec now = {0, 20 * 1000000L};
    nanosleep(&now, NULL);
    left = cserve_loop_conns(run.loop);
  }

  CSERVE_TEST_ASSERT(left == 0, "every connection gone again (%d left)", left);
  stop(&run);
}

static void test_limits(void) {
  RUN run;
  CSERVE_LOOP_CONFIG config = {.workers = 1, .queue = 1, .per_addr = 3};

  if (start(&run, config, NULL) != 0) {
    CSERVE_TEST_ASSERT(0, "a loop with one worker started");
    return;
  }

  size_t len;
  int closed;
  gate(0);
  int first = dial(run.port);
  int second = dial(run.port);
  say(first, "GET /block HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
  struct timespec now = {0, 100 * 1000000L};

  nanosleep(&now, NULL);
  say(second, "GET /block HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
  char *got = drain(second, 2000, &len, &closed);

  CSERVE_TEST_ASSERT(strstr(got, " 503 ") &&
                         strstr(got, "Retry-After: 1\r\n") && closed,
                     "the pool full: 503, Retry-After");
  free(got);
  close(second);

  /* turned away, but not hung up on: dialling again is a TLS handshake,
   * which costs the loop more than the page would have */
  second = dial(run.port);
  say(second, "GET /hi HTTP/1.1\r\nHost: x\r\n\r\n"
              "GET /hi HTTP/1.1\r\nHost: x\r\n\r\n");
  got = drain(second, 300, &len, &closed);
  const char *busy = strstr(got, " 503 ");

  CSERVE_TEST_ASSERT(busy && strstr(busy + 5, " 503 ") && !closed,
                     "the pool full: two requests on one connection, both "
                     "refused, and it stays open");
  free(got);

  int third = dial(run.port);
  int fourth = dial(run.port);

  got = drain(fourth, 1000, &len, &closed);
  CSERVE_TEST_ASSERT(len == 0 && closed,
                     "a fourth connection from one network: closed at once");
  free(got);
  close(third);
  close(fourth);

  gate(1);
  got = drain(first, 2000, &len, &closed);
  CSERVE_TEST_ASSERT(strstr(got, "let through"),
                     "the first, once its handler goes on: answered");
  free(got);
  close(first);

  say(second, "GET /hi HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
  got = drain(second, 2000, &len, &closed);
  CSERVE_TEST_ASSERT(strstr(got, "hi there") && closed,
                     "the one refused asks again on its connection: answered");
  free(got);
  close(second);

  /* a client gone while the pool has its request: the slot comes back */
  int sixth = dial(run.port);
  say(sixth, "GET /slow HTTP/1.1\r\nHost: x\r\n\r\n");
  nanosleep(&now, NULL);
  close(sixth);
  struct timespec rest = {0, 400 * 1000000L};

  nanosleep(&rest, NULL);
  CSERVE_TEST_ASSERT(cserve_loop_conns(run.loop) == 0,
                     "a client gone mid-request: its connection freed after");
  stop(&run);
}

/* the slow lane: /block counts as slow */
static int is_slow(const CSERVE_HTTPD_REQ *req, void *ctx) {
  (void)ctx;
  return !strcmp(req->path, "/block");
}

static void test_lane(void) {
  RUN run;
  CSERVE_LOOP_CONFIG config = {.workers = 4, .slow = is_slow};

  if (start(&run, config, NULL) != 0) {
    CSERVE_TEST_ASSERT(0, "a loop with a slow lane started");
    return;
  }

  size_t len;
  int closed;
  gate(0);
  /* two slow requests: the lane (half of four workers) is full */
  int first = dial(run.port);
  int second = dial(run.port);

  say(first, "GET /block HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
  say(second, "GET /block HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
  struct timespec now = {0, 100 * 1000000L};
  nanosleep(&now, NULL);
  int third = dial(run.port);
  say(third, "GET /block HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
  char *got = drain(third, 2000, &len, &closed);

  CSERVE_TEST_ASSERT(strstr(got, " 503 ") && strstr(got, "busy with logins") &&
                         strstr(got, "Retry-After: 1\r\n") && closed,
                     "the lane full: a third slow request gets a 503 at once");
  free(got);
  close(third);
  int fourth = dial(run.port);

  say(fourth, "GET /hi HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
  got = drain(fourth, 2000, &len, &closed);
  CSERVE_TEST_ASSERT(strstr(got, "hi there"),
                     "the lane full: a page still answered, by a free worker");
  free(got);
  close(fourth);
  gate(1);
  int answered = 0;

  for (int i = 0; i < 2; i++) {
    int fd = i ? second : first;
    got = drain(fd, 2000, &len, &closed);
    answered += strstr(got, "let through") != NULL;
    free(got);
    close(fd);
  }

  CSERVE_TEST_ASSERT(answered == 2,
                     "the two in the lane: answered once let go");
  int fifth = dial(run.port);

  say(fifth, "GET /block HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
  got = drain(fifth, 2000, &len, &closed);
  CSERVE_TEST_ASSERT(strstr(got, "let through"),
                     "and the lane has room again after them");
  free(got);
  close(fifth);
  stop(&run);
}

static void test_tls(void) {
  char err[200];
  CSERVE_TLS_SERVER *server =
      cserve_tls_server_new("tests/data/pki/server.crt",
                            "tests/data/pki/server.key", NULL, err, sizeof err);
  CSERVE_TLS_CLIENT *client = cserve_tls_client_new(
      "tests/data/pki/ca.crt", NULL, NULL, err, sizeof err);
  RUN run;
  CSERVE_LOOP_CONFIG config = {0};

  if (!server || !client || start(&run, config, server) != 0) {
    CSERVE_TEST_ASSERT(0, "a TLS loop started (%s)", err);
    cserve_tls_server_free(server);
    cserve_tls_client_free(client);

    return;
  }

  int fd = dial(run.port);
  /* tls.h's client wants it so: it waits in poll(), never in recv() */
  fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
  long deadline = cserve_net_now() + 30000;
  CSERVE_TLS *tls =
      cserve_tls_connect(fd, "localhost", client, deadline, err, sizeof err);
  const char req[] =
      "GET /huge HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
  size_t len = 0;
  size_t cap = HUGE + 65536;
  char *got = malloc(cap + 1);

  if (tls && cserve_tls_write(tls, req, sizeof req - 1, deadline, err,
                              sizeof err) == 0) {
    /* nothing read for a while: the loop fills the kernel's buffer and
     * has to wait for the socket, then go on */
    struct timespec now = {0, 500 * 1000000L};
    nanosleep(&now, NULL);

    for (;;) {
      ssize_t nread =
          cserve_tls_read(tls, got + len, cap - len, deadline, err, sizeof err);
      if (nread <= 0) {
        break;
      }

      len += (size_t)nread;
    }
  }

  got[len] = '\0';
  char *body = malloc(HUGE);
  long body_len = dechunk(got, body, HUGE);

  if (body_len != HUGE) {
    printf("    %zu bytes came (%s)\n", len, err);
  }

  CSERVE_TEST_ASSERT(tls && body_len == HUGE && is_pattern(body, HUGE),
                     "over TLS to a reader that waits: 8 MiB, every byte "
                     "right");
  free(got);
  free(body);
  cserve_tls_close(tls);
  close(fd);

  fd = dial(run.port);
  say(fd, "GET /hi HTTP/1.1\r\n\r\n");
  size_t plain;
  int closed;
  got = drain(fd, 2000, &plain, &closed);
  CSERVE_TEST_ASSERT(closed && !strstr(got, "hi there"),
                     "plain HTTP to the TLS listener: refused, closed");
  free(got);
  close(fd);
  stop(&run);
  cserve_tls_server_free(server);
  cserve_tls_client_free(client);
}

/* --- behind a relay: 127.0.0.1 is it, 127.0.0.2 a stranger --- */

/* a PROXY v2 header for a visitor from 192.0.2.last */
static size_t header(char header[28], int last) {
  memcpy(header,
         "\r\n\r\n\0\r\nQUIT\n\x21\x11\0\x0c"
         "\xc0\x00\x02\x00\x0a\x42\x00\x01\x30\x39\x01\xbb",
         28);
  header[19] = (char)last;
  return 28;
}

static void say_n(int fd, const char *text, size_t len) {
  (void)!send(fd, text, len, MSG_NOSIGNAL);
}

static void pause_ms(int ms) {
  struct timespec now = {ms / 1000, ms % 1000 * 1000000L};
  nanosleep(&now, NULL);
}

/* the relay's connection for 192.0.2.last, its header sent */
static int relayed(int port, int last) {
  char bytes[28];
  int fd = dial(port);

  say_n(fd, bytes, header(bytes, last));
  return fd;
}

/* closed without a word */
static int shut_out(int fd) {
  size_t len;
  int closed;
  free(drain(fd, 2000, &len, &closed));
  close(fd);

  return closed && len == 0;
}

/* what fd is answered, up to its close, holds text */
static int answers(int fd, const char *text) {
  size_t len;
  int closed;
  char *got = drain(fd, 2000, &len, &closed);
  int ok = strstr(got, text) != NULL;

  free(got);
  close(fd);
  return ok;
}

#define PEER "GET /peer HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"

static void test_relay(void) {
  RUN run;
  CSERVE_LOOP_CONFIG config = {
      .relay = "127.0.0.1", .relay_ms = 400, .per_addr = 2, .max_conns = 24};

  if (start(&run, config, NULL) != 0) {
    CSERVE_TEST_ASSERT(0, "a loop behind a relay started");
    return;
  }

  char bytes[28 + sizeof PEER];
  size_t header_len = header(bytes, 7);
  memcpy(bytes + header_len, PEER, sizeof PEER);
  int fd = dial(run.port);

  say_n(fd, bytes, header_len + sizeof PEER - 1);
  CSERVE_TEST_ASSERT(answers(fd, "\r\n\r\n4 192.0.2.7"),
                     "header and request in one write: the visitor's address");

  /* split inside the signature, at the fixed part's end, in the addresses,
   * and a byte into the request */
  static const size_t CUTS[] = {5, 16, 21, 29};
  fd = dial(run.port);
  size_t at = 0;

  for (size_t i = 0; i < sizeof CUTS / sizeof *CUTS; i++) {
    say_n(fd, bytes + at, CUTS[i] - at);
    at = CUTS[i];
    pause_ms(30);
  }

  say_n(fd, bytes + at, header_len + sizeof PEER - 1 - at);
  CSERVE_TEST_ASSERT(answers(fd, "\r\n\r\n4 192.0.2.7"),
                     "a header in five pieces: the same");

  fd = dial(run.port);
  say(fd, PEER);
  CSERVE_TEST_ASSERT(shut_out(fd), "no header from the relay: closed");

  long begin = cserve_net_now();
  fd = dial(run.port);
  say_n(fd, bytes, 20);
  int out = shut_out(fd);
  long took = cserve_net_now() - begin;
  CSERVE_TEST_ASSERT(out && took >= 350 && took < 2000,
                     "a header never finished: closed at its deadline (%ld ms)",
                     took);

  char big[16];
  memcpy(big, bytes, sizeof big);
  big[14] = 0x7f;
  fd = dial(run.port);
  say_n(fd, big, sizeof big);
  begin = cserve_net_now();
  out = shut_out(fd);
  CSERVE_TEST_ASSERT(out && cserve_net_now() - begin < 300,
                     "a header that says it's too long: closed at once");

  memcpy(big, bytes, sizeof big);
  big[12] = 0x20;
  big[13] = big[14] = big[15] = 0;
  fd = dial(run.port);
  say_n(fd, big, sizeof big);
  CSERVE_TEST_ASSERT(shut_out(fd), "the relay's health check: closed quietly");

  fd = dial_from(2, run.port);
  say(fd, PEER);
  CSERVE_TEST_ASSERT(answers(fd, "\r\n\r\n4 127.0.0.2"),
                     "a stranger past the relay: served, under its own "
                     "address");
  fd = dial_from(2, run.port);
  say_n(fd, bytes, header_len + sizeof PEER - 1);
  size_t len;
  int closed;
  char *got = drain(fd, 2000, &len, &closed);

  CSERVE_TEST_ASSERT(closed && !strstr(got, "192.0.2.7") &&
                         !strstr(got, " 200 "),
                     "a stranger with a header: not believed, refused");
  free(got);
  close(fd);

  /* per_addr is 2: by the visitor's network, not the relay's */
  int held[4];
  for (int i = 0; i < 4; i++) {
    held[i] = relayed(run.port, 20 + i / 2);
  }

  pause_ms(50);
  CSERVE_TEST_ASSERT(cserve_loop_conns(run.loop) == 4,
                     "two visitors, two connections each: all four held");
  CSERVE_TEST_ASSERT(shut_out(relayed(run.port, 20)),
                     "a third from one of them: closed");
  fd = relayed(run.port, 22);
  say(fd, PEER);
  CSERVE_TEST_ASSERT(answers(fd, "192.0.2.22"), "another visitor: served");

  for (int i = 0; i < 4; i++) {
    close(held[i]);
  }

  /* a quarter of max_conns (6) may wait for a header */
  int quiet[6];
  for (int i = 0; i < 6; i++) {
    quiet[i] = dial(run.port);
  }

  pause_ms(50);
  begin = cserve_net_now();
  out = shut_out(dial(run.port));
  CSERVE_TEST_ASSERT(out && cserve_net_now() - begin < 250,
                     "a seventh connection waiting for its header: closed at "
                     "once");
  int gone = 0;

  for (int i = 0; i < 6; i++) {
    gone += shut_out(quiet[i]);
  }

  fd = relayed(run.port, 23);
  say(fd, PEER);
  CSERVE_TEST_ASSERT(gone == 6 && answers(fd, "192.0.2.23"),
                     "the six let go at their deadline, and room again");

  fd = dial(run.port); /* waiting when the loop stops */
  pause_ms(30);
  begin = cserve_net_now();
  stop(&run);
  CSERVE_TEST_ASSERT(cserve_net_now() - begin < 300 && shut_out(fd),
                     "a stop doesn't wait for a header");

  char err[200];
  config.relay = "relay.test";
  CSERVE_TEST_ASSERT(!cserve_loop_new(&config, err, sizeof err),
                     "a relay that is no address: no loop (%s)", err);
}

static void test_relay_tls(void) {
  char err[200] = "";
  CSERVE_TLS_SERVER *server =
      cserve_tls_server_new("tests/data/pki/server.crt",
                            "tests/data/pki/server.key", NULL, err, sizeof err);
  CSERVE_TLS_CLIENT *client = cserve_tls_client_new(
      "tests/data/pki/ca.crt", NULL, NULL, err, sizeof err);
  RUN run;
  CSERVE_LOOP_CONFIG config = {.relay = "127.0.0.1"};

  if (!server || !client || start(&run, config, server) != 0) {
    CSERVE_TEST_ASSERT(0, "a TLS loop behind a relay started (%s)", err);
    cserve_tls_server_free(server);
    cserve_tls_client_free(client);

    return;
  }

  int fd = relayed(run.port, 9);
  fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
  long deadline = cserve_net_now() + 30000;
  CSERVE_TLS *tls =
      cserve_tls_connect(fd, "localhost", client, deadline, err, sizeof err);
  char got[2048] = "";
  size_t len = 0;

  if (tls && cserve_tls_write(tls, PEER, sizeof PEER - 1, deadline, err,
                              sizeof err) == 0) {
    for (ssize_t k; len < sizeof got - 1 &&
                    (k = cserve_tls_read(tls, got + len, sizeof got - 1 - len,
                                         deadline, err, sizeof err)) > 0;) {
      len += (size_t)k;
    }
  }

  got[len] = '\0';
  CSERVE_TEST_ASSERT(strstr(got, "\r\n\r\n4 192.0.2.9"),
                     "the header in the clear, then TLS: the visitor's "
                     "address");
  cserve_tls_close(tls);
  close(fd);
  stop(&run);
  cserve_tls_server_free(server);
  cserve_tls_client_free(client);
}

static void test_stop(void) {
  RUN run;
  CSERVE_LOOP_CONFIG config = {0};

  if (start(&run, config, NULL) != 0) {
    CSERVE_TEST_ASSERT(0, "a loop to stop started");
    return;
  }

  int idle = dial(run.port);
  int busy = dial(run.port);
  say(busy, "GET /slow HTTP/1.1\r\nHost: x\r\n\r\n");
  struct timespec now = {0, 50 * 1000000L};

  nanosleep(&now, NULL);
  (void)!write(run.stop[1], "x", 1);
  size_t len;
  int closed;
  char *got = drain(busy, 3000, &len, &closed);

  CSERVE_TEST_ASSERT(strstr(got, "slowly") &&
                         strstr(got, "Connection: close\r\n") && closed,
                     "stopping: the request in flight still answered, closed");
  free(got);
  got = drain(idle, 3000, &len, &closed);
  CSERVE_TEST_ASSERT(len == 0 && closed, "and the idle one let go");
  free(got);
  pthread_join(run.thread, NULL);
  CSERVE_TEST_ASSERT(run.rc == 0 && dial(run.port) < 0,
                     "the loop returned; nothing listens any more");
  cserve_loop_free(run.loop);
  close(run.stop[0]);
  close(run.stop[1]);
  close(idle);
  close(busy);
}

int main(void) {
  cserve_log_set(catch_log, NULL);
  RUN run;
  CSERVE_LOOP_CONFIG config = {0};

  if (start(&run, config, NULL) != 0) {
    CSERVE_TEST_ASSERT(0, "the loop started");
    return cserve_test_summary();
  }

  test_http(run.port);
  stop(&run);
  test_deadlines();
  test_limits();
  test_lane();
  test_tls();
  test_relay();
  test_relay_tls();
  test_stop();
  pthread_mutex_lock(&g_log_lock);
  CSERVE_TEST_ASSERT(
      strstr(g_log, "GET /hi 200 8 ") && strstr(g_log, "POST /echo 200 11 ") &&
          strstr(g_log, " v4\n") && !strstr(g_log, "127.0.0.1") &&
          !strstr(g_log, "192.0.2."),
      "the access log: method, path, status, bytes, family -- "
      "and no address");
  pthread_mutex_unlock(&g_log_lock);

  return cserve_test_summary();
}
