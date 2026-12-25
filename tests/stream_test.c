/* loop.h's streams on a real loop: a reply that stays open, its head
 * and first piece out at once; news from another thread woken onto it;
 * the heartbeat pulling it when nothing comes; a client that leaves
 * (done() once, the slot freed); the cap (a 503 before any head); a stop
 * with a stream open; and a wake for a stream that's gone landing on
 * nothing, even when its slot is someone else's now. */
#define _GNU_SOURCE

#include "listen.h"
#include "loop.h"

#include "test.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

/* one stream's state, shared with the test's thread */
typedef struct {
  pthread_mutex_t lock;
  char news[256]; /* what the next pull says ("" nothing) */
  int greeted;    /* the first piece went */
  int pulls, done;
  int has_handle;
  CSERVE_STREAM handle;
} STATE;

static STATE g_state = {.lock = PTHREAD_MUTEX_INITIALIZER};

static long pull(void *ctx, char *buf, size_t cap) {
  STATE *state = ctx;
  pthread_mutex_lock(&state->lock);
  state->pulls++;
  long got = CSERVE_PULL_WAIT;
  const char *say = !state->greeted  ? "hello\n"
                    : state->news[0] ? state->news
                                     : NULL;

  if (say && strlen(say) < cap) {
    got = (long)strlen(say);
    memcpy(buf, say, (size_t)got);

    if (!state->greeted) {
      state->greeted = 1;
    }

    else {
      state->news[0] = '\0';
    }
  }

  pthread_mutex_unlock(&state->lock);
  return got;
}

static void done(void *ctx) {
  STATE *state = ctx;
  pthread_mutex_lock(&state->lock);
  state->done++;
  state->has_handle = 0;
  pthread_mutex_unlock(&state->lock);
}

static void opened(void *ctx, CSERVE_STREAM stream) {
  STATE *state = ctx;
  pthread_mutex_lock(&state->lock);
  state->handle = stream;
  state->has_handle = 1;
  pthread_mutex_unlock(&state->lock);
}

static void handler(const CSERVE_HTTPD_REQ *req, const char *body,
                    CSERVE_HTTPD_REPLY *reply, void *ctx) {
  (void)body;
  (void)ctx;

  if (!strcmp(req->path, "/stream")) {
    pthread_mutex_lock(&g_state.lock);
    g_state.greeted = 0;
    g_state.news[0] = '\0';
    pthread_mutex_unlock(&g_state.lock);
    reply->status = 200;
    reply->type = "text/event-stream";
    reply->pull = pull;
    reply->done = done;
    reply->pull_ud = &g_state;
    reply->stream = 1;
    reply->opened = opened;
  }

  else {
    cserve_httpd_text(reply, 200, "text/plain", "hi there", 8);
  }
}

typedef struct {
  CSERVE_LOOP *loop;
  pthread_t thread;
  int stop[2];
  int port;
} RUN;

static void *run_loop(void *arg) {
  RUN *run = arg;
  char err[200];

  (void)cserve_loop_run(run->loop, run->stop[0], 2000, err, sizeof err);
  return NULL;
}

static int start(RUN *run, CSERVE_LOOP_CONFIG config) {
  char err[200];
  config.handler = handler;
  memset(run, 0, sizeof *run);
  run->loop = cserve_loop_new(&config, err, sizeof err);
  int fd = run->loop ? cserve_listen_socket("127.0.0.1", 0, &run->port, err,
                                            sizeof err)
                     : -1;

  if (fd < 0 || cserve_loop_listen(run->loop, fd, NULL, err, sizeof err) != 0 ||
      pipe(run->stop) != 0) {
    printf("    the loop: %s\n", err);
    return -1;
  }

  return pthread_create(&run->thread, NULL, run_loop, run);
}

static long ms_now(void) {
  struct timespec now;
  clock_gettime(CLOCK_MONOTONIC, &now);
  return now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

static void stop(RUN *run) {
  (void)!write(run->stop[1], "x", 1);
  pthread_join(run->thread, NULL);
  cserve_loop_free(run->loop);
  close(run->stop[0]);
  close(run->stop[1]);
}

static int dial(int port) {
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  struct sockaddr_in addr = {.sin_family = AF_INET,
                             .sin_port = htons((uint16_t)port),
                             .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};

  if (fd >= 0 && connect(fd, (struct sockaddr *)&addr, sizeof addr) != 0) {
    close(fd);
    return -1;
  }

  return fd;
}

static void say(int fd, const char *text) {
  (void)!send(fd, text, strlen(text), MSG_NOSIGNAL);
}

/* what fd says within ms, appended to buf (len so far): 1 once want is
 * in it, 0 when the time ran out or the connection closed first */
static int heard(int fd, char *buf, size_t cap, size_t *len, const char *want,
                 int ms) {
  long until = ms_now() + ms;
  while (!strstr(buf, want)) {
    long left = until - ms_now();
    struct pollfd polled = {.fd = fd, .events = POLLIN};

    if (left <= 0 || poll(&polled, 1, (int)left) <= 0) {
      return 0;
    }

    ssize_t got = recv(fd, buf + *len, cap - 1 - *len, 0);
    if (got <= 0) {
      return strstr(buf, want) != NULL;
    }

    *len += (size_t)got;
    buf[*len] = '\0';
  }

  return 1;
}

static int handle(CSERVE_STREAM *stream) {
  pthread_mutex_lock(&g_state.lock);
  int has = g_state.has_handle;

  *stream = g_state.handle;
  pthread_mutex_unlock(&g_state.lock);
  return has;
}

static void news(const char *text) {
  pthread_mutex_lock(&g_state.lock);
  snprintf(g_state.news, sizeof g_state.news, "%s", text);
  pthread_mutex_unlock(&g_state.lock);
}

/* until the stream has been pulled past its greeting -- the loop pulls
 * again right after a piece, and only a WAIT parks it -- (2 s at most) */
static void until_waiting(int pulls_before) {
  long until = ms_now() + 2000;
  for (;;) {
    pthread_mutex_lock(&g_state.lock);
    int pulls = g_state.pulls;

    pthread_mutex_unlock(&g_state.lock);
    if (pulls >= pulls_before + 2 || ms_now() > until) {
      return;
    }

    usleep(5000);
  }
}

static int pulls_now(void) {
  pthread_mutex_lock(&g_state.lock);
  int count = g_state.pulls;

  pthread_mutex_unlock(&g_state.lock);
  return count;
}

static int done_count(void) {
  pthread_mutex_lock(&g_state.lock);
  int count = g_state.done;

  pthread_mutex_unlock(&g_state.lock);
  return count;
}

/* a thread that wakes the stream: as a handler on a worker would */
static void *waker(void *arg) {
  CSERVE_STREAM *stream = arg;
  news("news from elsewhere\n");
  cserve_stream_wake(*stream);

  return NULL;
}

static void test_stream(void) {
  RUN run;
  CSERVE_LOOP_CONFIG config = {.heartbeat_ms = 60000};

  if (start(&run, config) != 0) {
    CSERVE_TEST_ASSERT(0, "a loop for streams");
    return;
  }

  char buf[8192] = "";
  size_t len = 0;
  int fd = dial(run.port);

  say(fd, "GET /stream HTTP/1.1\r\nHost: x\r\n\r\n");
  CSERVE_TEST_ASSERT(heard(fd, buf, sizeof buf, &len, "hello\n", 2000) &&
                         strstr(buf, "Transfer-Encoding: chunked\r\n") &&
                         strstr(buf, "Connection: close\r\n"),
                     "a stream: its head and first piece at once, chunked, "
                     "the connection not kept");
  CSERVE_STREAM stream;
  CSERVE_TEST_ASSERT(handle(&stream), "opened() gave the handle");

  pthread_t thread;
  pthread_create(&thread, NULL, waker, &stream);
  pthread_join(thread, NULL);
  CSERVE_TEST_ASSERT(
      heard(fd, buf, sizeof buf, &len, "news from elsewhere", 2000),
      "a wake from another thread: the news follows");
  /* nothing more: no wake, no heartbeat for a minute -- it waits */
  size_t before = len;
  heard(fd, buf, sizeof buf, &len, "never said", 300);
  CSERVE_TEST_ASSERT(len == before && cserve_loop_conns(run.loop) == 1,
                     "nothing to say: it waits, still open");
  int other = dial(run.port);
  char got[512] = "";
  size_t glen = 0;

  say(other, "GET /hi HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
  CSERVE_TEST_ASSERT(heard(other, got, sizeof got, &glen, "hi there", 2000),
                     "and a page beside it is answered");
  close(other);
  close(fd);
  long until = ms_now() + 2000;

  while (done_count() < 1 && ms_now() < until) {
    usleep(10000);
  }

  usleep(50000);
  CSERVE_TEST_ASSERT(done_count() == 1 && cserve_loop_conns(run.loop) == 0,
                     "the client gone: done() once, the connection freed");

  /* a stale handle: the next stream likely has the same slot */
  CSERVE_STREAM stale = stream;
  memset(buf, 0, sizeof buf);
  len = 0;
  int pulls_before = pulls_now();

  fd = dial(run.port);
  say(fd, "GET /stream HTTP/1.1\r\nHost: x\r\n\r\n");
  heard(fd, buf, sizeof buf, &len, "hello\n", 2000);
  until_waiting(pulls_before);
  news("for the new one only when woken\n");
  cserve_stream_wake(stale);
  before = len;
  heard(fd, buf, sizeof buf, &len, "for the new one", 300);
  CSERVE_TEST_ASSERT(len == before,
                     "a wake for a stream that's gone: lands on nothing");
  CSERVE_STREAM now;
  handle(&now);
  cserve_stream_wake(now);
  CSERVE_TEST_ASSERT(heard(fd, buf, sizeof buf, &len, "for the new one", 2000),
                     "its own handle wakes it");
  /* a stop with the stream open: it ends, done() is called */
  int done_before = done_count();
  long begin = ms_now();

  stop(&run);
  CSERVE_TEST_ASSERT(ms_now() - begin < 1500 && done_count() == done_before + 1,
                     "a stop: the waiting stream closed at once, done() once");
  close(fd);
}

static void test_heartbeat(void) {
  RUN run;
  CSERVE_LOOP_CONFIG config = {.heartbeat_ms = 200};

  if (start(&run, config) != 0) {
    CSERVE_TEST_ASSERT(0, "a loop with a short heartbeat");
    return;
  }

  char buf[4096] = "";
  size_t len = 0;
  int fd = dial(run.port);

  say(fd, "GET /stream HTTP/1.1\r\nHost: x\r\n\r\n");
  heard(fd, buf, sizeof buf, &len, "hello\n", 2000);
  pthread_mutex_lock(&g_state.lock);
  int pulls_before = g_state.pulls;

  pthread_mutex_unlock(&g_state.lock);
  usleep(700000);
  pthread_mutex_lock(&g_state.lock);
  int pulls = g_state.pulls - pulls_before;

  pthread_mutex_unlock(&g_state.lock);
  CSERVE_TEST_ASSERT(pulls >= 2 && pulls <= 5,
                     "the heartbeat: pulled about every 200 ms (%d in 700)",
                     pulls);
  close(fd);
  stop(&run);
}

static void test_cap(void) {
  RUN run;
  CSERVE_LOOP_CONFIG config = {.streams_max = 1, .heartbeat_ms = 60000};

  if (start(&run, config) != 0) {
    CSERVE_TEST_ASSERT(0, "a loop for one stream");
    return;
  }

  char first[4096] = "";
  char second[4096] = "";
  size_t first_len = 0;
  size_t second_len = 0;
  int first_fd = dial(run.port);
  int second_fd = dial(run.port);

  say(first_fd, "GET /stream HTTP/1.1\r\nHost: x\r\n\r\n");
  heard(first_fd, first, sizeof first, &first_len, "hello\n", 2000);
  say(second_fd, "GET /stream HTTP/1.1\r\nHost: x\r\n\r\n");
  CSERVE_TEST_ASSERT(heard(second_fd, second, sizeof second, &second_len,
                           "no room for another", 2000) &&
                         strstr(second, " 503 ") &&
                         strstr(second, "Retry-After"),
                     "past streams_max: a 503 before any head");
  close(second_fd);
  close(first_fd);
  stop(&run);
}

int main(void) {
  test_stream();
  test_heartbeat();
  test_cap();

  return cserve_test_summary();
}
