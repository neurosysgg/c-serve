/* src/accept.c: who gets a connection when they run short -- an IPv6 /48
 * held to its share whatever /64s it comes from, a full host closing the
 * longest silent for whoever comes, then one that stalls in a body or a
 * reply, then the longest idle, never a busy one -- and no fd left to accept
 * with: the loop rests instead of spinning, and goes on once there is one.
 * loop_test.c has the limits by network and the relay's. */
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
#include <sys/resource.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static void pause_ms(int ms) {
  struct timespec now = {ms / 1000, ms % 1000 * 1000000L};
  nanosleep(&now, NULL);
}

#define HUGE (64LL << 20) /* past what the kernel buffers */

static long zeros(void *ctx, char *buf, size_t cap) {
  long long *left = ctx;
  size_t len = *left < (long long)cap ? (size_t)*left : cap;

  memset(buf, '0', len);
  *left -= (long long)len;
  return (long)len;
}

static void handler(const CSERVE_HTTPD_REQ *req, const char *body,
                    CSERVE_HTTPD_REPLY *reply, void *ctx) {
  (void)body;
  (void)ctx;

  if (!strcmp(req->path, "/slow")) {
    pause_ms(1500);
  }

  if (!strcmp(req->path, "/huge")) {
    long long *left = malloc(sizeof *left);
    if (left) {
      *left = HUGE;
      reply->status = 200;
      reply->type = "text/plain";
      reply->pull = zeros;
      reply->done = free;
      reply->pull_ud = left;
      reply->stream_length = HUGE;
      return;
    }
  }

  cserve_httpd_text(reply, 200, "text/plain", "hi there", 8);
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

  (void)cserve_loop_run(run->loop, run->stop[0], 3000, err, sizeof err);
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

#define KEEP "GET /hi HTTP/1.1\r\nHost: x\r\n\r\n"

/* fd's next reply, within ms: whether it's the page */
static int answered(int fd, int ms) {
  char buf[1024] = "";
  size_t len = 0;
  struct pollfd polled = {.fd = fd, .events = POLLIN};

  while (len + 1 < sizeof buf && !strstr(buf, "hi there") &&
         poll(&polled, 1, ms) > 0) {
    ssize_t got = recv(fd, buf + len, sizeof buf - 1 - len, 0);
    if (got <= 0) {
      break;
    }

    len += (size_t)got;
    buf[len] = '\0';
  }

  return strstr(buf, "hi there") != NULL;
}

/* closed by the host already, without a word */
static int shut(int fd, int ms) {
  struct pollfd polled = {.fd = fd, .events = POLLIN};
  char ch;
  return poll(&polled, 1, ms) > 0 && recv(fd, &ch, 1, 0) <= 0;
}

/* a relayed connection for 2001:db8:SITE:NET::1 */
static int from_v6(int port, int site, int net) {
  static const char HEAD[] = "\r\n\r\n\0\r\nQUIT\n\x21\x21\0\x24";
  char header[52] = {0};

  memcpy(header, HEAD, 16);
  header[16] = 0x20;
  header[17] = 0x01;
  header[18] = 0x0d;
  header[19] = (char)0xb8;
  header[21] = (char)site;
  header[23] = (char)net;
  header[31] = 1;
  int fd = dial(port);

  (void)!send(fd, header, sizeof header, MSG_NOSIGNAL);
  return fd;
}

static void test_site(void) {
  RUN run;
  CSERVE_LOOP_CONFIG config = {
      .relay = "127.0.0.1", .per_addr = 2, .max_conns = 24};

  if (start(&run, config) != 0) {
    CSERVE_TEST_ASSERT(0, "a loop behind a relay started");
    return;
  }

  int held[6];
  for (int i = 0; i < 6; i++) {
    held[i] = from_v6(run.port, 1, i);
    say(held[i], KEEP);
  }

  int in = 0;
  for (int i = 0; i < 6; i++) {
    in += answered(held[i], 2000);
  }

  int seventh = from_v6(run.port, 1, 6);
  CSERVE_TEST_ASSERT(in == 6 && shut(seventh, 2000),
                     "a /48 with a /64 for each connection: a quarter of the "
                     "host (6 of 24), then closed");
  int next = from_v6(run.port, 2, 0);

  say(next, KEEP);
  CSERVE_TEST_ASSERT(answered(next, 2000), "the next /48: served");
  close(seventh);
  close(next);

  for (int i = 0; i < 6; i++) {
    close(held[i]);
  }

  stop(&run);
}

static void test_full(void) {
  RUN run;
  CSERVE_LOOP_CONFIG config = {.max_conns = 4, .per_addr = 100, .workers = 4};

  if (start(&run, config) != 0) {
    CSERVE_TEST_ASSERT(0, "a loop of four connections started");
    return;
  }

  /* idle after a reply, then two silent, then idle again */
  int fd[4];
  int in = 0;

  for (int i = 0; i < 4; i++) {
    fd[i] = dial(run.port);
    if (i == 0 || i == 3) {
      say(fd[i], KEEP);
      in += answered(fd[i], 2000);
    }

    pause_ms(20);
  }

  int first = dial(run.port);
  say(first, KEEP);
  CSERVE_TEST_ASSERT(in == 2 && answered(first, 2000) && shut(fd[1], 1000) &&
                         !shut(fd[2], 50),
                     "a full host: the longest silent is closed for a new one, "
                     "though another was idle before it");
  int second = dial(run.port);

  say(second, KEEP);
  CSERVE_TEST_ASSERT(answered(second, 2000) && shut(fd[2], 1000) &&
                         !shut(fd[0], 50),
                     "then the other silent one");
  int third = dial(run.port);

  say(third, KEEP);
  CSERVE_TEST_ASSERT(answered(third, 2000) && shut(fd[0], 1000) &&
                         !shut(fd[3], 50),
                     "with none silent: the longest idle");
  int busy[4] = {fd[3], first, second, third};

  for (int i = 0; i < 4; i++) {
    say(busy[i], "GET /slow HTTP/1.1\r\nHost: x\r\n\r\n");
  }

  pause_ms(300);
  int late = dial(run.port);
  int out = shut(late, 1000);
  int done = 0;

  for (int i = 0; i < 4; i++) {
    done += answered(busy[i], 5000);
    close(busy[i]);
  }

  CSERVE_TEST_ASSERT(out && done == 4,
                     "every one busy: the new one is closed, the four "
                     "answered (%d)",
                     done);
  close(late);

  for (int i = 0; i < 3; i++) {
    close(fd[i]);
  }

  stop(&run);
}

/* a full host whose four connections were each made busy by text, after a
 * whole request when warm: whether a caller is served right away, and
 * whether one is when the pace has run out */
static void stall(const char *text, int warm, int *at_once, int *later) {
  RUN run;
  CSERVE_LOOP_CONFIG config = {
      .max_conns = 4, .per_addr = 100, .workers = 4, .pace_ms = 600};

  *at_once = *later = 0;
  if (start(&run, config) != 0) {
    return;
  }

  int fd[4];
  for (int i = 0; i < 4; i++) {
    fd[i] = dial(run.port);
    if (warm) {
      say(fd[i], KEEP);
      (void)answered(fd[i], 2000);
    }

    say(fd[i], text);
  }

  pause_ms(200);
  int first = dial(run.port);

  say(first, KEEP);
  *at_once = answered(first, 300);
  close(first);
  pause_ms(700);
  /* a slot may be free from the first one: two callers, so one needs room.
   * The second is served before the third comes, or it'd be the silent one */
  int second = dial(run.port);

  say(second, KEEP);
  int in = answered(second, 2000);
  int third = dial(run.port);

  say(third, KEEP);
  *later = in && answered(third, 2000);
  close(second);
  close(third);

  for (int i = 0; i < 4; i++) {
    close(fd[i]);
  }

  stop(&run);
}

static void test_stalled(void) {
  int at_once;
  int later;

  stall("POST /hi HTTP/1.1\r\nHost: x\r\nContent-Length: 9\r\n\r\nx", 0,
        &at_once, &later);
  CSERVE_TEST_ASSERT(at_once && later,
                     "full of bodies never sent: a caller is served at once");
  stall("G", 1, &at_once, &later);
  CSERVE_TEST_ASSERT(at_once && later,
                     "full of second requests begun and left: the same");
  stall("GET /huge HTTP/1.1\r\nHost: x\r\n\r\n", 0, &at_once, &later);
  CSERVE_TEST_ASSERT(!at_once && later,
                     "full of replies never read: a caller is served once "
                     "they're behind the pace (%d, %d)",
                     at_once, later);
}

/* a reply read at a pace is never cut for a caller */
static void test_paced(void) {
  RUN run;
  CSERVE_LOOP_CONFIG config = {
      .max_conns = 1, .per_addr = 100, .workers = 1, .pace_ms = 600};

  if (start(&run, config) != 0) {
    CSERVE_TEST_ASSERT(0, "a loop of one connection started");
    return;
  }

  int fd = dial(run.port);
  static char buf[1 << 20];
  long long got = 0;
  int refused = 0;

  say(fd, "GET /huge HTTP/1.1\r\nHost: x\r\n\r\n");
  for (int i = 0; i < 20; i++) {
    for (long long until = got + (long long)sizeof buf; got < until;) {
      ssize_t count = recv(fd, buf, sizeof buf, 0);
      if (count <= 0) {
        break;
      }

      got += count;
    }

    pause_ms(60);
    if (i % 5 == 4) {
      int other = dial(run.port);
      refused += shut(other, 1000);
      close(other);
    }
  }

  CSERVE_TEST_ASSERT(got >= 20LL * (long long)sizeof buf && refused == 4,
                     "a reply taken at a pace: kept, callers refused (%d)",
                     refused);
  close(fd);
  stop(&run);
}

static long cpu_ms(pthread_t thread) {
  clockid_t id;
  struct timespec now = {0};

  if (pthread_getcpuclockid(thread, &id) == 0) {
    clock_gettime(id, &now);
  }

  return now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

static void test_no_fds(void) {
  RUN run;
  CSERVE_LOOP_CONFIG config = {.max_conns = 8};

  if (start(&run, config) != 0) {
    CSERVE_TEST_ASSERT(0, "a loop to starve started");
    return;
  }

  int first = dial(run.port);
  say(first, KEEP);
  int in = answered(first, 2000);
  /* the limit lowered to what's open and a little, the rest of it taken,
   * but for the one the client itself needs */
  struct rlimit was;
  struct rlimit lowered;
  getrlimit(RLIMIT_NOFILE, &was);
  int top = dup(0);

  lowered = was;
  lowered.rlim_cur = (rlim_t)top + 8;
  setrlimit(RLIMIT_NOFILE, &lowered);
  int fill[64];
  int count = 0;

  while (count < 64 && (fill[count] = dup(0)) >= 0) {
    count++;
  }

  close(top);
  int fd = dial(run.port);
  say(fd, KEEP);
  long before = cpu_ms(run.thread);
  int early = answered(fd, 500);
  long used = cpu_ms(run.thread) - before;

  CSERVE_TEST_ASSERT(in && fd >= 0 && !early && used < 150,
                     "no fd to accept with: the caller waits, and the loop "
                     "doesn't spin (%ld ms of 500)",
                     used);
  close(first);
  CSERVE_TEST_ASSERT(answered(fd, 2000),
                     "a connection closed: the caller is answered");

  /* and with nothing closing here, the timer finds one */
  while (count < 64 && (fill[count] = dup(0)) >= 0) {
    count++;
  }

  close(fill[--count]);
  int second = dial(run.port);

  say(second, KEEP);
  early = answered(second, 300);
  close(fill[--count]);
  CSERVE_TEST_ASSERT(second >= 0 && !early && answered(second, 2000),
                     "an fd freed elsewhere: found within the rest");

  while (count > 0) {
    close(fill[--count]);
  }

  setrlimit(RLIMIT_NOFILE, &was);
  close(fd);
  close(second);
  stop(&run);
}

static char g_said[32][120];
static int g_nsaid;

static void catch_said(CSERVE_LOG_LEVEL level, const char *line, void *ctx) {
  (void)ctx;
  if (level == CSERVE_LOG_WARN && g_nsaid < 32) {
    snprintf(g_said[g_nsaid++], sizeof g_said[0], "%s", line);
  }
}

static void test_limited(void) {
  CSERVE_LOG_LIMIT limit = {0};

  cserve_log_set(catch_said, NULL);
  for (int i = 0; i < 500; i++) {
    cserve_logf_limited(&limit, 1000 + i, "bad %d", i);
  }

  int first = g_nsaid;
  cserve_logf_limited(&limit, 61000, "bad %d", 500);
  cserve_log_set(NULL, NULL);
  CSERVE_TEST_ASSERT(first == CSERVE_LOG_A_MINUTE && g_nsaid == first + 2 &&
                         !strcmp(g_said[0], "bad 0") &&
                         !strncmp(g_said[first], "490 more", 8) &&
                         !strcmp(g_said[first + 1], "bad 500"),
                     "500 bad handshakes: ten lines, and the rest counted a "
                     "minute later (%d, %d)",
                     first, g_nsaid);
}

int main(void) {
  test_limited();
  test_site();
  test_full();
  test_stalled();
  test_paced();
  test_no_fds();

  return cserve_test_summary();
}
