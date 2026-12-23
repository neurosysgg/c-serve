/* src/accept.c: who gets a connection when they run short -- an IPv6 /48
 * held to its share whatever /64s it comes from, a full host closing the
 * longest silent for whoever comes, then the longest idle, never a busy
 * one -- and no fd left to accept with: the loop rests instead of
 * spinning, and goes on once there is one. loop_test.c has the limits by
 * network and the relay's. */
#define _GNU_SOURCE

#include "listen.h"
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
  struct timespec ts = {ms / 1000, ms % 1000 * 1000000L};
  nanosleep(&ts, NULL);
}

static void handler(const CSERVE_HTTPD_REQ *r, const char *body,
                    CSERVE_HTTPD_REPLY *rep, void *ud) {
  (void)body;
  (void)ud;
  if (!strcmp(r->path, "/slow")) {
    pause_ms(1500);
  }
  cserve_httpd_text(rep, 200, "text/plain", "hi there", 8);
}

typedef struct {
  CSERVE_LOOP *loop;
  pthread_t thread;
  int stop[2];
  int port;
} RUN;

static void *run_loop(void *arg) {
  RUN *r = arg;
  char err[200];
  (void)cserve_loop_run(r->loop, r->stop[0], 3000, err, sizeof err);
  return NULL;
}

static int start(RUN *r, CSERVE_LOOP_CONFIG cfg) {
  char err[200];
  cfg.handler = handler;
  memset(r, 0, sizeof *r);
  r->loop = cserve_loop_new(&cfg, err, sizeof err);
  int fd = r->loop
               ? cserve_listen_socket("127.0.0.1", 0, &r->port, err, sizeof err)
               : -1;
  if (fd < 0 || cserve_loop_listen(r->loop, fd, NULL, err, sizeof err) != 0 ||
      pipe(r->stop) != 0) {
    printf("    the loop: %s\n", err);
    return -1;
  }
  return pthread_create(&r->thread, NULL, run_loop, r);
}

static void stop(RUN *r) {
  (void)!write(r->stop[1], "x", 1);
  pthread_join(r->thread, NULL);
  cserve_loop_free(r->loop);
  close(r->stop[0]);
  close(r->stop[1]);
}

static int dial(int port) {
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  struct sockaddr_in a = {.sin_family = AF_INET,
                          .sin_port = htons((uint16_t)port),
                          .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
  if (fd >= 0 && connect(fd, (struct sockaddr *)&a, sizeof a) != 0) {
    close(fd);
    return -1;
  }
  return fd;
}

static void say(int fd, const char *s) {
  (void)!send(fd, s, strlen(s), MSG_NOSIGNAL);
}

#define KEEP "GET /hi HTTP/1.1\r\nHost: x\r\n\r\n"

/* fd's next reply, within ms: whether it's the page */
static int answered(int fd, int ms) {
  char buf[1024] = "";
  size_t len = 0;
  struct pollfd p = {.fd = fd, .events = POLLIN};
  while (len + 1 < sizeof buf && !strstr(buf, "hi there") &&
         poll(&p, 1, ms) > 0) {
    ssize_t r = recv(fd, buf + len, sizeof buf - 1 - len, 0);
    if (r <= 0) {
      break;
    }
    len += (size_t)r;
    buf[len] = '\0';
  }
  return strstr(buf, "hi there") != NULL;
}

/* closed by the host already, without a word */
static int shut(int fd, int ms) {
  struct pollfd p = {.fd = fd, .events = POLLIN};
  char c;
  return poll(&p, 1, ms) > 0 && recv(fd, &c, 1, 0) <= 0;
}

/* a relayed connection for 2001:db8:SITE:NET::1 */
static int from_v6(int port, int site, int net) {
  static const char HEAD[] = "\r\n\r\n\0\r\nQUIT\n\x21\x21\0\x24";
  char h[52] = {0};
  memcpy(h, HEAD, 16);
  h[16] = 0x20;
  h[17] = 0x01;
  h[18] = 0x0d;
  h[19] = (char)0xb8;
  h[21] = (char)site;
  h[23] = (char)net;
  h[31] = 1;
  int fd = dial(port);
  (void)!send(fd, h, sizeof h, MSG_NOSIGNAL);
  return fd;
}

static void test_site(void) {
  RUN r;
  CSERVE_LOOP_CONFIG cfg = {
      .relay = "127.0.0.1", .per_addr = 2, .max_conns = 24};
  if (start(&r, cfg) != 0) {
    CSERVE_TEST_ASSERT(0, "a loop behind a relay started");
    return;
  }
  int held[6];
  for (int i = 0; i < 6; i++) {
    held[i] = from_v6(r.port, 1, i);
    say(held[i], KEEP);
  }
  int in = 0;
  for (int i = 0; i < 6; i++) {
    in += answered(held[i], 2000);
  }
  int seventh = from_v6(r.port, 1, 6);
  CSERVE_TEST_ASSERT(in == 6 && shut(seventh, 2000),
                     "a /48 with a /64 for each connection: a quarter of the "
                     "host (6 of 24), then closed");
  int next = from_v6(r.port, 2, 0);
  say(next, KEEP);
  CSERVE_TEST_ASSERT(answered(next, 2000), "the next /48: served");
  close(seventh);
  close(next);
  for (int i = 0; i < 6; i++) {
    close(held[i]);
  }
  stop(&r);
}

static void test_full(void) {
  RUN r;
  CSERVE_LOOP_CONFIG cfg = {.max_conns = 4, .per_addr = 100, .workers = 4};
  if (start(&r, cfg) != 0) {
    CSERVE_TEST_ASSERT(0, "a loop of four connections started");
    return;
  }
  /* idle after a reply, then two silent, then idle again */
  int fd[4];
  int in = 0;
  for (int i = 0; i < 4; i++) {
    fd[i] = dial(r.port);
    if (i == 0 || i == 3) {
      say(fd[i], KEEP);
      in += answered(fd[i], 2000);
    }
    pause_ms(20);
  }
  int a = dial(r.port);
  say(a, KEEP);
  CSERVE_TEST_ASSERT(in == 2 && answered(a, 2000) && shut(fd[1], 1000) &&
                         !shut(fd[2], 50),
                     "a full host: the longest silent is closed for a new one, "
                     "though another was idle before it");
  int b = dial(r.port);
  say(b, KEEP);
  CSERVE_TEST_ASSERT(answered(b, 2000) && shut(fd[2], 1000) && !shut(fd[0], 50),
                     "then the other silent one");
  int c = dial(r.port);
  say(c, KEEP);
  CSERVE_TEST_ASSERT(answered(c, 2000) && shut(fd[0], 1000) && !shut(fd[3], 50),
                     "with none silent: the longest idle");
  int busy[4] = {fd[3], a, b, c};
  for (int i = 0; i < 4; i++) {
    say(busy[i], "GET /slow HTTP/1.1\r\nHost: x\r\n\r\n");
  }
  pause_ms(300);
  int late = dial(r.port);
  int out = shut(late, 1000), done = 0;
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
  stop(&r);
}

static long cpu_ms(pthread_t t) {
  clockid_t id;
  struct timespec ts = {0};
  if (pthread_getcpuclockid(t, &id) == 0) {
    clock_gettime(id, &ts);
  }
  return ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void test_no_fds(void) {
  RUN r;
  CSERVE_LOOP_CONFIG cfg = {.max_conns = 8};
  if (start(&r, cfg) != 0) {
    CSERVE_TEST_ASSERT(0, "a loop to starve started");
    return;
  }
  int first = dial(r.port);
  say(first, KEEP);
  int in = answered(first, 2000);
  /* the limit lowered to what's open and a little, the rest of it taken,
   * but for the one the client itself needs */
  struct rlimit was, low;
  getrlimit(RLIMIT_NOFILE, &was);
  int top = dup(0);
  low = was;
  low.rlim_cur = (rlim_t)top + 8;
  setrlimit(RLIMIT_NOFILE, &low);
  int fill[64], n = 0;
  while (n < 64 && (fill[n] = dup(0)) >= 0) {
    n++;
  }
  close(top);
  int fd = dial(r.port);
  say(fd, KEEP);
  long before = cpu_ms(r.thread);
  int early = answered(fd, 500);
  long used = cpu_ms(r.thread) - before;
  CSERVE_TEST_ASSERT(in && fd >= 0 && !early && used < 150,
                     "no fd to accept with: the caller waits, and the loop "
                     "doesn't spin (%ld ms of 500)",
                     used);
  close(first);
  CSERVE_TEST_ASSERT(answered(fd, 2000),
                     "a connection closed: the caller is answered");
  /* and with nothing closing here, the timer finds one */
  while (n < 64 && (fill[n] = dup(0)) >= 0) {
    n++;
  }
  close(fill[--n]);
  int second = dial(r.port);
  say(second, KEEP);
  early = answered(second, 300);
  close(fill[--n]);
  CSERVE_TEST_ASSERT(second >= 0 && !early && answered(second, 2000),
                     "an fd freed elsewhere: found within the rest");
  while (n > 0) {
    close(fill[--n]);
  }
  setrlimit(RLIMIT_NOFILE, &was);
  close(fd);
  close(second);
  stop(&r);
}

int main(void) {
  test_site();
  test_full();
  test_no_fds();
  return cserve_test_summary();
}
