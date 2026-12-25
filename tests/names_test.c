/* tls.h's server of names: what a name is, which directories load (and
 * why each refused one is), the handshake by SNI on a real loop -- a
 * known name, another, an unknown one, none -- and a reload: a new
 * connection gets the new certificate while one begun before keeps
 * talking, a name that doesn't load keeps the pair it had and holds up no
 * other, and a directory that can't be read leaves the set in place. Then
 * loop.h's watch, and acme.h's token. The fixtures are
 * tests/data/names/make.sh's. */
#define _GNU_SOURCE

#include "acme.h"
#include "listen.h"
#include "loop.h"
#include "tls.h"

#include "test.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define PAIRS_DIR "tests/data/names"

static void handler(const CSERVE_HTTPD_REQ *req, const char *body,
                    CSERVE_HTTPD_REPLY *reply, void *ctx) {
  (void)body;
  (void)ctx;
  const char *answer = req->tls ? "over tls\n" : "plain\n";

  cserve_httpd_text(reply, 200, "text/plain", answer, strlen(answer));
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

/* a loop on port 0 under tls, watching wfd (>= 0) with watched() */
static void watched(void *ctx);
static int start_watching(RUN *run, CSERVE_TLS_SERVER *tls, int watch_fd,
                          void *ctx) {
  char err[200];
  CSERVE_LOOP_CONFIG config = {.handler = handler};

  memset(run, 0, sizeof *run);
  run->loop = cserve_loop_new(&config, err, sizeof err);
  int fd = run->loop ? cserve_listen_socket("127.0.0.1", 0, &run->port, err,
                                            sizeof err)
                     : -1;

  if (fd < 0 || cserve_loop_listen(run->loop, fd, tls, err, sizeof err) != 0 ||
      pipe(run->stop) != 0 ||
      (watch_fd >= 0 && cserve_loop_watch(run->loop, watch_fd, watched, ctx,
                                          err, sizeof err) != 0)) {
    printf("    the loop: %s\n", err);
    return -1;
  }

  return pthread_create(&run->thread, NULL, run_loop, run);
}

static int start(RUN *run, CSERVE_TLS_SERVER *tls) {
  return start_watching(run, tls, -1, NULL);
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

  /* tls.h's client wants it so */
  if (fd >= 0) {
    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
  }

  return fd;
}

/* a TLS connection to port asking for name (NULL: no SNI), or NULL */
static CSERVE_TLS *hello(int port, const char *name, CSERVE_TLS_CLIENT *client,
                         int *fd) {
  char err[200];
  *fd = dial(port);
  CSERVE_TLS *tls =
      *fd >= 0 ? cserve_tls_connect(*fd, name, client, cserve_net_now() + 5000,
                                    err, sizeof err)
               : NULL;

  if (!tls && *fd >= 0) {
    close(*fd);
    *fd = -1;
  }

  return tls;
}

/* one request on tls, keeping the connection: 1 when it was answered */
static int ask(CSERVE_TLS *tls) {
  char err[200];
  char buf[512] = "";
  static const char REQ[] = "GET / HTTP/1.1\r\nHost: a.test\r\n\r\n";
  long deadline = cserve_net_now() + 5000;

  if (cserve_tls_write(tls, REQ, sizeof REQ - 1, deadline, err, sizeof err)) {
    return 0;
  }

  size_t len = 0;
  while (len + 1 < sizeof buf && !strstr(buf, "over tls\n")) {
    ssize_t got = cserve_tls_read(tls, buf + len, sizeof buf - 1 - len,
                                  deadline, err, sizeof err);
    if (got <= 0) {
      break;
    }

    len += (size_t)got;
    buf[len] = '\0';
  }

  buf[len] = '\0';
  return strstr(buf, "200 OK") && strstr(buf, "over tls\n");
}

/* the certificate tls's server showed: its CN, its fingerprint */
static void shown(CSERVE_TLS *tls, char name[64], char fingerprint[65]) {
  if (!tls || cserve_tls_peer(tls, name, 64, fingerprint) != 0) {
    name[0] = fingerprint[0] = '\0';
  }
}

static void test_name_ok(void) {
  static const struct {
    const char *name;
    int ok;
  } CASES[] = {
      {"a.test", 1},   {"neurosys.gg", 1}, {"x", 1},        {"a-b.c0.d", 1},
      {"", 0},         {"A.test", 0},      {"a.test.", 0},  {".a.test", 0},
      {"a..test", 0},  {"-a.test", 0},     {"a-.test", 0},  {"a.-test", 0},
      {"a_b.test", 0}, {"a.test:443", 0},  {"*.a.test", 0}, {"a/b", 0},
      {"..", 0},       {"a test", 0}};
  for (size_t i = 0; i < sizeof CASES / sizeof *CASES; i++) {
    CSERVE_TEST_ASSERT(
        cserve_tls_name_ok(CASES[i].name, strlen(CASES[i].name)) == CASES[i].ok,
        "a name: \"%s\" %s", CASES[i].name, CASES[i].ok ? "taken" : "refused");
  }

  char label[80];
  char name[300];

  memset(label, 'a', 63);
  label[63] = '\0';
  CSERVE_TEST_ASSERT(
      cserve_tls_name_ok(label, 63) &&
          !cserve_tls_name_ok("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                              "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                              64),
      "a name: a label of 63 bytes taken, of 64 refused");
  snprintf(name, sizeof name, "%s.%s.%s.%.61s", label, label, label, label);
  CSERVE_TEST_ASSERT(cserve_tls_name_ok(name, 253) &&
                         !cserve_tls_name_ok("a.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                                             "aaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                                             254),
                     "a name: 253 bytes taken, 254 refused");
}

/* the names said not to load: how many, how many of them kept, the last
 * one's why */
typedef struct {
  int n, kept;
  char why[512];
} SAID;

static void say_bad(void *ctx, const char *why, int kept) {
  SAID *said = ctx;
  said->n++;
  said->kept += kept;
  snprintf(said->why, sizeof said->why, "%s", why);
}

static void test_loading(void) {
  char err[300];
  static const struct {
    const char *dir, *why;
  } BAD[] = {
      {PAIRS_DIR "/wrong-key", "not the key of"},
      {PAIRS_DIR "/wrong-name", "not a certificate for a.test"},
      {PAIRS_DIR "/rsa", "not a P-256 key"},
      {PAIRS_DIR "/not-a-name", "not a lowercase DNS name"},
  };

  for (size_t i = 0; i < sizeof BAD / sizeof *BAD; i++) {
    SAID said = {0};
    CSERVE_TLS_SERVER *server =
        cserve_tls_names_new(BAD[i].dir, say_bad, &said, err, sizeof err);

    CSERVE_TEST_ASSERT(server && cserve_tls_names_count(server) == 0 &&
                           said.n == 1 && !said.kept &&
                           strstr(said.why, BAD[i].why),
                       "names: %s left out (%s)", BAD[i].dir, said.why);
    cserve_tls_server_free(server);
  }

  static const struct {
    const char *dir, *why;
  } NONE[] = {
      {PAIRS_DIR "/nowhere", "No such file"},
      {PAIRS_DIR "/good/a.test/cert.pem", "Not a directory"},
  };
  for (size_t i = 0; i < sizeof NONE / sizeof *NONE; i++) {
    err[0] = '\0';
    CSERVE_TLS_SERVER *server =
        cserve_tls_names_new(NONE[i].dir, NULL, NULL, err, sizeof err);

    CSERVE_TEST_ASSERT(!server && strstr(err, NONE[i].why),
                       "names: %s refused (%s)", NONE[i].dir, err);
    cserve_tls_server_free(server);
  }

  char empty[] = "/tmp/cserve-names-XXXXXX";
  if (mkdtemp(empty)) {
    CSERVE_TLS_SERVER *server =
        cserve_tls_names_new(empty, NULL, NULL, err, sizeof err);
    CSERVE_TEST_ASSERT(server && cserve_tls_names_count(server) == 0 &&
                           !cserve_tls_names_has(server, "a.test", 6),
                       "names: an empty directory is a set of none");
    cserve_tls_server_free(server);
    rmdir(empty);
  }

  CSERVE_TLS_SERVER *server =
      cserve_tls_names_new(PAIRS_DIR "/good", NULL, NULL, err, sizeof err);
  CSERVE_TEST_ASSERT(server, "names: the good set loads (%s)",
                     server ? "" : err);

  if (server) {
    CSERVE_TEST_ASSERT(cserve_tls_names_has(server, "a.test", 6) &&
                           cserve_tls_names_has(server, "B.Test", 6) &&
                           cserve_tls_names_has(server, "a.test:80", 6) &&
                           !cserve_tls_names_has(server, "a.tes", 5) &&
                           !cserve_tls_names_has(server, "c.test", 6) &&
                           !cserve_tls_names_has(server, "a.test.", 7) &&
                           cserve_tls_names_count(server) == 2,
                       "names: has() knows a.test and b.test, in any case, "
                       "and nothing else");
  }

  CSERVE_TLS_SERVER *one =
      cserve_tls_server_new("tests/data/pki/server.crt",
                            "tests/data/pki/server.key", NULL, err, sizeof err);
  CSERVE_TEST_ASSERT(
      one && cserve_tls_names_reload(one, NULL, NULL, err, sizeof err) &&
          !cserve_tls_names_has(one, "localhost", 9),
      "names: a one-certificate server neither reloads nor has "
      "names");
  cserve_tls_server_free(one);
  cserve_tls_server_free(server);
}

/* cp -r src/name dst/name, by the shell (a test's convenience) */
static int put(const char *src, const char *name, const char *dst) {
  char cmd[600];
  snprintf(cmd, sizeof cmd, "rm -rf '%s/%s' && cp -r '%s/%s' '%s/'", dst, name,
           src, name, dst);
  return system(cmd);
}

static void test_handshakes(void) {
  char err[300];
  char dir[] = "/tmp/cserve-names-XXXXXX";

  if (!mkdtemp(dir) || put(PAIRS_DIR "/good", "a.test", dir) != 0 ||
      put(PAIRS_DIR "/good", "b.test", dir) != 0) {
    CSERVE_TEST_ASSERT(0, "a scratch copy of the good set");
    return;
  }

  CSERVE_TLS_SERVER *server =
      cserve_tls_names_new(dir, NULL, NULL, err, sizeof err);
  CSERVE_TLS_CLIENT *client =
      cserve_tls_client_new(PAIRS_DIR "/ca.crt", NULL, NULL, err, sizeof err);
  RUN run;

  if (!server || !client || start(&run, server) != 0) {
    CSERVE_TEST_ASSERT(0, "a loop with the names (%s)", err);
    cserve_tls_server_free(server);
    cserve_tls_client_free(client);

    return;
  }

  int a_fd;
  int b_fd;
  int x_fd;
  int fn;
  char name[64];
  char fingerprint[65];
  char name2[64];
  char fpr2[65];
  CSERVE_TLS *conn_a = hello(run.port, "a.test", client, &a_fd);

  shown(conn_a, name, fingerprint);
  CSERVE_TEST_ASSERT(conn_a && !strcmp(name, "a.test") && ask(conn_a),
                     "SNI a.test: a.test's certificate, and an answer");
  CSERVE_TLS *conn_b = hello(run.port, "b.test", client, &b_fd);

  shown(conn_b, name2, fpr2);
  CSERVE_TEST_ASSERT(conn_b && !strcmp(name2, "b.test") && ask(conn_b),
                     "SNI b.test: b.test's certificate");
  cserve_tls_close(conn_b);
  close(b_fd);
  CSERVE_TLS *conn_x = hello(run.port, "c.test", client, &x_fd);
  CSERVE_TEST_ASSERT(!conn_x, "SNI c.test: refused in the handshake");
  CSERVE_TLS *none = hello(run.port, NULL, client, &fn);
  CSERVE_TEST_ASSERT(!none, "no SNI: refused in the handshake");

  /* a renewal: a.test's pair replaced, then the set read again */
  int rc = put(PAIRS_DIR "/renewed", "a.test", dir);
  CSERVE_TEST_ASSERT(rc == 0 && cserve_tls_names_reload(server, NULL, NULL, err,
                                                        sizeof err) == 0,
                     "reload: the renewed set loads (%s)", err);
  CSERVE_TEST_ASSERT(conn_a && ask(conn_a),
                     "reload: a connection begun before it still "
                     "answers");
  int a2_fd;
  CSERVE_TLS *conn_a2 = hello(run.port, "a.test", client, &a2_fd);

  shown(conn_a2, name2, fpr2);
  CSERVE_TEST_ASSERT(conn_a2 && !strcmp(name2, "a.test") &&
                         strcmp(fingerprint, fpr2) != 0 && ask(conn_a2),
                     "reload: a new connection gets the new certificate");
  cserve_tls_close(conn_a2);
  close(a2_fd);

  /* a.test's pair broken and an empty directory beside it: a.test keeps
   * what it had, the new name is left out */
  char cmd[400];
  snprintf(cmd, sizeof cmd,
           "cp '%s/good/b.test/key.pem' '%s/a.test/key.pem' && "
           "mkdir '%s/new.test'",
           PAIRS_DIR, dir, dir);
  rc = system(cmd);
  SAID said = {0};

  CSERVE_TEST_ASSERT(
      rc == 0 &&
          cserve_tls_names_reload(server, say_bad, &said, err, sizeof err) ==
              0 &&
          said.n == 2 && said.kept == 1 &&
          cserve_tls_names_count(server) == 2 &&
          !cserve_tls_names_has(server, "new.test", 8),
      "reload: a mismatched pair keeps the one before, an empty name is "
      "left out");
  conn_a2 = hello(run.port, "a.test", client, &a2_fd);
  char name3[64];
  char fpr3[65];

  shown(conn_a2, name3, fpr3);
  CSERVE_TEST_ASSERT(conn_a2 && !strcmp(fpr3, fpr2) && ask(conn_a2),
                     "reload: the pair kept still serves new connections");
  cserve_tls_close(conn_a2);
  close(a2_fd);

  /* one name still broken, another renewed: the other's is taken */
  snprintf(cmd, sizeof cmd,
           "cp '%s/good/a.test/key.pem' '%s/b.test/key.pem' && "
           "cp '%s/good/a.test/'* '%s/a.test/' && rmdir '%s/new.test'",
           PAIRS_DIR, dir, PAIRS_DIR, dir, dir);
  rc = system(cmd);
  said = (SAID){0};
  int again = cserve_tls_names_reload(server, say_bad, &said, err, sizeof err);

  conn_a2 = hello(run.port, "a.test", client, &a2_fd);
  shown(conn_a2, name3, fpr3);
  int b2_fd;
  CSERVE_TLS *conn_b2 = hello(run.port, "b.test", client, &b2_fd);

  CSERVE_TEST_ASSERT(rc == 0 && again == 0 && said.n == 1 && said.kept == 1 &&
                         conn_a2 && !strcmp(fpr3, fingerprint) && conn_b2 &&
                         ask(conn_b2),
                     "reload: b.test broken holds up nothing: a.test's other "
                     "certificate is served, and b.test's old one");
  cserve_tls_close(conn_b2);
  close(b2_fd);

  /* the directory gone: the set before stays; a name gone: it goes */
  snprintf(cmd, sizeof cmd, "mv '%s' '%s.away'", dir, dir);
  rc = system(cmd);
  int gone = cserve_tls_names_reload(server, NULL, NULL, err, sizeof err);
  int left = cserve_tls_names_count(server);

  snprintf(cmd, sizeof cmd, "mv '%s.away' '%s' && rm -r '%s/b.test'", dir, dir,
           dir);
  rc = rc == 0 ? system(cmd) : rc;
  CSERVE_TEST_ASSERT(
      rc == 0 && gone == -1 && left == 2 &&
          cserve_tls_names_reload(server, NULL, NULL, err, sizeof err) == 0 &&
          cserve_tls_names_count(server) == 1 &&
          !cserve_tls_names_has(server, "b.test", 6),
      "reload: no directory: refused, the set stays; a name "
      "taken away goes");
  CSERVE_TEST_ASSERT(conn_a && ask(conn_a),
                     "reload: and the first connection, begun some "
                     "sets ago, still answers");
  cserve_tls_close(conn_a2);
  close(a2_fd);
  cserve_tls_close(conn_a);
  close(a_fd);
  stop(&run);
  cserve_tls_server_free(server);
  cserve_tls_client_free(client);
  snprintf(cmd, sizeof cmd, "rm -rf '%s'", dir);
  (void)!system(cmd);
}

static int g_watched;
static int g_watch[2];

static void watched(void *ctx) {
  char ch;
  while (read(g_watch[0], &ch, 1) == 1) {
    __atomic_add_fetch((int *)ctx, 1, __ATOMIC_SEQ_CST);
  }
}

static void test_watch(void) {
  RUN run;
  if (pipe2(g_watch, O_NONBLOCK) != 0 ||
      start_watching(&run, NULL, g_watch[0], &g_watched) != 0) {
    CSERVE_TEST_ASSERT(0, "a loop to watch on");
    return;
  }

  int rc = 0;
  (void)!write(g_watch[1], "xy", 2);

  for (int i = 0; i < 100 && __atomic_load_n(&g_watched, __ATOMIC_SEQ_CST) < 2;
       i++) {
    usleep(10000);
  }

  stop(&run);
  CSERVE_TEST_ASSERT(rc == 0 &&
                         __atomic_load_n(&g_watched, __ATOMIC_SEQ_CST) == 2,
                     "the loop's watch: fn ran on the loop when its fd "
                     "turned readable");
  close(g_watch[0]);
  close(g_watch[1]);
}

static void test_token(void) {
  static const struct {
    const char *t;
    int ok;
  } CASES[] = {{"LoqXcYV8q5ONbJQxbmR7SCTNo3tiAXDfowyjxAjEuX0", 1},
               {"a-b_C9", 1},
               {"", 0},
               {"..", 0},
               {"a/b", 0},
               {"a.b", 0},
               {"a b", 0},
               {"a=", 0},
               {"a+b", 0},
               {"%2e%2e", 0}};
  for (size_t i = 0; i < sizeof CASES / sizeof *CASES; i++) {
    CSERVE_TEST_ASSERT(
        cserve_acme_token_ok(CASES[i].t, strlen(CASES[i].t)) == CASES[i].ok,
        "a token: \"%s\" %s", CASES[i].t, CASES[i].ok ? "taken" : "refused");
  }

  char long_one[130];
  memset(long_one, 'a', sizeof long_one);
  CSERVE_TEST_ASSERT(cserve_acme_token_ok(long_one, 128) &&
                         !cserve_acme_token_ok(long_one, 129),
                     "a token: 128 bytes taken, 129 refused");
}

int main(void) {
  test_name_ok();
  test_loading();
  test_handshakes();
  test_watch();
  test_token();

  return cserve_test_summary();
}
