/* the host as built (CSERVE_BIN: build/O2/bin): cserve with the hello app
 * dlopen()ed, cserve-static with it linked in -- the order a request
 * goes through (a file, an app's routes, the app's own 404), the app's
 * security headers on what it answers and on nothing else, its pages as
 * the toolkit makes them (the language, the fragment, a 304, the
 * switch's cookie), a climbing path, an app it can't have, a clean stop
 * on SIGTERM */
/* mkdtemp/kill are POSIX, not C11 */
#define _GNU_SOURCE

#include "process.h"

#include "test.h"

#include <arpa/inet.h>
#include <limits.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static char g_dir[] = "/tmp/cserve-host-XXXXXX";
static char g_root[PATH_MAX], g_data[PATH_MAX], g_front[PATH_MAX];

static void put(const char *path, const char *text, mode_t mode) {
  FILE *file = fopen(path, "w");
  if (file) {
    fputs(text, file);
    fclose(file);
    chmod(path, mode);
  }
}

typedef struct {
  CSERVE_PROC proc;
  int port;
} HOST;

/* bin with args (NULL-terminated) started: 0 once it says where it
 * listens, -1 if it doesn't (its exit status in *status, when it ended) */
static int start(HOST *server, const char *bin, const char *const *args,
                 int *status) {
  const char *argv[24] = {bin};
  int nargs = 1;

  for (int i = 0; args[i] && nargs < 23; i++) {
    argv[nargs++] = args[i];
  }

  argv[nargs] = NULL;
  extern char **environ;
  CSERVE_SPAWN spawn = {.argv = argv, .envp = (const char *const *)environ};

  *status = -1;
  server->port = 0;

  if (cserve_spawn(&spawn, &server->proc) != 0) {
    return -1;
  }

  char buf[256];
  size_t len = 0;
  struct pollfd polled = {.fd = server->proc.out, .events = POLLIN};

  while (len + 1 < sizeof buf && poll(&polled, 1, 5000) > 0) {
    ssize_t got = read(server->proc.out, buf + len, sizeof buf - 1 - len);
    if (got <= 0) {
      break;
    }

    len += (size_t)got;
    buf[len] = '\0';
    const char *at = strstr(buf, "listening on 127.0.0.1:");

    if (at && strchr(at, '\n')) {
      server->port = atoi(at + 23);
      return 0;
    }
  }

  *status = cserve_spawn_wait(&server->proc, 5000);
  return -1;
}

/* SIGTERM, then its exit status */
static int stop(HOST *server) {
  kill(server->proc.pid, SIGTERM);
  return cserve_spawn_wait(&server->proc, 5000);
}

/* method target on server, with extra header lines (each ending in CRLF; NULL:
 * none): the whole reply (malloc'd) */
static char *ask_with(const HOST *server, const char *method,
                      const char *target, const char *extra) {
  char req[1024];
  int req_len = snprintf(req, sizeof req,
                         "%s %s HTTP/1.1\r\nHost: localhost\r\nContent-Length: "
                         "0\r\n%sConnection: close\r\n\r\n",
                         method, target, extra ? extra : "");
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  struct sockaddr_in addr = {.sin_family = AF_INET,
                             .sin_port = htons((uint16_t)server->port),
                             .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
  size_t cap = 65536;
  size_t len = 0;
  char *got = calloc(1, cap);

  if (got && fd >= 0 &&
      connect(fd, (struct sockaddr *)&addr, sizeof addr) == 0 &&
      send(fd, req, (size_t)req_len, MSG_NOSIGNAL) == req_len) {
    struct pollfd polled = {.fd = fd, .events = POLLIN};
    ssize_t nread;

    while (poll(&polled, 1, 5000) > 0 &&
           (nread = recv(fd, got + len, cap - 1 - len, 0)) > 0) {
      len += (size_t)nread;
    }
  }

  if (fd >= 0) {
    close(fd);
  }

  return got;
}

static char *ask(const HOST *server, const char *method, const char *target) {
  return ask_with(server, method, target, NULL);
}

static int replied(const HOST *server, const char *method, const char *target,
                   const char *status, const char *has) {
  char *got = ask(server, method, target);
  int ok = got && strstr(got, status) && (!has || strstr(got, has));

  free(got);
  return ok;
}

/* the hello app's security headers, the way phpanta sends them */
static const char CSP[] =
    "Content-Security-Policy: default-src 'self'; script-src 'self'; "
    "style-src 'self'; img-src 'self' https://images.example; frame-src "
    "'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'; "
    "object-src 'none'\r\n";

/* what target with extra headers gets: whether it has each of the
 * NULL-terminated strings */
static int has_all(const HOST *server, const char *target, const char *extra,
                   ...) {
  char *got = ask_with(server, "GET", target, extra);
  int ok = got != NULL;
  va_list ap;

  va_start(ap, extra);
  for (const char *wanted; ok && (wanted = va_arg(ap, const char *));) {
    ok = strstr(got, wanted) != NULL;
    if (!ok) {
      printf("    no \"%s\" in:\n%s\n", wanted, got);
    }
  }

  va_end(ap);
  free(got);
  return ok;
}

/* the value of header name in reply (into out) */
static void value_of(const char *reply, const char *name, char *out,
                     size_t cap) {
  out[0] = '\0';
  const char *at = reply ? strstr(reply, name) : NULL;

  if (at) {
    at += strlen(name);
    snprintf(out, cap, "%.*s", (int)strcspn(at, "\r"), at);
  }
}

/* the app's pages, as the toolkit answers them */
static void pages(const HOST *server, const char *bin) {
  char hello[PATH_MAX + 64];
  snprintf(hello, sizeof hello, "<p>hello, world (from %s)</p>", g_root);
  CSERVE_TEST_ASSERT(
      has_all(server, "/hello", NULL, " 200 ", hello, "<!DOCTYPE html>\n",
              "<title>world \xE2\x80\x94 hello</title>",
              "Content-Language: en\r\n", "Cache-Control: no-cache\r\n",
              "Vary: X-Requested-With, Accept-Language, Cookie\r\n",
              "Strict-Transport-Security: max-age=31536000; "
              "includeSubDomains\r\n",
              CSP, "Cross-Origin-Resource-Policy: same-origin\r\n", NULL),
      "%s: the app's page, its init() seen, its security headers on it", bin);
  CSERVE_TEST_ASSERT(
      has_all(server, "/hello/neuro", "Accept-Language: de-AT\r\n", " 200 ",
              "<p>hallo, neuro (aus ", "Content-Language: de\r\n", NULL),
      "%s: a capture, in the language asked for", bin);
  CSERVE_TEST_ASSERT(
      has_all(server, "/hello",
              "Accept-Language: de\r\nCookie: theme=dark; lang=en\r\n",
              "<p>hello, world", NULL),
      "%s: the cookie before Accept-Language", bin);
  char *doc = ask(server, "GET", "/hello");
  char *frag =
      ask_with(server, "GET", "/hello", "X-Requested-With: XMLHttpRequest\r\n");
  char etag[80] = "";
  char fetag[80] = "";

  value_of(doc, "ETag: ", etag, sizeof etag);
  value_of(frag, "ETag: ", fetag, sizeof fetag);
  CSERVE_TEST_ASSERT(
      frag &&
          strstr(frag, "\r\n\r\n<title>world \xE2\x80\x94 "
                       "hello</title>\n<p>hello") &&
          !strstr(frag, "<html") && *etag && *fetag && strcmp(etag, fetag),
      "%s: the SPA's fetch: the fragment, its own validator", bin);
  char if_none_match[128];
  snprintf(if_none_match, sizeof if_none_match, "If-None-Match: %s\r\n", etag);
  char *again = ask_with(server, "GET", "/hello", if_none_match);

  CSERVE_TEST_ASSERT(again && strstr(again, " 304 ") &&
                         !strstr(again, "\r\nContent-Length:") &&
                         !strstr(again, "\r\nContent-Type:") &&
                         strstr(again, CSP),
                     "%s: the copy the client holds: 304", bin);
  free(doc);
  free(frag);
  free(again);
  CSERVE_TEST_ASSERT(
      has_all(server, "/language/de", "Referer: http://localhost/hello/x\r\n",
              " 303 ", "Location: /hello/x\r\n",
              "Set-Cookie: lang=de; Path=/; Max-Age=31536000; SameSite=Lax; "
              "Secure; HttpOnly\r\n",
              "Cache-Control: no-store, private\r\n", NULL),
      "%s: the language switch: the cookie, and back", bin);
  CSERVE_TEST_ASSERT(has_all(server, "/language/de",
                             "Referer: http://localhost//evil.example\r\n",
                             "Location: /\r\n", NULL),
                     "%s: back to nowhere off the origin: home", bin);
  CSERVE_TEST_ASSERT(replied(server, "GET", "/language/fr", " 404 ", CSP),
                     "%s: a language not offered: 404", bin);
  char *file = ask(server, "GET", "/hello.txt");

  CSERVE_TEST_ASSERT(file && strstr(file, " 200 ") &&
                         !strstr(file, "Content-Security-Policy"),
                     "%s: a file: none of the app's headers", bin);
  free(file);
}

/* the app's refuse(): a method no route takes is a 405 in the visitor's
 * words, an OPTIONS a 204 naming what they do take */
static void refusals(const HOST *server, const char *bin) {
  char *got = ask_with(server, "PUT", "/hello", "Accept-Language: de\r\n");
  CSERVE_TEST_ASSERT(
      got && strstr(got, " 405 ") &&
          strstr(got, "Cache-Control: no-store, private\r\n"
                      "Allow: GET, HEAD\r\n") &&
          strstr(got, "\r\n\r\nhallo ist schreibgesch") && strstr(got, CSP),
      "%s: the app's 405: no-store, Allow, its words, secured", bin);
  free(got);
  got = ask(server, "OPTIONS", "/hello/x");
  CSERVE_TEST_ASSERT(got && strstr(got, " 204 ") &&
                         strstr(got, "Allow: GET, HEAD, OPTIONS\r\n") &&
                         !strstr(got, "\r\nContent-Type:") &&
                         !strstr(got, "\r\nContent-Length:") &&
                         !strstr(got, "\r\nServer:"),
                     "%s: OPTIONS: 204, the methods and OPTIONS, no length, "
                     "no Server",
                     bin);
  free(got);
}

/* a file from the app's data, behind Basic, whole or in ranges */
#define OPEN "Authorization: Basic aGVsbG86b3BlbiBzZXNhbWU=\r\n"
static void files(const HOST *server, const char *bin) {
  CSERVE_TEST_ASSERT(
      has_all(server, "/hello-file/f.txt", NULL, " 401 ",
              "WWW-Authenticate: Basic realm=\"hello: f.txt\"\r\n", NULL) &&
          has_all(server, "/hello-file/x%20y",
                  "Authorization: Basic "
                  "aGVsbG86d3Jvbmc=\r\n",
                  " 401 ", "realm=\"hello: x%20y\"", NULL),
      "%s: no password, or a wrong one: 401, the realm encoded", bin);
  CSERVE_TEST_ASSERT(
      has_all(server, "/hello-file/f.txt", OPEN, " 200 ",
              "Content-Length: 10\r\n",
              "Accept-Ranges: bytes\r\nCache-Control: no-store, private\r\n"
              "X-Robots-Tag: noindex\r\n",
              "\r\n\r\n0123456789", NULL),
      "%s: the right one: the file, its headers in phpanta's order", bin);
  CSERVE_TEST_ASSERT(
      has_all(server, "/hello-file/f.txt", OPEN "Range: bytes=2-4\r\n", " 206 ",
              "Content-Length: 3\r\n", "Content-Range: bytes 2-4/10\r\n",
              "\r\n\r\n234", NULL) &&
          has_all(server, "/hello-file/f.txt", OPEN "Range: bytes=-3\r\n",
                  "\r\n\r\n789", NULL) &&
          has_all(server, "/hello-file/f.txt", OPEN "Range: bytes=10-\r\n",
                  " 416 ", "Content-Length: 0\r\n",
                  "Content-Range: bytes */10\r\n", NULL) &&
          has_all(server, "/hello-file/f.txt", OPEN "Range: bytes=1-2,4-5\r\n",
                  " 200 ", "Content-Length: 10\r\n", NULL),
      "%s: a range: 206, the last bytes, past the end 416, a list 200", bin);
  char *head = ask_with(server, "HEAD", "/hello-file/f.txt",
                        OPEN "Range: bytes=0-1\r\n");

  CSERVE_TEST_ASSERT(head && strstr(head, " 200 ") &&
                         strstr(head, "Content-Length: 10\r\n") &&
                         strstr(head, "\r\n\r\n")[4] == '\0',
                     "%s: HEAD: told the GET's length, no Range, no body", bin);
  free(head);
  CSERVE_TEST_ASSERT(replied(server, "GET", "/hello-file/none", " 401 ", NULL),
                     "%s: a file there isn't: the same 401", bin);
  char *gone = ask_with(server, "GET", "/hello-file/none", OPEN);

  CSERVE_TEST_ASSERT(gone && strstr(gone, " 404 "),
                     "%s: and past the password, 404", bin);
  free(gone);
}

/* a raw request sent on a new connection: its fd */
static int send_raw(const HOST *server, const char *req) {
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  struct sockaddr_in addr = {.sin_family = AF_INET,
                             .sin_port = htons((uint16_t)server->port),
                             .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};

  if (fd >= 0 && connect(fd, (struct sockaddr *)&addr, sizeof addr) == 0) {
    (void)!send(fd, req, strlen(req), MSG_NOSIGNAL);
  }

  return fd;
}

/* everything on fd until it closes (8 s at most): malloc'd */
static char *read_all(int fd) {
  size_t cap = 65536;
  size_t len = 0;
  char *got = calloc(1, cap);
  struct pollfd polled = {.fd = fd, .events = POLLIN};
  ssize_t nread;

  while (got && poll(&polled, 1, 8000) > 0 &&
         (nread = recv(fd, got + len, cap - 1 - len, 0)) > 0) {
    len += (size_t)nread;
  }

  close(fd);
  return got;
}

static long ms_now(void) {
  struct timespec now;
  clock_gettime(CLOCK_MONOTONIC, &now);
  return now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

#define WRONG "Authorization: Basic aGVsbG86d3Jvbmc=\r\n"
#define TRY(name)                                                              \
  "GET /hello-file/" name " HTTP/1.1\r\nHost: x\r\n" WRONG                     \
  "Connection: close\r\n\r\n"

/* Guesses sent alongside one that is waiting, until one is told to wait
 * itself: 1, or 0 when none was in 20 s. When the first has failed (its
 * PBKDF2 done) and its key waits can't be seen from here, and the wait is
 * a second long, so one guess timed to land in it misses on a busy
 * machine; each that misses fails too, and doubles the next one's wait. */
static int guess_until_braked(const HOST *server) {
  int braked = 0;
  for (long end = ms_now() + 20000; !braked && ms_now() < end;) {
    int fd = send_raw(server, TRY("race.txt"));
    struct pollfd polled = {.fd = fd, .events = POLLIN};

    if (poll(&polled, 1, 200) <= 0) {
      close(fd); /* checked, or held back: a failure either way */
      continue;
    }

    char *got = read_all(fd);
    braked = got && strstr(got, " 429 ") && strstr(got, "Retry-After: ");
    free(got);
    struct timespec pause = {0, 50 * 1000000L};

    nanosleep(&pause, NULL);
  }

  return braked;
}

/* the tarpit through the host: a wrong password's 401 held back, a guess
 * sent alongside it told to wait; none of it with --no-tarpit */
static void tarpit(const char *bin, const char *app) {
  HOST server;
  int status;
  const char *on[] = {"--listen", "127.0.0.1:0", "--root", g_root, "--app",
                      app,        "--data",      g_data,   NULL};

  if (start(&server, bin, on, &status) != 0) {
    CSERVE_TEST_ASSERT(0, "%s with its tarpit started", bin);
    return;
  }

  long begin = ms_now();
  char *got = read_all(send_raw(&server, TRY("slow.txt")));
  long took = ms_now() - begin;

  CSERVE_TEST_ASSERT(got && strstr(got, " 401 ") && took >= 900,
                     "%s: a wrong password: its 401 held back (%ld ms)", bin,
                     took);
  free(got);
  /* one PBKDF2, timed with the right password */
  begin = ms_now();
  free(
      read_all(send_raw(&server, "GET /hello-file/f.txt HTTP/1.1\r\nHost: x\r\n"
                                 "Authorization: Basic "
                                 "aGVsbG86b3BlbiBzZXNhbWU=\r\n"
                                 "Connection: close\r\n\r\n")));
  long check = ms_now() - begin;
  int first = send_raw(&server, TRY("race.txt"));
  int braked = guess_until_braked(&server);
  char *was = read_all(first);

  CSERVE_TEST_ASSERT(braked && was && strstr(was, " 401 "),
                     "%s: a guess alongside it: 429, Retry-After", bin);
  free(was);
  CSERVE_TEST_ASSERT(
      replied(&server, "GET", "/hello-file/slow.txt", " 401 ", NULL),
      "%s: no credentials at all: the plain challenge", bin);
  CSERVE_TEST_ASSERT(stop(&server) == 0, "%s: and stopped", bin);

  const char *off[] = {"--listen",    "127.0.0.1:0", "--root",  g_root,
                       "--app",       app,           "--data",  g_data,
                       "--no-tarpit", "--server",    "c-serve", NULL};
  if (start(&server, bin, off, &status) != 0) {
    CSERVE_TEST_ASSERT(0, "%s --no-tarpit started", bin);
    return;
  }

  begin = ms_now();
  got = read_all(send_raw(&server, TRY("slow.txt")));
  took = ms_now() - begin;
  /* at once: the password check's own cost (timed above; under a
   * sanitizer the crypto is instrumented too), never the tarpit's second
   * on top of it */
  CSERVE_TEST_ASSERT(got && strstr(got, "\r\nServer: c-serve\r\n"),
                     "%s --server: the name it is given", bin);
  CSERVE_TEST_ASSERT(got && strstr(got, " 401 ") && took < check + 700,
                     "%s --no-tarpit: the 401 at once (%ld ms, a check %ld)",
                     bin, took, check);
  free(got);
  CSERVE_TEST_ASSERT(stop(&server) == 0, "%s --no-tarpit: and stopped", bin);
}

/* the same checks for either host, app given as app */
static void serve_through(const char *bin, const char *app) {
  HOST server;
  int status;
  const char *args[] = {"--listen", "127.0.0.1:0", "--root", g_root, "--app",
                        app,        "--data",      g_data,   NULL};

  if (start(&server, bin, args, &status) != 0) {
    CSERVE_TEST_ASSERT(0, "%s --app %s started (%d)", bin, app, status);
    return;
  }

  pages(&server, bin);
  CSERVE_TEST_ASSERT(
      replied(&server, "POST", "/hello", " 405 ", "Allow: GET, HEAD") &&
          replied(&server, "POST", "/hello", " 405 ", CSP),
      "%s: a method the route hasn't: 405, secured", bin);
  refusals(&server, bin);
  files(&server, bin);
  CSERVE_TEST_ASSERT(replied(&server, "GET", "/hello.txt", " 200 ", "a file"),
                     "%s: a file comes first", bin);
  CSERVE_TEST_ASSERT(replied(&server, "GET", "/other?x=1", " 404 ",
                             "<p>nothing at /other</p>"),
                     "%s: the rest: the app's 404", bin);
  CSERVE_TEST_ASSERT(
      replied(&server, "GET", "/a/../.htaccess", " 404 ", "<p>nothing at /a/"),
      "%s: a climbing path: the app's 404 too", bin);
  CSERVE_TEST_ASSERT(stop(&server) == 0, "%s: SIGTERM: a clean exit", bin);
}

/* GET target over plain HTTP with Host: host, the whole reply */
static char *plain_get(const HOST *server, const char *host,
                       const char *target) {
  char req[1024];
  snprintf(req, sizeof req,
           "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", target,
           host);
  return read_all(send_raw(server, req));
}

static int plain_says(const HOST *server, const char *host, const char *target,
                      const char *status, const char *has) {
  char *got = plain_get(server, host, target);
  int ok = got && strstr(got, status) && (!has || strstr(got, has));

  if (!ok) {
    printf("    %s %s: %.200s\n", host, target, got ? got : "(nothing)");
  }

  free(got);
  return ok;
}

/* a name whose certificate was half made when the host was stopped: it
 * starts all the same, and serves the others */
static void half_made(const char *bin) {
  char dir[PATH_MAX];
  char cmd[PATH_MAX * 2];

  snprintf(dir, sizeof dir, "%s/half", g_dir);
  snprintf(cmd, sizeof cmd,
           "mkdir -p '%s/new.test' && cp -r tests/data/names/good/a.test "
           "tests/data/names/good/b.test '%s/' && "
           "cp tests/data/names/good/a.test/key.pem '%s/b.test/'",
           dir, dir, dir);
  const char *args[] = {"--listen",    "127.0.0.1:0", "--listen-tls",
                        "127.0.0.1:0", "--certs",     dir,
                        "--root",      g_root,        NULL};
  HOST server;
  int status;

  if (system(cmd) != 0 || start(&server, bin, args, &status) != 0) {
    CSERVE_TEST_ASSERT(0, "--certs with a name half made: started");
    return;
  }

  CSERVE_TEST_ASSERT(plain_says(&server, "a.test", "/", " 308 ", NULL) &&
                         plain_says(&server, "b.test", "/", " 404 ", NULL) &&
                         plain_says(&server, "new.test", "/", " 404 ", NULL),
                     "--certs with an empty name and a mismatched pair: "
                     "started, the good name served, those two not");
  CSERVE_TEST_ASSERT(stop(&server) == 0, "and stopped");
}

/* --certs: a plain listener says only a challenge's answer or a 308, and
 * only for the certificates' names; SIGHUP reads them again and the host
 * goes on; the flags that must come together do */
static void certs(const char *bin) {
  char names[PATH_MAX];
  char acme[PATH_MAX];
  char token_path[PATH_MAX + 64];

  if (!realpath("tests/data/names/good", names)) {
    CSERVE_TEST_ASSERT(0, "the names fixtures");
    return;
  }

  snprintf(acme, sizeof acme, "%s/acme", g_dir);
  mkdir(acme, 0700);
  snprintf(token_path, sizeof token_path, "%s/tok-EN_1", acme);
  put(token_path, "tok-EN_1.thumbprint", 0600);
  snprintf(token_path, sizeof token_path, "%s/.hidden", acme);
  put(token_path, "hidden", 0600);
  const char *args[] = {"--listen",    "127.0.0.1:0", "--listen-tls",
                        "127.0.0.1:0", "--certs",     names,
                        "--acme-dir",  acme,          "--root",
                        g_root,        NULL};
  HOST server;
  int status;

  if (start(&server, bin, args, &status) != 0) {
    CSERVE_TEST_ASSERT(0, "--certs: started (%d)", status);
    return;
  }

  CSERVE_TEST_ASSERT(
      plain_says(&server, "a.test", "/hello.txt?x=1", " 308 ",
                 "Location: https://a.test/hello.txt?x=1\r\n") &&
          plain_says(&server, "B.test:8080", "/", " 308 ",
                     "Location: https://B.test/\r\n"),
      "--certs: plain HTTP for a name: a 308 to https, the port dropped");
  CSERVE_TEST_ASSERT(
      plain_says(&server, "evil.test", "/hello.txt", " 404 ", NULL) &&
          plain_says(&server, "a.test:x", "/", " 404 ", NULL) &&
          plain_says(&server, "a.test:", "/", " 404 ", NULL) &&
          plain_says(&server, "localhost", "/", " 404 ", NULL),
      "--certs: any other Host: a 404, never a redirect");
  CSERVE_TEST_ASSERT(
      plain_says(&server, "a.test", "/.well-known/acme-challenge/tok-EN_1",
                 " 200 ", "\r\n\r\ntok-EN_1.thumbprint") &&
          plain_says(&server, "a.test", "/.well-known/acme-challenge/nope",
                     " 404 ", NULL) &&
          plain_says(&server, "a.test", "/.well-known/acme-challenge/.hidden",
                     " 404 ", NULL) &&
          plain_says(&server, "a.test", "/.well-known/acme-challenge/..%2fx",
                     " 404 ", NULL) &&
          plain_says(&server, "a.test", "/.well-known/acme-challenge/", " 404 ",
                     NULL) &&
          plain_says(&server, "evil.test",
                     "/.well-known/acme-challenge/tok-EN_1", " 200 ",
                     "tok-EN_1.thumbprint"),
      "--certs: a challenge's answer for a token in --acme-dir, for any "
      "Host (it's public); a 404 for anything else");
  kill(server.proc.pid, SIGHUP);
  struct timespec now = {0, 200 * 1000000L};

  nanosleep(&now, NULL);
  CSERVE_TEST_ASSERT(plain_says(&server, "a.test", "/", " 308 ", NULL),
                     "--certs: SIGHUP, and the host goes on");
  CSERVE_TEST_ASSERT(stop(&server) == 0, "and stopped");

  const char *no_tls[] = {"--listen", "127.0.0.1:0", "--certs", names,
                          "--root",   g_root,        NULL};
  const char *no_certs[] = {"--listen-tls", "127.0.0.1:0", "--root", g_root,
                            NULL};
  const char *old[] = {"--listen",
                       "127.0.0.1:0",
                       "--root",
                       g_root,
                       "--tls",
                       "tests/data/pki/server.crt",
                       "tests/data/pki/server.key",
                       NULL};
  CSERVE_TEST_ASSERT(start(&server, bin, no_tls, &status) != 0 && status == 2 &&
                         start(&server, bin, no_certs, &status) != 0 &&
                         status == 2 &&
                         start(&server, bin, old, &status) != 0 && status == 2,
                     "--certs and --listen-tls only together, --tls gone: "
                     "usage, 2");
  const char *nowhere[] = {
      "--listen",    "127.0.0.1:0", "--listen-tls",
      "127.0.0.1:0", "--certs",     "tests/data/names/nowhere",
      "--root",      g_root,        NULL};

  CSERVE_TEST_ASSERT(start(&server, bin, nowhere, &status) != 0 && status == 1,
                     "a --certs that isn't there: it won't start");
  half_made(bin);

  /* the box before its first certificate: challenges answered, nothing
   * else, and a --certs with no names yet starts */
  const char *acme_alone[] = {"--listen", "127.0.0.1:0", "--acme-dir", acme,
                              "--root",   g_root,        NULL};
  if (start(&server, bin, acme_alone, &status) == 0) {
    CSERVE_TEST_ASSERT(
        plain_says(&server, "a.test", "/.well-known/acme-challenge/tok-EN_1",
                   " 200 ", "tok-EN_1.thumbprint") &&
            plain_says(&server, "a.test", "/hello.txt", " 404 ", NULL),
        "--acme-dir alone: a challenge's answer, and a 404 for the rest");
    CSERVE_TEST_ASSERT(stop(&server) == 0, "and stopped");
  }

  else {
    CSERVE_TEST_ASSERT(0, "--acme-dir alone started");
  }

  char none[PATH_MAX];
  snprintf(none, sizeof none, "%s/no-names", g_dir);
  mkdir(none, 0700);
  const char *empty[] = {"--listen",    "127.0.0.1:0", "--listen-tls",
                         "127.0.0.1:0", "--certs",     none,
                         "--acme-dir",  acme,          "--root",
                         g_root,        NULL};

  if (start(&server, bin, empty, &status) == 0) {
    CSERVE_TEST_ASSERT(
        plain_says(&server, "a.test", "/.well-known/acme-challenge/tok-EN_1",
                   " 200 ", NULL) &&
            plain_says(&server, "a.test", "/", " 404 ", NULL),
        "--certs with no names yet: starts, answers challenges, redirects "
        "nobody");
    CSERVE_TEST_ASSERT(stop(&server) == 0, "and stopped");
  }

  else {
    CSERVE_TEST_ASSERT(0, "--certs with no names yet started");
  }
}

/* --for and --app-root: an app answers its names alone, with files of
 * its own; any other name gets the host's own 404 */
static void bound(const char *bin) {
  char root2[PATH_MAX];
  char file[PATH_MAX + 16];

  snprintf(root2, sizeof root2, "%s/root2", g_dir);
  mkdir(root2, 0700);
  snprintf(file, sizeof file, "%s/own.txt", root2);
  put(file, "its own file\n", 0600);
  const char *args[] = {"--listen",   "127.0.0.1:0", "--root", g_root,
                        "--app",      "hello",       "--for",  "a.test",
                        "--app-root", root2,         NULL};
  HOST server;
  int status;

  if (start(&server, bin, args, &status) != 0) {
    CSERVE_TEST_ASSERT(0, "--for started (%d)", status);
    return;
  }

  CSERVE_TEST_ASSERT(
      plain_says(&server, "a.test", "/hello", " 200 ", "hello") &&
          plain_says(&server, "A.test:8080", "/own.txt", " 200 ",
                     "its own file") &&
          plain_says(&server, "a.test", "/hello.txt", " 404 ", NULL),
      "--for a.test: its routes and its own root's files, not "
      "the host's");
  CSERVE_TEST_ASSERT(
      plain_says(&server, "b.test", "/hello", " 404 ", "not found") &&
          plain_says(&server, "b.test", "/hello.txt", " 200 ", "a file"),
      "another name: no app answers it, the host's root does");
  CSERVE_TEST_ASSERT(stop(&server) == 0, "and stopped");
  const char *early[] = {"--listen", "127.0.0.1:0", "--root", g_root,
                         "--for",    "a.test",      NULL};
  const char *bad[] = {"--listen", "127.0.0.1:0", "--root", g_root, "--app",
                       "hello",    "--for",       "A.Test", NULL};
  CSERVE_TEST_ASSERT(start(&server, bin, early, &status) != 0 && status == 2 &&
                         start(&server, bin, bad, &status) != 0 && status == 2,
                     "--for before any --app, or not a lowercase name: usage");
  const char *crlf[] = {"--listen", "127.0.0.1:0",          "--root", g_root,
                        "--server", "a\r\nSet-Cookie: x=1", NULL};
  const char *blank[] = {
      "--listen", "127.0.0.1:0", "--root", g_root, "--server", "", NULL};
  CSERVE_TEST_ASSERT(start(&server, bin, crlf, &status) != 0 && status == 2 &&
                         start(&server, bin, blank, &status) != 0 &&
                         status == 2,
                     "--server that would end its header, or empty: usage");
  const char *name[] = {"--listen",     "127.0.0.1:0", "--root", g_root,
                        "--proxy-from", "relay.test",  NULL};
  const char *two[] = {"--listen",     "127.0.0.1:0",  "--root",
                       g_root,         "--proxy-from", "10.66.0.1",
                       "--proxy-from", "10.66.0.2",    NULL};

  CSERVE_TEST_ASSERT(start(&server, bin, name, &status) != 0 && status == 1 &&
                         start(&server, bin, two, &status) != 0 && status == 2,
                     "--proxy-from a name: refused; given twice: usage");
}

static void test_hosts(void) {
  char dev_bin[PATH_MAX];
  char stat_bin[PATH_MAX];
  char so[PATH_MAX];

  snprintf(dev_bin, sizeof dev_bin, "%s/cserve", CSERVE_BIN);
  snprintf(stat_bin, sizeof stat_bin, "%s/cserve-static", CSERVE_BIN);
  snprintf(so, sizeof so, "%s/apps/hello.so", CSERVE_BIN);
  serve_through(dev_bin, so);
  serve_through(stat_bin, "hello");
  tarpit(stat_bin, "hello");
  certs(stat_bin);
  bound(stat_bin);

  HOST server;
  int status;
  const char *own[] = {"--listen", "127.0.0.1:0", "--root", g_root,
                       "--app",    "hello",       NULL};

  if (start(&server, stat_bin, own, &status) == 0) {
    CSERVE_TEST_ASSERT(
        has_all(&server, "/nope", NULL, " 404 ", "<p>nothing at /nope</p>", CSP,
                NULL) &&
            has_all(&server, "/nope", "X-Requested-With: XMLHttpRequest\r\n",
                    "\r\n\r\n<title>not found", NULL),
        "no front: the app's own 404, secured, a fragment when asked");
    char *got = ask(&server, "GET", "/nope");

    CSERVE_TEST_ASSERT(got && !strstr(got, "ETag"), "and no validator");
    free(got);
    CSERVE_TEST_ASSERT(stop(&server) == 0, "and stopped");
  }

  else {
    CSERVE_TEST_ASSERT(0, "--app hello started");
  }

  const char *bare[] = {"--listen", "127.0.0.1:0", "--root", g_root, NULL};
  if (start(&server, stat_bin, bare, &status) == 0) {
    CSERVE_TEST_ASSERT(
        replied(&server, "GET", "/nope", " 404 ", "not found") &&
            replied(&server, "GET", "/hello.txt", " 200 ", "a file"),
        "no app: files, and the host's plain 404");
    CSERVE_TEST_ASSERT(stop(&server) == 0, "and stopped");
  }

  else {
    CSERVE_TEST_ASSERT(0, "no app started");
  }

  char front_bin[PATH_MAX];
  snprintf(front_bin, sizeof front_bin, "%s/cserve-front", CSERVE_BIN);
  const char *front[] = {"--listen", "127.0.0.1:0", "--root", g_root, "--cgi",
                         g_front,    "--climb",     "front",  NULL};

  if (start(&server, front_bin, front, &status) == 0) {
    CSERVE_TEST_ASSERT(
        replied(&server, "GET", "/hello.txt", " 200 ", "a file") &&
            replied(&server, "GET", "/other?x=1", " 200 ",
                    "front /other?x=1") &&
            replied(&server, "GET", "/a/../.htaccess", " 200 ",
                    "front /a/../.htaccess"),
        "cserve-front: a file, else the front, a climbing path too");
    CSERVE_TEST_ASSERT(stop(&server) == 0, "and stopped");
  }

  else {
    CSERVE_TEST_ASSERT(0, "cserve-front started");
  }

  /* cserve-precompress: a copy beside a stylesheet, served to gzip */
  char css[PATH_MAX];
  char gz_path[PATH_MAX];
  char command[PATH_MAX * 2 + 64];
  char text[2048];

  snprintf(css, sizeof css, "%s/big.css", g_root);
  snprintf(gz_path, sizeof gz_path, "%s/big.css.gz", g_root);
  memset(text, 0, sizeof text);

  for (size_t i = 0; i + 16 < sizeof text; i += 15) {
    memcpy(text + i, "p{color:blue;}\n", 15);
  }

  put(css, text, 0600);
  snprintf(command, sizeof command,
           "'%s/cserve-precompress' '%s' > '%s/pc.out'", CSERVE_BIN, g_root,
           g_dir);
  int made = system(command);
  struct stat gz_stat;
  struct stat css_stat;
  CSERVE_TEST_ASSERT(made == 0 && stat(gz_path, &gz_stat) == 0 &&
                         stat(css, &css_stat) == 0 &&
                         gz_stat.st_size < css_stat.st_size / 4,
                     "cserve-precompress: a copy beside the stylesheet, "
                     "smaller");

  int again = system(command);
  char out[PATH_MAX + 16];
  char line[128] = "";
  snprintf(out, sizeof out, "%s/pc.out", g_dir);
  FILE *file = fopen(out, "r");

  if (file) {
    (void)!fgets(line, sizeof line, file);
    fclose(file);
  }

  CSERVE_TEST_ASSERT(again == 0 && strstr(line, "0 written, 1 fresh"),
                     "and run again, it's left as it is (%s)", line);
  if (start(&server, stat_bin, bare, &status) == 0) {
    char *got =
        ask_with(&server, "GET", "/big.css", "Accept-Encoding: gzip\r\n");
    char want[64];

    snprintf(want, sizeof want, "Content-Length: %lld\r\n",
             (long long)gz_stat.st_size);
    CSERVE_TEST_ASSERT(got && strstr(got, "Content-Encoding: gzip\r\n") &&
                           strstr(got, want) && strstr(got, "\r\n\r\n\x1f\x8b"),
                       "cserve serves the copy to gzip: a gzip body");
    free(got);
    CSERVE_TEST_ASSERT(stop(&server) == 0, "and stopped");
  }

  unlink(gz_path);
  unlink(css);
  const char *gone[] = {"--listen", "127.0.0.1:0", "--root", g_root,
                        "--cgi",    "php-cgi",     NULL};
  CSERVE_TEST_ASSERT(start(&server, dev_bin, gone, &status) != 0 && status == 2,
                     "--cgi is no flag of the host's any more: usage, 2");
  const char *missing[] = {"--listen", "127.0.0.1:0", "--root", g_root,
                           "--app",    "nobody",      NULL};
  CSERVE_TEST_ASSERT(start(&server, stat_bin, missing, &status) != 0 &&
                         status == 1,
                     "an app that isn't linked in: it won't start");
  const char *path[] = {"--listen", "127.0.0.1:0", "--root", g_root, "--app",
                        so,         NULL};
  CSERVE_TEST_ASSERT(start(&server, stat_bin, path, &status) != 0 &&
                         status == 1,
                     "cserve-static loads no .so");
  const char *bad[] = {"--listen", "127.0.0.1:0", "--root",
                       g_root,     "--nope",      NULL};
  CSERVE_TEST_ASSERT(start(&server, dev_bin, bad, &status) != 0 && status == 2,
                     "an unknown flag: usage, 2");
  char cmd[PATH_MAX + 64];

  snprintf(cmd, sizeof cmd, "nm -u '%s' | grep -q dlopen", stat_bin);
  CSERVE_TEST_ASSERT(system(cmd) != 0,
                     "cserve-static: no dlopen in its symbols");
}

int main(void) {
  signal(SIGPIPE, SIG_IGN);
  if (!mkdtemp(g_dir)) {
    CSERVE_TEST_ASSERT(0, "a scratch dir");
    return cserve_test_summary();
  }

  char pub[PATH_MAX];
  char file[PATH_MAX];

  snprintf(pub, sizeof pub, "%s/public", g_dir);
  mkdir(pub, 0700);

  if (!realpath(pub, g_root)) {
    return 1;
  }

  snprintf(g_data, sizeof g_data, "%s/data", g_dir);
  mkdir(g_data, 0700);
  snprintf(file, sizeof file, "%s/f.txt", g_data);
  put(file, "0123456789", 0600);
  snprintf(file, sizeof file, "%s/hello.txt", g_root);
  put(file, "a file\n", 0600);
  snprintf(g_front, sizeof g_front, "%s/front.sh", g_dir);
  put(g_front,
      "#!/bin/sh\nprintf 'Content-Type: text/plain\\r\\n\\r\\n'\n"
      "echo \"front $REQUEST_URI\"\n",
      0700);
  test_hosts();
  char command[PATH_MAX + 16];
  snprintf(command, sizeof command, "rm -rf '%s'", g_dir);
  int rc = system(command);

  (void)rc;
  return cserve_test_summary();
}
