/* static.c: the routing (the stamp, dot-segments, PHP, a symlink out of
 * the root, both climb modes), types and cache tiers, and a file served:
 * its ETag, a 304, a 405; a compressed copy beside it, and who gets it */
/* mkdtemp/symlink/realpath are POSIX, not C11 */
#define _GNU_SOURCE

#include "static.h"

#include "test.h"

#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static char g_dir[] = "/tmp/cserve-static-XXXXXX";
static char g_root[PATH_MAX];

static void put(const char *rel, const char *text) {
  char path[PATH_MAX];
  snprintf(path, sizeof path, "%s/%s", g_dir, rel);
  FILE *file = fopen(path, "w");

  if (file) {
    fputs(text, file);
    fclose(file);
  }
}

static const char *kind_name(CSERVE_STATIC_KIND kind) {
  return kind == CSERVE_STATIC_FILE    ? "file"
         : kind == CSERVE_STATIC_FRONT ? "the front"
                                       : "refused";
}

static void test_route(void) {
  char path[PATH_MAX];
  snprintf(path, sizeof path, "%s/outside.txt", g_dir);
  put("outside.txt", "secret");
  put("public/app.css", "body{}");
  put("public/index.php", "<?php");
  put("public/.user.ini", "x=1");
  put("public/assets/js/main.js", "go()");
  put("public/sub/x.php", "<?php");
  put("public/sub/page.html", "<p>");
  char link[PATH_MAX];

  snprintf(link, sizeof link, "%s/out.txt", g_root);
  CSERVE_TEST_ASSERT(symlink(path, link) == 0, "a symlink out of the root");

  struct {
    const char *path;
    CSERVE_STATIC_KIND kind, front_kind; /* climb_front 0, 1 */
    const char *file;                    /* under the root */
    int immutable;
  } CASES[] = {
      {"/app.css", CSERVE_STATIC_FILE, CSERVE_STATIC_FILE, "/app.css", 0},
      {"//sub//page.html", CSERVE_STATIC_FILE, CSERVE_STATIC_FILE,
       "/sub/page.html", 0},
      {"/assets/js/main.js", CSERVE_STATIC_FILE, CSERVE_STATIC_FILE,
       "/assets/js/main.js", 0},
      {"/assets/js/v-0123abcd/main.js", CSERVE_STATIC_FILE, CSERVE_STATIC_FILE,
       "/assets/js/main.js", 1},
      {"/assets/js/v-0123ABCD/main.js", CSERVE_STATIC_FRONT,
       CSERVE_STATIC_FRONT, NULL, 0},
      {"/sub/v-0123abcd/page.html", CSERVE_STATIC_FRONT, CSERVE_STATIC_FRONT,
       NULL, 0},
      {"/", CSERVE_STATIC_FRONT, CSERVE_STATIC_FRONT, NULL, 0},
      {"/sub", CSERVE_STATIC_FRONT, CSERVE_STATIC_FRONT, NULL, 0},
      {"/index.php", CSERVE_STATIC_FRONT, CSERVE_STATIC_FRONT, NULL, 0},
      {"/sub/x.php", CSERVE_STATIC_FRONT, CSERVE_STATIC_FRONT, NULL, 0},
      {"/.user.ini", CSERVE_STATIC_FRONT, CSERVE_STATIC_FRONT, NULL, 0},
      {"/.htaccess", CSERVE_STATIC_FRONT, CSERVE_STATIC_FRONT, NULL, 0},
      {"/out.txt", CSERVE_STATIC_FRONT, CSERVE_STATIC_FRONT, NULL, 0},
      {"/media/play", CSERVE_STATIC_FRONT, CSERVE_STATIC_FRONT, NULL, 0},
      {"/sub/../../outside.txt", CSERVE_STATIC_BAD, CSERVE_STATIC_FRONT, NULL,
       0},
      {"/assets/js/v-00000000/../../index.php", CSERVE_STATIC_BAD,
       CSERVE_STATIC_FRONT, NULL, 0},
      {"/./app.css", CSERVE_STATIC_BAD, CSERVE_STATIC_FRONT, NULL, 0},
      {"app.css", CSERVE_STATIC_BAD, CSERVE_STATIC_BAD, NULL, 0},
  };
  for (int front = 0; front < 2; front++) {
    CSERVE_STATIC site = {.root = g_root, .climb_front = front};
    for (size_t i = 0; i < sizeof CASES / sizeof *CASES; i++) {
      CSERVE_STATIC_ROUTE found;
      cserve_static_route(&site, CASES[i].path, &found);

      CSERVE_STATIC_KIND want_kind =
          front ? CASES[i].front_kind : CASES[i].kind;
      char want[PATH_MAX] = "";

      if (CASES[i].file) {
        snprintf(want, sizeof want, "%s%s", g_root, CASES[i].file);
      }

      CSERVE_TEST_ASSERT(found.kind == want_kind &&
                             (!CASES[i].file || !strcmp(found.file, want)) &&
                             found.immutable == CASES[i].immutable,
                         "%s%s -> %s %s", front ? "(climb front) " : "",
                         CASES[i].path, kind_name(found.kind),
                         found.immutable ? "(immutable)" : "");
    }
  }

  CSERVE_TEST_ASSERT(
      !strcmp(cserve_static_mime("a/b.JS"), "text/javascript; charset=utf-8") &&
          !strcmp(cserve_static_mime("x.woff2"), "font/woff2") &&
          !strcmp(cserve_static_mime("x.tar.gz"), "application/octet-stream") &&
          !strcmp(cserve_static_mime("dir.d/noext"),
                  "application/octet-stream"),
      "types by extension");
  CSERVE_TEST_ASSERT(
      !strcmp(cserve_static_cache("a.css", 0), "public, max-age=3600") &&
          !strcmp(cserve_static_cache("a.js", 1),
                  "public, max-age=31536000, immutable") &&
          !strcmp(cserve_static_cache("a.png", 1), "public, max-age=2592000") &&
          !strcmp(cserve_static_cache("a.html", 0), ""),
      ".htaccess's cache tiers");
}

/* a request's head (Host added) parsed into req: 0, or -1 */
static int request(char *buf, size_t cap, const char *method,
                   const char *target, const char *extra,
                   CSERVE_HTTPD_REQ *req) {
  snprintf(buf, cap, "%s %s HTTP/1.1\r\nHost: h\r\n%s\r\n", method, target,
           extra);
  char err[128];
  return cserve_httpd_parse(buf, req, err, sizeof err) == 0 ? 0 : -1;
}

/* path served for method (with extra headers): the reply in reply */
static void serve(const char *method, const char *path, const char *extra,
                  CSERVE_HTTPD_REPLY *reply) {
  char buf[1024];
  CSERVE_HTTPD_REQ req;
  CSERVE_STATIC site = {.root = g_root};
  CSERVE_STATIC_ROUTE found;

  memset(reply, 0, sizeof *reply);
  if (request(buf, sizeof buf, method, path, extra, &req) != 0) {
    return;
  }

  cserve_static_route(&site, req.path, &found);
  if (found.kind == CSERVE_STATIC_FILE) {
    cserve_static_serve(&req, &found, reply);
  }
}

static void done(CSERVE_HTTPD_REPLY *reply) {
  if (reply->owned) {
    free(reply->body);
  }
}

static void test_serve(void) {
  CSERVE_HTTPD_REPLY reply;
  serve("GET", "/app.css", "", &reply);
  CSERVE_TEST_ASSERT(
      reply.status == 200 && reply.len == 6 &&
          !memcmp(reply.body, "body{}", 6) &&
          !strcmp(reply.type, "text/css; charset=utf-8") &&
          strstr(reply.headers, "Cache-Control: public, max-age=3600\r\n") &&
          strstr(reply.headers, "X-Content-Type-Options: nosniff"),
      "a file: its body, type and cache tier");
  char etag[80] = "";
  char extra[160];
  const char *line = strstr(reply.headers, "ETag: ");

  if (line) {
    snprintf(etag, sizeof etag, "%.*s", (int)strcspn(line + 6, "\r"), line + 6);
  }

  done(&reply);
  snprintf(extra, sizeof extra, "If-None-Match: \"x\", %s\r\n", etag);
  serve("GET", "/app.css", extra, &reply);
  CSERVE_TEST_ASSERT(etag[0] == 'W' && reply.status == 304 && !reply.len &&
                         strstr(reply.headers, etag),
                     "its ETag again: 304, the ETag kept (%s)", etag);
  done(&reply);
  serve("GET", "/app.css", "If-None-Match: W/\"other\"\r\n", &reply);
  CSERVE_TEST_ASSERT(reply.status == 200, "another ETag: 200");
  done(&reply);
  serve("GET", "/assets/js/v-0123abcd/main.js", "", &reply);
  CSERVE_TEST_ASSERT(reply.status == 200 && strstr(reply.headers, "immutable"),
                     "a stamped asset: kept a year");
  done(&reply);
  serve("POST", "/app.css", "Content-Length: 0\r\n", &reply);
  CSERVE_TEST_ASSERT(reply.status == 405 &&
                         !strcmp(reply.headers, "Allow: GET, HEAD\r\n"),
                     "a POST to a file: 405, GET and HEAD allowed");
  done(&reply);
}

/* a file past what's read whole: pulled, its length said */
static void test_big(void) {
  enum { SIZE = 200000 };
  static char data[SIZE + 1];
  static char got[SIZE + 1];
  CSERVE_HTTPD_REPLY reply;

  memset(data, 'x', SIZE);
  data[0] = 'a';
  data[SIZE - 1] = 'z';
  put("public/big.flac", data);
  serve("GET", "/big.flac", "", &reply);
  size_t len = 0;
  long count = 1;

  while (reply.pull && len < SIZE && count > 0) {
    count = reply.pull(reply.pull_ud, got + len, SIZE - len);
    len += count > 0 ? (size_t)count : 0;
  }

  CSERVE_TEST_ASSERT(reply.status == 200 && !reply.body && reply.pull &&
                         reply.stream_length == SIZE && len == SIZE &&
                         !memcmp(got, data, SIZE) &&
                         strstr(reply.headers, "ETag: "),
                     "a big file: pulled as it's sent, its length said");
  cserve_httpd_release(&reply);
}

/* the reply's pulled body (at most cap bytes) into out, and let go */
static size_t drain(CSERVE_HTTPD_REPLY *reply, char *out, size_t cap) {
  size_t len = 0;
  long count = 1;

  while (reply->pull && count > 0 && len < cap) {
    count = reply->pull(reply->pull_ud, out + len, cap - len);
    len += count > 0 ? (size_t)count : 0;
  }

  cserve_httpd_release(reply);
  return len;
}

/* a download cut off, and gone on with */
static void test_ranges(void) {
  enum { SIZE = 200000 };
  static char data[SIZE + 1];
  static char got[SIZE + 1];
  CSERVE_HTTPD_REPLY reply;

  for (int i = 0; i < SIZE; i++) {
    data[i] = (char)('a' + i * 7 % 26);
  }

  put("public/song.wav", data);
  serve("GET", "/song.wav", "", &reply);
  char etag[80] = "";
  const char *line = strstr(reply.headers, "ETag: ");

  if (line) {
    snprintf(etag, sizeof etag, "%.*s", (int)strcspn(line + 6, "\r"), line + 6);
  }

  CSERVE_TEST_ASSERT(etag[0] == '"' && reply.status == 200 &&
                         strstr(reply.headers, "Accept-Ranges: bytes\r\n"),
                     "a big file: a strong ETag, ranges offered (%s)", etag);
  (void)drain(&reply, got, SIZE);
  char extra[200];

  snprintf(extra, sizeof extra, "Range: bytes=150000-\r\nIf-Range: %s\r\n",
           etag);
  serve("GET", "/song.wav", extra, &reply);
  int ok =
      reply.status == 206 && reply.stream_length == 50000 &&
      strstr(reply.headers, "Content-Range: bytes 150000-199999/200000\r\n");
  size_t len = drain(&reply, got, SIZE);

  CSERVE_TEST_ASSERT(ok && len == 50000 && !memcmp(got, data + 150000, len),
                     "gone on with from 150000: a 206, and those bytes");
  serve("GET", "/song.wav", "Range: bytes=5-9\r\n", &reply);
  ok = reply.status == 206 && reply.stream_length == 5;
  len = drain(&reply, got, SIZE);
  CSERVE_TEST_ASSERT(ok && len == 5 && !memcmp(got, data + 5, 5),
                     "a few bytes from its middle");
  serve("GET", "/song.wav", "Range: bytes=150000-\r\nIf-Range: \"another\"\r\n",
        &reply);
  CSERVE_TEST_ASSERT(reply.status == 200 && reply.stream_length == SIZE &&
                         !strstr(reply.headers, "Content-Range"),
                     "another file since: all of the new one");
  cserve_httpd_release(&reply);
  serve("GET", "/song.wav", "Range: bytes=200000-\r\n", &reply);
  CSERVE_TEST_ASSERT(reply.status == 416 && !reply.pull &&
                         strstr(reply.headers, "Content-Range: bytes */200000"),
                     "past its end: 416");
  cserve_httpd_release(&reply);
  serve("HEAD", "/song.wav", "Range: bytes=5-9\r\n", &reply);
  CSERVE_TEST_ASSERT(reply.status == 200 && reply.stream_length == SIZE,
                     "a HEAD: told of the whole");
  cserve_httpd_release(&reply);
}

/* rel's mtime set to sec (since the epoch) */
static void age(const char *rel, long sec) {
  char path[PATH_MAX];
  snprintf(path, sizeof path, "%s/%s", g_dir, rel);
  struct timespec times[2] = {{sec, 0}, {sec, 0}};

  utimensat(AT_FDCWD, path, times, AT_SYMLINK_NOFOLLOW);
}

static void test_accepts(void) {
  static const struct {
    const char *ae;
    int gzip;
  } CASES[] = {{NULL, 0},
               {"", 0},
               {"gzip", 1},
               {"gzip, deflate, br", 1},
               {"br;q=1.0, gzip;q=0.8, *;q=0.1", 1},
               {"x-gzip", 1},
               {"GZIP", 1},
               {"gzip;q=0", 0},
               {"gzip; q=0.000", 0},
               {"gzip;Q=0.", 0},
               {"gzip;q=0.001", 1},
               {"*", 1},
               {"*;q=0", 0},
               {"*, gzip;q=0", 0},
               {"gzip;q=0, *", 0},
               {"identity", 0},
               {"deflate, br", 0},
               {"gzipx", 0},
               {",,; ;q=,gzip", 1}};
  int bad = 0;

  for (size_t i = 0; i < sizeof CASES / sizeof *CASES; i++) {
    if (cserve_static_accepts_gzip(CASES[i].ae) != CASES[i].gzip) {
      printf("    \"%s\": %d\n", CASES[i].ae ? CASES[i].ae : "(none)",
             !CASES[i].gzip);
      bad++;
    }
  }

  CSERVE_TEST_ASSERT(!bad, "Accept-Encoding: who takes gzip (%zu cases)",
                     sizeof CASES / sizeof *CASES);
}

static void test_gzip(void) {
  CSERVE_HTTPD_REPLY reply;
  put("public/style.css", "body{color:red}");
  put("public/style.css.gz", "the copy");
  age("public/style.css", 1000000);
  age("public/style.css.gz", 1000001);
  serve("GET", "/style.css", "", &reply);
  CSERVE_TEST_ASSERT(reply.status == 200 && reply.len == 15 &&
                         strstr(reply.headers, "Vary: Accept-Encoding\r\n") &&
                         !strstr(reply.headers, "Content-Encoding"),
                     "a file with a copy, to a client without gzip: the file, "
                     "Vary");
  char plain[80] = "";
  const char *etag = strstr(reply.headers, "ETag: ");

  snprintf(plain, sizeof plain, "%.*s", etag ? (int)strcspn(etag, "\r") : 0,
           etag ? etag : "");
  done(&reply);
  serve("GET", "/style.css", "Accept-Encoding: gzip, br\r\n", &reply);
  CSERVE_TEST_ASSERT(reply.status == 200 && reply.len == 8 &&
                         !memcmp(reply.body, "the copy", 8) &&
                         !strcmp(reply.type, "text/css; charset=utf-8") &&
                         strstr(reply.headers, "Content-Encoding: gzip\r\n") &&
                         strstr(reply.headers, "Vary: Accept-Encoding\r\n") &&
                         *plain && !strstr(reply.headers, plain),
                     "to one that takes gzip: the copy, its own ETag, the "
                     "file's type");
  done(&reply);
  serve("GET", "/style.css", "Accept-Encoding: gzip;q=0\r\n", &reply);
  CSERVE_TEST_ASSERT(reply.len == 15 &&
                         !strstr(reply.headers, "Content-Encoding"),
                     "gzip refused with q=0: the file");
  done(&reply);
  age("public/style.css", 1000002);
  serve("GET", "/style.css", "Accept-Encoding: gzip\r\n", &reply);
  CSERVE_TEST_ASSERT(reply.len == 15 &&
                         !strstr(reply.headers, "Content-Encoding") &&
                         !strstr(reply.headers, "Vary"),
                     "a copy older than its file: never served");
  done(&reply);
  put("public/other.css", "p{}");
  char from[PATH_MAX];
  char gz_path[PATH_MAX];

  snprintf(from, sizeof from, "%s/public/style.css.gz", g_dir);
  snprintf(gz_path, sizeof gz_path, "%s/public/other.css.gz", g_dir);
  (void)!symlink(from, gz_path);
  age("public/other.css", 1000000);
  serve("GET", "/other.css", "Accept-Encoding: gzip\r\n", &reply);
  CSERVE_TEST_ASSERT(reply.len == 3 &&
                         !strstr(reply.headers, "Content-Encoding"),
                     "a copy that's a symlink: never served");
  done(&reply);
}

int main(void) {
  if (!mkdtemp(g_dir)) {
    CSERVE_TEST_ASSERT(0, "a scratch dir");
    return cserve_test_summary();
  }

  const char *dirs[] = {"public", "public/assets", "public/assets/js",
                        "public/sub"};
  char pub[PATH_MAX];

  for (size_t i = 0; i < sizeof dirs / sizeof *dirs; i++) {
    snprintf(pub, sizeof pub, "%s/%s", g_dir, dirs[i]);
    mkdir(pub, 0700);
  }

  snprintf(pub, sizeof pub, "%s/public", g_dir);
  if (!realpath(pub, g_root)) {
    return 1;
  }

  test_route();
  test_serve();
  test_big();
  test_ranges();
  test_accepts();
  test_gzip();
  char command[PATH_MAX + 16];
  snprintf(command, sizeof command, "rm -rf '%s'", g_dir);
  int rc = system(command);

  (void)rc;
  return cserve_test_summary();
}
