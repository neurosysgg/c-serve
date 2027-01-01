/* a web root's files: phpanta's public/.htaccess as code (the build
 * stamp stripped, real files served, everything else to the front), and
 * what a served file's headers say */
/* realpath, st_mtim: POSIX, not C11 */
#define _GNU_SOURCE
#include "static.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

/* a file this big or smaller is read whole, by the worker; past it, a piece
 * at a time as the client takes it, so a slow one never holds more of it
 * in memory than a piece. Its Content-Length is said either way. */
#define FILE_WHOLE (64 << 10)

/* "v-" and 8 lowercase hex digits: phpanta's tools/build-assets.mjs's
 * stamp */
static int stamp(const char *seg, size_t len) {
  if (len != 10 || seg[0] != 'v' || seg[1] != '-') {
    return 0;
  }

  for (size_t i = 2; i < len; i++) {
    if (!isxdigit((unsigned char)seg[i]) || isupper((unsigned char)seg[i])) {
      return 0;
    }
  }

  return 1;
}

static const char *ext_of(const char *file) {
  const char *slash = strrchr(file, '/');
  const char *dot = strrchr(slash ? slash : file, '.');
  return dot ? dot + 1 : "";
}

static void route(const CSERVE_STATIC *site, const char *path,
                  CSERVE_STATIC_ROUTE *out) {
  out->kind = CSERVE_STATIC_FRONT;
  if (path[0] != '/') {
    out->kind = CSERVE_STATIC_BAD;
    return;
  }

  /* the path again, segment by segment: empty ones dropped, "." and ".."
   * refused or the front's, a dot-segment or file the front's */
  char rel[PATH_MAX];
  size_t rel_len = 0;
  int seg_no = 0;
  int dotted = 0;
  const char *first = NULL;
  const char *second = NULL;

  for (const char *cur = path; *cur;) {
    while (*cur == '/') {
      cur++;
    }

    size_t len = strcspn(cur, "/");
    if (len == 0) {
      break;
    }

    if ((len == 2 && cur[0] == '.' && cur[1] == '.') ||
        (len == 1 && cur[0] == '.')) {
      out->kind = site->climb_front ? CSERVE_STATIC_FRONT : CSERVE_STATIC_BAD;
      return;
    }

    dotted |= cur[0] == '.';
    /* /assets/js/v-XXXXXXXX/... or /assets/css/...: the stamp goes */
    if (seg_no == 2 && first && second && stamp(cur, len) &&
        !strncmp(first, "assets/", 7) &&
        (!strncmp(second, "js/", 3) || !strncmp(second, "css/", 4))) {
      out->immutable = 1;
    }

    else {
      if (rel_len + len + 2 > sizeof rel) {
        return; /* too long for a file: the front's */
      }

      rel[rel_len++] = '/';
      memcpy(rel + rel_len, cur, len);
      rel_len += len;
    }

    if (seg_no == 0) {
      first = cur;
    }

    else if (seg_no == 1) {
      second = cur;
    }

    seg_no++;
    cur += len;
  }

  rel[rel_len] = '\0';
  if (dotted || rel_len == 0) {
    return;
  }

  const char *ext = ext_of(rel);
  if (!strncasecmp(ext, "php", 3) || !strcasecmp(ext, "phtml") ||
      !strcasecmp(ext, "phar")) {
    return; /* scripts are never served, nor run but for the front */
  }

  char full[PATH_MAX];
  char real[PATH_MAX];
  struct stat st;

  if (snprintf(full, sizeof full, "%s%s", site->root, rel) >=
          (int)sizeof full ||
      !realpath(full, real) || stat(real, &st) != 0 || !S_ISREG(st.st_mode)) {
    return;
  }

  /* a symlink leading out of the root: not ours to serve */
  size_t root_len = strlen(site->root);
  if (strncmp(real, site->root, root_len) != 0 || real[root_len] != '/') {
    return;
  }

  out->kind = CSERVE_STATIC_FILE;
  snprintf(out->file, sizeof out->file, "%s", real);
}

void cserve_static_route(const CSERVE_STATIC *site, const char *path,
                         CSERVE_STATIC_ROUTE *out) {
  memset(out, 0, sizeof *out);
  route(site, path, out);

  /* a stamp seen on the way to something else says nothing */
  if (out->kind != CSERVE_STATIC_FILE) {
    out->immutable = 0;
  }
}

static const struct {
  const char *ext, *type;
} MIME[] = {
    {"html", "text/html; charset=utf-8"},
    {"htm", "text/html; charset=utf-8"},
    {"css", "text/css; charset=utf-8"},
    {"js", "text/javascript; charset=utf-8"},
    {"mjs", "text/javascript; charset=utf-8"},
    {"map", "application/json"},
    {"json", "application/json"},
    {"webmanifest", "application/manifest+json"},
    {"txt", "text/plain; charset=utf-8"},
    {"svg", "image/svg+xml"},
    {"png", "image/png"},
    {"jpg", "image/jpeg"},
    {"jpeg", "image/jpeg"},
    {"gif", "image/gif"},
    {"ico", "image/vnd.microsoft.icon"},
    {"webp", "image/webp"},
    {"avif", "image/avif"},
    {"woff", "font/woff"},
    {"woff2", "font/woff2"},
    {"wasm", "application/wasm"},
};

const char *cserve_static_mime(const char *file) {
  const char *ext = ext_of(file);
  for (size_t i = 0; i < sizeof MIME / sizeof *MIME; i++) {
    if (!strcasecmp(ext, MIME[i].ext)) {
      return MIME[i].type;
    }
  }

  return "application/octet-stream";
}

/* .htaccess's tiers: what carries behaviour an hour (a year when its URL
 * names its content), pictures and fonts 30 days */
const char *cserve_static_cache(const char *file, int immutable) {
  const char *ext = ext_of(file);
  static const char *const CODE[] = {"css", "js", "mjs", "map"};
  static const char *const MEDIA[] = {"svg", "png",  "jpg",  "jpeg", "gif",
                                      "ico", "webp", "avif", "woff", "woff2"};

  for (size_t i = 0; i < sizeof CODE / sizeof *CODE; i++) {
    if (!strcasecmp(ext, CODE[i])) {
      return immutable ? "public, max-age=31536000, immutable"
                       : "public, max-age=3600";
    }
  }

  for (size_t i = 0; i < sizeof MEDIA / sizeof *MEDIA; i++) {
    if (!strcasecmp(ext, MEDIA[i])) {
      return "public, max-age=2592000";
    }
  }

  return "";
}

static void text(CSERVE_HTTPD_REPLY *reply, int status, const char *message) {
  cserve_httpd_text(reply, status, "text/plain; charset=utf-8", message,
                    strlen(message));
}

/* a big file's body, or the part of it asked for */
typedef struct {
  int fd;
  long long at, left;
} PART;

static long part_pull(void *ctx, char *buf, size_t cap) {
  PART *part = ctx;
  size_t want = part->left < (long long)cap ? (size_t)part->left : cap;

  while (want > 0) {
    ssize_t got = pread(part->fd, buf, want, (off_t)part->at);
    if (got > 0) {
      part->at += got;
      part->left -= got;
      return (long)got;
    }

    if (got == 0 || errno != EINTR) {
      return -1; /* it shrank, or can't be read */
    }
  }

  return 0;
}

static void part_done(void *ctx) {
  PART *part = ctx;
  close(part->fd);
  free(part);
}

/* fd, a file of size bytes, as the reply's body, a piece at a time: all of it
 * or, to a GET, the one range it asks for. That is how a download cut off goes
 * on, if the file is still the one with the etag in If-Range. */
static void big(const CSERVE_HTTPD_REQ *req, int fd, long long size,
                const char *etag, CSERVE_HTTPD_REPLY *reply) {
  long long first = 0;
  long long last = size - 1;
  const char *unless = cserve_httpd_header(req, "If-Range");
  CSERVE_RANGE range =
      !strcmp(req->method, "GET") && (!unless || !strcmp(unless, etag))
          ? cserve_range(cserve_httpd_header(req, "Range"), size, &first, &last)
          : CSERVE_RANGE_NONE;
  size_t len = strlen(reply->headers);

  if (range == CSERVE_RANGE_UNSATISFIED) {
    close(fd);
    text(reply, 416, "");
    snprintf(reply->headers, sizeof reply->headers,
             "Accept-Ranges: bytes\r\nContent-Range: bytes */%lld\r\n", size);
    return;
  }

  if (range == CSERVE_RANGE_PARTIAL) {
    reply->status = 206;
    snprintf(reply->headers + len, sizeof reply->headers - len,
             "Accept-Ranges: bytes\r\nContent-Range: bytes %lld-%lld/%lld\r\n",
             first, last, size);
  }

  else {
    snprintf(reply->headers + len, sizeof reply->headers - len,
             "Accept-Ranges: bytes\r\n");
  }

  PART *part = malloc(sizeof *part);
  if (!part) {
    close(fd);
    reply->headers[0] = '\0';
    text(reply, 500, "out of memory\n");
    return;
  }

  *part = (PART){fd, first, last - first + 1};
  reply->pull = part_pull;
  reply->done = part_done;
  reply->pull_ud = part;
  reply->stream_length = part->left;
}

/* whether an If-None-Match list has etag (or is "*") */
static int matches(const char *list, const char *etag) {
  if (!list) {
    return 0;
  }

  if (strcmp(list, "*") == 0) {
    return 1;
  }

  size_t etag_len = strlen(etag);
  for (const char *cur = list; (cur = strstr(cur, etag)); cur += etag_len) {
    char after = cur[etag_len];
    /* '/': a strong one that a cache on the way made weak (W/) */
    if ((cur == list || cur[-1] == ' ' || cur[-1] == ',' || cur[-1] == '/') &&
        (after == '\0' || after == ',' || after == ' ')) {
      return 1;
    }
  }

  return 0;
}

/* a q value (after "q=") that is zero: 0, 0., 0.0, 0.000 -- up to its
 * end, a space, a comma or a semicolon */
static int q_zero(const char *value) {
  if (*value++ != '0') {
    return 0;
  }

  if (*value == '.') {
    value += 1 + strspn(value + 1, "0");
  }

  return *value == '\0' || *value == ' ' || *value == '\t' || *value == ',' ||
         *value == ';';
}

int cserve_static_accepts_gzip(const char *accepted) {
  /* gzip: listed with q > 0 (1), q = 0 (0), not at all (-1) */
  int any = 0;
  int gzip = -1;

  if (!accepted) {
    return 0;
  }

  for (const char *cur = accepted; *cur;) {
    cur += strspn(cur, " \t,");
    size_t name_len = strcspn(cur, " \t;,");
    int is_gzip = (name_len == 4 && !strncasecmp(cur, "gzip", 4)) ||
                  (name_len == 6 && !strncasecmp(cur, "x-gzip", 6));
    int is_any = name_len == 1 && *cur == '*';
    cur += name_len;
    int zero = 0;

    while (*cur && *cur != ',') {
      cur += strspn(cur, " \t;");
      if ((cur[0] == 'q' || cur[0] == 'Q') && cur[1] == '=') {
        zero = q_zero(cur + 2);
      }

      cur += strcspn(cur, ";,");
    }

    if (is_gzip) {
      gzip = !zero;
    }

    else if (is_any) {
      any = !zero;
    }
  }

  return gzip == 1 || (gzip == -1 && any);
}

/* file's compressed copy beside it, when there is a fresh one: its fd
 * (*st its stat), or -1 */
static int fresh_copy(const char *file, const struct stat *original,
                      struct stat *st) {
  char copy[PATH_MAX];
  if (snprintf(copy, sizeof copy, "%s.gz", file) >= (int)sizeof copy) {
    return -1;
  }

  int fd = open(copy, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0) {
    return -1;
  }

  if (fstat(fd, st) != 0 || !S_ISREG(st->st_mode) ||
      st->st_mtim.tv_sec < original->st_mtim.tv_sec ||
      (st->st_mtim.tv_sec == original->st_mtim.tv_sec &&
       st->st_mtim.tv_nsec < original->st_mtim.tv_nsec)) {
    close(fd);
    return -1;
  }

  return fd;
}

void cserve_static_serve(const CSERVE_HTTPD_REQ *req,
                         const CSERVE_STATIC_ROUTE *found,
                         CSERVE_HTTPD_REPLY *reply) {
  if (strcmp(req->method, "GET") && strcmp(req->method, "HEAD")) {
    text(reply, 405, "GET or HEAD here\n");
    snprintf(reply->headers, sizeof reply->headers, "Allow: GET, HEAD\r\n");
    return;
  }

  int fd = open(found->file, O_RDONLY | O_CLOEXEC);
  struct stat st;

  if (fd < 0 || fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
    if (fd >= 0) {
      close(fd);
    }

    text(reply, 404, "not found\n");
    return;
  }

  struct stat copy_st;
  int copy_fd = fresh_copy(found->file, &st, &copy_st);
  int gzipped =
      copy_fd >= 0 &&
      cserve_static_accepts_gzip(cserve_httpd_header(req, "Accept-Encoding"));

  if (gzipped) {
    close(fd);
    fd = copy_fd;
    st = copy_st;
  }

  else if (copy_fd >= 0) {
    close(copy_fd);
  }

  /* a big file's is a strong one: browsers go on with a download by no other */
  char etag[64];
  snprintf(etag, sizeof etag, "%s\"%llx-%llx\"",
           st.st_size > FILE_WHOLE ? "" : "W/", (unsigned long long)st.st_size,
           (unsigned long long)st.st_mtim.tv_sec * 1000000000ULL +
               (unsigned long long)st.st_mtim.tv_nsec);
  const char *cache = cserve_static_cache(found->file, found->immutable);
  int headers_len =
      snprintf(reply->headers, sizeof reply->headers,
               "ETag: %s\r\nX-Content-Type-Options: nosniff\r\n%s%s", etag,
               copy_fd >= 0 ? "Vary: Accept-Encoding\r\n" : "",
               gzipped ? "Content-Encoding: gzip\r\n" : "");

  if (*cache && headers_len > 0 &&
      (size_t)headers_len < sizeof reply->headers) {
    snprintf(reply->headers + headers_len,
             sizeof reply->headers - (size_t)headers_len,
             "Cache-Control: %s\r\n", cache);
  }

  if (matches(cserve_httpd_header(req, "If-None-Match"), etag)) {
    close(fd);
    reply->status = 304;
    return;
  }

  reply->status = 200;
  reply->type = cserve_static_mime(found->file);

  if (st.st_size > FILE_WHOLE) {
    big(req, fd, st.st_size, etag, reply);
    return;
  }

  char *body = malloc((size_t)st.st_size + 1);
  size_t got = 0;

  while (body && got < (size_t)st.st_size) {
    ssize_t count = read(fd, body + got, (size_t)st.st_size - got);
    if (count < 0 && errno == EINTR) {
      continue;
    }

    if (count <= 0) {
      break;
    }

    got += (size_t)count;
  }

  close(fd);
  if (!body || got != (size_t)st.st_size) {
    free(body);
    reply->headers[0] = '\0';
    text(reply, 500, "the file couldn't be read\n");

    return;
  }

  reply->body = body;
  reply->len = got;
  reply->owned = 1;
}
