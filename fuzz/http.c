/* the HTTP client (src/http.c): a server's reply
 * (status line, headers, Content-Length / chunked / to the end), and a
 * URL with a redirect's Location against it, then the request made for
 * it. First byte: 0 = a reply (the rest raw, NULs and all), 1 = URL and
 * Location, NUL-separated, 2 = a reply fed to the decoder in pieces (the
 * next byte seeds their sizes), which must decode as it does whole; 3 =
 * a request's head as the server side takes it (httpd.c); 4 = a body
 * under a Content-Encoding (the next byte: its low bit gzip or deflate,
 * the rest seeds the pieces' sizes), which must decode in pieces as it
 * does whole (coding.c); 5 = a CGI's reply head (cgi.c), whole and fed
 * a byte more at a time; 6 = a CA bundle's PEM (src/tls.c): every block
 * it takes must be what mbedtls's own base64 decoder makes of it; 7 = a
 * request's path routed (static.c, in both climb modes, against a small
 * root of its own; route.c, against a fixed table): a file is always
 * inside the root, a capture never a dot-segment or more than one; 8 =
 * a request's head framed as the loop frames it (httpd.c's frame()),
 * whole and as it comes in pieces (the next byte seeds their sizes):
 * both decide the same, to the byte, and what it frames parses or is
 * refused without a fault; 9 = an Accept-Encoding (static.c): read
 * without a fault, and refusing gzip once ", gzip;q=0" follows it,
 * whatever came before; 10 = a name (an SNI's or a Host's: tls.c) and a
 * token (an HTTP-01 challenge's: acme.c), the same bytes asked both: a
 * name taken is lowercase labels, dot-joined, none empty; a token taken
 * holds no '/', no '.', and nothing that would leave its directory; 11 =
 * an ACME server's JSON (acme_client.c) read as a directory, an order, an
 * authorization and a problem: what's taken has https:// URLs and a
 * base64url token, and nothing faults; 12 = a relay's PROXY v2 header
 * (relay.c), read in the loop's two steps: a size within its limit, a
 * visitor only with an IPv4 or IPv6 address, a refusal only with why.
 * Any other first byte: as 3. */
#include "fuzz.h"

#include "acme.h"
#include "cgi.h"
#include "coding.h"
#include "http.h"
#include "httpd.h"
#include "relay.h"
#include "route.h"
#include "static.h"
#include "tls.h"

#include <limits.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

#include <mbedtls/base64.h>

static void reply(const uint8_t *data, size_t size) {
  /* its own allocation, so reading past it is caught */
  char *buf = malloc(size ? size : 1);
  memcpy(buf, data, size);
  CSERVE_HTTP_PARSED parsed;
  char err[128];
  char value[256];

  if (cserve_http_parse(buf, size, &parsed, err, sizeof err) == 0) {
    FUZZ_CHECK(
        parsed.body && parsed.body[parsed.len] == '\0' && parsed.len <= size,
        "a parsed body isn't NUL-terminated or is too long (%zu)", parsed.len);
    FUZZ_CHECK(parsed.status >= 100 && parsed.status <= 999, "status %d",
               parsed.status);
    cserve_http_header(&parsed, "Location", value, sizeof value);
    cserve_http_header(&parsed, "content-type", value, sizeof value);
    free(parsed.body);
  }

  else {
    FUZZ_CHECK(err[0], "a refused reply without why");
  }

  free(buf);
}

typedef struct {
  char *buf;
  size_t len;
} GOT;

static int got_body(CSERVE_HTTP_DEC *decoder, const char *buf, size_t len) {
  GOT *got = decoder->ctx;
  memcpy(got->buf + got->len, buf, len);
  got->len += len;

  return 0;
}

static void pieces(const uint8_t *data, size_t size) {
  if (size == 0) {
    return;
  }

  unsigned seed = data[0];
  data++;
  size--;
  char *buf = malloc(size ? size : 1);
  memcpy(buf, data, size);
  CSERVE_HTTP_PARSED parsed;
  char err[128];
  int whole = cserve_http_parse(buf, size, &parsed, err, sizeof err);
  /* a body is never longer than what was fed */
  GOT got = {malloc(size + 1), 0};
  CSERVE_HTTP_DEC decoder;
  cserve_http_dec_init(&decoder);
  decoder.on_body = got_body;
  decoder.ctx = &got;
  int rc = 0;

  for (size_t at = 0; at < size && rc == 0;) {
    seed = seed * 1103515245u + 12345u;
    size_t piece = 1 + (seed >> 16) % 17;

    piece = piece < size - at ? piece : size - at;
    rc = cserve_http_dec_feed(&decoder, buf + at, piece, err, sizeof err);
    at += piece;
  }

  if (rc == 0) {
    rc = cserve_http_dec_end(&decoder, err, sizeof err) == 0 ? 1 : -1;
  }

  FUZZ_CHECK((whole == 0) == (rc == 1), "whole %d, in pieces %d", whole, rc);
  if (whole == 0) {
    FUZZ_CHECK(parsed.status == decoder.status && parsed.len == got.len &&
                   !memcmp(parsed.body, got.buf, got.len) &&
                   parsed.headers_len == decoder.headers_len,
               "in pieces, a different reply");
    free(parsed.body);
  }

  cserve_http_dec_free(&decoder);
  free(got.buf);
  free(buf);
}

static void url(const uint8_t *data, size_t size) {
  char *part[2];
  fuzz_split(data, size, part, 2);
  CSERVE_URL url;
  CSERVE_URL resolved;
  char err[128];

  if (cserve_url_parse(part[0], &url, err, sizeof err) == 0) {
    FUZZ_CHECK(url.host[0] && url.port[0] && url.path[0] == '/',
               "a parsed URL without host, port or path");
    FUZZ_CHECK(!strpbrk(url.path, " \r\n"), "a space or line break in a path");
    char *out;
    size_t len;
    CSERVE_HTTP_REQ req = {.url = part[0]};

    if (cserve_http_format(&req, &url, part[1][0] & 1, &out, &len) == 0) {
      FUZZ_CHECK(strstr(out, "\r\n\r\n") == out + len - 4,
                 "the request's headers end before its end");
      free(out);
    }

    if (cserve_url_resolve(&url, part[1], &resolved, err, sizeof err) == 0) {
      FUZZ_CHECK(resolved.host[0] && resolved.path[0] == '/',
                 "a resolved URL without "
                 "host or path");
    }
  }

  fuzz_free(part, 2);
}

static void request(const uint8_t *data, size_t size) {
  char *buf = malloc(size + 1);
  memcpy(buf, data, size);
  buf[size] = '\0';
  CSERVE_HTTPD_REQ req;
  char err[128];
  int status = cserve_httpd_parse(buf, &req, err, sizeof err);

  if (status == 0) {
    FUZZ_CHECK(req.path[0] == '/' && req.method[0], "a request without path or "
                                                    "method");
    FUZZ_CHECK(req.query >= req.target &&
                   req.query <= req.target + strlen(req.target),
               "the query outside the target");

    for (int i = 0; i < req.n; i++) {
      FUZZ_CHECK(!strpbrk(req.h[i].name, " :\r\n") &&
                     !strpbrk(req.h[i].value, "\r\n"),
                 "a header with a line break or a colon in its name");
    }

    cserve_httpd_header(&req, "Host");
  }

  else {
    FUZZ_CHECK(status >= 400 && status <= 505 && err[0], "refused with %d",
               status);
  }

  free(buf);
}

typedef struct {
  char *buf;
  size_t len, cap;
} UNZ;

static int unz_out(void *ctx, const char *buf, size_t len) {
  UNZ *out = ctx;
  /* a bomb stops at 1 MB, the same place both ways */
  size_t room = out->cap - out->len;
  size_t taken = len < room ? len : room;

  memcpy(out->buf + out->len, buf, taken);
  out->len += taken;
  return out->len == out->cap;
}

/* data under coding, fed in pieces of step(seed) bytes: the result */
static int unz(const char *coding, const char *data, size_t len, unsigned seed,
               UNZ *out) {
  CSERVE_HTTP_CODING *decoder;
  char err[128];

  if (cserve_http_coding_open(coding, &decoder, err, sizeof err) != 1) {
    return -2;
  }

  int rc = 0;
  for (size_t at = 0; at < len && rc == 0;) {
    size_t piece = len - at;
    if (seed) {
      seed = seed * 1103515245u + 12345u;
      piece = 1 + (seed >> 16) % 61;
      piece = piece < len - at ? piece : len - at;
    }

    rc = cserve_http_coding_feed(decoder, data + at, piece, unz_out, out, err,
                                 sizeof err);
    FUZZ_CHECK(rc >= 0 || err[0], "a refused body without why");
    at += piece;
  }

  if (rc == 0) {
    rc = cserve_http_coding_end(decoder, err, sizeof err);
  }

  cserve_http_coding_free(decoder);
  return rc;
}

static void coded(const uint8_t *data, size_t size) {
  if (size == 0) {
    return;
  }

  const char *coding = data[0] & 1 ? "gzip" : "deflate";
  unsigned seed = data[0] | 1u;
  char *buf = malloc(size);
  memcpy(buf, data + 1, size - 1);
  UNZ whole = {malloc(1 << 20), 0, 1 << 20};
  UNZ parts = {malloc(1 << 20), 0, 1 << 20};
  int whole_rc = unz(coding, buf, size - 1, 0, &whole);
  int parts_rc = unz(coding, buf, size - 1, seed, &parts);

  FUZZ_CHECK(whole_rc == parts_rc, "whole %d, in pieces %d", whole_rc,
             parts_rc);
  /* a refused one may have handed on different amounts before it broke */
  if (whole_rc >= 0) {
    FUZZ_CHECK(
        whole.len == parts.len && !memcmp(whole.buf, parts.buf, whole.len),
        "in pieces, a different body (%zu vs %zu)", whole.len, parts.len);
  }

  free(whole.buf);
  free(parts.buf);
  free(buf);
}

static void pem(const uint8_t *data, size_t size) {
  char *buf = malloc(size ? size : 1);
  unsigned char *der = malloc(size ? size : 1);
  unsigned char *ref = malloc(size ? size : 1);
  memcpy(buf, data, size);
  size_t pos = 0;
  size_t last = 0;
  long der_len;

  while ((der_len = cserve_tls_pem_next(buf, size, &pos, der)) != 0) {
    FUZZ_CHECK(pos > last && pos <= size, "no progress (%zu after %zu)", pos,
               last);
    if (der_len > 0) {
      FUZZ_CHECK((size_t)der_len <= size, "%ld bytes out of %zu", der_len,
                 size);
      /* the block's body (after the first BEGIN past the last block), as
       * mbedtls decodes it */
      static const char BEGIN[] = "-----BEGIN CERTIFICATE-----";
      const char *body =
          memmem(buf + last, pos - last, BEGIN, sizeof BEGIN - 1);
      const char *body_end =
          buf + pos - (sizeof "-----END CERTIFICATE-----" - 1);

      FUZZ_CHECK(body != NULL, "a block without its BEGIN");
      body += sizeof BEGIN - 1;
      size_t ref_len = 0;
      int ret = mbedtls_base64_decode(ref, size, &ref_len,
                                      (const unsigned char *)body,
                                      (size_t)(body_end - body));

      FUZZ_CHECK(ret == 0 && ref_len == (size_t)der_len &&
                     !memcmp(ref, der, ref_len),
                 "a block mbedtls decodes otherwise (%d, %zu vs %ld bytes)",
                 ret, ref_len, der_len);
    }

    last = pos;
  }

  free(buf);
  free(der);
  free(ref);
}

static void cgi_head(const uint8_t *data, size_t size) {
  char *buf = malloc(size ? size : 1);
  memcpy(buf, data, size);
  CSERVE_HTTPD_REPLY reply;
  char type[256];
  char err[160];
  memset(&reply, 0, sizeof reply);
  long whole =
      cserve_cgi_head(buf, size, &reply, type, sizeof type, err, sizeof err);

  if (whole > 0) {
    FUZZ_CHECK((size_t)whole <= size, "the body starts past the end (%ld)",
               whole);
    FUZZ_CHECK(reply.status >= 200 && reply.status <= 599, "status %d",
               reply.status);
    FUZZ_CHECK(!strpbrk(type, "\r\n") &&
                   strlen(reply.headers) < sizeof reply.headers,
               "a line break in the type, or headers overrun");

    /* every header line well formed: no bare CR or LF inside */
    for (const char *line = reply.headers; *line;) {
      const char *line_end = strstr(line, "\r\n");
      FUZZ_CHECK(line_end && !memchr(line, '\n', (size_t)(line_end - line)) &&
                     !memchr(line, '\r', (size_t)(line_end - line)),
                 "a header line that isn't one");

      if (!line_end) {
        break;
      }

      line = line_end + 2;
    }
  }

  else if (whole < 0) {
    FUZZ_CHECK(err[0], "a refused head without why");
  }

  /* as it comes in: not whole until the length it's whole at */
  for (size_t have = 0; whole > 0 && have < (size_t)whole && have < 512;
       have++) {
    long rc =
        cserve_cgi_head(buf, have, &reply, type, sizeof type, err, sizeof err);
    FUZZ_CHECK(rc <= 0, "whole at %zu of %ld", have, whole);
  }

  free(buf);
}

static char g_paths_root[PATH_MAX];

static void paths_gone(void) {
  char command[PATH_MAX + 16];
  snprintf(command, sizeof command, "rm -rf '%s'", g_paths_root);
  (void)!system(command);
}

/* the root mode 7 routes into (gone at exit): a file, a stamped asset's,
 * a directory */
static const char *paths_root(void) {
  char *root = g_paths_root;
  if (!root[0]) {
    char dir[] = "/tmp/cserve-fuzz-XXXXXX";
    if (!mkdtemp(dir)) {
      abort();
    }

    char path[PATH_MAX];
    const char *dirs[] = {"assets", "assets/js", "sub"};

    for (size_t i = 0; i < sizeof dirs / sizeof *dirs; i++) {
      snprintf(path, sizeof path, "%s/%s", dir, dirs[i]);
      mkdir(path, 0700);
    }

    const char *files[] = {"a.css", "assets/js/main.js", "sub/page.html",
                           "index.php", ".user.ini"};
    for (size_t i = 0; i < sizeof files / sizeof *files; i++) {
      snprintf(path, sizeof path, "%s/%s", dir, files[i]);
      FILE *file = fopen(path, "w");

      if (file) {
        fclose(file);
      }
    }

    if (!realpath(dir, root)) {
      abort();
    }

    atexit(paths_gone);
  }

  return root;
}

static void on_any(const CSERVE_HTTPD_REQ *req, const char *body,
                   const CSERVE_ROUTE_MATCH *match, CSERVE_HTTPD_REPLY *reply) {
  (void)req;
  (void)body;

  for (int i = 0; i < match->n; i++) {
    const char *value = match->p[i].value;
    if (strcmp(match->p[i].name, "*") == 0) {
      /* the rest: no segment of it dotted */
      for (const char *cur = value; *cur; cur++) {
        FUZZ_CHECK(!(*cur == '.' && (cur == value || cur[-1] == '/')),
                   "a dot-segment in the rest: %s", value);
      }
    }

    else {
      FUZZ_CHECK(*value && *value != '.' && !strchr(value, '/'),
                 "a capture that isn't one segment: %s", value);
    }
  }

  reply->status = 200;
}

static const CSERVE_ROUTE FUZZ_ROUTES[] = {
    {CSERVE_GET, "/", on_any, 0},
    {CSERVE_GET, "/releases/{slug}", on_any, 0},
    {CSERVE_GET | CSERVE_POST, "/releases/{slug}/{format}", on_any, 0},
    {CSERVE_DELETE, "/releases/{slug}/{format}", on_any, 0},
    {CSERVE_GET, "/assets/*", on_any, 0},
    {CSERVE_GET, "/{a}/{b}/{c}/*", on_any, 0},
};

static void paths(const uint8_t *data, size_t size) {
  if (size == 0) {
    return;
  }

  /* the first byte: the method; the rest the path (as httpd decoded it) */
  static const char *const METHOD[] = {"GET", "HEAD", "POST", "DELETE", "BREW"};
  CSERVE_HTTPD_REQ req;
  memset(&req, 0, sizeof req);
  snprintf(req.method, sizeof req.method, "%s", METHOD[data[0] % 5]);
  size_t path_len =
      size - 1 < sizeof req.path - 1 ? size - 1 : sizeof req.path - 1;

  memcpy(req.path, data + 1, path_len);
  req.path[path_len] = '\0';
  const char *root = paths_root();
  size_t root_len = strlen(root);

  for (int front = 0; front < 2; front++) {
    CSERVE_STATIC site = {.root = root, .climb_front = front};
    CSERVE_STATIC_ROUTE found;
    cserve_static_route(&site, req.path, &found);
    FUZZ_CHECK(found.kind != CSERVE_STATIC_FILE ||
                   (!strncmp(found.file, root, root_len) &&
                    found.file[root_len] == '/'),
               "a file outside the root: %s", found.file);
    FUZZ_CHECK(found.kind == CSERVE_STATIC_FILE || !found.immutable,
               "immutable but not a file");
  }

  CSERVE_HTTPD_REPLY reply = {0};
  int answered = cserve_route_dispatch(
      FUZZ_ROUTES, (int)(sizeof FUZZ_ROUTES / sizeof *FUZZ_ROUTES), &req, NULL,
      &reply);

  FUZZ_CHECK(!answered || reply.status == 200 || reply.status == 405,
             "dispatch answered %d", reply.status);
  if (reply.owned) {
    free(reply.body);
  }
}

/* the head framed whole, then again with the bytes arriving in pieces */
static void framed(const uint8_t *data, size_t size) {
  if (size == 0) {
    return;
  }

  unsigned seed = data[0] | 1u;
  data++;
  size--;
  /* a small cap, so the limits come up as often as the ends */
  enum { CAP = 512 };
  char *buf = malloc(size ? size : 1);
  memcpy(buf, data, size);
  char whole_out[CAP];
  char piece_out[CAP];
  char err[128];
  CSERVE_HTTPD_FRAME whole_frame = {0};
  CSERVE_HTTPD_FRAME piece_frame = {0};
  int whole_status = -1;
  int piece_status = -1;
  int whole = cserve_httpd_frame(&whole_frame, buf, size, whole_out, CAP,
                                 &whole_status, err, sizeof err);
  int pieces = 0;

  for (size_t have = 0; have < size && pieces == 0;) {
    seed = seed * 1103515245u + 12345u;
    size_t piece = 1 + (seed >> 16) % 23;

    have += piece < size - have ? piece : size - have;
    pieces = cserve_httpd_frame(&piece_frame, buf, have, piece_out, CAP,
                                &piece_status, err, sizeof err);
  }

  FUZZ_CHECK(whole == pieces, "whole %d, in pieces %d", whole, pieces);
  if (whole == 1) {
    FUZZ_CHECK(whole_frame.pos == piece_frame.pos &&
                   whole_frame.len == piece_frame.len &&
                   !memcmp(whole_out, piece_out, whole_frame.len + 1),
               "in pieces, a different head");
    FUZZ_CHECK(whole_frame.len < CAP && whole_out[whole_frame.len] == '\0',
               "the head is NUL-terminated within its cap");
    CSERVE_HTTPD_REQ *req = malloc(sizeof *req);

    (void)cserve_httpd_parse(whole_out, req, err, sizeof err);
    free(req);
  }

  else if (whole < 0) {
    FUZZ_CHECK(
        whole_status == piece_status &&
            (whole_status == 0 || whole_status == 400 || whole_status == 431),
        "refused with %d whole, %d in pieces", whole_status, piece_status);
  }

  free(buf);
}

static void encodings(const uint8_t *data, size_t size) {
  char *accepted = malloc(size + 16);
  memcpy(accepted, data, size);
  accepted[size] = '\0';
  (void)cserve_static_accepts_gzip(accepted);
  /* a NUL inside it ends it: what follows is appended to what's read */
  memcpy(accepted + strlen(accepted), ", gzip;q=0", 11);
  FUZZ_CHECK(!cserve_static_accepts_gzip(accepted),
             "gzip;q=0 last, still gzip");
  free(accepted);
}

static void names(const uint8_t *data, size_t size) {
  char *text = malloc(size ? size : 1);
  if (!text) {
    return;
  }

  memcpy(text, data, size);
  if (cserve_tls_name_ok(text, size)) {
    FUZZ_CHECK(size >= 1 && size <= 253, "a name's length");
    FUZZ_CHECK(text[0] != '.' && text[size - 1] != '.' && text[0] != '-' &&
                   text[size - 1] != '-',
               "a name's ends");
    size_t label = 0;

    for (size_t i = 0; i < size; i++) {
      FUZZ_CHECK((text[i] >= 'a' && text[i] <= 'z') ||
                     (text[i] >= '0' && text[i] <= '9') || text[i] == '-' ||
                     text[i] == '.',
                 "a name's bytes");
      FUZZ_CHECK(!(text[i] == '.' && (label == 0 || text[i - 1] == '-')),
                 "a name's labels: none empty, none ending in '-'");
      FUZZ_CHECK(!(text[i] == '-' && label == 0), "no label starts with '-'");
      label = text[i] == '.' ? 0 : label + 1;
      FUZZ_CHECK(label <= 63, "a label's length");
    }
  }

  if (cserve_acme_token_ok(text, size)) {
    FUZZ_CHECK(size >= 1 && size <= 128, "a token's length");
    FUZZ_CHECK(!memchr(text, '/', size) && !memchr(text, '.', size) &&
                   !memchr(text, '\0', size) && !memchr(text, '%', size),
               "a token leaves no directory");
  }

  free(text);
}

static int is_https(const char *url) { return !strncmp(url, "https://", 8); }

static void acme_objects(const uint8_t *data, size_t size) {
  char *json = malloc(size + 1);
  if (!json) {
    return;
  }

  memcpy(json, data, size);
  json[size] = '\0';
  char err[200];
  CSERVE_ACME_DIRECTORY directory;

  if (cserve_acme_directory(json, &directory, err, sizeof err) == 0) {
    FUZZ_CHECK(is_https(directory.new_nonce) &&
                   is_https(directory.new_account) &&
                   is_https(directory.new_order),
               "a directory's URLs");
  }

  CSERVE_ACME_ORDER order;
  if (cserve_acme_order(json, &order, err, sizeof err) == 0) {
    FUZZ_CHECK(order.nauthz >= 1 && order.nauthz <= CSERVE_ACME_AUTHZ_MAX &&
                   is_https(order.finalize) &&
                   (!order.certificate[0] || is_https(order.certificate)),
               "an order's URLs");
    for (int i = 0; i < order.nauthz; i++) {
      FUZZ_CHECK(is_https(order.authz[i]), "an authorization's URL");
    }
  }

  CSERVE_ACME_AUTHZ authz;
  if (cserve_acme_authz(json, &authz, err, sizeof err) == 0) {
    FUZZ_CHECK(is_https(authz.url) &&
                   cserve_acme_token_ok(authz.token, strlen(authz.token)),
               "an authorization's challenge");
  }

  CSERVE_ACME_PROBLEM problem;
  cserve_acme_problem(json, &problem);
  free(json);
}

static void relay(const uint8_t *data, size_t size) {
  if (size < CSERVE_RELAY_FIXED) {
    return; /* the loop asks nothing before it has these */
  }

  char err[200] = "";
  /* its own allocations, so reading past one is caught */
  char *fixed = malloc(CSERVE_RELAY_FIXED);
  memcpy(fixed, data, CSERVE_RELAY_FIXED);
  long want = cserve_relay_size(fixed, err, sizeof err);

  free(fixed);
  FUZZ_CHECK(want == -1 ||
                 (want >= CSERVE_RELAY_FIXED && want <= CSERVE_RELAY_MAX),
             "a header of %ld bytes", want);
  FUZZ_CHECK(want > 0 || err[0], "a refused size without why");
  size_t len = want > 0 && (size_t)want < size ? (size_t)want : size;
  char *header = malloc(len);
  memcpy(header, data, len);
  struct sockaddr_storage visitor;
  err[0] = '\0';
  int rc = cserve_relay_read(header, len, &visitor, err, sizeof err);

  free(header);
  FUZZ_CHECK(rc < 0 || (long)len == want, "read at %zu, not %ld", len, want);
  FUZZ_CHECK(rc >= 0 || err[0], "a refused header without why");
  FUZZ_CHECK(rc != 1 || visitor.ss_family == AF_INET ||
                 visitor.ss_family == AF_INET6,
             "a visitor with no address");
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0) {
    return 0;
  }

  if (data[0] == 0) {
    reply(data + 1, size - 1);
  }

  else if (data[0] == 1) {
    url(data + 1, size - 1);
  }

  else if (data[0] == 2) {
    pieces(data + 1, size - 1);
  }

  else if (data[0] == 4) {
    coded(data + 1, size - 1);
  }

  else if (data[0] == 5) {
    cgi_head(data + 1, size - 1);
  }

  else if (data[0] == 6) {
    pem(data + 1, size - 1);
  }

  else if (data[0] == 7) {
    paths(data + 1, size - 1);
  }

  else if (data[0] == 8) {
    framed(data + 1, size - 1);
  }

  else if (data[0] == 9) {
    encodings(data + 1, size - 1);
  }

  else if (data[0] == 10) {
    names(data + 1, size - 1);
  }

  else if (data[0] == 11) {
    acme_objects(data + 1, size - 1);
  }

  else if (data[0] == 12) {
    relay(data + 1, size - 1);
  }

  else {
    request(data + 1, size - 1);
  }

  return 0;
}
