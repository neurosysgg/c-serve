/* strcasecmp() is POSIX, not C11 */
#define _POSIX_C_SOURCE 200809L
#include "net.h"

#include "coding.h"
#include "conn.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <unistd.h>

#define NET_REDIRECTS 5
#define NET_TIMEOUT_MS 30000
#define NET_MAX (8u << 20)
/* what a redirect's body may be before it's given up on (it's dropped) */
#define NET_REDIRECT_BODY 65536
/* the most a Cookie header's value may be */
#define NET_COOKIE_MAX 16384

/* --- connections kept open between requests (keep-alive) --- */

/* at most this many idle ones per process, each for at most this long
 * (servers close theirs after 5-75 s; a stale one costs a retry) */
#define POOL_MAX 8
#define POOL_IDLE_MS 30000

typedef struct {
  CSERVE_CONN *c;
  int tls;
  char host[256], port[8];
  long since;
  /* the request's address check it was opened through (NULL: none) */
  CSERVE_ADDR_CHECK check;
  void *check_ctx;
} IDLE;

static pthread_mutex_t g_pool_mu = PTHREAD_MUTEX_INITIALIZER;
static IDLE g_pool[POOL_MAX];
static int g_npool;
static pid_t g_pool_pid;

/* under the lock: a forked child leaves its parent's connections alone
 * (their TLS state is the parent's), forgetting them */
static void pool_own(void) {
  pid_t pid = getpid();
  if (g_pool_pid != pid) {
    g_npool = 0;
    g_pool_pid = pid;
  }
}

static void pool_drop(int i) {
  memmove(g_pool + i, g_pool + i + 1,
          (size_t)(g_npool - i - 1) * sizeof *g_pool);
  g_npool--;
}

/* an idle connection to url's host, or NULL; the expired ones closed. A
 * request with an address check takes only one opened through the same */
static CSERVE_CONN *pool_take(const CSERVE_URL *url, CSERVE_ADDR_CHECK check,
                              void *check_ctx) {
  CSERVE_CONN *got = NULL;
  CSERVE_CONN *old[POOL_MAX];
  int nold = 0;
  long now = cserve_net_now();

  pthread_mutex_lock(&g_pool_mu);
  pool_own();

  /* the newest first: the likeliest to be open still */
  for (int i = g_npool - 1; i >= 0; i--) {
    IDLE *idle = &g_pool[i];
    if (now - idle->since > POOL_IDLE_MS) {
      old[nold++] = idle->c;
      pool_drop(i);
    }

    else if (!got && idle->tls == url->tls &&
             !strcasecmp(idle->host, url->host) &&
             !strcmp(idle->port, url->port) &&
             (!check ||
              (idle->check == check && idle->check_ctx == check_ctx))) {
      got = idle->c;
      pool_drop(i);
    }
  }

  pthread_mutex_unlock(&g_pool_mu);
  for (int i = 0; i < nold; i++) {
    cserve_conn_close(old[i]);
  }

  if (got && !cserve_conn_idle_ok(got)) {
    cserve_conn_close(got);
    got = NULL;
  }

  return got;
}

/* conn kept for url's host's next request (the oldest one closed when full) */
static void pool_put(const CSERVE_URL *url, CSERVE_CONN *conn,
                     CSERVE_ADDR_CHECK check, void *check_ctx) {
  CSERVE_CONN *old = NULL;
  pthread_mutex_lock(&g_pool_mu);
  pool_own();

  if (g_npool == POOL_MAX) {
    old = g_pool[0].c;
    pool_drop(0);
  }

  IDLE *idle = &g_pool[g_npool++];
  idle->c = conn;
  idle->tls = url->tls;
  snprintf(idle->host, sizeof idle->host, "%s", url->host);
  snprintf(idle->port, sizeof idle->port, "%s", url->port);
  idle->since = cserve_net_now();
  idle->check = check;
  idle->check_ctx = check_ctx;
  pthread_mutex_unlock(&g_pool_mu);
  cserve_conn_close(old);
}

void cserve_net_idle_close(void) {
  CSERVE_CONN *idle_conns[POOL_MAX];
  pthread_mutex_lock(&g_pool_mu);
  pool_own();
  int nidle = g_npool;

  for (int i = 0; i < nidle; i++) {
    idle_conns[i] = g_pool[i].c;
  }

  g_npool = 0;
  pthread_mutex_unlock(&g_pool_mu);

  for (int i = 0; i < nidle; i++) {
    cserve_conn_close(idle_conns[i]);
  }
}

int cserve_net_idle_count(void) {
  pthread_mutex_lock(&g_pool_mu);
  pool_own();
  int nidle = g_npool;

  pthread_mutex_unlock(&g_pool_mu);
  return nidle;
}

/* --- one request --- */

/* one exchange's reply, as the decoder hands it over */
typedef struct {
  CSERVE_HTTP_DEC d;
  const CSERVE_HTTP_REQ *req;
  const CSERVE_HTTP_SINK *sink; /* NULL: the body gathered */
  CSERVE_HTTP_REPLY *rep;       /* the sink's, filled at the head */
  char *body;                   /* gathered: malloc'd */
  size_t len, cap, max;
  size_t total; /* the Content-Length, for req->progress; 0: not said */
  size_t raw;   /* the body's bytes as they came (before decoding) */
  int over, oom;
  int coded;                  /* gzip/deflate were offered */
  CSERVE_HTTP_CODING *coding; /* and one came: undone into body */
  char cerr[128];             /* why the coding was refused */
  char *hdr;                  /* the head's lines (malloc'd), for reply */
  const char *url;            /* where a redirect led, NULL: the first URL */
  int redirect;
  int again; /* the redirect a POST's 307 / 308: sent again as it was */
  char loc[4096 + 256 + 16];
} EX;

/* the header lines headers[0..len) without Content-Encoding and Content-Length:
 * the new length (NUL-terminated) */
static size_t strip(char *headers, size_t len) {
  size_t kept = 0;
  for (size_t at = 0; at < len;) {
    const char *newline = memchr(headers + at, '\n', len - at);
    size_t line_len =
        newline ? (size_t)(newline - (headers + at)) + 1 : len - at;

    if (strncasecmp(headers + at, "Content-Encoding:", 17) &&
        strncasecmp(headers + at, "Content-Length:", 15)) {
      memmove(headers + kept, headers + at, line_len);
      kept += line_len;
    }

    at += line_len;
  }

  headers[kept] = '\0';
  return kept;
}

static int ex_head(CSERVE_HTTP_DEC *decoder) {
  EX *ex = decoder->ctx;
  const char *method = ex->req->method ? ex->req->method : "GET";
  CSERVE_HTTP_PARSED parsed = {.status = decoder->status,
                               .headers = decoder->headers,
                               .headers_len = decoder->headers_len};

  if (ex->req->replied) {
    ex->req->replied(ex->req->cookie_ctx, ex->url ? ex->url : ex->req->url,
                     decoder->headers, decoder->headers_len);
  }

  /* a POST's 301 / 302 / 303 goes on as a GET (what browsers do: the
   * page after a sign-in), its 307 / 308 as the same POST again */
  int is_get = !strcasecmp(method, "GET");
  int is_post = !strcasecmp(method, "POST");
  int moved =
      parsed.status == 301 || parsed.status == 302 || parsed.status == 303;
  int again = parsed.status == 307 || parsed.status == 308;

  if ((is_get || is_post) && (moved || again) &&
      cserve_http_header(&parsed, "Location", ex->loc, sizeof ex->loc)) {
    ex->again = is_post && again;
    /* its body read and dropped, so the connection can go on */
    ex->redirect = 1;
    return 0;
  }

  ex->hdr = malloc(decoder->headers_len + 1);
  if (!ex->hdr) {
    ex->oom = 1;
    return 1;
  }

  memcpy(ex->hdr, decoder->headers, decoder->headers_len);
  ex->hdr[decoder->headers_len] = '\0';
  char coding_name[128];

  if (ex->coded && cserve_http_header(&parsed, "Content-Encoding", coding_name,
                                      sizeof coding_name)) {
    int rc = cserve_http_coding_open(coding_name, &ex->coding, ex->cerr,
                                     sizeof ex->cerr);
    if (rc < 0) {
      return 1;
    }

    if (rc > 0) {
      /* the body handed back is the decoded one: its coding and length
       * go */
      decoder->headers_len = strip(ex->hdr, decoder->headers_len);
    }
  }

  if (!ex->sink) {
    char length_text[32];
    if (ex->req->progress &&
        cserve_http_header(&parsed, "Content-Length", length_text,
                           sizeof length_text)) {
      ex->total = (size_t)strtoull(length_text, NULL, 10);
    }

    return 0;
  }

  /* the sink's reply: body "" with the headers (and the URL) after it */
  size_t url_size = ex->url ? strlen(ex->url) + 1 : 0;
  char *block = malloc(decoder->headers_len + 2 + url_size);

  if (!block) {
    ex->oom = 1;
    return 1;
  }

  block[0] = '\0';
  memcpy(block + 1, ex->hdr, decoder->headers_len + 1);
  ex->rep->status = decoder->status;
  ex->rep->body = block;
  ex->rep->headers = block + 1;
  ex->rep->headers_len = decoder->headers_len;

  if (ex->url) {
    memcpy(block + decoder->headers_len + 2, ex->url, url_size);
    ex->rep->url = block + decoder->headers_len + 2;
  }

  return ex->sink->head && ex->sink->head(ex->sink->ctx, ex->rep);
}

/* decoded body bytes gathered */
static int gather(void *ctx, const char *buf, size_t len) {
  EX *ex = ctx;
  if (len > ex->max - ex->len) {
    ex->over = 1;
    return 1;
  }

  if (ex->len + len > ex->cap) {
    size_t cap = ex->cap ? ex->cap : 16384;
    while (cap < ex->len + len) {
      cap *= 2;
    }

    char *grown = realloc(ex->body, cap);
    if (!grown) {
      ex->oom = 1;
      return 1;
    }

    ex->body = grown;
    ex->cap = cap;
  }

  memcpy(ex->body + ex->len, buf, len);
  ex->len += len;
  return 0;
}

static int ex_body(CSERVE_HTTP_DEC *decoder, const char *buf, size_t len) {
  EX *ex = decoder->ctx;
  ex->raw += len;

  if (ex->redirect) {
    return ex->raw > NET_REDIRECT_BODY;
  }

  if (ex->sink) {
    return ex->sink->body(ex->sink->ctx, buf, len);
  }

  int rc = ex->coding ? cserve_http_coding_feed(ex->coding, buf, len, gather,
                                                ex, ex->cerr, sizeof ex->cerr)
                      : gather(ex, buf, len);
  if (rc == 0 && ex->req->progress) {
    ex->req->progress(ex->req->progress_ctx, ex->raw, ex->total);
  }

  return rc != 0;
}

/* req sent on conn, the reply fed to ex's decoder until it's complete,
 * stopped or the server closes; *keep: conn can take the next request. A
 * sink's body waits at most idle_ms for each read once the head is in. */
static int talk(EX *ex, CSERVE_CONN *conn, const char *req, size_t req_len,
                int idle_ms, int *keep, char *err, size_t err_cap) {
  *keep = 0;
  if (cserve_conn_write(conn, req, req_len, err, err_cap) != 0) {
    return -1;
  }

  char buf[16384];
  size_t given = 0;
  int rc;

  for (;;) {
    if (ex->sink && ex->rep->body) {
      cserve_conn_deadline(conn, cserve_net_now() + idle_ms);
    }

    ssize_t got = cserve_conn_read(conn, buf, sizeof buf, err, err_cap);
    if (got < 0) {
      return -1;
    }

    if (got == 0) {
      rc = cserve_http_dec_end(&ex->d, err, err_cap);
      break;
    }

    given += (size_t)got;
    rc = cserve_http_dec_feed(&ex->d, buf, (size_t)got, err, err_cap);

    if (rc != 0) {
      rc = rc < 0 ? -1 : 0;
      break;
    }
  }

  /* nothing after the reply (the next one would start inside it) */
  *keep = rc == 0 && cserve_http_dec_reusable(&ex->d) && given == ex->d.fed &&
          !cserve_conn_pending(conn);
  return rc;
}

/* one exchange with url, on a kept connection if reuse and there is one
 * (once more on a new one if that turns out closed), else a new one */
static int exchange(EX *ex, const CSERVE_URL *url, int reuse, const char *req,
                    size_t req_len, long deadline, int idle_ms, char *err,
                    size_t err_cap) {
  CSERVE_ADDR_CHECK check = ex->req->addr;
  void *check_ctx = ex->req->addr_ctx;
  CSERVE_CONN *conn = reuse ? pool_take(url, check, check_ctx) : NULL;
  int keep = 0;
  int rc = -1;

  if (conn) {
    cserve_conn_deadline(conn, deadline);
    rc = talk(ex, conn, req, req_len, idle_ms, &keep, err, err_cap);

    if (rc != 0 && ex->d.fed == 0) {
      /* the server had closed it meanwhile: nothing came */
      cserve_conn_close(conn);
      conn = NULL;
    }
  }

  if (!conn) {
    conn =
        cserve_conn_open_checked(url, deadline, check, check_ctx, err, err_cap);
    if (!conn) {
      return -1;
    }

    rc = talk(ex, conn, req, req_len, idle_ms, &keep, err, err_cap);
  }

  if (rc == 0 && ex->oom) {
    snprintf(err, err_cap, "out of memory");
    rc = -1;
  }

  else if (rc == 0 && ex->over) {
    snprintf(err, err_cap, "the reply is over %zu bytes", ex->max);
    rc = -1;
  }

  else if (rc == 0 && ex->cerr[0]) {
    snprintf(err, err_cap, "%s", ex->cerr);
    rc = -1;
  }

  else if (rc == 0 && ex->coding && !ex->d.stopped &&
           cserve_http_coding_end(ex->coding, err, err_cap) != 0) {
    rc = -1;
  }

  if (rc == 0 && keep) {
    pool_put(url, conn, check, check_ctx);
  }

  else {
    cserve_conn_close(conn);
  }

  return rc;
}

static void ex_free(EX *ex) {
  cserve_http_dec_free(&ex->d);
  cserve_http_coding_free(ex->coding);
  free(ex->body);
  free(ex->hdr);
}

/* hop_req's headers: req's, with a Cookie line when req->cookie gives one for
 * url (malloc'd: cookies_free() gives back what to free). 0, or -1 */
static int cookies(CSERVE_HTTP_REQ *hop_req, const CSERVE_HTTP_REQ *req,
                   const char *url) {
  hop_req->headers = req->headers;
  if (!req->cookie) {
    return 0;
  }

  char value[NET_COOKIE_MAX];
  size_t value_len = req->cookie(req->cookie_ctx, url, value, sizeof value);

  if (!value_len) {
    return 0;
  }

  size_t nheaders = 0;
  while (req->headers && req->headers[nheaders]) {
    nheaders++;
  }

  /* the lines, then the Cookie line's text after them: one allocation */
  char **lines = malloc((nheaders + 2) * sizeof *lines + value_len + 9);
  if (!lines) {
    return -1;
  }

  char *line = (char *)(lines + nheaders + 2);
  memcpy(line, "Cookie: ", 8);
  memcpy(line + 8, value, value_len + 1);

  for (size_t i = 0; i < nheaders; i++) {
    lines[i] = (char *)req->headers[i];
  }

  lines[nheaders] = line;
  lines[nheaders + 1] = NULL;
  hop_req->headers = (const char *const *)lines;

  return 0;
}

/* what cookies() allocated for hop_req, if anything (hop_req's headers back to
 * req's) */
static void *cookies_free(CSERVE_HTTP_REQ *hop_req,
                          const CSERVE_HTTP_REQ *req) {
  void *allocated =
      hop_req->headers != req->headers ? (void *)hop_req->headers : NULL;
  hop_req->headers = req->headers;
  return allocated;
}

/* req, redirects followed: the body gathered into reply, or handed to sink */
static int request(const CSERVE_HTTP_REQ *req, const CSERVE_HTTP_SINK *sink,
                   CSERVE_HTTP_REPLY *reply, char *err, size_t err_cap) {
  memset(reply, 0, sizeof *reply);
  int timeout = req->timeout_ms > 0 ? req->timeout_ms : NET_TIMEOUT_MS;
  long deadline = cserve_net_now() + timeout;
  CSERVE_URL target;

  if (cserve_url_parse(req->url, &target, err, err_cap) != 0) {
    return -1;
  }

  char url[sizeof target.path + sizeof target.host + 32];
  /* this hop's request: req, a GET of it after a POST's redirect, with
   * its cookies */
  CSERVE_HTTP_REQ hop_req = *req;

  for (int hop = 0;; hop++) {
    if (hop > 0 && cserve_url_format(&target, url, sizeof url) != 0) {
      snprintf(err, err_cap, "the redirect is too long");
      return -1;
    }

    /* a gathered body may come compressed (undone here), unless the
     * caller says what it takes; a stream comes as it is (a download
     * resumed by Range, its progress by Content-Length) */
    int coded = !sink && !cserve_http_req_has(req, "Accept-Encoding");
    char *out = NULL;
    size_t out_len = 0;

    if (cookies(&hop_req, req, hop > 0 ? url : req->url) != 0 ||
        cserve_http_format(&hop_req, &target, coded, &out, &out_len) != 0) {
      free(cookies_free(&hop_req, req));
      snprintf(err, err_cap, "a header with a line break, or out of memory");
      return -1;
    }

    free(cookies_free(&hop_req, req));
    EX ex = {.req = &hop_req,
             .sink = sink,
             .rep = reply,
             .max = req->max ? req->max : NET_MAX,
             .url = hop > 0 ? url : NULL,
             .coded = coded};

    cserve_http_dec_init(&ex.d);
    ex.d.on_head = ex_head;
    ex.d.on_body = ex_body;
    ex.d.ctx = &ex;
    const char *method = hop_req.method ? hop_req.method : "GET";
    ex.d.no_body = !strcasecmp(method, "HEAD");
    /* a request that changes something isn't sent twice: never on a kept
     * connection that may turn out closed */
    int reuse = ex.d.no_body || !strcasecmp(method, "GET");
    int rc = exchange(&ex, &target, reuse, out, out_len, deadline, timeout, err,
                      err_cap);

    free(out);
    if (rc != 0) {
      ex_free(&ex);
      free(reply->body);
      memset(reply, 0, sizeof *reply);

      return -1;
    }

    if (!ex.redirect) {
      if (!sink) {
        /* body, its NUL, the headers, then where it came from: one
         * allocation */
        size_t headers_len = ex.d.headers_len;
        size_t url_size = hop > 0 ? strlen(url) + 1 : 0;
        char *block = realloc(ex.body, ex.len + headers_len + 2 + url_size);

        if (!block) {
          ex_free(&ex);
          snprintf(err, err_cap, "out of memory");
          return -1;
        }

        block[ex.len] = '\0';
        memcpy(block + ex.len + 1, ex.hdr, headers_len + 1);
        reply->status = ex.d.status;
        reply->body = block;
        reply->len = ex.len;
        reply->headers = block + ex.len + 1;
        reply->headers_len = headers_len;

        if (url_size) {
          memcpy(block + ex.len + headers_len + 2, url, url_size);
          reply->url = block + ex.len + headers_len + 2;
        }

        ex.body = NULL;
      }

      ex_free(&ex);
      return 0;
    }

    char location[sizeof ex.loc];
    memcpy(location, ex.loc, sizeof location);
    int ex_again = ex.again;

    ex_free(&ex);
    if (hop == NET_REDIRECTS) {
      snprintf(err, err_cap, "more than %d redirects", NET_REDIRECTS);
      return -1;
    }

    CSERVE_URL next;
    if (cserve_url_resolve(&target, location, &next, err, err_cap) != 0) {
      return -1;
    }

    if (ex_again && target.tls && !next.tls) {
      /* the form's body won't go on in the clear */
      snprintf(err, err_cap, "a form sent on to an http:// page: not sent");
      return -1;
    }

    if (req->hop) {
      char said[sizeof url];
      if (cserve_url_format(&next, url, sizeof url) != 0) {
        snprintf(err, err_cap, "the redirect is too long");
        return -1;
      }

      said[0] = '\0';
      if (req->hop(req->hop_ctx, url, said, sizeof said, err, err_cap) != 0 ||
          (said[0] && cserve_url_parse(said, &next, err, err_cap) != 0)) {
        return -1;
      }
    }

    target = next;
    if (!ex_again && strcasecmp(method, "GET") && strcasecmp(method, "HEAD")) {
      /* a POST redirected: what follows is a GET */
      hop_req.method = "GET";
      hop_req.body = NULL;
      hop_req.body_len = 0;
      hop_req.content_type = NULL;
    }
  }
}

int cserve_net_http(const CSERVE_HTTP_REQ *req, CSERVE_HTTP_REPLY *reply,
                    char *err, size_t err_cap) {
  return request(req, NULL, reply, err, err_cap);
}

int cserve_net_http_stream(const CSERVE_HTTP_REQ *req,
                           const CSERVE_HTTP_SINK *sink,
                           CSERVE_HTTP_REPLY *reply, char *err,
                           size_t err_cap) {
  return request(req, sink, reply, err, err_cap);
}

/* --- which addresses are public --- */

/* why the IPv4 address a (network order's bytes) isn't public, or NULL */
static const char *v4_why(const unsigned char *addr) {
  static const struct {
    unsigned char net[4];
    int bits;
    const char *why;
  } ranges[] = {
      {{0, 0, 0, 0}, 8, "this network"},
      {{10, 0, 0, 0}, 8, "private"},
      {{100, 64, 0, 0}, 10, "shared (carrier NAT)"},
      {{127, 0, 0, 0}, 8, "loopback"},
      {{169, 254, 0, 0}, 16, "link-local"},
      {{172, 16, 0, 0}, 12, "private"},
      {{192, 0, 0, 0}, 24, "reserved"},
      {{192, 0, 2, 0}, 24, "documentation"},
      {{192, 168, 0, 0}, 16, "private"},
      {{198, 18, 0, 0}, 15, "benchmarking"},
      {{198, 51, 100, 0}, 24, "documentation"},
      {{203, 0, 113, 0}, 24, "documentation"},
      {{224, 0, 0, 0}, 4, "multicast"},
      {{255, 255, 255, 255}, 32, "broadcast"},
      {{240, 0, 0, 0}, 4, "reserved"},
  };
  uint32_t value = (uint32_t)addr[0] << 24 | (uint32_t)addr[1] << 16 |
                   (uint32_t)addr[2] << 8 | addr[3];

  for (size_t i = 0; i < sizeof ranges / sizeof *ranges; i++) {
    const unsigned char *range = ranges[i].net;
    uint32_t net = (uint32_t)range[0] << 24 | (uint32_t)range[1] << 16 |
                   (uint32_t)range[2] << 8 | range[3];
    uint32_t mask = 0xffffffffu << (32 - ranges[i].bits);

    if ((value & mask) == net) {
      return ranges[i].why;
    }
  }

  return NULL;
}

const char *cserve_net_nonpublic(const struct sockaddr *addr) {
  if (addr->sa_family == AF_INET) {
    const struct sockaddr_in *ipv4 = (const struct sockaddr_in *)addr;
    return v4_why((const unsigned char *)&ipv4->sin_addr);
  }

  if (addr->sa_family != AF_INET6) {
    return "not an internet address";
  }

  const unsigned char *bytes =
      ((const struct sockaddr_in6 *)addr)->sin6_addr.s6_addr;
  static const unsigned char zero[16];
  static const unsigned char mapped[12] = {0, 0, 0, 0, 0,    0,
                                           0, 0, 0, 0, 0xff, 0xff};
  static const unsigned char nat64[12] = {0, 0x64, 0xff, 0x9b};

  if (!memcmp(bytes, zero, 15)) {
    return bytes[15] == 1   ? "loopback"
           : bytes[15] == 0 ? "unspecified"
                            : "reserved";
  }

  /* one standing for an IPv4 address is judged as that address: mapped
   * (::ffff:a.b.c.d), NAT64's well-known prefix, 6to4 (2002:aabb:ccdd::) */
  if (!memcmp(bytes, mapped, 12) || !memcmp(bytes, nat64, 12)) {
    return v4_why(bytes + 12);
  }

  if (bytes[0] == 0x20 && bytes[1] == 0x02) {
    return v4_why(bytes + 2);
  }

  if (bytes[0] == 0xff) {
    return "multicast";
  }

  if ((bytes[0] & 0xfe) == 0xfc) {
    return "private (unique local)";
  }

  if (bytes[0] == 0xfe && (bytes[1] & 0xc0) == 0x80) {
    return "link-local";
  }

  if (bytes[0] == 0x20 && bytes[1] == 0x01 && bytes[2] == 0x0d &&
      bytes[3] == 0xb8) {
    return "documentation";
  }

  /* global unicast is 2000::/3; the rest is unassigned or special */
  if ((bytes[0] & 0xe0) != 0x20) {
    return "reserved";
  }

  return NULL;
}

int cserve_net_public(const struct sockaddr *addr) {
  return cserve_net_nonpublic(addr) == NULL;
}

int cserve_net_public_only(void *ctx, const struct sockaddr *addr, char *why,
                           size_t why_cap) {
  (void)ctx;
  const char *reason = cserve_net_nonpublic(addr);

  if (!reason) {
    return 0;
  }

  char shown[INET6_ADDRSTRLEN] = "?";
  if (addr->sa_family == AF_INET) {
    inet_ntop(AF_INET, &((const struct sockaddr_in *)addr)->sin_addr, shown,
              sizeof shown);
  }

  else if (addr->sa_family == AF_INET6) {
    inet_ntop(AF_INET6, &((const struct sockaddr_in6 *)addr)->sin6_addr, shown,
              sizeof shown);
  }

  snprintf(why, why_cap, "%s is %s", shown, reason);
  return -1;
}
