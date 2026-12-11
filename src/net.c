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

/* an idle connection to u's host, or NULL; the expired ones closed. A
 * request with an address check takes only one opened through the same */
static CSERVE_CONN *pool_take(const CSERVE_URL *u, CSERVE_ADDR_CHECK check,
                              void *check_ctx) {
  CSERVE_CONN *got = NULL, *old[POOL_MAX];
  int nold = 0;
  long now = cserve_net_now();
  pthread_mutex_lock(&g_pool_mu);
  pool_own();
  /* the newest first: the likeliest to be open still */
  for (int i = g_npool - 1; i >= 0; i--) {
    IDLE *e = &g_pool[i];
    if (now - e->since > POOL_IDLE_MS) {
      old[nold++] = e->c;
      pool_drop(i);
    } else if (!got && e->tls == u->tls && !strcasecmp(e->host, u->host) &&
               !strcmp(e->port, u->port) &&
               (!check || (e->check == check && e->check_ctx == check_ctx))) {
      got = e->c;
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

/* c kept for u's host's next request (the oldest one closed when full) */
static void pool_put(const CSERVE_URL *u, CSERVE_CONN *c,
                     CSERVE_ADDR_CHECK check, void *check_ctx) {
  CSERVE_CONN *old = NULL;
  pthread_mutex_lock(&g_pool_mu);
  pool_own();
  if (g_npool == POOL_MAX) {
    old = g_pool[0].c;
    pool_drop(0);
  }
  IDLE *e = &g_pool[g_npool++];
  e->c = c;
  e->tls = u->tls;
  snprintf(e->host, sizeof e->host, "%s", u->host);
  snprintf(e->port, sizeof e->port, "%s", u->port);
  e->since = cserve_net_now();
  e->check = check;
  e->check_ctx = check_ctx;
  pthread_mutex_unlock(&g_pool_mu);
  cserve_conn_close(old);
}

void cserve_net_idle_close(void) {
  CSERVE_CONN *all[POOL_MAX];
  pthread_mutex_lock(&g_pool_mu);
  pool_own();
  int n = g_npool;
  for (int i = 0; i < n; i++) {
    all[i] = g_pool[i].c;
  }
  g_npool = 0;
  pthread_mutex_unlock(&g_pool_mu);
  for (int i = 0; i < n; i++) {
    cserve_conn_close(all[i]);
  }
}

int cserve_net_idle_count(void) {
  pthread_mutex_lock(&g_pool_mu);
  pool_own();
  int n = g_npool;
  pthread_mutex_unlock(&g_pool_mu);
  return n;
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
  char *hdr;                  /* the head's header lines (malloc'd), for rep */
  const char *url;            /* where a redirect led, NULL: the first URL */
  int redirect;
  int again; /* the redirect a POST's 307 / 308: sent again as it was */
  char loc[4096 + 256 + 16];
} EX;

/* the header lines h[0..n) without Content-Encoding and Content-Length:
 * the new length (NUL-terminated) */
static size_t strip(char *h, size_t n) {
  size_t w = 0;
  for (size_t r = 0; r < n;) {
    const char *nl = memchr(h + r, '\n', n - r);
    size_t ll = nl ? (size_t)(nl - (h + r)) + 1 : n - r;
    if (strncasecmp(h + r, "Content-Encoding:", 17) &&
        strncasecmp(h + r, "Content-Length:", 15)) {
      memmove(h + w, h + r, ll);
      w += ll;
    }
    r += ll;
  }
  h[w] = '\0';
  return w;
}

static int ex_head(CSERVE_HTTP_DEC *d) {
  EX *ex = d->ctx;
  const char *method = ex->req->method ? ex->req->method : "GET";
  CSERVE_HTTP_PARSED p = {.status = d->status,
                          .headers = d->headers,
                          .headers_len = d->headers_len};
  if (ex->req->replied) {
    ex->req->replied(ex->req->cookie_ctx, ex->url ? ex->url : ex->req->url,
                     d->headers, d->headers_len);
  }
  /* a POST's 301 / 302 / 303 goes on as a GET (what browsers do: the
   * page after a sign-in), its 307 / 308 as the same POST again */
  int get = !strcasecmp(method, "GET"), post = !strcasecmp(method, "POST"),
      moved = p.status == 301 || p.status == 302 || p.status == 303,
      again = p.status == 307 || p.status == 308;
  if ((get || post) && (moved || again) &&
      cserve_http_header(&p, "Location", ex->loc, sizeof ex->loc)) {
    ex->again = post && again;
    /* its body read and dropped, so the connection can go on */
    ex->redirect = 1;
    return 0;
  }
  ex->hdr = malloc(d->headers_len + 1);
  if (!ex->hdr) {
    ex->oom = 1;
    return 1;
  }
  memcpy(ex->hdr, d->headers, d->headers_len);
  ex->hdr[d->headers_len] = '\0';
  char ce[128];
  if (ex->coded && cserve_http_header(&p, "Content-Encoding", ce, sizeof ce)) {
    int r = cserve_http_coding_open(ce, &ex->coding, ex->cerr, sizeof ex->cerr);
    if (r < 0) {
      return 1;
    }
    if (r > 0) {
      /* the body handed back is the decoded one: its coding and length
       * go */
      d->headers_len = strip(ex->hdr, d->headers_len);
    }
  }
  if (!ex->sink) {
    char v[32];
    if (ex->req->progress &&
        cserve_http_header(&p, "Content-Length", v, sizeof v)) {
      ex->total = (size_t)strtoull(v, NULL, 10);
    }
    return 0;
  }
  /* the sink's rep: body "" with the headers (and the URL) after it */
  size_t ul = ex->url ? strlen(ex->url) + 1 : 0;
  char *b = malloc(d->headers_len + 2 + ul);
  if (!b) {
    ex->oom = 1;
    return 1;
  }
  b[0] = '\0';
  memcpy(b + 1, ex->hdr, d->headers_len + 1);
  ex->rep->status = d->status;
  ex->rep->body = b;
  ex->rep->headers = b + 1;
  ex->rep->headers_len = d->headers_len;
  if (ex->url) {
    memcpy(b + d->headers_len + 2, ex->url, ul);
    ex->rep->url = b + d->headers_len + 2;
  }
  return ex->sink->head && ex->sink->head(ex->sink->ctx, ex->rep);
}

/* decoded body bytes gathered */
static int gather(void *ctx, const char *buf, size_t n) {
  EX *ex = ctx;
  if (n > ex->max - ex->len) {
    ex->over = 1;
    return 1;
  }
  if (ex->len + n > ex->cap) {
    size_t cap = ex->cap ? ex->cap : 16384;
    while (cap < ex->len + n) {
      cap *= 2;
    }
    char *b = realloc(ex->body, cap);
    if (!b) {
      ex->oom = 1;
      return 1;
    }
    ex->body = b;
    ex->cap = cap;
  }
  memcpy(ex->body + ex->len, buf, n);
  ex->len += n;
  return 0;
}

static int ex_body(CSERVE_HTTP_DEC *d, const char *buf, size_t n) {
  EX *ex = d->ctx;
  ex->raw += n;
  if (ex->redirect) {
    return ex->raw > NET_REDIRECT_BODY;
  }
  if (ex->sink) {
    return ex->sink->body(ex->sink->ctx, buf, n);
  }
  int r = ex->coding ? cserve_http_coding_feed(ex->coding, buf, n, gather, ex,
                                               ex->cerr, sizeof ex->cerr)
                     : gather(ex, buf, n);
  if (r == 0 && ex->req->progress) {
    ex->req->progress(ex->req->progress_ctx, ex->raw, ex->total);
  }
  return r != 0;
}

/* req sent on c, the reply fed to ex's decoder until it's complete,
 * stopped or the server closes; *keep: c can take the next request. A
 * sink's body waits at most idle_ms for each read once the head is in. */
static int talk(EX *ex, CSERVE_CONN *c, const char *req, size_t req_len,
                int idle_ms, int *keep, char *err, size_t err_cap) {
  *keep = 0;
  if (cserve_conn_write(c, req, req_len, err, err_cap) != 0) {
    return -1;
  }
  char buf[16384];
  size_t given = 0;
  int rc;
  for (;;) {
    if (ex->sink && ex->rep->body) {
      cserve_conn_deadline(c, cserve_net_now() + idle_ms);
    }
    ssize_t r = cserve_conn_read(c, buf, sizeof buf, err, err_cap);
    if (r < 0) {
      return -1;
    }
    if (r == 0) {
      rc = cserve_http_dec_end(&ex->d, err, err_cap);
      break;
    }
    given += (size_t)r;
    rc = cserve_http_dec_feed(&ex->d, buf, (size_t)r, err, err_cap);
    if (rc != 0) {
      rc = rc < 0 ? -1 : 0;
      break;
    }
  }
  /* nothing after the reply (the next one would start inside it) */
  *keep = rc == 0 && cserve_http_dec_reusable(&ex->d) && given == ex->d.fed &&
          !cserve_conn_pending(c);
  return rc;
}

/* one exchange with u, on a kept connection if reuse and there is one
 * (once more on a new one if that turns out closed), else a new one */
static int exchange(EX *ex, const CSERVE_URL *u, int reuse, const char *req,
                    size_t req_len, long deadline, int idle_ms, char *err,
                    size_t err_cap) {
  CSERVE_ADDR_CHECK check = ex->req->addr;
  void *check_ctx = ex->req->addr_ctx;
  CSERVE_CONN *c = reuse ? pool_take(u, check, check_ctx) : NULL;
  int keep = 0, rc = -1;
  if (c) {
    cserve_conn_deadline(c, deadline);
    rc = talk(ex, c, req, req_len, idle_ms, &keep, err, err_cap);
    if (rc != 0 && ex->d.fed == 0) {
      /* the server had closed it meanwhile: nothing came */
      cserve_conn_close(c);
      c = NULL;
    }
  }
  if (!c) {
    c = cserve_conn_open_checked(u, deadline, check, check_ctx, err, err_cap);
    if (!c) {
      return -1;
    }
    rc = talk(ex, c, req, req_len, idle_ms, &keep, err, err_cap);
  }
  if (rc == 0 && ex->oom) {
    snprintf(err, err_cap, "out of memory");
    rc = -1;
  } else if (rc == 0 && ex->over) {
    snprintf(err, err_cap, "the reply is over %zu bytes", ex->max);
    rc = -1;
  } else if (rc == 0 && ex->cerr[0]) {
    snprintf(err, err_cap, "%s", ex->cerr);
    rc = -1;
  } else if (rc == 0 && ex->coding && !ex->d.stopped &&
             cserve_http_coding_end(ex->coding, err, err_cap) != 0) {
    rc = -1;
  }
  if (rc == 0 && keep) {
    pool_put(u, c, check, check_ctx);
  } else {
    cserve_conn_close(c);
  }
  return rc;
}

static void ex_free(EX *ex) {
  cserve_http_dec_free(&ex->d);
  cserve_http_coding_free(ex->coding);
  free(ex->body);
  free(ex->hdr);
}

/* h's headers: req's, with a Cookie line when req->cookie gives one for
 * url (malloc'd: cookies_free() gives back what to free). 0, or -1 */
static int cookies(CSERVE_HTTP_REQ *h, const CSERVE_HTTP_REQ *req,
                   const char *url) {
  h->headers = req->headers;
  if (!req->cookie) {
    return 0;
  }
  char v[NET_COOKIE_MAX];
  size_t vl = req->cookie(req->cookie_ctx, url, v, sizeof v);
  if (!vl) {
    return 0;
  }
  size_t n = 0;
  while (req->headers && req->headers[n]) {
    n++;
  }
  /* the lines, then the Cookie line's text after them: one allocation */
  char **hs = malloc((n + 2) * sizeof *hs + vl + 9);
  if (!hs) {
    return -1;
  }
  char *line = (char *)(hs + n + 2);
  memcpy(line, "Cookie: ", 8);
  memcpy(line + 8, v, vl + 1);
  for (size_t i = 0; i < n; i++) {
    hs[i] = (char *)req->headers[i];
  }
  hs[n] = line;
  hs[n + 1] = NULL;
  h->headers = (const char *const *)hs;
  return 0;
}

/* what cookies() allocated for h, if anything (h's headers back to req's) */
static void *cookies_free(CSERVE_HTTP_REQ *h, const CSERVE_HTTP_REQ *req) {
  void *p = h->headers != req->headers ? (void *)h->headers : NULL;
  h->headers = req->headers;
  return p;
}

/* req, redirects followed: the body gathered into rep, or handed to sink */
static int request(const CSERVE_HTTP_REQ *req, const CSERVE_HTTP_SINK *sink,
                   CSERVE_HTTP_REPLY *rep, char *err, size_t err_cap) {
  memset(rep, 0, sizeof *rep);
  int timeout = req->timeout_ms > 0 ? req->timeout_ms : NET_TIMEOUT_MS;
  long deadline = cserve_net_now() + timeout;
  CSERVE_URL u;
  if (cserve_url_parse(req->url, &u, err, err_cap) != 0) {
    return -1;
  }
  char url[sizeof u.path + sizeof u.host + 32];
  /* this hop's request: req, a GET of it after a POST's redirect, with
   * its cookies */
  CSERVE_HTTP_REQ hreq = *req;
  for (int hop = 0;; hop++) {
    if (hop > 0 && cserve_url_format(&u, url, sizeof url) != 0) {
      snprintf(err, err_cap, "the redirect is too long");
      return -1;
    }
    /* a gathered body may come compressed (undone here), unless the
     * caller says what it takes; a stream comes as it is (a download
     * resumed by Range, its progress by Content-Length) */
    int coded = !sink && !cserve_http_req_has(req, "Accept-Encoding");
    char *out = NULL;
    size_t out_len = 0;
    if (cookies(&hreq, req, hop > 0 ? url : req->url) != 0 ||
        cserve_http_format(&hreq, &u, coded, &out, &out_len) != 0) {
      free(cookies_free(&hreq, req));
      snprintf(err, err_cap, "a header with a line break, or out of memory");
      return -1;
    }
    free(cookies_free(&hreq, req));
    EX ex = {.req = &hreq,
             .sink = sink,
             .rep = rep,
             .max = req->max ? req->max : NET_MAX,
             .url = hop > 0 ? url : NULL,
             .coded = coded};
    cserve_http_dec_init(&ex.d);
    ex.d.on_head = ex_head;
    ex.d.on_body = ex_body;
    ex.d.ctx = &ex;
    const char *m = hreq.method ? hreq.method : "GET";
    ex.d.no_body = !strcasecmp(m, "HEAD");
    /* a request that changes something isn't sent twice: never on a kept
     * connection that may turn out closed */
    int reuse = ex.d.no_body || !strcasecmp(m, "GET");
    int rc =
        exchange(&ex, &u, reuse, out, out_len, deadline, timeout, err, err_cap);
    free(out);
    if (rc != 0) {
      ex_free(&ex);
      free(rep->body);
      memset(rep, 0, sizeof *rep);
      return -1;
    }
    if (!ex.redirect) {
      if (!sink) {
        /* body, its NUL, the headers, then where it came from: one
         * allocation */
        size_t hl = ex.d.headers_len;
        size_t ul = hop > 0 ? strlen(url) + 1 : 0;
        char *b = realloc(ex.body, ex.len + hl + 2 + ul);
        if (!b) {
          ex_free(&ex);
          snprintf(err, err_cap, "out of memory");
          return -1;
        }
        b[ex.len] = '\0';
        memcpy(b + ex.len + 1, ex.hdr, hl + 1);
        rep->status = ex.d.status;
        rep->body = b;
        rep->len = ex.len;
        rep->headers = b + ex.len + 1;
        rep->headers_len = hl;
        if (ul) {
          memcpy(b + ex.len + hl + 2, url, ul);
          rep->url = b + ex.len + hl + 2;
        }
        ex.body = NULL;
      }
      ex_free(&ex);
      return 0;
    }
    char loc[sizeof ex.loc];
    memcpy(loc, ex.loc, sizeof loc);
    int ex_again = ex.again;
    ex_free(&ex);
    if (hop == NET_REDIRECTS) {
      snprintf(err, err_cap, "more than %d redirects", NET_REDIRECTS);
      return -1;
    }
    CSERVE_URL next;
    if (cserve_url_resolve(&u, loc, &next, err, err_cap) != 0) {
      return -1;
    }
    if (ex_again && u.tls && !next.tls) {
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
    u = next;
    if (!ex_again && strcasecmp(m, "GET") && strcasecmp(m, "HEAD")) {
      /* a POST redirected: what follows is a GET */
      hreq.method = "GET";
      hreq.body = NULL;
      hreq.body_len = 0;
      hreq.content_type = NULL;
    }
  }
}

int cserve_net_http(const CSERVE_HTTP_REQ *req, CSERVE_HTTP_REPLY *rep,
                    char *err, size_t err_cap) {
  return request(req, NULL, rep, err, err_cap);
}

int cserve_net_http_stream(const CSERVE_HTTP_REQ *req,
                           const CSERVE_HTTP_SINK *sink, CSERVE_HTTP_REPLY *rep,
                           char *err, size_t err_cap) {
  return request(req, sink, rep, err, err_cap);
}

/* --- which addresses are public --- */

/* why the IPv4 address a (network order's bytes) isn't public, or NULL */
static const char *v4_why(const unsigned char *a) {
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
  uint32_t v =
      (uint32_t)a[0] << 24 | (uint32_t)a[1] << 16 | (uint32_t)a[2] << 8 | a[3];
  for (size_t i = 0; i < sizeof ranges / sizeof *ranges; i++) {
    const unsigned char *n = ranges[i].net;
    uint32_t net = (uint32_t)n[0] << 24 | (uint32_t)n[1] << 16 |
                   (uint32_t)n[2] << 8 | n[3];
    uint32_t mask = 0xffffffffu << (32 - ranges[i].bits);
    if ((v & mask) == net) {
      return ranges[i].why;
    }
  }
  return NULL;
}

const char *cserve_net_nonpublic(const struct sockaddr *sa) {
  if (sa->sa_family == AF_INET) {
    const struct sockaddr_in *in = (const struct sockaddr_in *)sa;
    return v4_why((const unsigned char *)&in->sin_addr);
  }
  if (sa->sa_family != AF_INET6) {
    return "not an internet address";
  }
  const unsigned char *a = ((const struct sockaddr_in6 *)sa)->sin6_addr.s6_addr;
  static const unsigned char zero[16];
  static const unsigned char mapped[12] = {0, 0, 0, 0, 0,    0,
                                           0, 0, 0, 0, 0xff, 0xff};
  static const unsigned char nat64[12] = {0, 0x64, 0xff, 0x9b};
  if (!memcmp(a, zero, 15)) {
    return a[15] == 1 ? "loopback" : a[15] == 0 ? "unspecified" : "reserved";
  }
  /* one standing for an IPv4 address is judged as that address: mapped
   * (::ffff:a.b.c.d), NAT64's well-known prefix, 6to4 (2002:aabb:ccdd::) */
  if (!memcmp(a, mapped, 12) || !memcmp(a, nat64, 12)) {
    return v4_why(a + 12);
  }
  if (a[0] == 0x20 && a[1] == 0x02) {
    return v4_why(a + 2);
  }
  if (a[0] == 0xff) {
    return "multicast";
  }
  if ((a[0] & 0xfe) == 0xfc) {
    return "private (unique local)";
  }
  if (a[0] == 0xfe && (a[1] & 0xc0) == 0x80) {
    return "link-local";
  }
  if (a[0] == 0x20 && a[1] == 0x01 && a[2] == 0x0d && a[3] == 0xb8) {
    return "documentation";
  }
  /* global unicast is 2000::/3; the rest is unassigned or special */
  if ((a[0] & 0xe0) != 0x20) {
    return "reserved";
  }
  return NULL;
}

int cserve_net_public(const struct sockaddr *sa) {
  return cserve_net_nonpublic(sa) == NULL;
}

int cserve_net_public_only(void *ctx, const struct sockaddr *sa, char *why,
                           size_t why_cap) {
  (void)ctx;
  const char *no = cserve_net_nonpublic(sa);
  if (!no) {
    return 0;
  }
  char at[INET6_ADDRSTRLEN] = "?";
  if (sa->sa_family == AF_INET) {
    inet_ntop(AF_INET, &((const struct sockaddr_in *)sa)->sin_addr, at,
              sizeof at);
  } else if (sa->sa_family == AF_INET6) {
    inet_ntop(AF_INET6, &((const struct sockaddr_in6 *)sa)->sin6_addr, at,
              sizeof at);
  }
  snprintf(why, why_cap, "%s is %s", at, no);
  return -1;
}
