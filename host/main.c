/* cserve: the host. Listens (plain or TLS) on one loop (loop.h), then
 * per request, on a worker: a static file from the root, else the first
 * app whose routes fit, else the first app's own 404 (a climbing path
 * too), else a plain 404. With --certs, TLS listeners pick a certificate
 * by SNI (tls.h) and SIGHUP reads the certificates again. With --certs or
 * --acme-dir, a plain listener answers only an ACME challenge's answer
 * (from --acme-dir, for any Host: it's public, and its token is the
 * gate) or a 308 to the https address -- for one of the certificates'
 * names alone -- and a 404 for the rest. An app given --for HOST...
 * answers only requests for those names, and one without answers every
 * name no app claims; --app-root gives an app a web root of its own, so
 * one host serves two sites by name. A development build dlopen()s apps
 * given as a path (--app apps/hello.so); a production one is linked with its
 * apps (the Makefile's STATIC_APPS) and loads none. */
/* realpath, sigaction, dlopen: POSIX, not C11 */
#define _GNU_SOURCE
#include "acme.h"
#include "app.h"
#include "httpd.h"
#include "listen.h"
#include "log.h"
#include "loop.h"
#include "policy.h"
#include "route.h"
#include "static.h"
#include "tarpit.h"
#include "tls.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>
#ifdef CSERVE_DLOPEN
#include <dlfcn.h>
#endif

/* the apps linked in (the generated apps.c), NULL-terminated */
extern const CSERVE_APP *const cserve_apps[];

#define LISTEN_MAX 8
#define APPS_MAX 16
#define FOR_MAX 8

typedef struct {
  char root[PATH_MAX];
  CSERVE_STATIC st;
  const CSERVE_APP *apps[APPS_MAX];
  char *security[APPS_MAX]; /* each app's security header lines, or NULL */
  int napps;
  /* --for: the names each app answers alone (none: every name no app
   * claims); --app-root: its own web root (has_root) */
  const char *names[APPS_MAX][FOR_MAX];
  int nnames[APPS_MAX];
  char roots[APPS_MAX][PATH_MAX];
  CSERVE_STATIC sts[APPS_MAX];
  int has_root[APPS_MAX];
  CSERVE_TLS_SERVER *tls; /* --certs: the names' certificates */
  const char *acme;       /* --acme-dir: HTTP-01 answers, by token */
  int verbose;
} HOST;

static HOST g_host;

/* the tarpit (tarpit.h), made before the apps' init() and freed on every
 * way out, an early one too */
static CSERVE_TARPIT *g_pit;

static int bail(void) {
  cserve_tarpit_free(g_pit);
  g_pit = NULL;
  return 1;
}

/* req's Host without its port (len bytes), or NULL */
static const char *host_of(const CSERVE_HTTPD_REQ *req, size_t *len) {
  const char *host = cserve_httpd_header(req, "Host");
  *len = host ? strcspn(host, ":") : 0;
  return host;
}

/* whether app app_index's names include host (len bytes, any case) */
static int names_it(int app_index, const char *host, size_t len) {
  for (int k = 0; host && k < g_host.nnames[app_index]; k++) {
    if (strlen(g_host.names[app_index][k]) == len &&
        !strncasecmp(g_host.names[app_index][k], host, len)) {
      return 1;
    }
  }

  return 0;
}

/* whether app app_index answers req: its own names, or -- with none -- any name
 * no app has */
static int serves(int app_index, const CSERVE_HTTPD_REQ *req) {
  size_t len;
  const char *host = host_of(req, &len);

  if (g_host.nnames[app_index]) {
    return names_it(app_index, host, len);
  }

  for (int k = 0; k < g_host.napps; k++) {
    if (names_it(k, host, len)) {
      return 0;
    }
  }

  return 1;
}

static void text(CSERVE_HTTPD_REPLY *reply, int status, const char *message) {
  cserve_httpd_text(reply, status, "text/plain; charset=utf-8", message,
                    strlen(message));
}

/* app app_index's security headers put before what it answered with. Headers
 * that won't fit with them are a 500: a reply never goes out without
 * them (a pulled body is let go: done() called, the 500's own body
 * sent) */
static void secure(CSERVE_HTTPD_REPLY *reply, int app_index) {
  const char *lines = g_host.security[app_index];
  if (!lines) {
    return;
  }

  size_t lines_len = strlen(lines);
  size_t have = strlen(reply->headers);

  if (lines_len + have >= sizeof reply->headers) {
    cserve_logf(CSERVE_LOG_WARN,
                "%s: a reply whose headers leave no room "
                "for its security headers",
                g_host.apps[app_index]->name);
    cserve_httpd_release(reply);
    reply->stream_length = 0;
    reply->status = 500;
    reply->type = "text/plain; charset=utf-8";
    reply->body = (char *)"500 Internal Server Error\n";
    reply->len = strlen(reply->body);
    reply->headers[0] = '\0';
    have = 0;
  }

  memmove(reply->headers + lines_len, reply->headers, have + 1);
  memcpy(reply->headers, lines, lines_len);
}

/* app app_index's routes asked: 1 when one of its patterns fits (it answered,
 * or its refuse did, or the router's 405), 0 when none does */
static int route(int app_index, const CSERVE_HTTPD_REQ *req, const char *body,
                 CSERVE_HTTPD_REPLY *reply) {
  const CSERVE_APP *app = g_host.apps[app_index];
  const CSERVE_ROUTE *routes = CSERVE_APP_SLOT(app, routes);

  void (*refuse)(const CSERVE_HTTPD_REQ *, const char *, unsigned,
                 CSERVE_HTTPD_REPLY *) = CSERVE_APP_SLOT(app, refuse);
  if (!routes) {
    return 0;
  }

  if (!refuse) {
    return cserve_route_dispatch(routes, app->nroutes, req, body, reply);
  }

  CSERVE_ROUTE_MATCH match;
  unsigned allow;
  int route_index =
      cserve_route_find(routes, app->nroutes, req, &match, &allow);

  if (route_index >= 0) {
    routes[route_index].fn(req, body, &match, reply);
  }

  else if (allow) {
    refuse(req, body, allow, reply);
  }

  else {
    return 0;
  }

  if (!reply->status) {
    text(reply, 500, "an app's route answered nothing\n");
  }

  return 1;
}

/* an HTTP-01 challenge's answer: --acme-dir's file named token, or a 404 */
static void challenge(const char *token, CSERVE_HTTPD_REPLY *reply) {
  char path[PATH_MAX];
  int fd = -1;

  if (g_host.acme && cserve_acme_token_ok(token, strlen(token)) &&
      snprintf(path, sizeof path, "%s/%s", g_host.acme, token) <
          (int)sizeof path) {
    fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  }

  char buf[1024];
  ssize_t got = fd >= 0 ? read(fd, buf, sizeof buf) : -1;

  if (fd >= 0) {
    close(fd);
  }

  if (got <= 0 || (size_t)got == sizeof buf) {
    text(reply, 404, "not found\n");
    return;
  }

  cserve_httpd_text(reply, 200, "application/octet-stream", buf, (size_t)got);
}

/* a request over plain HTTP to a host with certificates or challenges:
 * an ACME challenge's answer; for one of the certificates' names, a 308
 * to the same target over https; else a 404 -- never a redirect
 * somewhere a request chose */
static void plain(const CSERVE_HTTPD_REQ *req, CSERVE_HTTPD_REPLY *reply) {
  static const char PREFIX[] = "/.well-known/acme-challenge/";
  const char *host = cserve_httpd_header(req, "Host");
  size_t host_len = host ? strcspn(host, ":") : 0;
  int port_ok =
      host && (!host[host_len] || (host[host_len + 1] &&
                                   strspn(host + host_len + 1, "0123456789") ==
                                       strlen(host + host_len + 1)));

  if (!strncmp(req->target, PREFIX, sizeof PREFIX - 1)) {
    challenge(req->target + sizeof PREFIX - 1, reply);
  }

  else if (!g_host.tls || !port_ok ||
           !cserve_tls_names_has(g_host.tls, host, host_len)) {
    text(reply, 404, "not found\n");
  }

  else if (snprintf(reply->headers, sizeof reply->headers,
                    "Location: https://%.*s%s\r\n", (int)host_len, host,
                    req->target) >= (int)sizeof reply->headers) {
    reply->headers[0] = '\0';
    text(reply, 414, "too long a target\n");
  }

  else {
    text(reply, 308, "over https\n");
  }
}

/* on the loop's thread, before req is queued: whether the route it would
 * reach is a slow one (route.h), from the routes alone -- pure, nothing
 * read from disk */
static int slow(const CSERVE_HTTPD_REQ *req, void *ctx) {
  (void)ctx;
  for (int i = 0; i < g_host.napps; i++) {
    if (!serves(i, req)) {
      continue;
    }

    const CSERVE_ROUTE *routes = CSERVE_APP_SLOT(g_host.apps[i], routes);
    CSERVE_ROUTE_MATCH match;
    unsigned allow;
    int route_index = routes
                          ? cserve_route_find(routes, g_host.apps[i]->nroutes,
                                              req, &match, &allow)
                          : -1;

    if (route_index >= 0) {
      return routes[route_index].slow;
    }
  }

  return 0;
}

static void handle(const CSERVE_HTTPD_REQ *req, const char *body,
                   CSERVE_HTTPD_REPLY *reply, void *ctx) {
  (void)ctx;
  if ((g_host.tls || g_host.acme) && !req->tls) {
    plain(req, reply);
    return;
  }

  /* the web root: the first app answering req that has one of its own,
   * else the host's */
  const CSERVE_STATIC *site = &g_host.st;
  for (int i = 0; i < g_host.napps; i++) {
    if (g_host.has_root[i] && serves(i, req)) {
      site = &g_host.sts[i];
      break;
    }
  }

  CSERVE_STATIC_ROUTE found;
  cserve_static_route(site, req->path, &found);

  if (found.kind == CSERVE_STATIC_FILE) {
    cserve_static_serve(req, &found, reply);
  }

  else if (found.kind == CSERVE_STATIC_BAD) {
    text(reply, 400, "a path that climbs out\n");
  }

  else {
    for (int i = 0; i < g_host.napps && !reply->status; i++) {
      if (serves(i, req) && route(i, req, body, reply)) {
        secure(reply, i);
      }
    }

    for (int i = 0; i < g_host.napps && !reply->status; i++) {
      if (!serves(i, req)) {
        continue;
      }

      void (*not_found)(const CSERVE_HTTPD_REQ *, const char *,
                        CSERVE_HTTPD_REPLY *) =
          CSERVE_APP_SLOT(g_host.apps[i], not_found);
      if (not_found) {
        not_found(req, body, reply);
        if (!reply->status) {
          text(reply, 500, "an app's not_found answered nothing\n");
        }

        secure(reply, i);
      }
    }

    if (!reply->status) {
      text(reply, 404, "not found\n");
    }
  }
}

static void log_all(CSERVE_LOG_LEVEL level, const char *line, void *ctx) {
  (void)ctx;
  fprintf(stderr, "%s%s\n", level == CSERVE_LOG_WARN ? "c-serve: " : "", line);
}

static int g_stop[2] = {-1, -1}, g_hup[2] = {-1, -1};

static void on_signal(int sig) {
  int saved = errno;
  (void)!write(sig == SIGHUP ? g_hup[1] : g_stop[1], "x", 1);
  errno = saved;
}

/* "<4>" when stderr is the journal: a warning there, where a plain line counts
 * as information, and a guest's journal passes only warnings on to its host */
static const char *warning(void) {
  const char *journal = getenv("JOURNAL_STREAM");
  char own[64];
  struct stat st;

  if (!journal || fstat(STDERR_FILENO, &st) != 0) {
    return "";
  }

  snprintf(own, sizeof own, "%llu:%llu", (unsigned long long)st.st_dev,
           (unsigned long long)st.st_ino);
  return strcmp(own, journal) == 0 ? "<4>" : "";
}

/* a name whose certificate didn't load, said on stderr, -v or not: the
 * other names are served, and nothing else would show it */
static void bad_name(void *ctx, const char *why, int kept) {
  (void)ctx;
  fprintf(stderr, "%scserve: %s; %s\n", warning(), why,
          kept ? "the certificate before stays" : "the name is left out");
}

/* SIGHUP, on the loop's thread: the certificates read again. What it
 * did is said on stderr, -v or not -- a renewal that didn't take must
 * not go unseen. */
static void on_hup(void *ctx) {
  (void)ctx;
  char drain[64];

  while (read(g_hup[0], drain, sizeof drain) > 0) {
  }

  char err[512];
  if (cserve_tls_names_reload(g_host.tls, bad_name, NULL, err, sizeof err) !=
      0) {
    fprintf(stderr, "%scserve: SIGHUP: %s; the certificates before stay\n",
            warning(), err);
  }

  else {
    fprintf(stderr, "cserve: SIGHUP: the certificates read again: %d names\n",
            cserve_tls_names_count(g_host.tls));
  }
}

static int usage(void) {
  fprintf(
      stderr,
      "usage: cserve --listen HOST:PORT... --root DIR\n"
      "       [--certs DIR --listen-tls HOST:PORT...] [--acme-dir DIR]\n"
      "       [--app NAME|PATH.so [--for HOST]... [--app-root DIR]]...\n"
      "       [--data DIR] [--workers N]\n"
      "       [--max-conns N] [--per-addr N] [--max-body BYTES] [--no-tarpit]\n"
      "       [--proxy-from ADDR] [--server NAME] [-v]\n");
  return 2;
}

/* --server's value: 1 to 64 of HTTP's visible characters and spaces, so it
 * can't end the header or start another: 1, or 0 */
static int server_ok(const char *name) {
  size_t len = strlen(name);
  for (size_t i = 0; i < len; i++) {
    if (name[i] < 0x20 || name[i] > 0x7e) {
      return 0;
    }
  }

  return len >= 1 && len <= 64 && name[0] != ' ' && name[len - 1] != ' ';
}

/* argv[i] as a count from 1 to max: 0, or -1 */
static int count(const char *text, int max, int *out) {
  char *end;
  long value = strtol(text, &end, 10);

  if (*end || end == text || value < 1 || value > max) {
    return -1;
  }

  *out = (int)value;
  return 0;
}

/* "127.0.0.1:8081", "[::1]:8081" into host and port: 0, or -1 */
static int split_addr(const char *text, char *host, size_t cap, int *port) {
  const char *colon = strrchr(text, ':');
  if (!colon || colon == text) {
    return -1;
  }

  const char *host_begin = text;
  const char *host_end = colon;

  if (text[0] == '[' && colon[-1] == ']') {
    host_begin++;
    host_end--;
  }

  char *end;
  long number = strtol(colon + 1, &end, 10);

  if (*end || number < 0 || number > 65535 ||
      (size_t)(host_end - host_begin) >= cap || host_end == host_begin) {
    return -1;
  }

  memcpy(host, host_begin, (size_t)(host_end - host_begin));
  host[host_end - host_begin] = '\0';
  *port = (int)number;

  return 0;
}

/* name (in the linked table) or a path (dlopen()ed): the app, or NULL
 * with why in err */
static const CSERVE_APP *find_app(const char *name, char *err, size_t cap) {
  const CSERVE_APP *app = NULL;
  if (!strchr(name, '/')) {
    for (int i = 0; cserve_apps[i] && !app; i++) {
      if (!strcmp(cserve_apps[i]->name, name)) {
        app = cserve_apps[i];
      }
    }

    if (!app) {
      snprintf(err, cap, "no app \"%s\" is linked in", name);
      return NULL;
    }
  }

  else {
#ifdef CSERVE_DLOPEN
    void *library = dlopen(name, RTLD_NOW | RTLD_LOCAL);
    if (!library) {
      snprintf(err, cap, "%s", dlerror());
      return NULL;
    }

    /* apps/hello.so -> cserve_app_hello */
    const char *base = strrchr(name, '/') + 1;
    char sym[128];
    int len = snprintf(sym, sizeof sym, "cserve_app_%.*s",
                       (int)strcspn(base, "."), base);

    app = len > 0 && (size_t)len < sizeof sym ? dlsym(library, sym) : NULL;
    if (!app) {
      snprintf(err, cap, "%s has no %s", name, sym);
      return NULL;
    }
#else
    snprintf(err, cap, "%s: this build loads no apps (STATIC_APPS)", name);
    return NULL;
#endif
  }

  if (app->abi != CSERVE_APP_ABI || app->size < offsetof(CSERVE_APP, init)) {
    snprintf(err, cap, "%s: ABI %d, not %d", name, app->abi, CSERVE_APP_ABI);
    return NULL;
  }

  return app;
}

int main(int argc, char **argv) {
  const char *listen[LISTEN_MAX];
  const char *root = NULL;
  const char *certs = NULL;
  const char *app_names[APPS_MAX];
  const char *data = NULL;
  const char *app_roots[APPS_MAX] = {0};
  int nlisten = 0;
  int napp = 0;
  int tarpit = 1;
  int secure_from = 0;
  int body_max = 0;
  int is_tls[LISTEN_MAX] = {0};
  CSERVE_LOOP_CONFIG config = {.handler = handle, .slow = slow};

  for (int i = 1; i < argc; i++) {
    const char *arg = argv[i];
    int more = i + 1 < argc;

    if ((!strcmp(arg, "--listen") || !strcmp(arg, "--listen-tls")) && more &&
        nlisten < LISTEN_MAX) {
      is_tls[nlisten] = arg[8] == '-';
      secure_from += is_tls[nlisten];
      listen[nlisten++] = argv[++i];
    }

    else if (!strcmp(arg, "--root") && more) {
      root = argv[++i];
    }

    else if (!strcmp(arg, "--certs") && more) {
      certs = argv[++i];
    }

    else if (!strcmp(arg, "--acme-dir") && more) {
      g_host.acme = argv[++i];
    }

    else if (!strcmp(arg, "--app") && more && napp < APPS_MAX) {
      app_names[napp++] = argv[++i];
    }

    else if (!strcmp(arg, "--for") && more && napp > 0 &&
             g_host.nnames[napp - 1] < FOR_MAX &&
             cserve_tls_name_ok(argv[i + 1], strlen(argv[i + 1]))) {
      g_host.names[napp - 1][g_host.nnames[napp - 1]++] = argv[++i];
    }

    else if (!strcmp(arg, "--app-root") && more && napp > 0 &&
             !app_roots[napp - 1]) {
      app_roots[napp - 1] = argv[++i];
    }

    else if (!strcmp(arg, "--data") && more) {
      data = argv[++i];
    }

    else if (!strcmp(arg, "--workers") && more &&
             count(argv[i + 1], 256, &config.workers) == 0) {
      i++;
    }

    else if (!strcmp(arg, "--max-conns") && more &&
             count(argv[i + 1], 1 << 20, &config.max_conns) == 0) {
      i++;
    }

    else if (!strcmp(arg, "--per-addr") && more &&
             count(argv[i + 1], 1 << 20, &config.per_addr) == 0) {
      i++;
    }

    else if (!strcmp(arg, "--max-body") && more &&
             count(argv[i + 1], 1 << 30, &body_max) == 0) {
      config.body_max = body_max;
      i++;
    }

    else if (!strcmp(arg, "--proxy-from") && more && !config.relay) {
      /* one relay: a second address would be a second one believed */
      config.relay = argv[++i];
    }

    else if (!strcmp(arg, "--server") && more && server_ok(argv[i + 1])) {
      /* no Server header unless asked: what runs here is no stranger's
       * business */
      config.server = argv[++i];
    }

    else if (!strcmp(arg, "--no-tarpit")) {
      tarpit = 0;
    }

    else if (!strcmp(arg, "-v")) {
      g_host.verbose = 1;
    }

    else {
      return usage();
    }
  }

  /* certificates and a TLS listener come together */
  if (!nlisten || !root || !certs != !secure_from) {
    return usage();
  }

  /* before any thread: PSA's start isn't safe to race (tls.h) */
  if (cserve_crypto_start() != 0) {
    fprintf(stderr, "cserve: the crypto library didn't start\n");
    return 1;
  }

  if (!realpath(root, g_host.root)) {
    fprintf(stderr, "cserve: %s: %s\n", root, strerror(errno));
    return 1;
  }

  if (g_host.verbose) {
    cserve_log_set(log_all, NULL);
  }

  g_host.st.root = g_host.root;
  /* with no front behind it, a path that climbs is the app's 404 too: an
   * address that isn't there, said as every other is */
  g_host.st.climb_front = 1;
  char err[512];
  /* the brake on guessing (tarpit.h): on unless asked otherwise, and said
   * when it's off, since nothing else would show it */
  g_pit = tarpit ? cserve_tarpit_new(4096, NULL, err, sizeof err) : NULL;
  CSERVE_TARPIT_API pit_api = cserve_tarpit_api(g_pit);

  if (tarpit && !g_pit) {
    fprintf(stderr, "cserve: %s\n", err);
    return 1;
  }

  if (!tarpit) {
    cserve_logf(CSERVE_LOG_WARN,
                "--no-tarpit: failed logins are not slowed down");
  }

  for (int i = 0; i < napp; i++) {
    if (app_roots[i] && !realpath(app_roots[i], g_host.roots[i])) {
      fprintf(stderr, "cserve: %s: %s\n", app_roots[i], strerror(errno));
      return bail();
    }

    g_host.has_root[i] = app_roots[i] != NULL;
    g_host.sts[i].root = g_host.roots[i];
    g_host.sts[i].climb_front = 1;
  }

  for (int i = 0; i < napp; i++) {
    CSERVE_APP_ENV env = {.root = g_host.has_root[i] ? g_host.roots[i]
                                                     : g_host.root,
                          .data = data,
                          .tarpit = g_pit ? &pit_api : NULL};
    const CSERVE_APP *app = find_app(app_names[i], err, sizeof err);

    int (*init)(const CSERVE_APP_ENV *, char *, size_t) =
        app ? CSERVE_APP_SLOT(app, init) : NULL;
    if (!app || (init && init(&env, err, sizeof err) != 0)) {
      fprintf(stderr, "cserve: app %s: %s\n", app_names[i], err);
      return bail();
    }

    const CSERVE_SECURITY *policy = CSERVE_APP_SLOT(app, security);
    char lines[2048];

    if (policy && (cserve_security_headers(policy, lines, sizeof lines, err,
                                           sizeof err) != 0 ||
                   !(g_host.security[g_host.napps] = strdup(lines)))) {
      fprintf(stderr, "cserve: app %s: its security headers: %s\n",
              app_names[i], err);
      return bail();
    }

    g_host.apps[g_host.napps++] = app;
  }

  if (certs && !(g_host.tls = cserve_tls_names_new(certs, bad_name, NULL, err,
                                                   sizeof err))) {
    fprintf(stderr, "cserve: TLS: %s\n", err);
    return bail();
  }

  if (g_host.tls && cserve_tls_names_count(g_host.tls) == 0) {
    fprintf(stderr,
            "cserve: %s has no names yet that load: every handshake is "
            "refused until a SIGHUP finds some\n",
            certs);
  }

  CSERVE_LOOP *loop = cserve_loop_new(&config, err, sizeof err);
  if (!loop) {
    fprintf(stderr, "cserve: %s\n", err);
    return bail();
  }

  for (int i = 0; i < nlisten; i++) {
    char host[256];
    int port;
    int fd;

    if (split_addr(listen[i], host, sizeof host, &port) != 0) {
      fprintf(stderr, "cserve: --listen %s: not HOST:PORT\n", listen[i]);
      return bail();
    }

    if ((fd = cserve_listen_socket(host, port, &port, err, sizeof err)) < 0 ||
        cserve_loop_listen(loop, fd, is_tls[i] ? g_host.tls : NULL, err,
                           sizeof err) != 0) {
      fprintf(stderr, "cserve: %s: %s\n", listen[i], err);
      return bail();
    }

    /* the line a script waits for (asked for port 0: the kernel's) */
    printf("listening on %s%s%s:%d\n", strchr(host, ':') ? "[" : "", host,
           strchr(host, ':') ? "]" : "", port);
  }

  fflush(stdout);
  if (pipe2(g_stop, O_CLOEXEC) != 0 ||
      pipe2(g_hup, O_CLOEXEC | O_NONBLOCK) != 0) {
    return bail();
  }

  if (g_host.tls &&
      cserve_loop_watch(loop, g_hup[0], on_hup, NULL, err, sizeof err) != 0) {
    fprintf(stderr, "cserve: %s\n", err);
    return bail();
  }

  struct sigaction action = {.sa_handler = on_signal};
  sigaction(SIGINT, &action, NULL);
  sigaction(SIGTERM, &action, NULL);

  if (g_host.tls) {
    sigaction(SIGHUP, &action, NULL);
  }

  signal(SIGPIPE, SIG_IGN);
  int rc = cserve_loop_run(loop, g_stop[0], 5000, err, sizeof err);

  if (rc != 0) {
    fprintf(stderr, "cserve: %s\n", err);
  }

  cserve_loop_free(loop);
  for (int i = 0; i < g_host.napps; i++) {
    void (*fini)(void) = CSERVE_APP_SLOT(g_host.apps[i], fini);
    if (fini) {
      fini();
    }

    free(g_host.security[i]);
  }

  cserve_tls_server_free(g_host.tls);
  cserve_tarpit_free(g_pit);
  return rc ? 1 : 0;
}
