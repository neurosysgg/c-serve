/* cserve-front: a PHP site's web root served the way Apache serves it,
 * with its front controller as CGI -- the reference a native app is
 * diffed against (neurosys's test/cserve/diff.sh), and nothing more. It
 * is the threaded server (listen.h, httpd.h's serve()), whose CGI pull
 * may wait (cgi.h); it is never deployed: the box runs cserve, on the
 * loop. Per request: a static file from the root, else the front. */
/* realpath, sigaction: POSIX, not C11 */
#define _GNU_SOURCE
#include "cgi.h"
#include "conn.h"
#include "httpd.h"
#include "listen.h"
#include "log.h"
#include "static.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define LISTEN_MAX 8
#define ENV_MAX 32

static struct {
  char root[PATH_MAX];
  CSERVE_STATIC st;
  const char *cgi_argv[2];
  CSERVE_CGI cgi; /* port set per request */
  const char *env[ENV_MAX + 1];
} g_front;

static void text(CSERVE_HTTPD_REPLY *reply, int status, const char *message) {
  cserve_httpd_text(reply, status, "text/plain; charset=utf-8", message,
                    strlen(message));
}

static void handle(const CSERVE_HTTPD_REQ *req, const char *body,
                   CSERVE_HTTPD_REPLY *reply, void *ctx) {
  CSERVE_STATIC_ROUTE found;
  cserve_static_route(&g_front.st, req->path, &found);

  if (found.kind == CSERVE_STATIC_FILE) {
    cserve_static_serve(req, &found, reply);
  }

  else if (found.kind == CSERVE_STATIC_BAD) {
    text(reply, 400, "a path that climbs out\n");
  }

  else {
    CSERVE_CGI config = g_front.cgi;
    config.port = *(const int *)ctx;
    cserve_cgi(&config, req, body, NULL, reply);
  }

  cserve_logf(CSERVE_LOG_INFO, "%s %s -> %d", req->method, req->target,
              reply->status);
}

static void on_conn(CSERVE_CONN *conn, const char *peer, void *ctx) {
  CSERVE_HTTPD httpd = {.handler = handle, .ud = ctx, .server = "c-serve"};
  cserve_httpd_serve(&httpd, conn, peer);
}

static void log_all(CSERVE_LOG_LEVEL level, const char *line, void *ctx) {
  (void)ctx;
  fprintf(stderr, "%s%s\n", level == CSERVE_LOG_WARN ? "c-serve: " : "", line);
}

static int g_stop[2] = {-1, -1};

static void on_signal(int sig) {
  (void)sig;
  int saved = errno;

  (void)!write(g_stop[1], "x", 1);
  errno = saved;
}

static int usage(void) {
  fprintf(stderr,
          "usage: cserve-front --listen HOST:PORT... --root DIR --cgi PROGRAM\n"
          "       [--front FILE] [--env K=V]... [--climb 400|front] [-v]\n");
  return 2;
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

int main(int argc, char **argv) {
  const char *listen[LISTEN_MAX];
  const char *root = NULL;
  const char *front = "index.php";
  const char *cgi = NULL;
  int nlisten = 0;
  int nenv = 0;
  int verbose = 0;

  for (int i = 1; i < argc; i++) {
    const char *arg = argv[i];
    int more = i + 1 < argc;

    if (!strcmp(arg, "--listen") && more && nlisten < LISTEN_MAX) {
      listen[nlisten++] = argv[++i];
    }

    else if (!strcmp(arg, "--root") && more) {
      root = argv[++i];
    }

    else if (!strcmp(arg, "--front") && more) {
      front = argv[++i];
    }

    else if (!strcmp(arg, "--cgi") && more) {
      cgi = argv[++i];
    }

    else if (!strcmp(arg, "--env") && more && nenv < ENV_MAX &&
             strchr(argv[i + 1], '=')) {
      g_front.env[nenv++] = argv[++i];
    }

    else if (!strcmp(arg, "--climb") && more &&
             (!strcmp(argv[i + 1], "400") || !strcmp(argv[i + 1], "front"))) {
      g_front.st.climb_front = !strcmp(argv[++i], "front");
    }

    else if (!strcmp(arg, "-v")) {
      verbose = 1;
    }

    else {
      return usage();
    }
  }

  if (!nlisten || !root || !cgi || strchr(front, '/')) {
    return usage();
  }

  if (!realpath(root, g_front.root)) {
    fprintf(stderr, "cserve-front: %s: %s\n", root, strerror(errno));
    return 1;
  }

  if (verbose) {
    cserve_log_set(log_all, NULL);
  }

  g_front.st.root = g_front.root;
  g_front.cgi_argv[0] = cgi;
  g_front.cgi = (CSERVE_CGI){.argv = g_front.cgi_argv,
                             .root = g_front.root,
                             .script = front,
                             .env = g_front.env};
  char err[512];
  CSERVE_LISTEN *listeners[LISTEN_MAX];
  int ports[LISTEN_MAX];

  for (int i = 0; i < nlisten; i++) {
    char host[256];
    if (split_addr(listen[i], host, sizeof host, &ports[i]) != 0) {
      fprintf(stderr, "cserve-front: --listen %s: not HOST:PORT\n", listen[i]);
      return 1;
    }

    if (!(listeners[i] = cserve_listen_new(host, ports[i], on_conn, &ports[i],
                                           err, sizeof err))) {
      fprintf(stderr, "cserve-front: %s: %s\n", listen[i], err);
      return 1;
    }

    ports[i] = listeners[i]->port; /* asked for 0: the kernel's */
    printf("listening on %s%s%s:%d\n", strchr(host, ':') ? "[" : "", host,
           strchr(host, ':') ? "]" : "", ports[i]);
  }

  fflush(stdout);
  if (pipe2(g_stop, O_CLOEXEC) != 0) {
    return 1;
  }

  struct sigaction action = {.sa_handler = on_signal};
  sigaction(SIGINT, &action, NULL);
  sigaction(SIGTERM, &action, NULL);
  signal(SIGPIPE, SIG_IGN);
  int rc = cserve_listen_serve(listeners, nlisten, g_stop[0], err, sizeof err);

  if (rc != 0) {
    fprintf(stderr, "cserve-front: %s\n", err);
  }

  for (int i = 0; i < nlisten; i++) {
    cserve_listen_free(listeners[i]);
  }

  return rc ? 1 : 0;
}
