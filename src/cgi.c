/* a front controller run per request (php-cgi), its environment as
 * Apache names it, the body on its stdin, its reply head parsed and the
 * rest streamed */
/* vasprintf, asprintf, pipes and poll: POSIX + GNU, not C11 */
#define _GNU_SOURCE
#include "cgi.h"

#include "log.h"
#include "process.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>

#define CGI_HEAD_MAX 16384

/* ours that the CGI keeps: who and where the user is (ctui-remote's hub
 * socket lives in XDG_RUNTIME_DIR), the locale, PHP's own ini */
static const char *const KEEP[] = {"HOME",
                                   "USER",
                                   "LOGNAME",
                                   "PATH",
                                   "LANG",
                                   "LC_ALL",
                                   "LC_CTYPE",
                                   "TZ",
                                   "XDG_RUNTIME_DIR",
                                   "XDG_CONFIG_HOME",
                                   "XDG_STATE_HOME",
                                   "XDG_DATA_HOME",
                                   "XDG_CACHE_HOME",
                                   "PHPRC"};

typedef struct {
  char **v;
  int n, cap;
} ENV;

static void env_add(ENV *env, const char *fmt, ...) {
  if (env->n + 2 > env->cap) {
    int cap = env->cap ? env->cap * 2 : 64;
    char **grown = realloc(env->v, (size_t)cap * sizeof *grown);

    if (!grown) {
      return;
    }

    env->v = grown;
    env->cap = cap;
  }

  va_list ap;
  va_start(ap, fmt);
  int len = vasprintf(&env->v[env->n], fmt, ap);

  va_end(ap);
  if (len >= 0) {
    env->v[++env->n] = NULL;
  }
}

/* a header's CGI name ("X-Thing" -> "HTTP_X_THING") into out: 0, or -1
 * for one that isn't passed: a name with '_' (it would pass for the '-'
 * one: Apache drops them too), Proxy (httpoxy), the two CONTENT_ ones */
static int header_var(const char *name, char *out, size_t cap) {
  if (strchr(name, '_') || !strcasecmp(name, "Proxy") ||
      !strcasecmp(name, "Content-Type") ||
      !strcasecmp(name, "Content-Length") || strlen(name) + 6 > cap) {
    return -1;
  }

  size_t len = (size_t)snprintf(out, cap, "HTTP_");
  for (const char *cur = name; *cur; cur++) {
    out[len++] = *cur == '-' ? '_' : (char)toupper((unsigned char)*cur);
  }

  out[len] = '\0';
  return 0;
}

char **cserve_cgi_env(const CSERVE_CGI *config, const CSERVE_HTTPD_REQ *req,
                      const char *const *extra) {
  ENV env = {0};
  for (size_t i = 0; i < sizeof KEEP / sizeof *KEEP; i++) {
    const char *value = getenv(KEEP[i]);
    if (value) {
      env_add(&env, "%s=%s", KEEP[i], value);
    }
  }

  env_add(&env, "GATEWAY_INTERFACE=CGI/1.1");
  env_add(&env, "SERVER_SOFTWARE=%s",
          config->software ? config->software : "c-serve");
  env_add(&env, "SERVER_PROTOCOL=HTTP/1.%d", req->minor);
  /* Host without its port ([v6] keeps its brackets) */
  const char *host = cserve_httpd_header(req, "Host");

  if (host && *host) {
    const char *end = host[0] == '[' ? strchr(host, ']') : NULL;
    const char *colon = strchr(end ? end : host, ':');

    env_add(&env, "SERVER_NAME=%.*s",
            (int)(colon ? (size_t)(colon - host) : strlen(host)), host);
  }

  else {
    env_add(&env, "SERVER_NAME=localhost");
  }

  env_add(&env, "SERVER_PORT=%d", config->port);
  env_add(&env, "REQUEST_METHOD=%s", req->method);
  env_add(&env, "REQUEST_URI=%s", req->target);
  env_add(&env, "QUERY_STRING=%s", req->query ? req->query : "");
  env_add(&env, "SCRIPT_NAME=/%s", config->script);
  env_add(&env, "SCRIPT_FILENAME=%s/%s", config->root, config->script);
  env_add(&env, "DOCUMENT_ROOT=%s", config->root);
  env_add(&env, "REDIRECT_STATUS=200"); /* php-cgi's force-cgi-redirect */

  /* "1.2.3.4:5678", "[::1]:5678" */
  if (req->peer) {
    const char *colon = strrchr(req->peer, ':');
    const char *address = req->peer;
    size_t address_len = colon ? (size_t)(colon - address) : strlen(address);

    if (address_len >= 2 && address[0] == '[' &&
        address[address_len - 1] == ']') {
      address++;
      address_len -= 2;
    }

    env_add(&env, "REMOTE_ADDR=%.*s", (int)address_len, address);
    if (colon) {
      env_add(&env, "REMOTE_PORT=%s", colon + 1);
    }
  }

  if (req->length >= 0) {
    env_add(&env, "CONTENT_LENGTH=%lld", req->length);
  }

  const char *content_type = cserve_httpd_header(req, "Content-Type");
  if (content_type) {
    env_add(&env, "CONTENT_TYPE=%s", content_type);
  }

  if (config->https) {
    env_add(&env, "HTTPS=on");
  }

  env_add(&env, "REQUEST_SCHEME=%s", config->https ? "https" : "http");
  /* the headers: repeats joined (Cookie by "; ", the rest by ", ") */
  for (int i = 0; i < req->n; i++) {
    char var[128];
    if (header_var(req->h[i].name, var, sizeof var) != 0) {
      continue;
    }

    size_t var_len = strlen(var);
    int seen = 0;

    for (int j = 0; j < env.n && !seen; j++) {
      if (!strncmp(env.v[j], var, var_len) && env.v[j][var_len] == '=') {
        char *joined;
        if (asprintf(&joined, "%s%s%s", env.v[j],
                     strcmp(var, "HTTP_COOKIE") ? ", " : "; ",
                     req->h[i].value) >= 0) {
          free(env.v[j]);
          env.v[j] = joined;
        }

        seen = 1;
      }
    }

    if (!seen) {
      env_add(&env, "%s=%s", var, req->h[i].value);
    }
  }

  /* the host's, then the request's own (a client certificate's) */
  for (int i = 0; config->env && config->env[i]; i++) {
    env_add(&env, "%s", config->env[i]);
  }

  for (int i = 0; extra && extra[i]; i++) {
    env_add(&env, "%s", extra[i]);
  }

  return env.v;
}

void cserve_cgi_env_free(char **env) {
  for (int i = 0; env && env[i]; i++) {
    free(env[i]);
  }

  free(env);
}

/* --- the reply's head --- */

static int tchar(unsigned char ch) {
  return isalnum(ch) || (ch && strchr("!#$%&'*+-.^_`|~", ch));
}

/* what isn't the CGI's to say: the connection's, the framing's */
static const char *const DROP[] = {
    "Connection", "Keep-Alive", "Transfer-Encoding", "Content-Length", "TE",
    "Trailer",    "Upgrade",    "Proxy-Connection",  "Server"};

static long head_bad(char *err, size_t err_cap, const char *why) {
  snprintf(err, err_cap, "the CGI's reply head: %s", why);
  return -1;
}

long cserve_cgi_head(const char *buf, size_t len, CSERVE_HTTPD_REPLY *reply,
                     char *type, size_t type_cap, char *err, size_t err_cap) {
  /* the blank line ending it ("\n\n" or "\r\n\r\n", or mixed) */
  size_t end = 0;
  size_t body = 0;

  for (size_t i = 0; i < len; i++) {
    if (buf[i] != '\n') {
      continue;
    }

    size_t next = i + 1;
    if (next < len && buf[next] == '\r') {
      next++;
    }

    if (next < len && buf[next] == '\n') {
      end = i + 1;
      body = next + 1;
      break;
    }

    if (next >= len) {
      break;
    }
  }

  if (!end) {
    return len >= CGI_HEAD_MAX ? head_bad(err, err_cap, "too long") : 0;
  }

  if (end > CGI_HEAD_MAX) {
    return head_bad(err, err_cap, "too long");
  }

  reply->status = 0;
  reply->headers[0] = '\0';
  type[0] = '\0';
  size_t headers_len = 0;
  int location = 0;

  for (size_t at = 0; at < end;) {
    size_t line_end = at;
    while (line_end < end && buf[line_end] != '\n') {
      line_end++;
    }

    size_t line_len = line_end - at;
    if (line_len && buf[at + line_len - 1] == '\r') {
      line_len--;
    }

    const char *line = buf + at;
    at = line_end + 1;
    size_t name_len = 0;

    while (name_len < line_len && tchar((unsigned char)line[name_len])) {
      name_len++;
    }

    if (name_len == 0 || name_len == line_len || line[name_len] != ':') {
      return head_bad(err, err_cap, "a line that isn't a header");
    }

    const char *value_begin = line + name_len + 1;
    const char *value_end = line + line_len;

    while (value_begin < value_end &&
           (*value_begin == ' ' || *value_begin == '\t')) {
      value_begin++;
    }

    while (value_end > value_begin &&
           (value_end[-1] == ' ' || value_end[-1] == '\t')) {
      value_end--;
    }

    for (const char *cur = value_begin; cur < value_end; cur++) {
      if ((unsigned char)*cur < 0x20 && *cur != '\t') {
        return head_bad(err, err_cap, "a control character in a value");
      }
    }

    int value_len = (int)(value_end - value_begin);
    if (name_len == 6 && !strncasecmp(line, "Status", 6)) {
      if (value_len < 3 || !isdigit((unsigned char)value_begin[0]) ||
          !isdigit((unsigned char)value_begin[1]) ||
          !isdigit((unsigned char)value_begin[2]) ||
          (value_len > 3 && value_begin[3] != ' ')) {
        return head_bad(err, err_cap, "a Status that isn't one");
      }

      reply->status = (value_begin[0] - '0') * 100 +
                      (value_begin[1] - '0') * 10 + (value_begin[2] - '0');
      if (reply->status < 200 || reply->status > 599) {
        return head_bad(err, err_cap, "a Status out of range");
      }

      continue;
    }

    if (name_len == 12 && !strncasecmp(line, "Content-Type", 12)) {
      if ((size_t)value_len >= type_cap) {
        return head_bad(err, err_cap, "a Content-Type too long");
      }

      memcpy(type, value_begin, (size_t)value_len);
      type[value_len] = '\0';
      continue;
    }

    int drop = 0;
    for (size_t i = 0; i < sizeof DROP / sizeof *DROP && !drop; i++) {
      drop =
          strlen(DROP[i]) == name_len && !strncasecmp(line, DROP[i], name_len);
    }

    if (drop) {
      continue;
    }

    location |= name_len == 8 && !strncasecmp(line, "Location", 8);
    int written = snprintf(
        reply->headers + headers_len, sizeof reply->headers - headers_len,
        "%.*s: %.*s\r\n", (int)name_len, line, value_len, value_begin);

    if (written < 0 || (size_t)written >= sizeof reply->headers - headers_len) {
      reply->headers[headers_len] = '\0';
      return head_bad(err, err_cap, "its headers are too long");
    }

    headers_len += (size_t)written;
  }

  if (!reply->status) {
    reply->status = location ? 302 : 200;
  }

  return (long)body;
}

/* --- running it --- */

typedef struct {
  CSERVE_PROC proc;
  char *body; /* ours: the request's, copied (the handler's goes) */
  size_t body_len, body_off;
  int idle_ms;
  char type[256];
  char buf[CGI_HEAD_MAX + 4096];
  size_t len;
  long head;
  int ended; /* its output ended: it's waited for, not killed */
} CGI;

static long now_ms(void) {
  struct timespec now;
  clock_gettime(CLOCK_MONOTONIC, &now);
  return (long)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

/* the body fed to its stdin while its stdout is read: up to cap bytes of
 * stdout into out (how many), 0 at its end, -1 at the deadline or on an
 * error */
static ssize_t pump(CGI *cgi, char *out, size_t cap, long deadline) {
  for (;;) {
    struct pollfd polled[2] = {{.fd = cgi->proc.out, .events = POLLIN},
                               {.fd = cgi->proc.in, .events = POLLOUT}};
    int npolled = cgi->proc.in >= 0 ? 2 : 1;
    long left = deadline - now_ms();

    if (left <= 0) {
      return -1;
    }

    int nready = poll(polled, (nfds_t)npolled, (int)left);
    if (nready < 0 && errno == EINTR) {
      continue;
    }

    if (nready <= 0) {
      return -1;
    }

    if (npolled == 2 && polled[1].revents) {
      ssize_t written = (polled[1].revents & POLLOUT)
                            ? write(cgi->proc.in, cgi->body + cgi->body_off,
                                    cgi->body_len - cgi->body_off)
                            : -1;
      if (written > 0) {
        cgi->body_off += (size_t)written;
      }

      /* all of it, or it stopped reading (gone, EPIPE): stdin closed */
      if ((written < 0 && errno != EAGAIN) || cgi->body_off == cgi->body_len) {
        close(cgi->proc.in);
        cgi->proc.in = -1;
      }
    }

    if (polled[0].revents) {
      ssize_t got = read(cgi->proc.out, out, cap);
      if (got >= 0) {
        return got;
      }

      if (errno != EAGAIN && errno != EINTR) {
        return -1;
      }
    }
  }
}

static void cgi_end(CGI *cgi, int kill_now) {
  int status = cserve_spawn_wait(&cgi->proc, kill_now ? 0 : 5000);
  if (status != 0 && !kill_now) {
    cserve_logf(CSERVE_LOG_WARN, "the CGI ended with %d", status);
  }

  free(cgi->body);
  free(cgi);
}

/* the body: what came in with the head, then the CGI's output as it
 * comes (a pull waits for it: this is the threaded server's alone) */
static long cgi_pull(void *ctx, char *buf, size_t cap) {
  CGI *cgi = ctx;
  if ((size_t)cgi->head < cgi->len) {
    size_t len = cgi->len - (size_t)cgi->head;
    len = len < cap ? len : cap;
    memcpy(buf, cgi->buf + cgi->head, len);
    cgi->head += (long)len;

    return (long)len;
  }

  ssize_t got = pump(cgi, buf, cap, now_ms() + cgi->idle_ms);
  if (got == 0) {
    cgi->ended = 1;
  }

  return got < 0 ? -1 : (long)got;
}

/* the CGI waited for when it ended, killed when it hasn't (the client
 * gone, the CGI quiet too long, or no body asked for) */
static void cgi_done(void *ctx) {
  CGI *cgi = ctx;
  cgi_end(cgi, !cgi->ended);
}

static void fail(CSERVE_HTTPD_REPLY *reply, int status, const char *fmt, ...) {
  char text[400];
  va_list ap;
  va_start(ap, fmt);
  int len = vsnprintf(text, sizeof text, fmt, ap);

  va_end(ap);
  if (len < 0) {
    len = 0;
  }

  else if ((size_t)len >= sizeof text) {
    len = sizeof text - 1;
  }

  cserve_logf(CSERVE_LOG_WARN, "%d: %s", status, text);
  reply->headers[0] = '\0';
  cserve_httpd_text(reply, status, "text/plain; charset=utf-8", text,
                    (size_t)len);
}

void cserve_cgi(const CSERVE_CGI *config, const CSERVE_HTTPD_REQ *req,
                const char *body, const char *const *extra,
                CSERVE_HTTPD_REPLY *reply) {
  CGI *cgi = calloc(1, sizeof *cgi);
  char **env = cserve_cgi_env(config, req, extra);

  if (!cgi || !env) {
    free(cgi);
    cserve_cgi_env_free(env);
    fail(reply, 500, "out of memory\n");

    return;
  }

  cgi->idle_ms = config->idle_ms > 0 ? config->idle_ms : 120000;
  if (body && req->length > 0) {
    cgi->body_len = (size_t)req->length;
    cgi->body = malloc(cgi->body_len);

    if (cgi->body) {
      memcpy(cgi->body, body, cgi->body_len);
    }

    else {
      cgi->body_len = 0;
    }
  }

  CSERVE_SPAWN spawn = {.argv = config->argv,
                        .cwd = config->root,
                        .envp = (const char *const *)env,
                        .in_pipe = cgi->body_len > 0};
  int spawned = cserve_spawn(&spawn, &cgi->proc);
  int why = errno;

  cserve_cgi_env_free(env);
  if (spawned != 0) {
    fail(reply, 502, "the CGI (%s): %s\n", config->argv[0], strerror(why));
    free(cgi->body);
    free(cgi);

    return;
  }

  if (cgi->proc.in >= 0) {
    fcntl(cgi->proc.in, F_SETFL, fcntl(cgi->proc.in, F_GETFL) | O_NONBLOCK);
  }

  /* its head, within head_ms */
  long deadline = now_ms() + (config->head_ms > 0 ? config->head_ms : 30000);
  char err[160];

  for (;;) {
    ssize_t got =
        pump(cgi, cgi->buf + cgi->len, sizeof cgi->buf - cgi->len, deadline);
    if (got <= 0) {
      fail(reply, got == 0 ? 502 : 504, "the CGI %s\n",
           got < 0    ? "didn't answer in time"
           : cgi->len ? "ended in its reply head"
                      : "ended without a reply");
      cgi_end(cgi, got != 0);
      return;
    }

    cgi->len += (size_t)got;
    cgi->head = cserve_cgi_head(cgi->buf, cgi->len, reply, cgi->type,
                                sizeof cgi->type, err, sizeof err);

    if (cgi->head < 0) {
      fail(reply, 502, "%s\n", err);
      cgi_end(cgi, 1);
      return;
    }

    if (cgi->head > 0) {
      break;
    }
  }

  reply->type = cgi->type[0] ? cgi->type : NULL;
  reply->pull = cgi_pull;
  reply->done = cgi_done;
  reply->pull_ud = cgi;
}
