#include "login.h"

#include "headers.h"

#include <stdio.h>
#include <string.h>

/* set once by init(), before the first request; read by every worker */
static const CSERVE_TARPIT_API *g_api;

void cserve_login_use(const CSERVE_TARPIT_API *api) { g_api = api; }

static int on(const CSERVE_HTTPD_REQ *req) {
  return g_api && (req->peer_family == 4 || req->peer_family == 6);
}

int cserve_login_check(const CSERVE_HTTPD_REQ *req, const char *account,
                       CSERVE_HTTPD_REPLY *reply) {
  long left = on(req) ? g_api->waiting(g_api->t, req->peer_family,
                                       req->peer_net, account, 1)
                      : 0;
  if (left <= 0) {
    return 0;
  }

  long seconds = (left + 999) / 1000;
  char text[96];
  char after[24];
  int len =
      snprintf(text, sizeof text, "too many tries: wait %ld s\n", seconds);

  snprintf(after, sizeof after, "%ld", seconds);
  reply->headers[0] = '\0';
  cserve_httpd_text(reply, 429, "text/plain; charset=utf-8", text,
                    len > 0 ? (size_t)len : 0);

  if (cserve_header(reply, CSERVE_H_RETRY_AFTER, after) != 0 ||
      cserve_header(reply, CSERVE_H_CACHE_CONTROL,
                    cserve_cache_value(CSERVE_CACHE_NO_STORE)) != 0) {
    reply->headers[0] = '\0';
  }

  return 1;
}

void cserve_login_fail(const CSERVE_HTTPD_REQ *req, const char *account,
                       CSERVE_HTTPD_REPLY *reply) {
  if (on(req)) {
    reply->delay_ms =
        g_api->failed(g_api->t, req->peer_family, req->peer_net, account);
  }
}

void cserve_login_pass(const CSERVE_HTTPD_REQ *req, const char *account) {
  if (on(req)) {
    g_api->passed(g_api->t, req->peer_family, req->peer_net, account);
  }
}
