/* route.c: patterns and their captures, the dot-segments a capture never
 * takes, and dispatch's answers -- a handler, a 405 naming what's
 * allowed, or nothing (the next in line's) */
#include "route.h"

#include "test.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void test_match(void) {
  struct {
    const char *pattern, *path;
    int fits;
    const char *slug, *rest; /* the captures it should have; NULL: none */
  } CASES[] = {
      {"/", "/", 1, NULL, NULL},
      {"/", "///", 1, NULL, NULL},
      {"/", "/a", 0, NULL, NULL},
      {"/releases", "/releases", 1, NULL, NULL},
      {"/releases", "//releases//", 1, NULL, NULL},
      {"/releases", "/release", 0, NULL, NULL},
      {"/releases", "/releases/ill", 0, NULL, NULL},
      {"/releases/{slug}", "/releases/ill", 1, "ill", NULL},
      {"/releases/{slug}", "/releases", 0, NULL, NULL},
      {"/releases/{slug}", "/releases/ill/flac", 0, NULL, NULL},
      {"/releases/{slug}", "/releases/..", 0, NULL, NULL},
      {"/releases/{slug}", "/releases/.", 0, NULL, NULL},
      {"/releases/{slug}", "/releases/.user.ini", 0, NULL, NULL},
      {"/releases/{slug}", "/releases/ill%20x", 1, "ill%20x", NULL},
      {"/assets/*", "/assets/js/main.js", 1, NULL, "js/main.js"},
      {"/assets/*", "/assets", 1, NULL, ""},
      {"/assets/*", "/assets/js/../x", 0, NULL, NULL},
      {"/assets/*", "/assets/.git/config", 0, NULL, NULL},
      {"/assets/*", "/other/x", 0, NULL, NULL},
  };
  for (size_t i = 0; i < sizeof CASES / sizeof *CASES; i++) {
    CSERVE_ROUTE_MATCH match;
    int fits = cserve_route_match(CASES[i].pattern, CASES[i].path, &match);
    const char *slug = fits ? cserve_route_param(&match, "slug") : NULL;
    const char *rest = fits ? cserve_route_param(&match, "*") : NULL;

    CSERVE_TEST_ASSERT(
        fits == CASES[i].fits &&
            (!CASES[i].slug || (slug && !strcmp(slug, CASES[i].slug))) &&
            (!CASES[i].rest || (rest && !strcmp(rest, CASES[i].rest))),
        "%s %s %s", CASES[i].pattern, CASES[i].fits ? "fits" : "doesn't fit",
        CASES[i].path);
  }

  CSERVE_ROUTE_MATCH match;
  CSERVE_TEST_ASSERT(cserve_route_match("/{a}/{b}", "/x/y", &match) &&
                         match.n == 2 &&
                         !strcmp(cserve_route_param(&match, "a"), "x") &&
                         !strcmp(cserve_route_param(&match, "b"), "y") &&
                         !cserve_route_param(&match, "c"),
                     "two captures, by name; one it hasn't: NULL");
  CSERVE_TEST_ASSERT(!cserve_route_match("/{a}/{b}/{c}/{d}/{e}/{f}/{g}/{h}/{i}",
                                         "/1/2/3/4/5/6/7/8/9", &match),
                     "more captures than a match holds: fits nothing");
  char long_path[5000];

  long_path[0] = '/';
  memset(long_path + 1, 'a', sizeof long_path - 2);
  long_path[sizeof long_path - 1] = '\0';
  CSERVE_TEST_ASSERT(!cserve_route_match("/{a}", long_path, &match),
                     "a capture past the store: fits nothing");
  CSERVE_TEST_ASSERT(cserve_route_method("GET") == CSERVE_GET &&
                         cserve_route_method("DELETE") == CSERVE_DELETE &&
                         cserve_route_method("BREW") == 0 &&
                         cserve_route_method("get") == 0,
                     "methods by name, case and all");
}

/* what the last handler saw (copied: the match is dispatch's own) */
static const char *g_called;
static char g_seen[64];

static void on_show(const CSERVE_HTTPD_REQ *req, const char *body,
                    const CSERVE_ROUTE_MATCH *match,
                    CSERVE_HTTPD_REPLY *reply) {
  (void)req;
  (void)body;
  const char *slug = cserve_route_param(match, "slug");

  snprintf(g_seen, sizeof g_seen, "%s", slug ? slug : "");
  g_called = g_seen;
  cserve_httpd_text(reply, 200, "text/plain", "show", 4);
}

static void on_write(const CSERVE_HTTPD_REQ *req, const char *body,
                     const CSERVE_ROUTE_MATCH *match,
                     CSERVE_HTTPD_REPLY *reply) {
  (void)req;
  (void)body;
  (void)match;
  g_called = "write";
  cserve_httpd_text(reply, 201, "text/plain", "made", 4);
}

static const CSERVE_ROUTE ROUTES[] = {
    {CSERVE_GET, "/releases/{slug}", on_show, 0},
    {CSERVE_POST | CSERVE_DELETE, "/releases/{slug}", on_write, 0},
    {CSERVE_GET, "/about", on_show, 0},
};

/* method target against ROUTES: dispatch's answer, the reply in reply */
static int ask(const char *method, const char *target,
               CSERVE_HTTPD_REPLY *reply) {
  char buf[512];
  char err[128];
  snprintf(buf, sizeof buf, "%s %s HTTP/1.1\r\nHost: h\r\n\r\n", method,
           target);
  CSERVE_HTTPD_REQ req;

  memset(reply, 0, sizeof *reply);
  g_called = NULL;

  if (cserve_httpd_parse(buf, &req, err, sizeof err) != 0) {
    return -1;
  }

  int answered = cserve_route_dispatch(
      ROUTES, (int)(sizeof ROUTES / sizeof *ROUTES), &req, NULL, reply);
  if (reply->owned) {
    free(reply->body);
    reply->owned = 0;
  }

  return answered;
}

static void test_dispatch(void) {
  CSERVE_HTTPD_REPLY reply;
  CSERVE_TEST_ASSERT(ask("GET", "/releases/ill", &reply) == 1 &&
                         reply.status == 200 && g_called &&
                         !strcmp(g_called, "ill"),
                     "GET: the first route that fits, its capture");
  CSERVE_TEST_ASSERT(ask("HEAD", "/releases/ill", &reply) == 1 &&
                         reply.status == 200,
                     "HEAD: GET's route");
  CSERVE_TEST_ASSERT(ask("POST", "/releases/ill", &reply) == 1 &&
                         reply.status == 201 && g_called &&
                         !strcmp(g_called, "write"),
                     "POST: the route further down that has it");
  CSERVE_TEST_ASSERT(
      ask("PUT", "/releases/ill", &reply) == 1 && reply.status == 405 &&
          !strcmp(reply.headers, "Allow: GET, HEAD, POST, DELETE\r\n") &&
          !g_called,
      "PUT: 405, every fitting route's methods allowed (%s)", reply.headers);
  CSERVE_TEST_ASSERT(ask("BREW", "/about", &reply) == 1 &&
                         reply.status == 405 &&
                         !strcmp(reply.headers, "Allow: GET, HEAD\r\n"),
                     "a method nobody has heard of: 405 too");
  CSERVE_TEST_ASSERT(ask("GET", "/releases/ill/flac", &reply) == 0 &&
                         reply.status == 0 && !g_called,
                     "no pattern fits: not answered");
  CSERVE_TEST_ASSERT(ask("GET", "/releases/%2e%2e", &reply) == 0 && !g_called,
                     "an encoded \"..\": no capture takes it");
}

static void test_find(void) {
  char buf[512];
  char err[128];
  char allow[64];
  snprintf(buf, sizeof buf, "PUT /releases/ill HTTP/1.1\r\nHost: h\r\n\r\n");
  CSERVE_HTTPD_REQ req;
  CSERVE_ROUTE_MATCH match;
  unsigned methods = 0;
  int nroutes = (int)(sizeof ROUTES / sizeof *ROUTES);
  int parsed = cserve_httpd_parse(buf, &req, err, sizeof err) == 0;
  int found =
      parsed ? cserve_route_find(ROUTES, nroutes, &req, &match, &methods) : 0;

  cserve_route_allow_text(methods, allow, sizeof allow);
  CSERVE_TEST_ASSERT(parsed && found == -1 &&
                         !strcmp(allow, "GET, HEAD, POST, DELETE"),
                     "find: no method fits, and which would (%s)", allow);
  snprintf(buf, sizeof buf, "GET /releases/ill HTTP/1.1\r\nHost: h\r\n\r\n");
  parsed = cserve_httpd_parse(buf, &req, err, sizeof err) == 0;
  found =
      parsed ? cserve_route_find(ROUTES, nroutes, &req, &match, &methods) : -1;
  CSERVE_TEST_ASSERT(found >= 0 && methods == 0 &&
                         !strcmp(cserve_route_param(&match, "slug"), "ill"),
                     "find: the route that fits, its captures");
  cserve_route_allow_text(0, allow, sizeof allow);
  CSERVE_TEST_ASSERT(!*allow, "no methods: nothing said");
}

int main(void) {
  test_match();
  test_dispatch();
  test_find();

  return cserve_test_summary();
}
