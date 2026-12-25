#include "route.h"

#include <stdio.h>
#include <string.h>

static const struct {
  const char *name;
  unsigned bit;
} METHODS[] = {
    {"GET", CSERVE_GET},         {"HEAD", CSERVE_HEAD},
    {"POST", CSERVE_POST},       {"PUT", CSERVE_PUT},
    {"PATCH", CSERVE_PATCH},     {"DELETE", CSERVE_DELETE},
    {"OPTIONS", CSERVE_OPTIONS},
};

unsigned cserve_route_method(const char *method) {
  for (size_t i = 0; i < sizeof METHODS / sizeof *METHODS; i++) {
    if (!strcmp(method, METHODS[i].name)) {
      return METHODS[i].bit;
    }
  }

  return 0;
}

/* the next non-empty segment at *cur: its start and length (0 at the end) */
static const char *segment(const char **cur, size_t *len) {
  while (**cur == '/') {
    (*cur)++;
  }

  const char *start = *cur;
  *len = strcspn(start, "/");
  *cur += *len;

  return start;
}

/* text[0, len) into match's store: its copy, or NULL when it doesn't fit */
static const char *keep(CSERVE_ROUTE_MATCH *match, size_t *used,
                        const char *text, size_t len) {
  if (*used + len + 1 > sizeof match->store) {
    return NULL;
  }

  char *at = match->store + *used;
  memcpy(at, text, len);
  at[len] = '\0';
  *used += len + 1;

  return at;
}

int cserve_route_match(const char *pattern, const char *path,
                       CSERVE_ROUTE_MATCH *match) {
  match->n = 0;
  size_t used = 0;
  const char *pattern_cur = pattern;
  const char *path_cur = path;

  for (;;) {
    size_t pattern_len;
    size_t path_len;
    const char *pattern_seg = segment(&pattern_cur, &pattern_len);

    if (pattern_len == 1 && pattern_seg[0] == '*') {
      /* the rest, from its next segment on, empty ones folded away */
      while (*path_cur == '/') {
        path_cur++;
      }

      for (const char *rest = path_cur; *rest;) {
        size_t seg_len;
        const char *seg = segment(&rest, &seg_len);

        if (seg_len && seg[0] == '.') {
          return 0;
        }
      }

      if (match->n == CSERVE_ROUTE_PARAMS) {
        return 0;
      }

      const char *name = keep(match, &used, "*", 1);
      const char *value =
          name ? keep(match, &used, path_cur, strlen(path_cur)) : NULL;

      if (!value) {
        return 0;
      }

      match->p[match->n].name = name;
      match->p[match->n++].value = value;
      return 1;
    }

    const char *path_seg = segment(&path_cur, &path_len);
    if (pattern_len == 0 || path_len == 0) {
      return pattern_len == 0 && path_len == 0;
    }

    if (pattern_len >= 2 && pattern_seg[0] == '{' &&
        pattern_seg[pattern_len - 1] == '}') {
      if (path_seg[0] == '.' || match->n == CSERVE_ROUTE_PARAMS) {
        return 0;
      }

      const char *name = keep(match, &used, pattern_seg + 1, pattern_len - 2);
      const char *value = name ? keep(match, &used, path_seg, path_len) : NULL;

      if (!value) {
        return 0;
      }

      match->p[match->n].name = name;
      match->p[match->n++].value = value;
    }

    else if (pattern_len != path_len ||
             memcmp(pattern_seg, path_seg, pattern_len) != 0) {
      return 0;
    }
  }
}

const char *cserve_route_param(const CSERVE_ROUTE_MATCH *match,
                               const char *name) {
  for (int i = 0; i < match->n; i++) {
    if (!strcmp(match->p[i].name, name)) {
      return match->p[i].value;
    }
  }

  return NULL;
}

/* GET answers HEAD too */
static unsigned allowed(unsigned methods) {
  return methods & CSERVE_GET ? methods | CSERVE_HEAD : methods;
}

int cserve_route_find(const CSERVE_ROUTE *routes, int nroutes,
                      const CSERVE_HTTPD_REQ *req, CSERVE_ROUTE_MATCH *match,
                      unsigned *allow) {
  unsigned want = cserve_route_method(req->method);
  *allow = 0;

  for (int i = 0; i < nroutes; i++) {
    if (!cserve_route_match(routes[i].pattern, req->path, match)) {
      continue;
    }

    if (want & allowed(routes[i].methods)) {
      return i;
    }

    *allow |= allowed(routes[i].methods);
  }

  return -1;
}

void cserve_route_allow_text(unsigned allow, char *out, size_t cap) {
  size_t len = 0;
  const char *sep = "";

  out[0] = '\0';
  for (size_t i = 0; i < sizeof METHODS / sizeof *METHODS && len < cap; i++) {
    if (allow & METHODS[i].bit) {
      len +=
          (size_t)snprintf(out + len, cap - len, "%s%s", sep, METHODS[i].name);
      sep = ", ";
    }
  }
}

int cserve_route_dispatch(const CSERVE_ROUTE *routes, int nroutes,
                          const CSERVE_HTTPD_REQ *req, const char *body,
                          CSERVE_HTTPD_REPLY *reply) {
  CSERVE_ROUTE_MATCH match;
  unsigned allow;
  int i = cserve_route_find(routes, nroutes, req, &match, &allow);

  if (i >= 0) {
    routes[i].fn(req, body, &match, reply);
    return 1;
  }

  if (!allow) {
    return 0;
  }

  /* "Allow: GET, HEAD, POST\r\n", in METHODS' order */
  char methods[64];
  cserve_route_allow_text(allow, methods, sizeof methods);
  snprintf(reply->headers, sizeof reply->headers, "Allow: %s\r\n", methods);
  static const char TEXT[] = "method not allowed\n";

  cserve_httpd_text(reply, 405, "text/plain; charset=utf-8", TEXT,
                    sizeof TEXT - 1);
  return 1;
}
