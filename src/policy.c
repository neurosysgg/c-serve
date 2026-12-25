#include "policy.h"

#include <stdio.h>
#include <string.h>

typedef struct {
  char *s;
  size_t len, cap;
  int over;
  int directives; /* written into the CSP so far */
} OUT;

static void add(OUT *out, const char *text) {
  size_t len = strlen(text);
  if (out->over || out->len + len >= out->cap) {
    out->over = 1;
    return;
  }

  memcpy(out->s + out->len, text, len + 1);
  out->len += len;
}

/* "; name 'self' host ..." for one directive of the CSP, its sources
 * checked: 0, or -1 */
static int directive(OUT *out, const char *name, const char *own,
                     const char *const *hosts, char *err, size_t err_cap) {
  if (out->directives++) {
    add(out, "; ");
  }

  add(out, name);
  if (own) {
    add(out, " ");
    add(out, own);
  }

  for (int i = 0; hosts && hosts[i]; i++) {
    if (!*hosts[i] || strpbrk(hosts[i], " ;,'\"\r\n\t")) {
      snprintf(err, err_cap, "\"%s\" isn't a source a %s can name", hosts[i],
               name);
      return -1;
    }

    add(out, " ");
    add(out, hosts[i]);
  }

  return 0;
}

int cserve_security_headers(const CSERVE_SECURITY *policy, char *out,
                            size_t cap, char *err, size_t err_cap) {
  static const CSERVE_SECURITY NONE = {0};
  policy = policy ? policy : &NONE;
  OUT headers = {.s = out, .cap = cap};

  if (cap) {
    out[0] = '\0';
  }

  add(&headers,
      "Strict-Transport-Security: max-age=31536000; includeSubDomains\r\n"
      "Content-Security-Policy: ");
  int bad =
      directive(&headers, "default-src", "'self'", NULL, err, err_cap) ||
      directive(&headers, "script-src", "'self'", policy->script, err,
                err_cap) ||
      directive(&headers, "style-src", "'self'", policy->style, err, err_cap) ||
      directive(&headers, "img-src", "'self'", policy->img, err, err_cap) ||
      directive(&headers, "frame-src",
                policy->frame && policy->frame[0] ? NULL : "'none'",
                policy->frame, err, err_cap) ||
      (policy->connect && policy->connect[0] &&
       directive(&headers, "connect-src", "'self'", policy->connect, err,
                 err_cap)) ||
      (policy->media && policy->media[0] &&
       directive(&headers, "media-src", "'self'", policy->media, err,
                 err_cap)) ||
      (policy->font && policy->font[0] &&
       directive(&headers, "font-src", "'self'", policy->font, err, err_cap)) ||
      directive(&headers, "base-uri", "'self'", NULL, err, err_cap) ||
      directive(&headers, "form-action", "'self'", NULL, err, err_cap) ||
      directive(&headers, "frame-ancestors", "'none'", NULL, err, err_cap) ||
      directive(&headers, "object-src", "'none'", NULL, err, err_cap);

  if (bad) {
    out[0] = '\0';
    return -1;
  }

  add(&headers, "\r\n"
                "Referrer-Policy: strict-origin-when-cross-origin\r\n"
                "X-Content-Type-Options: nosniff\r\n"
                "Permissions-Policy: geolocation=(), camera=(), microphone=(), "
                "payment=(), usb=(), midi=()\r\n"
                "Cross-Origin-Opener-Policy: same-origin\r\n"
                "Cross-Origin-Resource-Policy: same-origin\r\n");
  if (headers.over) {
    snprintf(err, err_cap, "the security headers outgrow %zu bytes", cap);
    if (cap) {
      out[0] = '\0';
    }

    return -1;
  }

  return 0;
}
