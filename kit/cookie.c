/* Set-Cookie, one way (cookie.h) */
#include "cookie.h"

#include "headers.h"

#include <stdio.h>
#include <string.h>

int cserve_cookie_name_ok(const char *name) {
  /* a token: visible ASCII but the separators */
  static const char SEPARATORS[] = "()<>@,;:\\\"/[]?={} \t";
  if (!*name) {
    return 0;
  }

  for (const unsigned char *cur = (const unsigned char *)name; *cur; cur++) {
    if (*cur <= 0x20 || *cur >= 0x7f || strchr(SEPARATORS, *cur)) {
      return 0;
    }
  }

  return 1;
}

int cserve_cookie_value_ok(const char *value, size_t len) {
  for (size_t i = 0; i < len; i++) {
    unsigned char ch = (unsigned char)value[i];
    /* cookie-octet: %x21 / %x23-2B / %x2D-3A / %x3C-5B / %x5D-7E */
    if (ch < 0x21 || ch > 0x7e || ch == '"' || ch == ',' || ch == ';' ||
        ch == '\\') {
      return 0;
    }
  }

  return 1;
}

static int set(CSERVE_HTTPD_REPLY *reply, const char *name, const char *value,
               const char *age, CSERVE_SAMESITE same, unsigned flags) {
  if (!cserve_cookie_name_ok(name) ||
      !cserve_cookie_value_ok(value, strlen(value))) {
    return -1;
  }

  char line[4096];
  int len = snprintf(line, sizeof line,
                     "%s=%s; %sPath=/; Secure%s; SameSite=%s", name, value, age,
                     flags & CSERVE_COOKIE_SCRIPT ? "" : "; HttpOnly",
                     same == CSERVE_SAMESITE_LAX ? "Lax" : "Strict");

  if (len < 0 || (size_t)len >= sizeof line) {
    return -1;
  }

  return cserve_header(reply, CSERVE_H_SET_COOKIE, line);
}

int cserve_cookie_set(CSERVE_HTTPD_REPLY *reply, const char *name,
                      const char *value, long max_age, CSERVE_SAMESITE same,
                      unsigned flags) {
  char age[32] = "";
  if (max_age >= 0) {
    snprintf(age, sizeof age, "Max-Age=%ld; ", max_age);
  }

  return set(reply, name, value, age, same, flags);
}

int cserve_cookie_clear(CSERVE_HTTPD_REPLY *reply, const char *name,
                        CSERVE_SAMESITE same) {
  return set(reply, name, "", "Max-Age=0; ", same, 0);
}
