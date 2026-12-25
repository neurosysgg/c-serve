#include "headers.h"

#include <stdio.h>
#include <string.h>
#include <strings.h>

static const char *const NAMES[CSERVE_H_COUNT] = {
    [CSERVE_H_CONTENT_LANGUAGE] = "Content-Language",
    [CSERVE_H_CACHE_CONTROL] = "Cache-Control",
    [CSERVE_H_ETAG] = "ETag",
    [CSERVE_H_VARY] = "Vary",
    [CSERVE_H_ALLOW] = "Allow",
    [CSERVE_H_LOCATION] = "Location",
    [CSERVE_H_SET_COOKIE] = "Set-Cookie",
    [CSERVE_H_CONTENT_RANGE] = "Content-Range",
    [CSERVE_H_ACCEPT_RANGES] = "Accept-Ranges",
    [CSERVE_H_X_ROBOTS_TAG] = "X-Robots-Tag",
    [CSERVE_H_WWW_AUTHENTICATE] = "WWW-Authenticate",
    [CSERVE_H_RETRY_AFTER] = "Retry-After",
};

const char *cserve_header_name(CSERVE_HEADER header) {
  return header >= 0 && header < CSERVE_H_COUNT ? NAMES[header] : "";
}

int cserve_header(CSERVE_HTTPD_REPLY *reply, CSERVE_HEADER header,
                  const char *value) {
  if (header < 0 || header >= CSERVE_H_COUNT || strpbrk(value, "\r\n")) {
    return -1;
  }

  size_t used = strlen(reply->headers);
  int written = snprintf(reply->headers + used, sizeof reply->headers - used,
                         "%s: %s\r\n", NAMES[header], value);

  if (written < 0 || (size_t)written >= sizeof reply->headers - used) {
    reply->headers[used] = '\0';
    return -1;
  }

  return 0;
}

int cserve_header_has(const CSERVE_HTTPD_REPLY *reply, CSERVE_HEADER header) {
  if (header < 0 || header >= CSERVE_H_COUNT) {
    return 0;
  }

  size_t name_len = strlen(NAMES[header]);
  for (const char *line = reply->headers; *line;) {
    if (!strncasecmp(line, NAMES[header], name_len) && line[name_len] == ':') {
      return 1;
    }

    const char *line_end = strstr(line, "\r\n");
    if (!line_end) {
      break;
    }

    line = line_end + 2;
  }

  return 0;
}

const char *cserve_cache_value(CSERVE_CACHE cache) {
  return cache == CSERVE_CACHE_NO_STORE ? "no-store, private" : "no-cache";
}

/* RFC 9110's qdtext: HTAB, SP, and printable ASCII but '"' and '\\' */
static int qdtext(unsigned char ch) {
  return ch == '\t' || ch == ' ' || ch == '!' || (ch >= '#' && ch <= '[') ||
         (ch >= ']' && ch <= '~');
}

int cserve_basic_challenge(CSERVE_HTTPD_REPLY *reply, const char *realm) {
  if (!*realm) {
    return -1;
  }

  for (const unsigned char *cur = (const unsigned char *)realm; *cur; cur++) {
    if (!qdtext(*cur)) {
      return -1;
    }
  }

  char value[1024];
  int len = snprintf(value, sizeof value, "Basic realm=\"%s\"", realm);

  if (len < 0 || (size_t)len >= sizeof value) {
    return -1;
  }

  return cserve_header(reply, CSERVE_H_WWW_AUTHENTICATE, value);
}

int cserve_rawurlencode(const char *text, char *out, size_t cap) {
  static const char HEX[] = "0123456789ABCDEF";
  size_t out_len = 0;

  for (const unsigned char *cur = (const unsigned char *)text; *cur; cur++) {
    int keep = (*cur >= 'A' && *cur <= 'Z') || (*cur >= 'a' && *cur <= 'z') ||
               (*cur >= '0' && *cur <= '9') || *cur == '-' || *cur == '_' ||
               *cur == '.' || *cur == '~';
    if (out_len + (keep ? 1 : 3) >= cap) {
      return -1;
    }

    if (keep) {
      out[out_len++] = (char)*cur;
    }

    else {
      out[out_len++] = '%';
      out[out_len++] = HEX[*cur >> 4];
      out[out_len++] = HEX[*cur & 15];
    }
  }

  if (out_len >= cap) {
    return -1;
  }

  out[out_len] = '\0';
  return 0;
}
