#include "reading.h"

#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>

/* PHP's trim(): what it takes off both ends by default */
static int trimmed(unsigned char ch) {
  return ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' || ch == '\0' ||
         ch == '\v';
}

/* [*from, *to) with trim()'s characters off both ends */
static void trim(const char **from, const char **to) {
  while (*from < *to && trimmed((unsigned char)**from)) {
    (*from)++;
  }

  while (*to > *from && trimmed((unsigned char)(*to)[-1])) {
    (*to)--;
  }
}

static int lower(int ch) { return ch >= 'A' && ch <= 'Z' ? ch + 32 : ch; }

static int digit(int ch) { return ch >= '0' && ch <= '9'; }

int cserve_utf8_valid(const char *text, size_t len) {
  const unsigned char *cur = (const unsigned char *)text;
  const unsigned char *end = cur + len;

  while (cur < end) {
    unsigned lead = *cur;
    if (lead < 0x80) {
      cur++;
      continue;
    }

    size_t char_len = lead >= 0xC2 && lead <= 0xDF   ? 2
                      : lead >= 0xE0 && lead <= 0xEF ? 3
                      : lead >= 0xF0 && lead <= 0xF4 ? 4
                                                     : 0;
    if (!char_len || (size_t)(end - cur) < char_len) {
      return 0;
    }

    for (size_t i = 1; i < char_len; i++) {
      if ((cur[i] & 0xC0) != 0x80) {
        return 0;
      }
    }

    /* the second byte's range is what rules out overlong forms, the
     * surrogates and what's past U+10FFFF */
    if ((lead == 0xE0 && cur[1] < 0xA0) || (lead == 0xED && cur[1] > 0x9F) ||
        (lead == 0xF0 && cur[1] < 0x90) || (lead == 0xF4 && cur[1] > 0x8F)) {
      return 0;
    }

    cur += char_len;
  }

  return 1;
}

static int hex(int ch) {
  return digit(ch)                              ? ch - '0'
         : lower(ch) >= 'a' && lower(ch) <= 'f' ? lower(ch) - 'a' + 10
                                                : -1;
}

/* [from, to) decoded into out (cap bytes, NUL-terminated): its length, or -1
 * if it doesn't fit. rawurldecode(str_replace('+', ' ', ...)) */
static long decode(const char *from, const char *to, char *out, size_t cap) {
  size_t out_len = 0;
  for (const char *cur = from; cur < to; cur++) {
    int ch = (unsigned char)*cur;
    if (ch == '+') {
      ch = ' ';
    }

    else if (ch == '%' && to - cur >= 3 && hex(cur[1]) >= 0 &&
             hex(cur[2]) >= 0) {
      ch = hex(cur[1]) * 16 + hex(cur[2]);
      cur += 2;
    }

    if (out_len + 1 >= cap) {
      return -1;
    }

    out[out_len++] = (char)ch;
  }

  out[out_len] = '\0';
  return (long)out_len;
}

int cserve_query_get(const char *query, const char *name, char *out, size_t cap,
                     char *err, size_t err_cap) {
  char name_buf[4096];
  char value_buf[4096];
  int found = 0;

  if (cap) {
    out[0] = '\0';
  }

  for (const char *cur = query ? query : ""; *cur;) {
    const char *end = cur + strcspn(cur, "&");
    if (end > cur) {
      const char *equals = memchr(cur, '=', (size_t)(end - cur));
      const char *name_end = equals ? equals : end;
      const char *value_begin = equals ? equals + 1 : end;
      long name_len = decode(cur, name_end, name_buf, sizeof name_buf);
      long value_len = decode(value_begin, end, value_buf, sizeof value_buf);

      if (name_len < 0 || value_len < 0) {
        snprintf(err, err_cap, "a query parameter too long to read");
        return -1;
      }

      if (!cserve_utf8_valid(name_buf, (size_t)name_len) ||
          !cserve_utf8_valid(value_buf, (size_t)value_len)) {
        snprintf(err, err_cap, "something sent does not decode to UTF-8");
        return -1;
      }

      if ((size_t)name_len == strlen(name) &&
          !memcmp(name_buf, name, (size_t)name_len)) {
        if (found) {
          snprintf(err, err_cap, "'%s' was sent more than once", name);
          return -1;
        }

        if ((size_t)value_len >= cap) {
          snprintf(err, err_cap, "'%s' is too long", name);
          return -1;
        }

        memcpy(out, value_buf, (size_t)value_len + 1);
        found = 1;
      }
    }

    cur = *end ? end + 1 : end;
  }

  return found ? 0 : 1;
}

int cserve_cookie_get(const char *cookie, const char *name, char *out,
                      size_t cap) {
  size_t name_len = strlen(name);
  for (const char *cur = cookie ? cookie : "";;) {
    const char *end = cur + strcspn(cur, ";");
    const char *equals = memchr(cur, '=', (size_t)(end - cur));

    if (equals) {
      const char *name_begin = cur;
      const char *name_end = equals;

      trim(&name_begin, &name_end);
      if ((size_t)(name_end - name_begin) == name_len &&
          !memcmp(name_begin, name, name_len)) {
        const char *value_begin = equals + 1;
        const char *value_end = end;

        trim(&value_begin, &value_end);
        if (value_end - value_begin >= 2 && *value_begin == '"' &&
            value_end[-1] == '"') {
          value_begin++;
          value_end--;
        }

        if ((size_t)(value_end - value_begin) >= cap) {
          return -1;
        }

        memcpy(out, value_begin, (size_t)(value_end - value_begin));
        out[value_end - value_begin] = '\0';
        return 0;
      }
    }

    if (!*end) {
      return 1;
    }

    cur = end + 1;
  }
}

/* a weight's text (spaces gone, lower-cased) in thousandths, or -1 past
 * QualityValue's grammar: 0, 0.d{0,3}, 1, 1.0{0,3} */
static int weight(const char *text, size_t len) {
  if (!len || (text[0] != '0' && text[0] != '1')) {
    return -1;
  }

  int thousandths = (text[0] - '0') * 1000;
  if (len == 1) {
    return thousandths;
  }

  if (text[1] != '.' || len > 5) {
    return -1;
  }

  int scale = 100;
  for (size_t i = 2; i < len; i++, scale /= 10) {
    if (!digit(text[i]) || (text[0] == '1' && text[i] != '0')) {
      return -1;
    }

    thousandths += (text[i] - '0') * scale;
  }

  return thousandths;
}

/* an entry's parameters [from, to) (each after a ';'): its weight in
 * thousandths, 1000 when none says, -1 when one past the grammar does --
 * the last q= said is the one that counts */
static int entry_weight(const char *from, const char *to) {
  int thousandths = 1000;
  while (from < to) {
    const char *param_end = memchr(from, ';', (size_t)(to - from));
    param_end = param_end ? param_end : to;
    char buf[64];
    size_t len = 0;
    int whole = 1;

    for (const char *cur = from; cur < param_end; cur++) {
      if (*cur == ' ') {
        continue;
      }

      if (len < sizeof buf) {
        buf[len++] = (char)lower((unsigned char)*cur);
      }

      else {
        whole = 0;
      }
    }

    if (len >= 2 && buf[0] == 'q' && buf[1] == '=') {
      int given = whole ? weight(buf + 2, len - 2) : -1;
      if (given < 0) {
        return -1;
      }

      thousandths = given;
    }

    from = param_end < to ? param_end + 1 : to;
  }

  return thousandths;
}

#define OFFERED_MAX 16

int cserve_accept_language(const char *header, const char *const *offered,
                           int noffered) {
  /* what each offered language and "*" are worth: -1 not named */
  int worth[OFFERED_MAX + 1];
  noffered = noffered > OFFERED_MAX ? OFFERED_MAX : noffered;

  for (int i = 0; i <= noffered; i++) {
    worth[i] = -1;
  }

  for (const char *entry = header ? header : "";;) {
    const char *end = entry + strcspn(entry, ",");
    const char *semi = memchr(entry, ';', (size_t)(end - entry));
    const char *range_begin = entry;
    const char *range_end = semi ? semi : end;
    trim(&range_begin, &range_end);
    int quality = entry_weight(semi ? semi + 1 : end, end);
    /* the primary subtag: "*", or 1-8 letters */
    const char *primary_end =
        memchr(range_begin, '-', (size_t)(range_end - range_begin));
    primary_end = primary_end ? primary_end : range_end;
    size_t len = (size_t)(primary_end - range_begin);
    int ok = quality >= 0 && range_end > range_begin && len >= 1 && len <= 8;

    for (const char *cur = range_begin; ok && cur < primary_end; cur++) {
      int ch = lower((unsigned char)*cur);
      ok = (ch >= 'a' && ch <= 'z') || (len == 1 && ch == '*');
    }

    if (ok) {
      int slot = -1;
      if (len == 1 && *range_begin == '*') {
        slot = noffered;
      }

      for (int i = 0; i < noffered && slot < 0; i++) {
        if (strlen(offered[i]) == len &&
            !strncasecmp(offered[i], range_begin, len)) {
          slot = i;
        }
      }

      if (slot >= 0 && quality > worth[slot]) {
        worth[slot] = quality;
      }
    }

    if (!*end) {
      break;
    }

    entry = end + 1;
  }

  int best = 0;
  int best_worth = 0;

  for (int i = 0; i < noffered; i++) {
    int value = worth[i] >= 0          ? worth[i]
                : worth[noffered] >= 0 ? worth[noffered]
                                       : 0;
    if (value > best_worth) {
      best = i;
      best_worth = value;
    }
  }

  return best;
}

int cserve_etag_matches(const char *if_none_match, const char *fingerprint) {
  if (!if_none_match) {
    return 0;
  }

  const char *from = if_none_match;
  const char *to = from + strlen(from);

  trim(&from, &to);
  if (to - from == 1 && *from == '*') {
    return 1;
  }

  static const char *const SUFFIX[] = {"-gzip", "-br", "-deflate"};
  size_t fingerprint_len = strlen(fingerprint);

  for (const char *cur = if_none_match; (cur = strchr(cur, '"'));) {
    const char *open = cur + 1;
    const char *close = strchr(open, '"');

    if (!close) {
      break;
    }

    size_t tag_len = (size_t)(close - open);
    for (size_t i = 0; i < sizeof SUFFIX / sizeof *SUFFIX; i++) {
      size_t suffix_len = strlen(SUFFIX[i]);
      if (tag_len >= suffix_len &&
          !memcmp(close - suffix_len, SUFFIX[i], suffix_len)) {
        tag_len -= suffix_len;
        break;
      }
    }

    if (tag_len == fingerprint_len &&
        !memcmp(open, fingerprint, fingerprint_len)) {
      return 1;
    }

    cur = close + 1;
  }

  return 0;
}

int cserve_requested_xhr(const CSERVE_HTTPD_REQ *req) {
  const char *value = cserve_httpd_header(req, "X-Requested-With");
  return value && !strcasecmp(value, "XMLHttpRequest");
}

/* the digits at *cur as a number, *cur moved past them: 0, or -1 past what a
 * long long holds (PHP's 0 + "..." turning into a float) */
static int number(const char **cur, const char *end, long long *out) {
  long long value = 0;
  for (; *cur < end && digit(**cur); (*cur)++) {
    int last = **cur - '0';
    if (value > (LLONG_MAX - last) / 10) {
      return -1;
    }

    value = value * 10 + last;
  }

  *out = value;
  return 0;
}

CSERVE_RANGE cserve_range(const char *header, long long size, long long *first,
                          long long *last) {
  if (!header) {
    return CSERVE_RANGE_NONE;
  }

  const char *cur = header;
  const char *end = cur + strlen(cur);

  trim(&cur, &end);
  if (end - cur < 6 || strncasecmp(cur, "bytes=", 6)) {
    return CSERVE_RANGE_NONE;
  }

  cur += 6;
  long long from;
  long long to;

  if (cur < end && *cur == '-') {
    const char *digits_begin = ++cur;
    if (number(&cur, end, &from) != 0 || cur == digits_begin || cur != end) {
      return CSERVE_RANGE_NONE;
    }

    if (from == 0) {
      return CSERVE_RANGE_UNSATISFIED;
    }

    if (size == 0) {
      return CSERVE_RANGE_NONE;
    }

    *first = size - from > 0 ? size - from : 0;
    *last = size - 1;
    return CSERVE_RANGE_PARTIAL;
  }

  const char *digits_begin = cur;
  if (number(&cur, end, &from) != 0 || cur == digits_begin || cur == end ||
      *cur++ != '-') {
    return CSERVE_RANGE_NONE;
  }

  digits_begin = cur;
  if (number(&cur, end, &to) != 0 || cur != end) {
    return CSERVE_RANGE_NONE;
  }

  int open = cur == digits_begin;
  if (!open && to < from) {
    return CSERVE_RANGE_NONE;
  }

  to = open || to > size - 1 ? size - 1 : to;
  if (from > to || from >= size || size <= 0) {
    return CSERVE_RANGE_UNSATISFIED;
  }

  *first = from;
  *last = to;
  return CSERVE_RANGE_PARTIAL;
}

/* a base64 digit's value, -1 for the whitespace strict base64_decode()
 * steps over, -2 for anything else */
static int b64(unsigned char ch) {
  if (ch >= 'A' && ch <= 'Z') {
    return ch - 'A';
  }

  if (ch >= 'a' && ch <= 'z') {
    return ch - 'a' + 26;
  }

  if (ch >= '0' && ch <= '9') {
    return ch - '0' + 52;
  }

  if (ch == '+' || ch == '/') {
    return ch == '+' ? 62 : 63;
  }

  return ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' ? -1 : -2;
}

/* text[0, len) through base64_decode($s, true) into out (len bytes hold it):
 * its length, or -1 where PHP answers false */
static long b64_strict(const char *text, size_t len, unsigned char *out) {
  size_t nsymbols = 0;
  size_t pad = 0;
  size_t out_len = 0;

  for (size_t k = 0; k < len; k++) {
    if (text[k] == '=') {
      pad++;
      continue;
    }

    int value = b64((unsigned char)text[k]);
    if (value == -1) {
      continue;
    }

    if (value == -2 || pad) {
      return -1;
    }

    switch (nsymbols % 4) {
    case 0:
      out[out_len] = (unsigned char)(value << 2);
      break;
    case 1:
      out[out_len++] |= (unsigned char)(value >> 4);
      out[out_len] = (unsigned char)((value & 0x0f) << 4);
      break;
    case 2:
      out[out_len++] |= (unsigned char)(value >> 2);
      out[out_len] = (unsigned char)((value & 0x03) << 6);
      break;
    default:
      out[out_len++] |= (unsigned char)value;
      break;
    }

    nsymbols++;
  }

  if (nsymbols % 4 == 1 || (pad && (pad > 2 || (nsymbols + pad) % 4 != 0))) {
    return -1;
  }

  return (long)out_len;
}

int cserve_basic_credentials(const char *authorization, char *user,
                             size_t user_cap, char *pass, size_t pass_cap) {
  user[0] = pass[0] = '\0';
  if (!authorization || strncasecmp(authorization, "basic ", 6) != 0) {
    return 1;
  }

  const char *encoded = authorization + 5;
  while (*encoded == ' ') {
    encoded++;
  }

  size_t encoded_len = strlen(encoded);
  unsigned char buf[1024];

  if (encoded_len > sizeof buf) {
    return 1;
  }

  long len = b64_strict(encoded, encoded_len, buf);
  if (len < 0 || memchr(buf, '\0', (size_t)len)) {
    return 1;
  }

  const unsigned char *colon = memchr(buf, ':', (size_t)len);
  size_t user_len = colon ? (size_t)(colon - buf) : (size_t)len;
  size_t pass_len = colon ? (size_t)len - user_len - 1 : 0;

  if (user_len >= user_cap || pass_len >= pass_cap) {
    return 1;
  }

  memcpy(user, buf, user_len);
  user[user_len] = '\0';
  memcpy(pass, colon ? colon + 1 : buf, pass_len);
  pass[pass_len] = '\0';

  return 0;
}

long cserve_b64url_decode(const char *text, unsigned char *out, size_t cap) {
  size_t len = strlen(text);
  size_t out_len = 0;

  if (len % 4 == 1) {
    return -1;
  }

  unsigned pending = 0;
  int bits = 0;

  for (size_t i = 0; i < len; i++) {
    char ch = text[i];
    int value = ch >= 'A' && ch <= 'Z'   ? ch - 'A'
                : ch >= 'a' && ch <= 'z' ? ch - 'a' + 26
                : ch >= '0' && ch <= '9' ? ch - '0' + 52
                : ch == '-'              ? 62
                : ch == '_'              ? 63
                                         : -1;

    if (value < 0) {
      return -1;
    }

    pending = (pending << 6 | (unsigned)value) & 0xffffff;
    bits += 6;

    if (bits >= 8) {
      bits -= 8;
      if (out_len == cap) {
        return -1;
      }

      out[out_len++] = (unsigned char)(pending >> bits);
    }
  }

  /* what's left over must be zero bits: one spelling per value */
  if (bits && (pending & ((1u << bits) - 1))) {
    return -1;
  }

  return (long)out_len;
}
