/* strtod_l()/newlocale() are GNU/POSIX, not C11 */
#define _GNU_SOURCE

#include "json.h"

#include "arena.h"

#include "reading.h"

#include <locale.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_DEPTH 64

typedef struct {
  const char *p;
  const char *start;
  char *err;
  size_t err_cap;
  int failed;
} PARSER;

static void fail(PARSER *parser, const char *what) {
  if (parser->failed) {
    return;
  }

  parser->failed = 1;
  int line = 1;
  int col = 1;

  for (const char *cur = parser->start; cur < parser->p; cur++) {
    if (*cur == '\n') {
      line++;
      col = 1;
    }

    else {
      col++;
    }
  }

  snprintf(parser->err, parser->err_cap, "line %d, col %d: %s", line, col,
           what);
}

static void skip_ws(PARSER *parser) {
  while (*parser->p == ' ' || *parser->p == '\t' || *parser->p == '\n' ||
         *parser->p == '\r') {
    parser->p++;
  }
}

static int hex4(const char *text, unsigned *out) {
  *out = 0;
  for (int i = 0; i < 4; i++) {
    char ch = text[i];
    unsigned value;

    if (ch >= '0' && ch <= '9') {
      value = (unsigned)(ch - '0');
    }

    else if (ch >= 'a' && ch <= 'f') {
      value = (unsigned)(ch - 'a' + 10);
    }

    else if (ch >= 'A' && ch <= 'F') {
      value = (unsigned)(ch - 'A' + 10);
    }

    else {
      return 0;
    }

    *out = *out * 16 + value;
  }

  return 1;
}

/* cp as UTF-8 into out: how many bytes (a surrogate is U+FFFD's three) */
static int utf8(unsigned cp, char *out) {
  if (cp >= 0xD800 && cp <= 0xDFFF) {
    cp = 0xFFFD;
  }

  if (cp < 0x80) {
    out[0] = (char)cp;
    return 1;
  }

  if (cp < 0x800) {
    out[0] = (char)(0xC0 | cp >> 6);
    out[1] = (char)(0x80 | (cp & 0x3F));
    return 2;
  }

  if (cp < 0x10000) {
    out[0] = (char)(0xE0 | cp >> 12);
    out[1] = (char)(0x80 | ((cp >> 6) & 0x3F));
    out[2] = (char)(0x80 | (cp & 0x3F));

    return 3;
  }

  out[0] = (char)(0xF0 | cp >> 18);
  out[1] = (char)(0x80 | ((cp >> 12) & 0x3F));
  out[2] = (char)(0x80 | ((cp >> 6) & 0x3F));
  out[3] = (char)(0x80 | (cp & 0x3F));

  return 4;
}

/* the decoded string is never longer than its escaped source (a lone
 * surrogate's six bytes become three), so one allocation of the source
 * span is always enough */
static char *parse_string(PARSER *parser) {
  parser->p++; /* opening quote */
  const char *end = parser->p;

  while (*end && *end != '"') {
    end += (*end == '\\' && end[1]) ? 2 : 1;
  }

  if (*end != '"') {
    fail(parser, "unterminated string");
    return NULL;
  }

  char *out = malloc((size_t)(end - parser->p) + 1);
  if (!out) {
    fail(parser, "out of memory");
    return NULL;
  }

  size_t out_len = 0;
  while (parser->p < end) {
    char ch = *parser->p++;
    if ((unsigned char)ch < 0x20) {
      fail(parser, "raw control character in string");
      free(out);
      return NULL;
    }

    if (ch != '\\') {
      out[out_len++] = ch;
      continue;
    }

    char escape = *parser->p++;
    switch (escape) {
    case '"':
    case '\\':
    case '/':
      out[out_len++] = escape;
      break;
    case 'b':
      out[out_len++] = '\b';
      break;
    case 'f':
      out[out_len++] = '\f';
      break;
    case 'n':
      out[out_len++] = '\n';
      break;
    case 'r':
      out[out_len++] = '\r';
      break;
    case 't':
      out[out_len++] = '\t';
      break;
    case 'u': {
      unsigned cp;
      if (!hex4(parser->p, &cp)) {
        fail(parser, "bad \\u escape");
        free(out);
        return NULL;
      }

      parser->p += 4;
      unsigned lo;

      if (cp >= 0xD800 && cp <= 0xDBFF && parser->p[0] == '\\' &&
          parser->p[1] == 'u' && hex4(parser->p + 2, &lo) && lo >= 0xDC00 &&
          lo <= 0xDFFF) {
        cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
        parser->p += 6;
      }

      /* a C string would end at a NUL, silently dropping the rest */
      out_len += (size_t)utf8(cp ? cp : 0xFFFD, out + out_len);
      break;
    }

    default:
      fail(parser, "unknown escape in string");
      free(out);
      return NULL;
    }
  }

  out[out_len] = '\0';
  if (!cserve_utf8_valid(out, out_len)) {
    fail(parser, "a string that isn't UTF-8");
    free(out);
    return NULL;
  }

  parser->p = end + 1;
  return out;
}

static int digit(char ch) { return ch >= '0' && ch <= '9'; }

static size_t digits(const char *text) {
  size_t count = 0;
  while (digit(text[count])) {
    count++;
  }

  return count;
}

static void parse_value(PARSER *parser, CSERVE_JSON *value, int depth);

static int push_item(PARSER *parser, CSERVE_JSON *value, int *cap) {
  if (value->count == *cap) {
    int new_cap = *cap ? *cap * 2 : 4;
    CSERVE_JSON *items = realloc(value->items, (size_t)new_cap * sizeof *items);

    if (items) {
      value->items = items;
    }

    char **keys = value->type == CSERVE_JSON_OBJECT && items
                      ? realloc(value->keys, (size_t)new_cap * sizeof *keys)
                      : value->keys;
    if (!items || (value->type == CSERVE_JSON_OBJECT && !keys)) {
      fail(parser, "out of memory");
      return -1;
    }

    value->keys = keys;
    *cap = new_cap;
  }

  memset(&value->items[value->count], 0, sizeof value->items[0]);
  if (value->keys) {
    value->keys[value->count] = NULL;
  }

  value->count++;
  return 0;
}

static void parse_container(PARSER *parser, CSERVE_JSON *value, int depth) {
  int is_obj = *parser->p == '{';
  char close = is_obj ? '}' : ']';

  value->type = is_obj ? CSERVE_JSON_OBJECT : CSERVE_JSON_ARRAY;
  parser->p++;
  skip_ws(parser);

  if (*parser->p == close) {
    parser->p++;
    return;
  }

  int cap = 0;
  for (;;) {
    skip_ws(parser);
    if (push_item(parser, value, &cap) != 0) {
      return;
    }

    if (is_obj) {
      if (*parser->p != '"') {
        fail(parser, "expected a \"key\"");
        return;
      }

      char *key = parse_string(parser);
      value->keys[value->count - 1] = key;

      if (parser->failed) {
        return;
      }

      for (int i = 0; i < value->count - 1; i++) {
        if (strcmp(value->keys[i], key) == 0) {
          fail(parser, "a key said twice");
          return;
        }
      }

      skip_ws(parser);
      if (*parser->p != ':') {
        fail(parser, "expected ':' after key");
        return;
      }

      parser->p++;
    }

    parse_value(parser, &value->items[value->count - 1], depth + 1);
    if (parser->failed) {
      return;
    }

    skip_ws(parser);
    if (*parser->p == close) {
      parser->p++;
      return;
    }

    if (*parser->p != ',') {
      fail(parser, is_obj ? "expected ',' or '}'" : "expected ',' or ']'");
      return;
    }

    parser->p++;
  }
}

static void parse_number(PARSER *parser, CSERVE_JSON *value) {
  /* JSON's grammar first: strtod alone takes hex, inf, nan, 01 and 1. */
  const char *cur = parser->p + (*parser->p == '-');
  int ok = digit(*cur);

  cur += *cur == '0' ? 1 : digits(cur);
  ok = ok && !digit(*cur);

  if (ok && *cur == '.') {
    cur++;
    ok = digit(*cur);
    cur += digits(cur);
  }

  if (ok && (*cur == 'e' || *cur == 'E')) {
    cur += cur[1] == '+' || cur[1] == '-' ? 2 : 1;
    ok = digit(*cur);
    cur += digits(cur);
  }

  /* in the C locale: under a comma-decimal LC_NUMERIC plain strtod would
   * stop at the "." */
  locale_t c_locale = newlocale(LC_NUMERIC_MASK, "C", (locale_t)0);
  char *end = NULL;

  value->type = CSERVE_JSON_NUMBER;
  value->number = !ok        ? 0
                  : c_locale ? strtod_l(parser->p, &end, c_locale)
                             : strtod(parser->p, &end);

  if (c_locale) {
    freelocale(c_locale);
  }

  if (!ok || end != cur) {
    fail(parser, "invalid number");
  }

  else if (!isfinite(value->number)) {
    fail(parser, "number out of range");
  }

  else {
    parser->p = cur;
  }
}

static void parse_value(PARSER *parser, CSERVE_JSON *value, int depth) {
  if (depth > MAX_DEPTH) {
    fail(parser, "nesting too deep");
    return;
  }

  skip_ws(parser);
  char ch = *parser->p;

  if (ch == '{' || ch == '[') {
    parse_container(parser, value, depth);
  }

  else if (ch == '"') {
    value->type = CSERVE_JSON_STRING;
    value->string = parse_string(parser);
  }

  else if (strncmp(parser->p, "true", 4) == 0) {
    value->type = CSERVE_JSON_BOOL;
    value->boolean = 1;
    parser->p += 4;
  }

  else if (strncmp(parser->p, "false", 5) == 0) {
    value->type = CSERVE_JSON_BOOL;
    parser->p += 5;
  }

  else if (strncmp(parser->p, "null", 4) == 0) {
    value->type = CSERVE_JSON_NULL;
    parser->p += 4;
  }

  else if (ch == '-' || digit(ch)) {
    parse_number(parser, value);
  }

  else {
    fail(parser, ch ? "unexpected character" : "unexpected end of input");
  }
}

CSERVE_JSON *cserve_json_parse(const char *text, char *err, size_t err_cap) {
  PARSER parser = {.p = text, .start = text, .err = err, .err_cap = err_cap};
  CSERVE_JSON *root = calloc(1, sizeof *root);

  if (!root) {
    snprintf(err, err_cap, "out of memory");
    return NULL;
  }

  parse_value(&parser, root, 0);
  skip_ws(&parser);

  if (!parser.failed && *parser.p) {
    fail(&parser, "trailing content after the top-level value");
  }

  if (parser.failed) {
    cserve_json_free(root);
    return NULL;
  }

  return root;
}

static void free_inner(CSERVE_JSON *value) {
  free(value->string);
  for (int i = 0; i < value->count; i++) {
    free_inner(&value->items[i]);
    if (value->keys) {
      free(value->keys[i]);
    }
  }

  free(value->items);
  free(value->keys);
}

void cserve_json_free(CSERVE_JSON *value) {
  if (value) {
    free_inner(value);
    free(value);
  }
}

const CSERVE_JSON *cserve_json_get(const CSERVE_JSON *value, const char *key) {
  if (!value || value->type != CSERVE_JSON_OBJECT) {
    return NULL;
  }

  for (int i = 0; i < value->count; i++) {
    if (value->keys[i] && strcmp(value->keys[i], key) == 0) {
      return &value->items[i];
    }
  }

  return NULL;
}

const char *cserve_json_str(const CSERVE_JSON *value) {
  return value && value->type == CSERVE_JSON_STRING ? value->string : NULL;
}

int cserve_json_whole(const CSERVE_JSON *value, long long lo, long long hi,
                      long long *out) {
  if (!value || value->type != CSERVE_JSON_NUMBER ||
      value->number != floor(value->number) || value->number < (double)lo ||
      value->number > (double)hi) {
    return -1;
  }

  *out = (long long)value->number;
  return 0;
}

/* --- writing --- */

long cserve_json_quote(const char *text, char *out, size_t cap) {
  size_t out_len = 0;
  if (cap < 3) {
    return -1;
  }

  out[out_len++] = '"';
  for (const unsigned char *cur = (const unsigned char *)text; *cur; cur++) {
    char esc[8];
    size_t esc_len;

    if (*cur == '"' || *cur == '\\') {
      esc[0] = '\\';
      esc[1] = (char)*cur;
      esc_len = 2;
    }

    else if (*cur < 0x20 || *cur == 0x7f) {
      esc_len = (size_t)snprintf(esc, sizeof esc, "\\u%04x", *cur);
    }

    else {
      esc[0] = (char)*cur;
      esc_len = 1;
    }

    if (out_len + esc_len + 2 > cap) {
      return -1;
    }

    memcpy(out + out_len, esc, esc_len);
    out_len += esc_len;
  }

  out[out_len++] = '"';
  out[out_len] = '\0';
  return (long)out_len;
}

const char *cserve_json_string(CSERVE_ARENA *arena, const char *text) {
  size_t cap = strlen(text) * 6 + 3; /* every byte \u00XX at worst */
  char *out = cserve_arena_alloc(arena, cap);

  if (!out || cserve_json_quote(text, out, cap) < 0) {
    return "\"\"";
  }

  return out;
}
