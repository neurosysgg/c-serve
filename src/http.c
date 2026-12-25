/* strncasecmp() is POSIX, not C11 */
#define _POSIX_C_SOURCE 200809L
#include "http.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

/* --- URLs --- */

/* what may stand in a URL we send: printable ASCII, no space (the caller
 * percent-encodes the rest) */
static int url_char_ok(unsigned char ch) { return ch > 0x20 && ch < 0x7f; }

int cserve_url_parse(const char *url, CSERVE_URL *parsed, char *err,
                     size_t err_cap) {
  memset(parsed, 0, sizeof *parsed);
  const char *rest;

  if (!strncasecmp(url, "https://", 8)) {
    parsed->tls = 1;
    rest = url + 8;
  }

  else if (!strncasecmp(url, "http://", 7)) {
    rest = url + 7;
  }

  else {
    snprintf(err, err_cap, "not an http(s) URL");
    return -1;
  }

  for (const char *cur = rest; *cur; cur++) {
    if (!url_char_ok((unsigned char)*cur)) {
      snprintf(err, err_cap, "a space or non-ASCII byte in the URL");
      return -1;
    }
  }

  size_t authority_len = strcspn(rest, "/?#");
  const char *host = rest;
  const char *port = NULL;
  size_t host_len;

  if (memchr(rest, '@', authority_len)) {
    snprintf(err, err_cap, "a user in the URL");
    return -1;
  }

  if (*rest == '[') {
    const char *close = memchr(rest, ']', authority_len);
    if (!close) {
      snprintf(err, err_cap, "an unclosed [ in the URL's host");
      return -1;
    }

    host = rest + 1;
    host_len = (size_t)(close - host);

    if (close + 1 < rest + authority_len) {
      if (close[1] != ':') {
        snprintf(err, err_cap, "junk after the URL's ]");
        return -1;
      }

      port = close + 2;
    }
  }

  else {
    const char *colon = memchr(rest, ':', authority_len);
    host_len = colon ? (size_t)(colon - rest) : authority_len;
    port = colon ? colon + 1 : NULL;
  }

  if (host_len == 0 || host_len >= sizeof parsed->host) {
    snprintf(err, err_cap,
             host_len ? "the URL's host is too long" : "no host in the URL");
    return -1;
  }

  memcpy(parsed->host, host, host_len);
  if (port) {
    size_t port_len = (size_t)(rest + authority_len - port);
    long number = 0;

    for (size_t i = 0; i < port_len; i++) {
      if (port[i] < '0' || port[i] > '9' ||
          (number = number * 10 + (port[i] - '0')) > 65535) {
        snprintf(err, err_cap, "a bad port in the URL");
        return -1;
      }
    }

    if (port_len == 0 || number == 0) {
      snprintf(err, err_cap, "a bad port in the URL");
      return -1;
    }

    snprintf(parsed->port, sizeof parsed->port, "%hu", (unsigned short)number);
  }

  else {
    snprintf(parsed->port, sizeof parsed->port, "%s",
             parsed->tls ? "443" : "80");
  }

  const char *path = rest + authority_len;
  size_t path_len = strcspn(path, "#");

  if (path_len + 2 > sizeof parsed->path) {
    snprintf(err, err_cap, "the URL is too long");
    return -1;
  }

  if (*path != '/') {
    parsed->path[0] = '/';
    memcpy(parsed->path + 1, path, path_len);
  }

  else {
    memcpy(parsed->path, path, path_len);
  }

  return 0;
}

int cserve_url_resolve(const CSERVE_URL *base, const char *location,
                       CSERVE_URL *parsed, char *err, size_t err_cap) {
  if (!strncasecmp(location, "https://", 8) ||
      !strncasecmp(location, "http://", 7)) {
    return cserve_url_parse(location, parsed, err, err_cap);
  }

  char url[sizeof parsed->path + sizeof parsed->host + 64];
  const char *scheme = base->tls ? "https" : "http";

  if (location[0] == '/' && location[1] == '/') {
    snprintf(url, sizeof url, "%s:%s", scheme, location);
    return cserve_url_parse(url, parsed, err, err_cap);
  }

  int base_len = snprintf(url, sizeof url, "%s://%s%s%s:%s", scheme,
                          strchr(base->host, ':') ? "[" : "", base->host,
                          strchr(base->host, ':') ? "]" : "", base->port);
  size_t at = (size_t)base_len;

  if (location[0] != '/') {
    /* relative: from the base path's folder */
    size_t dir = strcspn(base->path, "?");
    while (dir > 0 && base->path[dir - 1] != '/') {
      dir--;
    }

    if (at + dir >= sizeof url) {
      snprintf(err, err_cap, "the redirect is too long");
      return -1;
    }

    memcpy(url + at, base->path, dir);
    at += dir;
  }

  if (at + strlen(location) >= sizeof url) {
    snprintf(err, err_cap, "the redirect is too long");
    return -1;
  }

  strcpy(url + at, location);
  return cserve_url_parse(url, parsed, err, err_cap);
}

int cserve_url_format(const CSERVE_URL *url, char *out, size_t cap) {
  int is_v6 = strchr(url->host, ':') != NULL;
  int is_default = !strcmp(url->port, url->tls ? "443" : "80");
  int len =
      snprintf(out, cap, "%s://%s%s%s%s%s%s", url->tls ? "https" : "http",
               is_v6 ? "[" : "", url->host, is_v6 ? "]" : "",
               is_default ? "" : ":", is_default ? "" : url->port, url->path);

  return len > 0 && (size_t)len < cap ? 0 : -1;
}

/* --- the request --- */

typedef struct {
  char *s;
  size_t len, cap;
  int oom;
} OUT;

static void out_add(OUT *out, const char *text, size_t len) {
  if (out->oom) {
    return;
  }

  if (out->len + len + 1 > out->cap) {
    size_t cap = out->cap ? out->cap : 512;
    while (cap < out->len + len + 1) {
      cap *= 2;
    }

    char *grown = realloc(out->s, cap);
    if (!grown) {
      out->oom = 1;
      return;
    }

    out->s = grown;
    out->cap = cap;
  }

  memcpy(out->s + out->len, text, len);
  out->len += len;
  out->s[out->len] = '\0';
}

static void out_str(OUT *out, const char *text) {
  out_add(out, text, strlen(text));
}

static int has_crlf(const char *text) { return text && strpbrk(text, "\r\n"); }

int cserve_http_req_has(const CSERVE_HTTP_REQ *req, const char *name) {
  size_t name_len = strlen(name);
  for (const char *const *header = req->headers; header && *header; header++) {
    if (!strncasecmp(*header, name, name_len) && (*header)[name_len] == ':') {
      return 1;
    }
  }

  return 0;
}

int cserve_http_format(const CSERVE_HTTP_REQ *req, const CSERVE_URL *url,
                       int coded, char **out, size_t *len) {
  const char *method = req->method ? req->method : "GET";
  if (has_crlf(method) || strchr(method, ' ') || has_crlf(req->content_type) ||
      has_crlf(req->agent)) {
    return -1;
  }

  for (const char *const *header = req->headers; header && *header; header++) {
    if (has_crlf(*header)) {
      return -1;
    }
  }

  OUT request = {0};
  out_str(&request, method);
  out_str(&request, " ");
  out_str(&request, url->path);
  out_str(&request, " HTTP/1.1\r\nHost: ");
  int is_v6 = strchr(url->host, ':') != NULL;

  out_str(&request, is_v6 ? "[" : "");
  out_str(&request, url->host);
  out_str(&request, is_v6 ? "]" : "");

  if (strcmp(url->port, url->tls ? "443" : "80")) {
    out_str(&request, ":");
    out_str(&request, url->port);
  }

  out_str(&request, "\r\nUser-Agent: ");
  out_str(&request, req->agent ? req->agent : CSERVE_HTTP_AGENT);
  out_str(&request, "\r\n");

  if (!cserve_http_req_has(req, "Accept")) {
    out_str(&request, "Accept: */*\r\n");
  }

  if (!cserve_http_req_has(req, "Accept-Encoding")) {
    out_str(&request, coded ? "Accept-Encoding: gzip, deflate\r\n"
                            : "Accept-Encoding: identity\r\n");
  }

  for (const char *const *header = req->headers; header && *header; header++) {
    out_str(&request, *header);
    out_str(&request, "\r\n");
  }

  if (req->body || strcmp(method, "GET")) {
    char length_line[64];
    if (req->content_type) {
      out_str(&request, "Content-Type: ");
      out_str(&request, req->content_type);
      out_str(&request, "\r\n");
    }

    snprintf(length_line, sizeof length_line, "Content-Length: %zu\r\n",
             req->body ? req->body_len : 0);
    out_str(&request, length_line);
  }

  out_str(&request, "\r\n");
  if (req->body) {
    out_add(&request, req->body, req->body_len);
  }

  if (request.oom) {
    free(request.s);
    return -1;
  }

  *out = request.s;
  *len = request.len;
  return 0;
}

/* --- the reply --- */

/* the end of the line starting at from (its '\n', CR before it or not), or
 * NULL if there's none before end */
static const char *line_end(const char *from, const char *end) {
  return memchr(from, '\n', (size_t)(end - from));
}

/* the length of the line from..newline without its CR */
static size_t line_len(const char *from, const char *newline) {
  size_t len = (size_t)(newline - from);
  return len && from[len - 1] == '\r' ? len - 1 : len;
}

static int header_in(const char *headers, size_t headers_len, const char *name,
                     char *value, size_t cap) {
  size_t name_len = strlen(name);
  const char *line = headers;
  const char *end = headers + headers_len;

  while (line < end) {
    const char *newline = line_end(line, end);
    const char *line_stop = newline ? newline : end;
    size_t len = newline ? line_len(line, newline) : (size_t)(end - line);

    if (len > name_len && line[name_len] == ':' &&
        !strncasecmp(line, name, name_len)) {
      const char *value_begin = line + name_len + 1;
      const char *value_end = line + len;

      while (value_begin < value_end &&
             (*value_begin == ' ' || *value_begin == '\t')) {
        value_begin++;
      }

      while (value_end > value_begin &&
             (value_end[-1] == ' ' || value_end[-1] == '\t')) {
        value_end--;
      }

      if ((size_t)(value_end - value_begin) >= cap) {
        return 0;
      }

      memcpy(value, value_begin, (size_t)(value_end - value_begin));
      value[value_end - value_begin] = '\0';
      return 1;
    }

    line = line_stop + 1;
  }

  return 0;
}

int cserve_http_header(const CSERVE_HTTP_PARSED *parsed, const char *name,
                       char *value, size_t cap) {
  return header_in(parsed->headers, parsed->headers_len, name, value, cap);
}

int cserve_http_reply_header(const CSERVE_HTTP_REPLY *reply, const char *name,
                             char *value, size_t cap) {
  return reply->headers &&
         header_in(reply->headers, reply->headers_len, name, value, cap);
}

/* --- decoding a reply as it arrives --- */

#define HEAD_MAX 65536

enum {
  D_HEAD,
  D_LEN,
  D_CLOSE,
  D_CSIZE,
  D_CDATA,
  D_CCR,
  D_CLF,
  D_TRAIL,
  D_DONE
};

void cserve_http_dec_init(CSERVE_HTTP_DEC *decoder) {
  memset(decoder, 0, sizeof *decoder);
  decoder->state = D_HEAD;
}

void cserve_http_dec_free(CSERVE_HTTP_DEC *decoder) {
  free(decoder->head);
  decoder->head = NULL;
}

/* whether the comma-separated list holds token (case-insensitive) */
static int has_token(const char *list, const char *token) {
  size_t token_len = strlen(token);
  for (const char *cur = list; *cur;) {
    cur += strspn(cur, " \t,");
    size_t len = strcspn(cur, " \t,");

    if (len == token_len && !strncasecmp(cur, token, token_len)) {
      return 1;
    }

    cur += len;
  }

  return 0;
}

/* HTTP/1.x NNN[ reason] */
static int status_line(const char *line, size_t len) {
  if (len < 12 || strncmp(line, "HTTP/1.", 7) || line[7] < '0' ||
      line[7] > '9' || line[8] != ' ' || line[9] < '1' || line[9] > '9' ||
      line[10] < '0' || line[10] > '9' || line[11] < '0' || line[11] > '9' ||
      (len > 12 && line[12] != ' ')) {
    return -1;
  }

  return (line[9] - '0') * 100 + (line[10] - '0') * 10 + (line[11] - '0');
}

/* the head is complete: an interim reply dropped (0, more head wanted),
 * or the body's framing chosen (0), or -1 with why in err */
static int head_done(CSERVE_HTTP_DEC *decoder, char *err, size_t err_cap) {
  if (decoder->status >= 100 && decoder->status < 200 &&
      decoder->status != 101) {
    decoder->head_len = 0;
    decoder->status = 0;
    decoder->head_at = decoder->fed;

    return 0;
  }

  const char *newline = memchr(decoder->head, '\n', decoder->head_len);
  decoder->headers = newline + 1;
  decoder->headers_len =
      (size_t)(decoder->head + decoder->head_len - decoder->headers);
  char value[64];

  /* the connection stays open for the next request: HTTP/1.1's default,
   * HTTP/1.0's only when it says so */
  decoder->keep = decoder->head[7] != '0';
  if (header_in(decoder->headers, decoder->headers_len, "Connection", value,
                sizeof value)) {
    if (has_token(value, "close")) {
      decoder->keep = 0;
    }

    else if (has_token(value, "keep-alive")) {
      decoder->keep = 1;
    }
  }

  if (decoder->no_body || decoder->status < 200 || decoder->status == 204 ||
      decoder->status == 304) {
    decoder->state = D_DONE;
  }

  else if (header_in(decoder->headers, decoder->headers_len,
                     "Transfer-Encoding", value, sizeof value)) {
    for (char *cur = value; *cur; cur++) {
      *cur = (char)(*cur >= 'A' && *cur <= 'Z' ? *cur + 32 : *cur);
    }

    decoder->state = strstr(value, "chunked") ? D_CSIZE : D_CLOSE;
  }

  else if (header_in(decoder->headers, decoder->headers_len, "Content-Length",
                     value, sizeof value)) {
    char *value_end;
    errno = 0;
    unsigned long long length = strtoull(value, &value_end, 10);

    if (value[0] < '0' || value[0] > '9' || *value_end || errno) {
      snprintf(err, err_cap, "a bad Content-Length");
      return -1;
    }

    decoder->left = length;
    decoder->state = length ? D_LEN : D_DONE;
  }

  else {
    decoder->state = D_CLOSE;
  }

  if (decoder->on_head && decoder->on_head(decoder)) {
    decoder->stopped = 1;
  }

  return 0;
}

/* one byte of the head (it's small: a byte at a time keeps the line
 * bookkeeping simple): 0, or -1 with why in err */
static int head_byte(CSERVE_HTTP_DEC *decoder, char ch, char *err,
                     size_t err_cap) {
  if (decoder->head_len == decoder->head_cap) {
    if (decoder->head_cap >= HEAD_MAX) {
      snprintf(err, err_cap, "the reply's headers are over %d bytes", HEAD_MAX);
      return -1;
    }

    size_t cap = decoder->head_cap ? decoder->head_cap * 2 : 1024;
    char *grown = realloc(decoder->head, cap);

    if (!grown) {
      snprintf(err, err_cap, "out of memory");
      return -1;
    }

    decoder->head = grown;
    decoder->head_cap = cap;
  }

  decoder->head[decoder->head_len++] = ch;
  decoder->fed++;

  if (ch != '\n') {
    return 0;
  }

  /* a line ended: the one from after the previous '\n' */
  size_t at = decoder->head_len - 1;
  while (at > 0 && decoder->head[at - 1] != '\n') {
    at--;
  }

  const char *line = decoder->head + at;
  size_t len = line_len(line, decoder->head + decoder->head_len - 1);

  if (at == 0) {
    decoder->status = status_line(line, len);
    if (decoder->status < 0) {
      decoder->status = 0;
      snprintf(err, err_cap, "not an HTTP reply");
      return -1;
    }

    return 0;
  }

  return len == 0 ? head_done(decoder, err, err_cap) : 0;
}

/* a chunk's size line (without its LF): 0, or -1 with why in err */
static int chunk_size(CSERVE_HTTP_DEC *decoder, char *err, size_t err_cap) {
  unsigned long long size = 0;
  size_t i = 0;

  for (; i < decoder->line_len; i++) {
    char ch = decoder->line[i];
    int digit = ch >= '0' && ch <= '9'   ? ch - '0'
                : ch >= 'a' && ch <= 'f' ? ch - 'a' + 10
                : ch >= 'A' && ch <= 'F' ? ch - 'A' + 10
                                         : -1;

    if (digit < 0) {
      break;
    }

    if (size > (~0ULL >> 4)) {
      snprintf(err, err_cap, "a chunk too big");
      return -1;
    }

    size = size * 16 + (unsigned)digit;
  }

  /* after the size: an extension (";..."), spaces, the CR */
  char after = i < decoder->line_len ? decoder->line[i] : '\0';
  if (i == 0 || (after && after != ';' && after != ' ' && after != '\t' &&
                 after != '\r')) {
    snprintf(err, err_cap, "a bad chunk size");
    return -1;
  }

  decoder->line_len = 0;
  decoder->left = size;
  /* the last chunk: then its trailers, up to a blank line */
  decoder->state = size ? D_CDATA : D_TRAIL;

  return 0;
}

/* len bytes of the body to on_body(): 1 if it stopped the reply */
static int deliver(CSERVE_HTTP_DEC *decoder, const char *buf, size_t len) {
  if (len && decoder->on_body(decoder, buf, len)) {
    decoder->stopped = 1;
  }

  return decoder->stopped;
}

int cserve_http_dec_feed(CSERVE_HTTP_DEC *decoder, const char *buf, size_t len,
                         char *err, size_t err_cap) {
  const char *cur = buf;
  const char *end = buf + len;

  while (!decoder->stopped && decoder->state != D_DONE && cur < end) {
    size_t have = (size_t)(end - cur);
    size_t take;

    switch (decoder->state) {
    case D_HEAD:
      if (head_byte(decoder, *cur++, err, err_cap) != 0) {
        return -1;
      }

      continue;
    case D_LEN:
    case D_CDATA:
      take = have < decoder->left ? have : (size_t)decoder->left;
      decoder->left -= take;

      if (deliver(decoder, cur, take)) {
        return 1;
      }

      cur += take;
      if (decoder->left == 0) {
        decoder->state = decoder->state == D_LEN ? D_DONE : D_CCR;
      }

      break;
    case D_CLOSE:
      cur = end;
      if (deliver(decoder, end - have, have)) {
        return 1;
      }

      break;
    case D_CSIZE:
      if (*cur == '\n') {
        cur++;
        if (chunk_size(decoder, err, err_cap) != 0) {
          return -1;
        }
      }

      else {
        /* a long extension: only its start is kept, the size is in it */
        if (decoder->line_len < sizeof decoder->line - 1) {
          decoder->line[decoder->line_len++] = *cur;
        }

        cur++;
      }

      break;
    case D_TRAIL:
      /* trailer lines (dropped), up to the blank one: line_len counts
       * what a line has besides its CR */
      if (*cur == '\n') {
        if (decoder->line_len == 0) {
          decoder->state = D_DONE;
        }

        decoder->line_len = 0;
      }

      else if (*cur != '\r') {
        decoder->line_len = 1;
      }

      cur++;
      break;
    case D_CCR:
    case D_CLF:
      if (*cur == '\r' && decoder->state == D_CCR) {
        decoder->state = D_CLF;
      }

      else if (*cur == '\n') {
        decoder->state = D_CSIZE;
      }

      else {
        snprintf(err, err_cap, "a chunk without its line end");
        return -1;
      }

      cur++;
      break;
    }

    decoder->fed += (size_t)(cur - (end - have));
  }

  return decoder->stopped || decoder->state == D_DONE;
}

int cserve_http_dec_end(CSERVE_HTTP_DEC *decoder, char *err, size_t err_cap) {
  switch (decoder->state) {
  case D_CLOSE:
  case D_TRAIL: /* the last chunk came: its trailers cut short */
  case D_DONE:
    return 0;
  case D_HEAD:
    snprintf(err, err_cap,
             decoder->fed == 0  ? "an empty reply"
             : !decoder->status ? "not an HTTP reply"
                                : "the reply ended inside its headers");
    return -1;
  default:
    snprintf(err, err_cap, "the reply ended inside its body");
    return -1;
  }
}

int cserve_http_dec_reusable(const CSERVE_HTTP_DEC *decoder) {
  return decoder->state == D_DONE && !decoder->stopped && decoder->keep;
}

static int parse_body(CSERVE_HTTP_DEC *decoder, const char *buf, size_t len) {
  OUT *out = decoder->ctx;
  out_add(out, buf, len);
  return out->oom;
}

int cserve_http_parse(const char *buf, size_t len, CSERVE_HTTP_PARSED *out,
                      char *err, size_t err_cap) {
  memset(out, 0, sizeof *out);
  OUT body = {0};
  out_add(&body, "", 0);
  CSERVE_HTTP_DEC decoder;
  cserve_http_dec_init(&decoder);
  decoder.on_body = parse_body;
  decoder.ctx = &body;
  int rc = cserve_http_dec_feed(&decoder, buf, len, err, err_cap);

  if (rc == 0) {
    rc = cserve_http_dec_end(&decoder, err, err_cap) == 0 ? 1 : -1;
  }

  if (rc > 0 && body.oom) {
    snprintf(err, err_cap, "out of memory");
    rc = -1;
  }

  if (rc < 0) {
    free(body.s);
    cserve_http_dec_free(&decoder);
    return -1;
  }

  out->status = decoder.status;
  /* the decoder's copy of the head is the same bytes as buf's */
  out->headers =
      buf + decoder.head_at + (size_t)(decoder.headers - decoder.head);
  out->headers_len = decoder.headers_len;
  out->body = body.s;
  out->len = body.len;
  cserve_http_dec_free(&decoder);

  return 0;
}
