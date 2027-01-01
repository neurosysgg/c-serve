#define _DEFAULT_SOURCE /* strncasecmp() */
#include "httpd.h"

#include <ctype.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

/* RFC 9110's tchar */
static int tchar(unsigned char ch) {
  return isalnum(ch) || (ch && strchr("!#$%&'*+-.^_`|~", ch));
}

static int hexval(unsigned char ch) {
  if (ch >= '0' && ch <= '9') {
    return ch - '0';
  }

  ch = (unsigned char)tolower(ch);
  return ch >= 'a' && ch <= 'f' ? ch - 'a' + 10 : -1;
}

static int refuse(int status, char *err, size_t err_cap, const char *why) {
  snprintf(err, err_cap, "%s", why);
  return status;
}

/* whether a Connection header's token list has token */
static int has_token(const char *list, const char *token) {
  size_t token_len = strlen(token);
  for (const char *cur = list; *cur;) {
    cur += strspn(cur, " \t,");
    size_t item_len = strcspn(cur, ",");
    size_t end = item_len;

    while (end > 0 && (cur[end - 1] == ' ' || cur[end - 1] == '\t')) {
      end--;
    }

    if (end == token_len && strncasecmp(cur, token, token_len) == 0) {
      return 1;
    }

    cur += item_len;
  }

  return 0;
}

static int request_line(char *line, CSERVE_HTTPD_REQ *req, char *err,
                        size_t err_cap) {
  char *method_end = strchr(line, ' ');
  if (!method_end || method_end == line ||
      (size_t)(method_end - line) >= sizeof req->method) {
    return refuse(method_end && method_end != line ? 501 : 400, err, err_cap,
                  "a bad request line");
  }

  for (char *cur = line; cur < method_end; cur++) {
    if (!tchar((unsigned char)*cur)) {
      return refuse(400, err, err_cap, "a bad method");
    }
  }

  memcpy(req->method, line, (size_t)(method_end - line));
  req->method[method_end - line] = '\0';
  char *target = method_end + 1;
  char *target_end = strchr(target, ' ');

  if (!target_end || target_end == target) {
    return refuse(400, err, err_cap, "a bad request line");
  }

  if ((size_t)(target_end - target) >= sizeof req->target) {
    return refuse(414, err, err_cap, "the target is too long");
  }

  for (char *cur = target; cur < target_end; cur++) {
    if ((unsigned char)*cur <= ' ' || *cur == 0x7f) {
      return refuse(400, err, err_cap, "a control byte in the target");
    }
  }

  memcpy(req->target, target, (size_t)(target_end - target));
  req->target[target_end - target] = '\0';
  const char *version = target_end + 1;

  if (strncmp(version, "HTTP/", 5) != 0) {
    return refuse(400, err, err_cap, "not HTTP");
  }

  if (strcmp(version + 5, "1.1") == 0) {
    req->minor = 1;
  }

  else if (strcmp(version + 5, "1.0") == 0) {
    req->minor = 0;
  }

  else {
    return refuse(505, err, err_cap, "only HTTP/1.x");
  }

  if (req->target[0] != '/') {
    return refuse(400, err, err_cap, "only origin-form targets");
  }

  char *query = strchr(req->target, '?');
  size_t path_len = query ? (size_t)(query - req->target) : strlen(req->target);
  req->query = query ? query + 1 : req->target + strlen(req->target);
  size_t out_len = 0;

  for (size_t i = 0; i < path_len; i++) {
    unsigned char ch = (unsigned char)req->target[i];
    if (ch == '%') {
      int hi =
          i + 2 < path_len ? hexval((unsigned char)req->target[i + 1]) : -1;
      int lo = hi >= 0 ? hexval((unsigned char)req->target[i + 2]) : -1;

      if (lo < 0) {
        return refuse(400, err, err_cap, "a bad %-escape");
      }

      ch = (unsigned char)(hi << 4 | lo);
      if (ch == 0) {
        return refuse(400, err, err_cap, "a NUL in the path");
      }

      i += 2;
    }

    req->path[out_len++] = (char)ch;
  }

  req->path[out_len] = '\0';
  return 0;
}

int cserve_httpd_parse(char *buf, CSERVE_HTTPD_REQ *req, char *err,
                       size_t err_cap) {
  memset(req, 0, sizeof *req);
  req->length = -1;
  req->query = "";
  /* lines end in LF (a CR before it dropped); the request line first */
  char *line = buf;
  char *next = strchr(line, '\n');

  if (next) {
    *next++ = '\0';
  }

  size_t line_len = strlen(line);
  if (line_len && line[line_len - 1] == '\r') {
    line[--line_len] = '\0';
  }

  int status = request_line(line, req, err, err_cap);
  if (status) {
    return status;
  }

  int has_encoding = 0;
  while (next && *next) {
    line = next;
    next = strchr(line, '\n');

    if (next) {
      *next++ = '\0';
    }

    line_len = strlen(line);
    if (line_len && line[line_len - 1] == '\r') {
      line[--line_len] = '\0';
    }

    if (line_len == 0) {
      break;
    }

    if (line[0] == ' ' || line[0] == '\t') {
      return refuse(400, err, err_cap, "a folded header line");
    }

    char *colon = strchr(line, ':');
    if (!colon || colon == line) {
      return refuse(400, err, err_cap, "a header line without a name");
    }

    for (char *cur = line; cur < colon; cur++) {
      if (!tchar((unsigned char)*cur)) {
        return refuse(400, err, err_cap, "a bad header name");
      }
    }

    if (req->n == CSERVE_HTTPD_HEADERS) {
      return refuse(431, err, err_cap, "too many header lines");
    }

    *colon = '\0';
    char *value = colon + 1;
    value += strspn(value, " \t");
    char *value_end = value + strlen(value);

    while (value_end > value &&
           (value_end[-1] == ' ' || value_end[-1] == '\t')) {
      *--value_end = '\0';
    }

    for (char *cur = value; *cur; cur++) {
      if (((unsigned char)*cur < ' ' && *cur != '\t') || *cur == 0x7f) {
        return refuse(400, err, err_cap, "a control byte in a header");
      }
    }

    req->h[req->n].name = line;
    req->h[req->n].value = value;
    req->n++;

    if (strcasecmp(line, "Content-Length") == 0) {
      if (!*value || strspn(value, "0123456789") != strlen(value) ||
          strlen(value) > 18) {
        return refuse(400, err, err_cap, "a bad Content-Length");
      }

      long long len = strtoll(value, NULL, 10);
      if (req->length >= 0 && req->length != len) {
        return refuse(400, err, err_cap, "two Content-Lengths");
      }

      req->length = len;
    }

    else if (strcasecmp(line, "Transfer-Encoding") == 0) {
      has_encoding = 1;
    }
  }

  /* both would be a request smuggled past a proxy; a chunked body alone
   * is simply not taken */
  if (has_encoding) {
    return refuse(req->length >= 0 ? 400 : 411, err, err_cap,
                  "a Transfer-Encoding (only Content-Length is taken)");
  }

  if (req->minor == 1 && !cserve_httpd_header(req, "Host")) {
    return refuse(400, err, err_cap, "no Host");
  }

  const char *conn = cserve_httpd_header(req, "Connection");
  req->keep_alive = req->minor == 1 ? !(conn && has_token(conn, "close"))
                                    : conn && has_token(conn, "keep-alive");
  return 0;
}

int cserve_httpd_frame(CSERVE_HTTPD_FRAME *frame, const char *buf, size_t len,
                       char *out, size_t cap, int *status, char *err,
                       size_t err_cap) {
  while (frame->pos < len) {
    const char *start = buf + frame->pos;
    const char *newline = memchr(start, '\n', len - frame->pos);
    /* a line over cap (read_head()'s line reader's limit), decided on
     * its length alone -- whether its end has come yet or not -- so the
     * answer doesn't hang on how the bytes arrived; the first one is not
     * a request at all */
    size_t raw_len = newline ? (size_t)(newline - start) : len - frame->pos;

    if (raw_len > cap) {
      snprintf(err, err_cap, "a line over %zu bytes", cap);
      *status = frame->len == 0 ? 0 : 431;
      return -1;
    }

    if (!newline) {
      return 0;
    }

    size_t line_len = raw_len;
    frame->pos += line_len + 1;

    if (line_len > 0 && start[line_len - 1] == '\r') {
      line_len--;
    }

    if (line_len == 0 && frame->lines == 0) {
      if (++frame->blanks > 4) {
        snprintf(err, err_cap, "blank lines only");
        *status = 400;
        return -1;
      }

      continue;
    }

    if (line_len == 0) {
      out[frame->len] = '\0';
      return 1;
    }

    /* the parser reads lines as strings: past a NUL it would miss the
     * rest of the head, a Content-Length with it, and the body would be
     * taken for the next request */
    if (memchr(start, '\0', line_len)) {
      snprintf(err, err_cap, "a NUL in the head");
      *status = 400;
      return -1;
    }

    if (frame->len + line_len + 2 > cap) {
      snprintf(err, err_cap, "the head is too long");
      *status = 431;
      return -1;
    }

    memcpy(out + frame->len, start, line_len);
    frame->len += line_len;
    out[frame->len++] = '\n';
    frame->lines++;
  }

  return 0;
}

const char *cserve_httpd_header(const CSERVE_HTTPD_REQ *req, const char *name) {
  for (int i = 0; i < req->n; i++) {
    if (strcasecmp(req->h[i].name, name) == 0) {
      return req->h[i].value;
    }
  }

  return NULL;
}

const char *cserve_httpd_reason(int status) {
  static const struct {
    int status;
    const char *text;
  } reasons[] = {{200, "OK"},
                 {201, "Created"},
                 {204, "No Content"},
                 {301, "Moved Permanently"},
                 {302, "Found"},
                 {303, "See Other"},
                 {304, "Not Modified"},
                 {307, "Temporary Redirect"},
                 {308, "Permanent Redirect"},
                 {400, "Bad Request"},
                 {401, "Unauthorized"},
                 {403, "Forbidden"},
                 {404, "Not Found"},
                 {405, "Method Not Allowed"},
                 {408, "Request Timeout"},
                 {411, "Length Required"},
                 {413, "Content Too Large"},
                 {429, "Too Many Requests"},
                 {414, "URI Too Long"},
                 {431, "Request Header Fields Too Large"},
                 {500, "Internal Server Error"},
                 {501, "Not Implemented"},
                 {503, "Service Unavailable"},
                 {505, "HTTP Version Not Supported"}};
  for (size_t i = 0; i < sizeof reasons / sizeof *reasons; i++) {
    if (reasons[i].status == status) {
      return reasons[i].text;
    }
  }

  return "";
}

void cserve_httpd_text(CSERVE_HTTPD_REPLY *reply, int status, const char *type,
                       const char *body, size_t len) {
  char *copy = malloc(len + 1);
  if (!copy) {
    reply->status = 500;
    reply->type = "text/plain; charset=utf-8";
    reply->body = (char *)"out of memory\n";
    reply->len = strlen(reply->body);
    reply->owned = 0;

    return;
  }

  memcpy(copy, body, len);
  copy[len] = '\0';
  reply->status = status;
  reply->type = type;
  reply->body = copy;
  reply->len = len;
  reply->owned = 1;
}

void cserve_httpd_take(CSERVE_HTTPD_REPLY *reply, int status, const char *type,
                       char *body, size_t len) {
  reply->status = status;
  reply->type = type;
  reply->body = body ? body : (char *)"";
  reply->len = body ? len : 0;
  reply->owned = body != NULL;
}

void cserve_httpd_escape(void (*add)(void *ctx, const char *text, size_t len),
                         void *ctx, const char *text) {
  for (const char *cur = text; *cur;) {
    size_t plain = strcspn(cur, "&<>\"'");
    add(ctx, cur, plain);
    cur += plain;

    if (!*cur) {
      break;
    }

    switch (*cur++) {
    case '&':
      add(ctx, "&amp;", 5);
      break;
    case '<':
      add(ctx, "&lt;", 4);
      break;
    case '>':
      add(ctx, "&gt;", 4);
      break;
    case '"':
      add(ctx, "&quot;", 6);
      break;
    default:
      add(ctx, "&#39;", 5);
      break;
    }
  }
}

/* --- over a connection --- */

/* the next request's head into buf (cap bytes): its length; 0 when the
 * client closed or went quiet before sending anything (just close); -1
 * with a status to refuse it with in *status */
static long read_head(CSERVE_CONN *conn, char *buf, size_t cap, int *status,
                      char *err, size_t err_cap) {
  size_t len = 0;
  int lines = 0;
  int blanks = 0;

  for (;;) {
    const char *line;
    ssize_t line_len = cserve_conn_line(conn, &line, cap, err, err_cap);

    if (line_len < 0) {
      if (len == 0) {
        return 0;
      }

      *status = strstr(err, "over") ? 431 : 400;
      return -1;
    }

    /* an empty line before the request line is allowed (RFC 9112 2.2) */
    if (line_len == 0 && lines == 0) {
      if (++blanks > 4) {
        snprintf(err, err_cap, "blank lines only");
        *status = 400;
        return -1;
      }

      continue;
    }

    if (line_len == 0) {
      buf[len] = '\0';
      return (long)len;
    }

    if (memchr(line, '\0', (size_t)line_len)) { /* as cserve_httpd_frame() */
      snprintf(err, err_cap, "a NUL in the head");
      *status = 400;
      return -1;
    }

    if (len + (size_t)line_len + 2 > cap) {
      snprintf(err, err_cap, "the head is too long");
      *status = 431;
      return -1;
    }

    memcpy(buf + len, line, (size_t)line_len);
    len += (size_t)line_len;
    buf[len++] = '\n';
    lines++;
  }
}

void cserve_httpd_release(CSERVE_HTTPD_REPLY *reply) {
  if (reply->owned) {
    free(reply->body);
    reply->owned = 0;
  }

  reply->body = NULL;
  reply->len = 0;

  if (reply->pull) {
    reply->pull = NULL;
    if (reply->done) {
      reply->done(reply->pull_ud);
    }
  }

  reply->done = NULL;
  reply->pull_ud = NULL;
}

/* what PHP's trim() takes off both ends; a NUL can't be in a header */
static int blank(char ch) {
  return ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' || ch == '\v';
}

/* the digits at *cur as a number, *cur moved past them: 0, or -1 past what a
 * long long holds (PHP's 0 + "..." turning into a float) */
static int number(const char **cur, const char *end, long long *out) {
  long long value = 0;
  for (; *cur < end && **cur >= '0' && **cur <= '9'; (*cur)++) {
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

  while (cur < end && blank(*cur)) {
    cur++;
  }

  while (end > cur && blank(end[-1])) {
    end--;
  }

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

int cserve_httpd_head(const char *server, const CSERVE_HTTPD_REQ *req,
                      const CSERVE_HTTPD_REPLY *reply, int keep, char *buf,
                      size_t cap, int *chunked, int *body) {
  char length[48];
  int has_body =
      reply->status >= 200 && reply->status != 204 && reply->status != 304;
  int head_only = req && strcmp(req->method, "HEAD") == 0;
  /* HEAD of a pulled body: no framing at all (none of it follows) and
   * the connection closed after (cserve_httpd_keep()), so a client that
   * reads the reply as a GET's -- curl -X HEAD -- isn't left waiting */
  int sized = reply->pull && reply->stream_length > 0;
  int chunks = reply->pull && !sized && req && req->minor >= 1 && !head_only;

  /* a 1xx, 204 or 304 has no length at all (RFC 9110 8.6): a 304's may
   * only be the 200's, and a 204's or 1xx's never sent */
  if (!has_body) {
    length[0] = '\0';
  }

  else if (!reply->pull) {
    snprintf(length, sizeof length, "Content-Length: %zu\r\n",
             has_body ? reply->len : 0);
  }

  else if (sized) {
    snprintf(length, sizeof length, "Content-Length: %lld\r\n",
             has_body ? reply->stream_length : 0);
  }

  else {
    snprintf(length, sizeof length, "%s",
             chunks && has_body ? "Transfer-Encoding: chunked\r\n" : "");
  }

  int named = server && *server;
  int typed = reply->type && has_body;
  int len = snprintf(buf, cap,
                     "HTTP/1.1 %d %s\r\n%s%s%s"
                     "%s%s%s%sConnection: %s\r\n%s\r\n",
                     reply->status, cserve_httpd_reason(reply->status),
                     named ? "Server: " : "", named ? server : "",
                     named ? "\r\n" : "", length, typed ? "Content-Type: " : "",
                     typed ? reply->type : "", typed ? "\r\n" : "",
                     keep ? "keep-alive" : "close", reply->headers);

  *chunked = chunks && has_body;
  *body = has_body && !head_only;
  return len < 0 || (size_t)len >= cap ? -1 : len;
}

int cserve_httpd_keep(const CSERVE_HTTPD_REQ *req,
                      const CSERVE_HTTPD_REPLY *reply, int more) {
  return req->keep_alive && more &&
         !(reply->pull && reply->stream_length <= 0 &&
           (req->minor < 1 || !strcmp(req->method, "HEAD")));
}

/* the reply's head, then its body: 0, or -1 with why in err. A pulled
 * body's done() runs here (release()), whatever happens to the head. */
static int send_reply(CSERVE_CONN *conn, const CSERVE_HTTPD *httpd,
                      const CSERVE_HTTPD_REQ *req, CSERVE_HTTPD_REPLY *reply,
                      int keep, char *err, size_t err_cap) {
  char head[5120];
  int chunked;
  int body;
  int head_len = cserve_httpd_head(httpd->server, req, reply, keep, head,
                                   sizeof head, &chunked, &body);
  int ret = 0;

  if (head_len < 0) {
    snprintf(err, err_cap, "the reply's head is too long");
    ret = -1;
  }

  else if (cserve_conn_write(conn, head, (size_t)head_len, err, err_cap) != 0) {
    ret = -1;
  }

  if (reply->pull) {
    char *buf = ret == 0 && body ? malloc(65536) : NULL;
    long long sent = 0;

    if (ret == 0 && body && !buf) {
      snprintf(err, err_cap, "out of memory");
      ret = -1;
    }

    while (buf && ret == 0) {
      long got = reply->pull(reply->pull_ud, buf, 65536);
      char size[24];
      int size_len = chunked && got > 0 ? snprintf(size, sizeof size, "%lx\r\n",
                                                   (unsigned long)got)
                                        : 0;

      if (got == 0) {
        break;
      }

      sent += got;
      if (got < 0 ||
          (reply->stream_length > 0 && sent > reply->stream_length)) {
        snprintf(err, err_cap, "the pulled body failed");
        ret = -1;
      }

      else if ((size_len > 0 && cserve_conn_write(conn, size, (size_t)size_len,
                                                  err, err_cap)) ||
               cserve_conn_write(conn, buf, (size_t)got, err, err_cap) ||
               (chunked && cserve_conn_write(conn, "\r\n", 2, err, err_cap))) {
        ret = -1;
      }
    }

    free(buf);
    if (ret == 0 && body && reply->stream_length > 0 &&
        sent != reply->stream_length) {
      snprintf(err, err_cap, "the pulled body came out short");
      ret = -1;
    }

    if (ret == 0 && chunked) {
      ret = cserve_conn_write(conn, "0\r\n\r\n", 5, err, err_cap);
    }

    cserve_httpd_release(reply);
    return ret;
  }

  if (ret == 0 && body && reply->len) {
    return cserve_conn_write(conn, reply->body, reply->len, err, err_cap);
  }

  return ret;
}

static void refuse_reply(CSERVE_CONN *conn, const CSERVE_HTTPD *httpd,
                         int status, const char *why) {
  CSERVE_HTTPD_REPLY reply = {0};
  char text[300];
  int len = snprintf(text, sizeof text, "%d %s: %s\n", status,
                     cserve_httpd_reason(status), why);

  reply.status = status;
  reply.type = "text/plain; charset=utf-8";
  reply.body = text;
  reply.len = len > 0 ? (size_t)len : 0;
  char err[200];

  send_reply(conn, httpd, NULL, &reply, 0, err, sizeof err);
}

void cserve_httpd_serve(const CSERVE_HTTPD *httpd, CSERVE_CONN *conn,
                        const char *peer) {
  int idle = httpd->idle_ms > 0 ? httpd->idle_ms : 10000;
  int timeout = httpd->timeout_ms > 0 ? httpd->timeout_ms : 30000;
  long long body_max = httpd->body_max > 0 ? httpd->body_max : 1 << 20;
  int max_req = httpd->max_requests > 0 ? httpd->max_requests : 100;
  char *head = malloc(CSERVE_HTTPD_HEAD_MAX);
  CSERVE_HTTPD_REQ *req = malloc(sizeof *req);
  char err[256];

  for (int served = 0; head && req && served < max_req; served++) {
    cserve_conn_deadline(conn, cserve_net_now() + (served ? idle : timeout));
    int status = 0;
    long head_len =
        read_head(conn, head, CSERVE_HTTPD_HEAD_MAX, &status, err, sizeof err);

    if (head_len == 0) {
      break;
    }

    cserve_conn_deadline(conn, cserve_net_now() + timeout);
    if (head_len < 0 ||
        (status = cserve_httpd_parse(head, req, err, sizeof err))) {
      refuse_reply(conn, httpd, status, err);
      break;
    }

    req->peer = peer;
    req->conn = conn;
    char *body = NULL;

    if (req->length > body_max) {
      refuse_reply(conn, httpd, 413, "the body is too large");
      break;
    }

    if (req->length > 0) {
      body = malloc((size_t)req->length + 1);
      if (!body || cserve_conn_bytes(conn, body, (size_t)req->length, err,
                                     sizeof err) != 0) {
        free(body);
        break;
      }

      body[req->length] = '\0';
    }

    CSERVE_HTTPD_REPLY reply = {0};
    httpd->handler(req, body, &reply, httpd->ud);
    free(body);

    if (reply.status == 0 || reply.stream) {
      /* a stream waits for news, and only the loop can wait without a
       * thread: here it's a 500 */
      cserve_httpd_release(&reply);
      memset(&reply, 0, sizeof reply);
      cserve_httpd_text(&reply, 500, "text/plain; charset=utf-8", "no answer\n",
                        10);
    }

    int keep = cserve_httpd_keep(req, &reply, served + 1 < max_req);
    int sent = send_reply(conn, httpd, req, &reply, keep, err, sizeof err);

    cserve_httpd_release(&reply);
    if (sent != 0 || !keep) {
      break;
    }
  }

  free(req);
  free(head);
  cserve_conn_close(conn);
}
