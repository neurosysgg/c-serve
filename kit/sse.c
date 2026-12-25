/* server-sent events (sse.h) */
#include "sse.h"

#include "headers.h"

#include <stdio.h>
#include <string.h>

static int name_ok(const char *name) {
  size_t len = strlen(name);
  if (len == 0 || len > 32) {
    return 0;
  }

  for (size_t i = 0; i < len; i++) {
    char ch = name[i];
    if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
          (ch >= '0' && ch <= '9') || ch == '-' || ch == '_')) {
      return 0;
    }
  }

  return 1;
}

long cserve_sse_event(char *out, size_t cap, long long id, const char *event,
                      const char *data, size_t data_len) {
  if ((event && !name_ok(event)) || memchr(data, '\0', data_len)) {
    return -1;
  }

  size_t out_len = 0;
#define PUT(bytes, len)                                                        \
  do {                                                                         \
    if (out_len + (len) >= cap) {                                              \
      return -1;                                                               \
    }                                                                          \
    memcpy(out + out_len, (bytes), (len));                                     \
    out_len += (len);                                                          \
  } while (0)
  char head[96];
  int head_len = 0;

  if (id >= 0) {
    head_len = snprintf(head, sizeof head, "id: %lld\n", id);
    PUT(head, (size_t)head_len);
  }

  if (event) {
    head_len = snprintf(head, sizeof head, "event: %s\n", event);
    PUT(head, (size_t)head_len);
  }

  /* each line of data its own field: CR, LF and CRLF all end one */
  size_t at = 0;
  for (;;) {
    size_t line_end = at;
    while (line_end < data_len && data[line_end] != '\n' &&
           data[line_end] != '\r') {
      line_end++;
    }

    PUT("data: ", 6);
    PUT(data + at, line_end - at);
    PUT("\n", 1);

    if (line_end >= data_len) {
      break;
    }

    at = line_end + (data[line_end] == '\r' && line_end + 1 < data_len &&
                             data[line_end + 1] == '\n'
                         ? 2
                         : 1);
    if (at >= data_len) {
      break; /* a break at the very end ends the last line, no more */
    }
  }

  PUT("\n", 1);
#undef PUT
  out[out_len] = '\0';
  return (long)out_len;
}

int cserve_sse_last_id(const CSERVE_HTTPD_REQ *req, long long *id) {
  const char *value = cserve_httpd_header(req, "Last-Event-ID");
  if (!value || !*value || strspn(value, "0123456789") != strlen(value) ||
      strlen(value) > 16) {
    return 0;
  }

  long long number = 0;
  for (const char *cur = value; *cur; cur++) {
    number = number * 10 + (*cur - '0');
  }

  if (number > (1LL << 53)) {
    return 0;
  }

  *id = number;
  return 1;
}

void cserve_sse_reply(CSERVE_HTTPD_REPLY *reply,
                      long (*pull)(void *ctx, char *buf, size_t cap),
                      void (*done)(void *ctx),
                      void (*opened)(void *ctx, CSERVE_STREAM stream),
                      void *ctx) {
  reply->status = 200;
  reply->type = "text/event-stream; charset=utf-8";
  reply->pull = pull;
  reply->done = done;
  reply->opened = opened;
  reply->pull_ud = ctx;
  reply->stream = 1;
  (void)cserve_header(reply, CSERVE_H_CACHE_CONTROL, "no-store");
}
