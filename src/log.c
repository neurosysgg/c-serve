#include "log.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

static void to_stderr(CSERVE_LOG_LEVEL level, const char *line, void *ctx) {
  (void)ctx;
  if (level == CSERVE_LOG_WARN) {
    fprintf(stderr, "c-serve: %s\n", line);
  }
}

static CSERVE_LOG_FN g_fn = to_stderr;
static void *g_ud;

void cserve_log_set(CSERVE_LOG_FN fn, void *ctx) {
  g_fn = fn ? fn : to_stderr;
  g_ud = fn ? ctx : NULL;
}

static void say(CSERVE_LOG_LEVEL level, const char *fmt, va_list ap) {
  char line[1024];

  vsnprintf(line, sizeof line, fmt, ap);
  /* one line: a trailing newline of the caller's goes */
  size_t len = strlen(line);

  if (len && line[len - 1] == '\n') {
    line[len - 1] = '\0';
  }

  g_fn(level, line, g_ud);
}

void cserve_logf(CSERVE_LOG_LEVEL level, const char *fmt, ...) {
  va_list ap;

  va_start(ap, fmt);
  say(level, fmt, ap);
  va_end(ap);
}

void cserve_logf_limited(CSERVE_LOG_LIMIT *limit, long now, const char *fmt,
                         ...) {
  if (limit->said == 0 || now - limit->since >= 60000) {
    if (limit->unsaid > 0) {
      cserve_logf(CSERVE_LOG_WARN, "%d more like the next one, not said",
                  limit->unsaid);
    }

    *limit = (CSERVE_LOG_LIMIT){.since = now};
  }

  if (limit->said >= CSERVE_LOG_A_MINUTE) {
    limit->unsaid += limit->unsaid < 1000000000;
    return;
  }

  limit->said++;
  va_list ap;

  va_start(ap, fmt);
  say(CSERVE_LOG_WARN, fmt, ap);
  va_end(ap);
}
