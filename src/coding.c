/* strncasecmp() is POSIX, not C11 */
#define _POSIX_C_SOURCE 200809L
#include "coding.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <zlib.h>

struct CSERVE_HTTP_CODING {
  z_stream z;
  int gzip;    /* else deflate */
  int started; /* inflateInit2() done */
  int ended;   /* the compressed stream's end seen */
  int any;     /* a byte fed */
  /* deflate: its first two bytes, which tell zlib's header from raw */
  unsigned char first[2];
  size_t nfirst;
};

int cserve_http_coding_open(const char *value, CSERVE_HTTP_CODING **coding,
                            char *err, size_t err_cap) {
  *coding = NULL;
  const char *begin = value;
  const char *end = value + strlen(value);

  while (begin < end && (*begin == ' ' || *begin == '\t')) {
    begin++;
  }

  while (end > begin && (end[-1] == ' ' || end[-1] == '\t')) {
    end--;
  }

  size_t len = (size_t)(end - begin);
  int gzip;

  if (len == 0 || (len == 8 && !strncasecmp(begin, "identity", 8))) {
    return 0;
  }

  if ((len == 4 && !strncasecmp(begin, "gzip", 4)) ||
      (len == 6 && !strncasecmp(begin, "x-gzip", 6))) {
    gzip = 1;
  }

  else if (len == 7 && !strncasecmp(begin, "deflate", 7)) {
    gzip = 0;
  }

  else {
    snprintf(err, err_cap, "a Content-Encoding we don't read: %.*s",
             len > 64 ? 64 : (int)len, begin);
    return -1;
  }

  *coding = calloc(1, sizeof **coding);
  if (!*coding) {
    snprintf(err, err_cap, "out of memory");
    return -1;
  }

  (*coding)->gzip = gzip;
  return 1;
}

static int start(CSERVE_HTTP_CODING *coding, int window_bits, char *err,
                 size_t err_cap) {
  if (inflateInit2(&coding->z, window_bits) != Z_OK) {
    snprintf(err, err_cap, "out of memory");
    return -1;
  }

  coding->started = 1;
  return 0;
}

/* in[0..n) through inflate, its output to out */
static int run(CSERVE_HTTP_CODING *coding, const unsigned char *in, size_t len,
               CSERVE_HTTP_CODING_OUT out, void *ctx, char *err,
               size_t err_cap) {
  unsigned char buf[16384];
  while (len > 0 && !coding->ended) {
    uInt take = len > (1u << 30) ? 1u << 30 : (uInt)len;
    /* zlib's next_in isn't const (without ZLIB_CONST); it only reads */
    coding->z.next_in = (Bytef *)(uintptr_t)in;
    coding->z.avail_in = take;

    do {
      coding->z.next_out = buf;
      coding->z.avail_out = sizeof buf;
      int rc = inflate(&coding->z, Z_NO_FLUSH);

      if (rc != Z_OK && rc != Z_STREAM_END && rc != Z_BUF_ERROR) {
        snprintf(err, err_cap, "the compressed body is broken");
        return -1;
      }

      size_t got = sizeof buf - coding->z.avail_out;
      if (got && out(ctx, (const char *)buf, got)) {
        return 1;
      }

      if (rc == Z_STREAM_END) {
        coding->ended = 1;
      }

      else if (got == 0) {
        break; /* more input wanted */
      }
    } while (!coding->ended &&
             (coding->z.avail_in > 0 || coding->z.avail_out == 0));

    in += take;
    len -= take;
  }

  return 0;
}

int cserve_http_coding_feed(CSERVE_HTTP_CODING *coding, const char *buf,
                            size_t len, CSERVE_HTTP_CODING_OUT out, void *ctx,
                            char *err, size_t err_cap) {
  const unsigned char *in = (const unsigned char *)buf;
  if (len) {
    coding->any = 1;
  }

  if (coding->started) {
    return run(coding, in, len, out, ctx, err, err_cap);
  }

  if (coding->gzip) {
    /* 32: a zlib stream labelled gzip read too */
    if (start(coding, 15 + 32, err, err_cap) != 0) {
      return -1;
    }

    return run(coding, in, len, out, ctx, err, err_cap);
  }

  while (len > 0 && coding->nfirst < 2) {
    coding->first[coding->nfirst++] = *in++;
    len--;
  }

  if (coding->nfirst < 2) {
    return 0;
  }

  /* RFC 1950's header: method 8, the two bytes a multiple of 31 */
  int zlib = (coding->first[0] & 0x0f) == 8 &&
             ((unsigned)coding->first[0] << 8 | coding->first[1]) % 31 == 0;
  if (start(coding, zlib ? 15 : -15, err, err_cap) != 0) {
    return -1;
  }

  int rc = run(coding, coding->first, 2, out, ctx, err, err_cap);
  return rc ? rc : run(coding, in, len, out, ctx, err, err_cap);
}

int cserve_http_coding_end(CSERVE_HTTP_CODING *coding, char *err,
                           size_t err_cap) {
  /* an empty body labelled compressed (some servers' empty replies) */
  if (coding->ended || !coding->any) {
    return 0;
  }

  snprintf(err, err_cap, "the compressed body ended early");
  return -1;
}

void cserve_http_coding_free(CSERVE_HTTP_CODING *coding) {
  if (!coding) {
    return;
  }

  if (coding->started) {
    inflateEnd(&coding->z);
  }

  free(coding);
}
