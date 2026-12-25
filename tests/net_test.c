/* c-serve: URLs, the request, replies (Content-Length, chunked, to the
 * end, interim 1xx, cut off; whole and a byte at a time), then whole
 * exchanges over plain HTTP with a server forked on 127.0.0.1 -- a
 * redirect, a chunked reply, a POST, a server that never answers (the
 * deadline), one too big, the reply's headers -- and streamed ones (split
 * chunks, an endless body, a cut one, one that stalls); gzip'd and
 * deflated bodies undone, connections kept between requests; addresses
 * checked before connecting (public ones by range; loopback refused, a
 * redirect's hop too, kept connections only reused under the same
 * check). TLS itself runs
 * live only (ctui-wm's HISTORY.md, session 77: open-meteo, badssl.com's bad
 * certificates refused); here only its start from many threads at once
 * (the CA bundle, ClientHello key shares: ctui-mail's parallel checks
 * crashed there). The server side: request heads parsed and refused,
 * then listen.c + httpd.c answering our own client, plain and over TLS
 * (tests/data/pki: a test CA, a localhost certificate to 2126; the
 * client trusts that CA through SSL_CERT_FILE, set before any TLS). */
#define _POSIX_C_SOURCE 200809L

#include "coding.h"
#include "conn.h"
#include "http.h"
#include "httpd.h"
#include "listen.h"
#include "net.h"
#include "tls.h"

#include "test.h"

#include <mbedtls/x509_crt.h>
#include <psa/crypto.h>

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <zlib.h>

static char g_err[256];

/* text[0..text_len) compressed: wbits 31 gzip, 15 zlib, -15 raw deflate
 * (malloc'd, its length in *len) */
static char *squeeze(const char *text, size_t text_len, int wbits,
                     size_t *len) {
  z_stream stream = {0};
  deflateInit2(&stream, 9, Z_DEFLATED, wbits, 8, Z_DEFAULT_STRATEGY);
  uLong cap = deflateBound(&stream, (uLong)text_len);
  char *out = malloc(cap);

  stream.next_in = (Bytef *)(uintptr_t)text;
  stream.avail_in = (uInt)text_len;
  stream.next_out = (Bytef *)out;
  stream.avail_out = (uInt)cap;
  deflate(&stream, Z_FINISH);
  *len = stream.total_out;
  deflateEnd(&stream);

  return out;
}

/* 1000 bytes that compress well */
static const char *text(void) {
  static char made[1001];
  if (!made[0]) {
    for (int i = 0; i < 50; i++) {
      memcpy(made + i * 20, "the quick brown fox ", 20);
    }
  }

  return made;
}

static int parse(const char *reply, CSERVE_HTTP_PARSED *parsed) {
  return cserve_http_parse(reply, strlen(reply), parsed, g_err, sizeof g_err);
}

static void test_urls(void) {
  CSERVE_URL url;
  CSERVE_TEST_ASSERT(cserve_url_parse("https://api.open-meteo.com/v1/forecast"
                                      "?latitude=1&x=%20#frag",
                                      &url, g_err, sizeof g_err) == 0 &&
                         url.tls && !strcmp(url.host, "api.open-meteo.com") &&
                         !strcmp(url.port, "443") &&
                         !strcmp(url.path, "/v1/forecast?latitude=1&x=%20"),
                     "https URL: host, port 443, path with the query, no "
                     "fragment");
  CSERVE_TEST_ASSERT(
      cserve_url_parse("HTTP://h:8080?q=1", &url, g_err, sizeof g_err) == 0 &&
          !url.tls && !strcmp(url.port, "8080") && !strcmp(url.path, "/?q=1"),
      "http URL: its port, a query without a path gets '/'");
  CSERVE_TEST_ASSERT(
      cserve_url_parse("http://[::1]:81/x", &url, g_err, sizeof g_err) == 0 &&
          !strcmp(url.host, "::1") && !strcmp(url.port, "81"),
      "an IPv6 literal without its brackets");
  const char *bad[] = {
      "ftp://h/",     "https://u:pw@h/",  "https://h/a b",
      "https://h:0/", "https://h:70000/", "https:///x",
      "https://h:/",  "https://[::1/",    "https://h/\xc3\xa4"};

  for (size_t i = 0; i < sizeof bad / sizeof *bad; i++) {
    g_err[0] = '\0';
    CSERVE_TEST_ASSERT(
        cserve_url_parse(bad[i], &url, g_err, sizeof g_err) != 0 && g_err[0],
        "a bad URL refused, with why");
  }

  CSERVE_URL base;
  CSERVE_URL resolved;

  cserve_url_parse("https://a.example:444/dir/page?x=1", &base, g_err,
                   sizeof g_err);
  CSERVE_TEST_ASSERT(cserve_url_resolve(&base, "http://b/", &resolved, g_err,
                                        sizeof g_err) == 0 &&
                         !resolved.tls && !strcmp(resolved.host, "b"),
                     "an absolute Location");
  CSERVE_TEST_ASSERT(
      cserve_url_resolve(&base, "//c/p", &resolved, g_err, sizeof g_err) == 0 &&
          resolved.tls && !strcmp(resolved.host, "c") &&
          !strcmp(resolved.path, "/p"),
      "a scheme-relative Location keeps https");
  CSERVE_TEST_ASSERT(cserve_url_resolve(&base, "/top?y", &resolved, g_err,
                                        sizeof g_err) == 0 &&
                         !strcmp(resolved.host, "a.example") &&
                         !strcmp(resolved.port, "444") &&
                         !strcmp(resolved.path, "/top?y"),
                     "an absolute path: same host and port");
  CSERVE_TEST_ASSERT(
      cserve_url_resolve(&base, "other", &resolved, g_err, sizeof g_err) == 0 &&
          !strcmp(resolved.path, "/dir/other"),
      "a relative path: from the page's folder");
}

static void test_format(void) {
  CSERVE_URL url;
  char *out;
  size_t len;
  cserve_url_parse("https://h.example/p?q", &url, g_err, sizeof g_err);
  CSERVE_HTTP_REQ get = {.url = "unused"};

  CSERVE_TEST_ASSERT(
      cserve_http_format(&get, &url, 1, &out, &len) == 0 &&
          !strncmp(out, "GET /p?q HTTP/1.1\r\nHost: h.example\r\n", 36) &&
          strstr(out, "Accept-Encoding: gzip, deflate\r\n") &&
          strstr(out, "User-Agent: " CSERVE_HTTP_AGENT "\r\n") &&
          !strstr(out, "Connection:") && !strstr(out, "Content-Length") &&
          len > 4 && !strcmp(out + len - 4, "\r\n\r\n"),
      "a GET: Host without the default port, gzip offered, our own agent, "
      "kept alive, no body");
  free(out);
  out = NULL;

  cserve_url_parse("http://h:8080/t", &url, g_err, sizeof g_err);
  const char *hdrs[] = {"Authorization: Bearer x", NULL};
  CSERVE_HTTP_REQ post = {.method = "POST",
                          .content_type = "application/x-www-form-urlencoded",
                          .body = "a=1&b=2",
                          .body_len = 7,
                          .headers = hdrs};

  CSERVE_TEST_ASSERT(
      cserve_http_format(&post, &url, 0, &out, &len) == 0 &&
          strstr(out, "Host: h:8080\r\n") &&
          strstr(out, "Authorization: Bearer x\r\n") &&
          strstr(out, "Content-Type: application/x-www-form-urlencoded\r\n") &&
          strstr(out, "Content-Length: 7\r\n") &&
          strstr(out, "Accept-Encoding: identity\r\n") &&
          !strcmp(out + len - 11, "\r\n\r\na=1&b=2"),
      "a POST: the port in Host, extra headers, its type, length and body");
  free(out);
  out = NULL;

  const char *own[] = {"accept-encoding: br", NULL};
  CSERVE_HTTP_REQ mine = {.headers = own};

  CSERVE_TEST_ASSERT(cserve_http_format(&mine, &url, 1, &out, &len) == 0 &&
                         strstr(out, "accept-encoding: br\r\n") &&
                         !strstr(out, "Accept-Encoding"),
                     "the caller's own Accept-Encoding says it alone");
  free(out);
  out = NULL;
  const char *accepting[] = {"Accept: text/css", NULL};
  CSERVE_HTTP_REQ mine_acc = {.headers = accepting};

  CSERVE_TEST_ASSERT(cserve_http_format(&mine_acc, &url, 1, &out, &len) == 0 &&
                         strstr(out, "Accept: text/css\r\n") &&
                         !strstr(out, "Accept: */*"),
                     "the caller's own Accept says it alone");
  free(out);
  out = NULL;

  CSERVE_HTTP_REQ as = {.agent = "Mozilla/5.0 (X11; Linux x86_64; rv:157.0)"};
  CSERVE_TEST_ASSERT(cserve_http_format(&as, &url, 0, &out, &len) == 0 &&
                         strstr(out, "\r\nUser-Agent: Mozilla/5.0 (X11; Linux "
                                     "x86_64; rv:") &&
                         !strstr(out, CSERVE_HTTP_AGENT),
                     "a browser's agent said instead of ours");
  free(out);
  out = NULL;
  CSERVE_HTTP_REQ bad_as = {.agent = "x\r\nY: b"};
  CSERVE_TEST_ASSERT(cserve_http_format(&bad_as, &url, 0, &out, &len) != 0,
                     "an agent with a line break in it refused");

  const char *evil[] = {"X: a\r\nY: b", NULL};
  CSERVE_HTTP_REQ injected = {.headers = evil};

  CSERVE_TEST_ASSERT(cserve_http_format(&injected, &url, 0, &out, &len) != 0,
                     "a header with a line break in it refused");
}

static void test_replies(void) {
  CSERVE_HTTP_PARSED parsed;
  char value[64];

  CSERVE_TEST_ASSERT(parse("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                           "content-length: 5\r\n\r\nhelloEXTRA",
                           &parsed) == 0 &&
                         parsed.status == 200 && parsed.len == 5 &&
                         !strcmp(parsed.body, "hello"),
                     "Content-Length: that many bytes");
  CSERVE_TEST_ASSERT(
      cserve_http_header(&parsed, "CONTENT-TYPE", value, sizeof value) &&
          !strcmp(value, "text/plain") &&
          !cserve_http_header(&parsed, "Location", value, sizeof value),
      "headers by name, any case");
  free(parsed.body);

  CSERVE_TEST_ASSERT(
      parse("HTTP/1.1 200 OK\r\nTransfer-Encoding: Chunked\r\n\r\n"
            "4;ext=1\r\nWiki\r\n5\r\npedia\r\nE\r\n in\r\n\r\n"
            "chunks.\r\n0\r\nTrailer: x\r\n\r\n",
            &parsed) == 0 &&
          parsed.len == 23 &&
          !strcmp(parsed.body, "Wikipedia in\r\n\r\nchunks."),
      "chunked: decoded, extensions and trailers skipped");
  free(parsed.body);

  CSERVE_TEST_ASSERT(
      parse("HTTP/1.0 200 OK\nServer: old\n\nto the end", &parsed) == 0 &&
          !strcmp(parsed.body, "to the end"),
      "no length: to the end (and bare LF lines)");
  free(parsed.body);

  CSERVE_TEST_ASSERT(
      parse("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 201 Created\r\n"
            "Content-Length: 2\r\n\r\nok",
            &parsed) == 0 &&
          parsed.status == 201 && !strcmp(parsed.body, "ok"),
      "an interim 100 skipped");
  free(parsed.body);

  CSERVE_TEST_ASSERT(
      parse("HTTP/1.1 204 No Content\r\nContent-Length: 9\r\n\r\n", &parsed) ==
              0 &&
          parsed.len == 0 && parsed.body && !parsed.body[0],
      "204: no body whatever it says");
  free(parsed.body);

  const char *bad[] = {
      "",
      "SSH-2.0-OpenSSH\r\n",
      "HTTP/1.1 20 OK\r\n\r\n",
      "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n",
      "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort",
      "HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\nx",
      "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhel",
      "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n",
      "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n",
      ("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
       "ffffffffffffffffff\r\n"),
  };
  for (size_t i = 0; i < sizeof bad / sizeof *bad; i++) {
    g_err[0] = '\0';
    CSERVE_TEST_ASSERT(parse(bad[i], &parsed) != 0 && g_err[0] && !parsed.body,
                       "a bad or cut-off reply refused, with why");
  }
}

/* --- the decoder fed in pieces --- */

typedef struct {
  char body[256];
  size_t len;
  int heads, stop_at_head;
  size_t stop_after;
} SINKED;

static int dec_head(CSERVE_HTTP_DEC *decoder) {
  SINKED *sink = decoder->ctx;
  sink->heads++;
  return sink->stop_at_head;
}

static int dec_body(CSERVE_HTTP_DEC *decoder, const char *buf, size_t len) {
  SINKED *sink = decoder->ctx;
  if (sink->len + len < sizeof sink->body) {
    memcpy(sink->body + sink->len, buf, len);
  }

  sink->len += len;
  sink->body[sink->len < sizeof sink->body ? sink->len : 0] = '\0';
  return sink->stop_after && sink->len >= sink->stop_after;
}

/* reply fed a byte at a time: 1 complete, -1 refused */
static int dec_bytes(const char *reply, SINKED *sink,
                     CSERVE_HTTP_DEC *decoder) {
  memset(sink, 0, sizeof *sink);
  cserve_http_dec_init(decoder);
  decoder->on_head = dec_head;
  decoder->on_body = dec_body;
  decoder->ctx = sink;
  size_t len = strlen(reply);

  for (size_t i = 0; i < len; i++) {
    int rc = cserve_http_dec_feed(decoder, reply + i, 1, g_err, sizeof g_err);
    if (rc != 0) {
      return rc;
    }
  }

  return cserve_http_dec_end(decoder, g_err, sizeof g_err) == 0 ? 1 : -1;
}

static void test_decoder(void) {
  const char *good[] = {
      "HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nhelloEXTRA",
      ("HTTP/1.1 200 OK\r\nTransfer-Encoding: Chunked\r\n\r\n"
       "4;ext=1\r\nWiki\r\n5\r\npedia\r\nE\r\n in\r\n\r\n"
       "chunks.\r\n0\r\nTrailer: x\r\n\r\n"),
      "HTTP/1.0 200 OK\nServer: old\n\nto the end",
      ("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 201 Created\r\n"
       "Content-Length: 2\r\n\r\nok"),
      "HTTP/1.1 204 No Content\r\nContent-Length: 9\r\n\r\n",
  };
  for (size_t i = 0; i < sizeof good / sizeof *good; i++) {
    CSERVE_HTTP_PARSED parsed;
    SINKED sink;
    CSERVE_HTTP_DEC decoder;
    int whole = parse(good[i], &parsed);
    int bytes = dec_bytes(good[i], &sink, &decoder);

    CSERVE_TEST_ASSERT(
        whole == 0 && bytes == 1 && decoder.status == parsed.status &&
            sink.heads == 1 && sink.len == parsed.len &&
            !memcmp(sink.body, parsed.body, parsed.len) &&
            decoder.headers_len == parsed.headers_len &&
            !memcmp(decoder.headers, parsed.headers, parsed.headers_len),
        "a byte at a time decodes as the whole reply (%zu)", i);
    free(parsed.body);
    cserve_http_dec_free(&decoder);
  }

  const char *bad[] = {
      "",
      "SSH-2.0-OpenSSH\r\n",
      "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort",
      "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n",
      "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabcX",
  };
  for (size_t i = 0; i < sizeof bad / sizeof *bad; i++) {
    SINKED sink;
    CSERVE_HTTP_DEC decoder;

    g_err[0] = '\0';
    CSERVE_TEST_ASSERT(dec_bytes(bad[i], &sink, &decoder) < 0 && g_err[0],
                       "a bad reply refused a byte at a time too (%zu)", i);
    cserve_http_dec_free(&decoder);
  }

  SINKED sink = {.stop_after = 3};
  CSERVE_HTTP_DEC decoder;
  cserve_http_dec_init(&decoder);
  decoder.on_body = dec_body;
  decoder.ctx = &sink;
  const char *reply = "HTTP/1.1 200 OK\r\n\r\nabcdef";

  CSERVE_TEST_ASSERT(cserve_http_dec_feed(&decoder, reply, strlen(reply), g_err,
                                          sizeof g_err) == 1 &&
                         decoder.stopped && !strcmp(sink.body, "abcdef"),
                     "on_body stops the reply (the piece it had is all given)");
  cserve_http_dec_free(&decoder);

  memset(&sink, 0, sizeof sink);
  sink.stop_at_head = 1;
  cserve_http_dec_init(&decoder);
  decoder.on_head = dec_head;
  decoder.on_body = dec_body;
  decoder.ctx = &sink;
  CSERVE_TEST_ASSERT(cserve_http_dec_feed(&decoder, reply, strlen(reply), g_err,
                                          sizeof g_err) == 1 &&
                         decoder.stopped && sink.heads == 1 && sink.len == 0,
                     "on_head stops it before any of the body");
  cserve_http_dec_free(&decoder);
}

/* --- Content-Encoding undone --- */

typedef struct {
  char *buf;
  size_t len;
  size_t stop_after;
} UNZ;

static int unz_out(void *ctx, const char *buf, size_t len) {
  UNZ *out = ctx;
  char *grown = realloc(out->buf, out->len + len + 1);

  if (!grown) {
    return 1;
  }

  out->buf = grown;
  memcpy(out->buf + out->len, buf, len);
  out->len += len;
  out->buf[out->len] = '\0';

  return out->stop_after && out->len >= out->stop_after;
}

/* data[0..len) under coding fed step bytes at a time: 0 decoded into out, 1
 * stopped, -1 refused (g_err says why) */
static int unz(const char *coding, const char *data, size_t len, size_t step,
               UNZ *out) {
  CSERVE_HTTP_CODING *decoder;
  if (cserve_http_coding_open(coding, &decoder, g_err, sizeof g_err) != 1) {
    return -1;
  }

  int rc = 0;
  for (size_t at = 0; at < len && rc == 0; at += step) {
    size_t piece = len - at < step ? len - at : step;
    rc = cserve_http_coding_feed(decoder, data + at, piece, unz_out, out, g_err,
                                 sizeof g_err);
  }

  if (rc == 0) {
    rc = cserve_http_coding_end(decoder, g_err, sizeof g_err);
  }

  cserve_http_coding_free(decoder);
  return rc;
}

static void test_coding(void) {
  const char *plain = text();
  size_t plain_len = strlen(plain);

  struct {
    const char *coding;
    int wbits;
  } kinds[] = {{"gzip", 31},
               {" X-GZIP ", 31},
               {"deflate", 15},
               {"Deflate", -15},
               {"gzip", 15}};
  for (size_t i = 0; i < sizeof kinds / sizeof *kinds; i++) {
    size_t packed_len;
    char *packed = squeeze(plain, plain_len, kinds[i].wbits, &packed_len);
    UNZ whole = {0};
    UNZ bytes = {0};
    int whole_rc = unz(kinds[i].coding, packed, packed_len, packed_len, &whole);
    int bytes_rc = unz(kinds[i].coding, packed, packed_len, 1, &bytes);

    CSERVE_TEST_ASSERT(
        whole_rc == 0 && bytes_rc == 0 && packed_len < plain_len / 4 &&
            whole.len == plain_len && !strcmp(whole.buf, plain) &&
            bytes.len == plain_len && !strcmp(bytes.buf, plain),
        "%s (%d) undone, whole and a byte at a time (%s)", kinds[i].coding,
        kinds[i].wbits, whole_rc || bytes_rc ? g_err : "");
    free(whole.buf);
    free(bytes.buf);
    free(packed);
  }

  CSERVE_HTTP_CODING *coding = NULL;
  CSERVE_TEST_ASSERT(
      cserve_http_coding_open("identity", &coding, g_err, sizeof g_err) == 0 &&
          !coding &&
          cserve_http_coding_open("", &coding, g_err, sizeof g_err) == 0,
      "identity (or nothing) needs nothing undone");
  g_err[0] = '\0';
  CSERVE_TEST_ASSERT(
      cserve_http_coding_open("br", &coding, g_err, sizeof g_err) < 0 &&
          strstr(g_err, "br") &&
          cserve_http_coding_open("gzip, gzip", &coding, g_err, sizeof g_err) <
              0 &&
          !coding,
      "a coding we don't read refused, named; two of them too");

  size_t packed_len;
  char *packed = squeeze(plain, plain_len, 31, &packed_len);
  UNZ out = {0};

  CSERVE_TEST_ASSERT(unz("gzip", packed, packed_len - 3, 7, &out) < 0 &&
                         strstr(g_err, "ended early"),
                     "a gzip stream cut short: refused at the end");
  free(out.buf);
  memset(&out, 0, sizeof out);
  char *more = malloc(packed_len + 9);

  memcpy(more, packed, packed_len);
  memcpy(more + packed_len, "trailing!", 9);
  CSERVE_TEST_ASSERT(unz("gzip", more, packed_len + 9, 5, &out) == 0 &&
                         out.len == plain_len,
                     "what follows the stream's end dropped");
  free(out.buf);
  free(more);
  memset(&out, 0, sizeof out);
  out.stop_after = 100;
  CSERVE_TEST_ASSERT(unz("gzip", packed, packed_len, packed_len, &out) == 1 &&
                         out.len >= 100,
                     "the output's taker stops it");
  free(out.buf);
  free(packed);
  memset(&out, 0, sizeof out);
  g_err[0] = '\0';
  CSERVE_TEST_ASSERT(unz("gzip", "not gzip at all", 15, 4, &out) < 0 &&
                         strstr(g_err, "broken") && !out.len,
                     "not gzip: refused as broken");
  CSERVE_TEST_ASSERT(unz("deflate", "", 0, 1, &out) == 0 && !out.len,
                     "an empty body labelled compressed is empty");
  free(out.buf);
}

/* --- whether the connection can take the next request --- */

static void test_reuse(void) {
  struct {
    const char *reply;
    int reusable;
    const char *what;
  } cases[] = {
      {"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", 1,
       "HTTP/1.1 by its length"},
      {"HTTP/1.1 200 OK\r\nConnection: Upgrade, close\r\n"
       "Content-Length: 2\r\n\r\nok",
       0, "Connection: close"},
      {"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok", 0,
       "HTTP/1.0 without keep-alive"},
      {"HTTP/1.0 200 OK\r\nConnection: Keep-Alive\r\n"
       "Content-Length: 2\r\n\r\nok",
       1, "HTTP/1.0 with keep-alive"},
      {"HTTP/1.1 200 OK\r\n\r\nto the end", 0, "a body to the end"},
      {"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
       "2\r\nok\r\n0\r\nA: 1\r\nB: 2\r\n\r\n",
       1, "chunked, its trailers read"},
      {"HTTP/1.1 304 Not Modified\r\nContent-Length: 50\r\n\r\n", 1,
       "a 304, no body whatever its length"},
  };
  for (size_t i = 0; i < sizeof cases / sizeof *cases; i++) {
    SINKED sink;
    CSERVE_HTTP_DEC decoder;
    int rc = dec_bytes(cases[i].reply, &sink, &decoder);

    CSERVE_TEST_ASSERT(
        rc == 1 && cserve_http_dec_reusable(&decoder) == cases[i].reusable &&
            decoder.fed == strlen(cases[i].reply),
        "kept for the next request or not: %s", cases[i].what);
    cserve_http_dec_free(&decoder);
  }

  SINKED sink = {0};
  CSERVE_HTTP_DEC decoder;
  cserve_http_dec_init(&decoder);
  decoder.on_body = dec_body;
  decoder.ctx = &sink;
  decoder.no_body = 1;
  const char *half = "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n";

  CSERVE_TEST_ASSERT(cserve_http_dec_feed(&decoder, half, strlen(half), g_err,
                                          sizeof g_err) == 1 &&
                         cserve_http_dec_reusable(&decoder) && sink.len == 0,
                     "a HEAD's reply ends with its headers");
  cserve_http_dec_free(&decoder);

  memset(&sink, 0, sizeof sink);
  cserve_http_dec_init(&decoder);
  decoder.on_body = dec_body;
  decoder.ctx = &sink;
  const char *chunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                        "2\r\nok\r\n0\r\n";

  CSERVE_TEST_ASSERT(
      cserve_http_dec_feed(&decoder, chunked, strlen(chunked), g_err,
                           sizeof g_err) == 0 &&
          cserve_http_dec_end(&decoder, g_err, sizeof g_err) == 0 &&
          !cserve_http_dec_reusable(&decoder) && !strcmp(sink.body, "ok"),
      "the last chunk, then the server closed: whole, not kept");
  cserve_http_dec_free(&decoder);
}

/* --- a server on 127.0.0.1, one reply per request by its path --- */

/* the /gz... replies: compressed if gzip was offered, else "not offered" */
static void gz_reply(int fd, const char *req) {
  const char *plain = text();
  if (!strstr(req, "Accept-Encoding: gzip")) {
    const char *reply = "HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\n"
                        "not offered";
    send(fd, reply, strlen(reply), MSG_NOSIGNAL);
    return;
  }

  char head[256];
  size_t packed_len = 0;
  char *packed = NULL;
  const char *coding = "gzip";
  int chunked = 0;

  if (!strncmp(req, "GET /gz-raw ", 12)) {
    packed = squeeze(plain, strlen(plain), -15, &packed_len);
    coding = "deflate";
  }

  else if (!strncmp(req, "GET /gz-bomb ", 13)) {
    char *zeros = calloc(1, 1 << 20);
    packed = squeeze(zeros, 1 << 20, 31, &packed_len);
    free(zeros);
  }

  else if (!strncmp(req, "GET /gz-bad ", 12)) {
    packed = strdup("not gzip at all");
    packed_len = strlen(packed);
  }

  else if (!strncmp(req, "GET /gz-br ", 11)) {
    packed = strdup("whatever");
    packed_len = strlen(packed);
    coding = "br";
  }

  else {
    chunked = !strncmp(req, "GET /gz-chunked ", 16);
    packed = squeeze(plain, strlen(plain), 31, &packed_len);
  }

  if (chunked) {
    size_t half = packed_len / 2;
    snprintf(head, sizeof head,
             "HTTP/1.1 200 OK\r\nContent-Encoding: %s\r\n"
             "Transfer-Encoding: chunked\r\n\r\n%zx\r\n",
             coding, half);
    send(fd, head, strlen(head), MSG_NOSIGNAL);
    send(fd, packed, half, MSG_NOSIGNAL);
    snprintf(head, sizeof head, "\r\n%zx\r\n", packed_len - half);
    send(fd, head, strlen(head), MSG_NOSIGNAL);
    send(fd, packed + half, packed_len - half, MSG_NOSIGNAL);
    send(fd, "\r\n0\r\n\r\n", 7, MSG_NOSIGNAL);
  }

  else {
    snprintf(head, sizeof head,
             "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
             "Content-Encoding: %s\r\nContent-Length: %zu\r\n\r\n",
             coding, packed_len);
    send(fd, head, strlen(head), MSG_NOSIGNAL);
    send(fd, packed, packed_len, MSG_NOSIGNAL);
  }

  free(packed);
}

static const char *reply_for(const char *req) {
  if (!strncmp(req, "GET /redirect ", 14)) {
    return "HTTP/1.1 302 Found\r\nLocation: /chunked\r\n"
           "Content-Length: 0\r\n\r\n";
  }

  if (!strncmp(req, "GET /loop ", 10)) {
    return "HTTP/1.1 301 Moved\r\nLocation: /loop\r\n\r\n";
  }

  if (!strncmp(req, "GET /chunked ", 13)) {
    return "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
           "6\r\nhello \r\n5\r\nworld\r\n0\r\n\r\n";
  }

  if (!strncmp(req, "POST /echo ", 11)) {
    return strstr(req, "\r\n\r\nk=v") && strstr(req, "Content-Length: 3\r\n")
               ? "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ngot!"
               : "HTTP/1.1 400 Bad\r\nContent-Length: 0\r\n\r\n";
  }

  if (!strncmp(req, "POST /moved7 ", 13)) {
    return "HTTP/1.1 307 Temporary\r\nLocation: /echo\r\n"
           "Content-Length: 0\r\n\r\n";
  }

  if (!strncmp(req, "POST /moved8 ", 13)) {
    return "HTTP/1.1 308 Permanent\r\nLocation: /echo\r\n"
           "Content-Length: 0\r\n\r\n";
  }

  if (!strncmp(req, "POST /login ", 12)) {
    return "HTTP/1.1 303 See Other\r\nSet-Cookie: s=1; Path=/\r\n"
           "Location: /home\r\nContent-Length: 0\r\n\r\n";
  }

  if (!strncmp(req, "GET /home ", 10)) {
    /* signed in: the cookie came, the form's body didn't */
    return strstr(req, "\r\nCookie: s=1\r\n") && !strstr(req, "u=me")
               ? "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nin"
               : "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nout";
  }

  if (!strncmp(req, "GET /big ", 9)) {
    return "HTTP/1.1 200 OK\r\n\r\n"
           "0123456789012345678901234567890123456789";
  }

  if (!strncmp(req, "GET /cut ", 9)) {
    return "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nonly this";
  }

  if (!strncmp(req, "GET /to-pieces ", 15)) {
    return "HTTP/1.1 307 Temporary\r\nLocation: /pieces\r\n\r\n";
  }

  if (!strncmp(req, "GET /missing ", 13)) {
    return "HTTP/1.1 404 Not Found\r\nContent-Length: 4\r\n\r\nnope";
  }

  return NULL; /* /silent: never answers */
}

static void serve(int listen_fd) {
  for (;;) {
    int fd = accept(listen_fd, NULL, NULL);
    if (fd < 0) {
      _exit(0);
    }

    char req[8192];
    size_t len = 0;
    ssize_t got;

    /* the request, its body included (they're small) */
    while (len < sizeof req - 1 &&
           (got = recv(fd, req + len, sizeof req - 1 - len, 0)) > 0) {
      len += (size_t)got;
      req[len] = '\0';
      char *hend = strstr(req, "\r\n\r\n");

      if (hend && (strncmp(req, "POST", 4) || strlen(hend) >= 4 + 3)) {
        break;
      }
    }

    if (!strncmp(req, "GET /gz", 7)) {
      gz_reply(fd, req);
      close(fd);
      continue;
    }

    if (!strncmp(req, "GET /pieces ", 12)) {
      /* chunked, a chunk's size and data split across writes */
      const char *part[] = {"HTTP/1.1 200 OK\r\nTransfer-Enc",
                            "oding: chunked\r\n\r\n6\r", "\nhello \r\n5",
                            "\r\nwor", "ld\r\n0\r\n\r\n"};
      for (size_t i = 0; i < sizeof part / sizeof *part; i++) {
        send(fd, part[i], strlen(part[i]), MSG_NOSIGNAL);
        nanosleep(&(struct timespec){0, 20000000}, NULL);
      }

      close(fd);
      continue;
    }

    if (!strncmp(req, "GET /endless ", 13)) {
      const char *head = "HTTP/1.1 200 OK\r\nContent-Type: audio/mpeg\r\n\r\n";
      char block[4096];

      memset(block, 'x', sizeof block);
      if (send(fd, head, strlen(head), MSG_NOSIGNAL) > 0) {
        while (send(fd, block, sizeof block, MSG_NOSIGNAL) > 0) {
        }
      }

      close(fd);
      continue;
    }

    if (!strncmp(req, "GET /stall ", 11)) {
      const char *head = "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nsome";
      send(fd, head, strlen(head), MSG_NOSIGNAL);
      sleep(5);
      close(fd);
      continue;
    }

    const char *reply = reply_for(req);
    if (!reply) {
      sleep(5);
    }

    else {
      send(fd, reply, strlen(reply), MSG_NOSIGNAL);
    }

    close(fd);
  }
}

typedef struct {
  char buf[64];
  size_t len;
  int heads, status;
  size_t stop_after;
  char type[32];
} STREAMED;

static int st_head(void *ctx, const CSERVE_HTTP_REPLY *reply) {
  STREAMED *seen = ctx;
  seen->heads++;
  seen->status = reply->status;
  cserve_http_reply_header(reply, "Content-Type", seen->type,
                           sizeof seen->type);

  return 0;
}

static int st_body(void *ctx, const char *buf, size_t len) {
  STREAMED *seen = ctx;
  size_t taken =
      seen->len < sizeof seen->buf - 1 ? sizeof seen->buf - 1 - seen->len : 0;

  memcpy(seen->buf + seen->len, buf, len < taken ? len : taken);
  seen->len += len;
  seen->buf[seen->len < sizeof seen->buf ? seen->len : sizeof seen->buf - 1] =
      '\0';

  return seen->stop_after && seen->len >= seen->stop_after;
}

static void test_streams(int port) {
  char url[128];
  CSERVE_HTTP_REPLY reply;
  STREAMED seen = {0};
  CSERVE_HTTP_SINK sink = {.head = st_head, .body = st_body, .ctx = &seen};
  CSERVE_HTTP_REQ req = {.url = url, .timeout_ms = 3000};

  snprintf(url, sizeof url, "http://127.0.0.1:%d/to-pieces", port);
  CSERVE_TEST_ASSERT(
      cserve_net_http_stream(&req, &sink, &reply, g_err, sizeof g_err) == 0 &&
          seen.heads == 1 && seen.status == 200 && reply.status == 200 &&
          !strcmp(seen.buf, "hello world") && reply.body && !reply.body[0] &&
          reply.len == 0 && reply.url && strstr(reply.url, "127.0.0.1"),
      "streamed: a redirect, then chunks split across reads");
  free(reply.body);

  memset(&seen, 0, sizeof seen);
  seen.stop_after = 1 << 20;
  snprintf(url, sizeof url, "http://127.0.0.1:%d/endless", port);
  CSERVE_TEST_ASSERT(
      cserve_net_http_stream(&req, &sink, &reply, g_err, sizeof g_err) == 0 &&
          seen.len >= (size_t)1 << 20 && !strcmp(seen.type, "audio/mpeg"),
      "an endless body runs until the sink stops it");
  free(reply.body);

  memset(&seen, 0, sizeof seen);
  snprintf(url, sizeof url, "http://127.0.0.1:%d/gzip", port);
  CSERVE_TEST_ASSERT(
      cserve_net_http_stream(&req, &sink, &reply, g_err, sizeof g_err) == 0 &&
          !strcmp(seen.buf, "not offered"),
      "a stream doesn't offer gzip (it comes as it is: Range, progress)");
  free(reply.body);

  memset(&seen, 0, sizeof seen);
  snprintf(url, sizeof url, "http://127.0.0.1:%d/cut", port);
  g_err[0] = '\0';
  CSERVE_TEST_ASSERT(
      cserve_net_http_stream(&req, &sink, &reply, g_err, sizeof g_err) != 0 &&
          strstr(g_err, "inside its body") && !strcmp(seen.buf, "only this") &&
          !reply.body,
      "a body cut short: -1, what came was handed on");

  memset(&seen, 0, sizeof seen);
  snprintf(url, sizeof url, "http://127.0.0.1:%d/stall", port);
  CSERVE_HTTP_REQ stall = {.url = url, .timeout_ms = 300};
  long begin = cserve_net_now();

  CSERVE_TEST_ASSERT(
      cserve_net_http_stream(&stall, &sink, &reply, g_err, sizeof g_err) != 0 &&
          !strcmp(g_err, "timed out") && !strcmp(seen.buf, "some") &&
          cserve_net_now() - begin < 2000,
      "a body that stops coming: timed out after the idle time");
}

/* a hop judge: with a buffer, refuses (the address into it); without,
 * sends /chunked on to /missing */
static int hop_judge(void *ctx, const char *url, char *out, size_t cap,
                     char *why, size_t why_cap) {
  if (ctx) {
    snprintf(ctx, 160, "%s", url);
    snprintf(why, why_cap, "no: %s", strrchr(url, '/'));
    return -1;
  }

  snprintf(out, cap, "%.*s/missing", (int)(strrchr(url, '/') - url), url);
  return 0;
}

static void test_gzipped(int port) {
  char url[128];
  char value[64];
  CSERVE_HTTP_REPLY reply;
  CSERVE_HTTP_REQ req = {.url = url, .timeout_ms = 3000};
  const char *paths[] = {"/gzip", "/gz-chunked", "/gz-raw"};

  for (size_t i = 0; i < sizeof paths / sizeof *paths; i++) {
    snprintf(url, sizeof url, "http://127.0.0.1:%d%s", port, paths[i]);
    int rc = cserve_net_http(&req, &reply, g_err, sizeof g_err);

    CSERVE_TEST_ASSERT(
        rc == 0 && reply.status == 200 && reply.len == strlen(text()) &&
            !strcmp(reply.body, text()) &&
            !cserve_http_reply_header(&reply, "Content-Encoding", value,
                                      sizeof value) &&
            !cserve_http_reply_header(&reply, "Content-Length", value,
                                      sizeof value) &&
            cserve_http_reply_header(&reply, "Content-Type", value,
                                     sizeof value) == (i != 1),
        "%s: the body decoded, its coding and length gone from the headers "
        "(%s)",
        paths[i], rc ? g_err : "");
    free(rc == 0 ? reply.body : NULL);
  }

  const char *own[] = {"Accept-Encoding: gzip", NULL};
  snprintf(url, sizeof url, "http://127.0.0.1:%d/gzip", port);
  CSERVE_HTTP_REQ mine = {.url = url, .timeout_ms = 3000, .headers = own};

  CSERVE_TEST_ASSERT(cserve_net_http(&mine, &reply, g_err, sizeof g_err) == 0 &&
                         reply.len > 2 &&
                         (unsigned char)reply.body[0] == 0x1f &&
                         (unsigned char)reply.body[1] == 0x8b &&
                         cserve_http_reply_header(&reply, "Content-Encoding",
                                                  value, sizeof value),
                     "asked for by the caller: handed over as it came");
  free(reply.body);

  snprintf(url, sizeof url, "http://127.0.0.1:%d/gz-bomb", port);
  CSERVE_HTTP_REQ bomb = {.url = url, .timeout_ms = 3000, .max = 65536};

  g_err[0] = '\0';
  CSERVE_TEST_ASSERT(cserve_net_http(&bomb, &reply, g_err, sizeof g_err) != 0 &&
                         strstr(g_err, "over 65536 bytes"),
                     "max counts the decoded bytes (1 MB of zeros in ~1 KB)");
  snprintf(url, sizeof url, "http://127.0.0.1:%d/gz-bad", port);
  g_err[0] = '\0';
  CSERVE_TEST_ASSERT(cserve_net_http(&req, &reply, g_err, sizeof g_err) != 0 &&
                         strstr(g_err, "broken"),
                     "a body that isn't what its coding says: refused");
  snprintf(url, sizeof url, "http://127.0.0.1:%d/gz-br", port);
  g_err[0] = '\0';
  CSERVE_TEST_ASSERT(cserve_net_http(&req, &reply, g_err, sizeof g_err) != 0 &&
                         strstr(g_err, "don't read: br"),
                     "a coding not offered: refused, named");
}

/* a jar of one cookie, for the hooks */
typedef struct {
  char cookie[64];
  int replies;
  char last[160];
} JAR;

static size_t jar_cookie(void *ctx, const char *url, char *out, size_t cap) {
  (void)url;
  JAR *j = ctx;
  return (size_t)snprintf(out, cap, "%s", j->cookie);
}

static void jar_replied(void *ctx, const char *url, const char *headers,
                        size_t len) {
  JAR *j = ctx;
  j->replies++;
  snprintf(j->last, sizeof j->last, "%s", url);
  char copy[512];
  snprintf(copy, sizeof copy, "%.*s", (int)len, headers);
  const char *cookie = strstr(copy, "Set-Cookie: ");

  if (cookie) {
    snprintf(j->cookie, sizeof j->cookie, "%.*s",
             (int)strcspn(cookie + 12, ";\r"), cookie + 12);
  }
}

/* a sign-in: a POST answered 303 with a cookie, the page it names asked
 * for by GET, the cookie with it */
static void test_signin(int port) {
  char url[128];
  char home[128];

  snprintf(url, sizeof url, "http://127.0.0.1:%d/login", port);
  snprintf(home, sizeof home, "http://127.0.0.1:%d/home", port);
  JAR jar = {0};
  CSERVE_HTTP_REQ req = {.method = "POST",
                         .url = url,
                         .content_type = "application/x-www-form-urlencoded",
                         .body = "u=me",
                         .body_len = 4,
                         .timeout_ms = 3000,
                         .cookie = jar_cookie,
                         .replied = jar_replied,
                         .cookie_ctx = &jar};
  CSERVE_HTTP_REPLY reply;
  CSERVE_TEST_ASSERT(cserve_net_http(&req, &reply, g_err, sizeof g_err) == 0 &&
                         reply.status == 200 && !strcmp(reply.body, "in"),
                     "a POST's 303 followed by GET, its cookie sent");
  CSERVE_TEST_ASSERT(jar.replies == 2 && !strcmp(jar.last, home) && reply.url &&
                         !strcmp(reply.url, home),
                     "both replies' headers handed over, each with its URL");
  free(reply.body);
  /* a 307 / 308: the same POST again, its body and type with it (the
   * echo answers 400 without them) */
  const char *codes[] = {"moved7", "moved8"};

  for (int i = 0; i < 2; i++) {
    snprintf(url, sizeof url, "http://127.0.0.1:%d/%s", port, codes[i]);
    CSERVE_HTTP_REQ again = {.method = "POST",
                             .url = url,
                             .content_type = "text/plain",
                             .body = "k=v",
                             .body_len = 3,
                             .timeout_ms = 3000};

    CSERVE_TEST_ASSERT(
        cserve_net_http(&again, &reply, g_err, sizeof g_err) == 0 &&
            reply.status == 200 && !strcmp(reply.body, "got!"),
        "a POST's %s: sent again as a POST, with its body (%d %s)",
        i ? "308" : "307", reply.status, g_err);
    free(reply.body);
  }
}

/* --- addresses checked before connecting --- */

static int v4_public(const char *at) {
  struct sockaddr_in addr = {.sin_family = AF_INET};
  inet_pton(AF_INET, at, &addr.sin_addr);
  return cserve_net_public((struct sockaddr *)&addr);
}

static int v6_public(const char *at) {
  struct sockaddr_in6 addr = {.sin6_family = AF_INET6};
  inet_pton(AF_INET6, at, &addr.sin6_addr);
  return cserve_net_public((struct sockaddr *)&addr);
}

static void test_public(void) {
  /* each range's first and last address refused, its neighbours outside
   * it allowed */
  static const char *const no4[] = {
      "0.0.0.0",         "0.255.255.255",   "10.0.0.0",
      "10.255.255.255",  "100.64.0.0",      "100.127.255.255",
      "127.0.0.1",       "127.255.255.255", "169.254.0.0",
      "169.254.255.255", "172.16.0.0",      "172.31.255.255",
      "192.0.0.0",       "192.0.0.255",     "192.0.2.1",
      "192.168.0.0",     "192.168.255.255", "198.18.0.0",
      "198.19.255.255",  "198.51.100.7",    "203.0.113.9",
      "224.0.0.1",       "239.255.255.255", "240.0.0.1",
      "255.255.255.255"};
  static const char *const yes4[] = {
      "1.1.1.1",         "9.255.255.255",   "11.0.0.0",       "100.63.255.255",
      "100.128.0.0",     "126.255.255.255", "128.0.0.0",      "169.253.255.255",
      "169.255.0.0",     "172.15.255.255",  "172.32.0.0",     "192.0.1.0",
      "192.167.255.255", "192.169.0.0",     "198.17.255.255", "198.20.0.0",
      "223.255.255.255"};
  static const char *const no6[] = {"::",
                                    "::1",
                                    "::2",
                                    "::ffff:127.0.0.1",
                                    "::ffff:10.1.2.3",
                                    "64:ff9b::c0a8:101",
                                    "2002:7f00:1::",
                                    "2002:c0a8::",
                                    "fc00::1",
                                    "fdff:ffff::1",
                                    "fe80::1",
                                    "febf::1",
                                    "ff02::1",
                                    "2001:db8::1",
                                    "fec0::1",
                                    "4000::1",
                                    "100::1"};
  static const char *const yes6[] = {
      "2606:4700::1111", "2a00:1450::1", "::ffff:8.8.8.8", "64:ff9b::808:808",
      "2002:808:808::",  "3fff:ffff::1", "2001:db9::1"};
  int bad = 0;

  for (size_t i = 0; i < sizeof no4 / sizeof *no4; i++) {
    if (v4_public(no4[i])) {
      printf("    public, but shouldn't be: %s\n", no4[i]);
      bad++;
    }
  }

  for (size_t i = 0; i < sizeof yes4 / sizeof *yes4; i++) {
    if (!v4_public(yes4[i])) {
      printf("    not public, but should be: %s\n", yes4[i]);
      bad++;
    }
  }

  for (size_t i = 0; i < sizeof no6 / sizeof *no6; i++) {
    if (v6_public(no6[i])) {
      printf("    public, but shouldn't be: %s\n", no6[i]);
      bad++;
    }
  }

  for (size_t i = 0; i < sizeof yes6 / sizeof *yes6; i++) {
    if (!v6_public(yes6[i])) {
      printf("    not public, but should be: %s\n", yes6[i]);
      bad++;
    }
  }

  CSERVE_TEST_ASSERT(bad == 0,
                     "public addresses by range, IPv4 and IPv6 (mapped, "
                     "NAT64 and 6to4 judged as their IPv4)");

  struct sockaddr_in lo = {.sin_family = AF_INET};
  inet_pton(AF_INET, "127.0.0.1", &lo.sin_addr);
  char why[128] = "";

  CSERVE_TEST_ASSERT(cserve_net_public_only(NULL, (struct sockaddr *)&lo, why,
                                            sizeof why) != 0 &&
                         !strcmp(why, "127.0.0.1 is loopback"),
                     "the usual check says which address and why (%s)", why);
  struct sockaddr_un {
    sa_family_t family;
  } unix_like = {.family = AF_UNIX};
  CSERVE_TEST_ASSERT(!cserve_net_public((struct sockaddr *)&unix_like),
                     "not an internet address: not public");
}

/* a check letting through as many addresses as *ctx says, then none */
static int let_through(void *ctx, const struct sockaddr *addr, char *why,
                       size_t why_cap) {
  int *left = ctx;
  (void)addr;

  if (*left > 0) {
    (*left)--;
    return 0;
  }

  snprintf(why, why_cap, "none left");
  return -1;
}

static void test_checked(int port) {
  char url[128];
  CSERVE_HTTP_REPLY reply;
  snprintf(url, sizeof url, "http://localhost:%d/chunked", port);
  CSERVE_HTTP_REQ req = {
      .url = url, .timeout_ms = 3000, .addr = cserve_net_public_only};

  CSERVE_TEST_ASSERT(cserve_net_http(&req, &reply, g_err, sizeof g_err) != 0 &&
                         !strncmp(g_err, "refused: ", 9) &&
                         strstr(g_err, " is loopback"),
                     "a name resolving to loopback refused under the public "
                     "check (%s)",
                     g_err);
  req.addr = NULL;
  int ok = cserve_net_http(&req, &reply, g_err, sizeof g_err) == 0 &&
           !strcmp(reply.body, "hello world");

  free(ok ? reply.body : NULL);
  CSERVE_TEST_ASSERT(ok, "the same name served without a check (%s)",
                     ok ? "" : g_err);

  /* /loop redirects to itself, closing each time: the first hop let
   * through, the second refused before connecting */
  int left = 1;
  snprintf(url, sizeof url, "http://127.0.0.1:%d/loop", port);
  req.addr = let_through;
  req.addr_ctx = &left;
  CSERVE_TEST_ASSERT(cserve_net_http(&req, &reply, g_err, sizeof g_err) != 0 &&
                         !strcmp(g_err, "refused: none left") && left == 0,
                     "a redirect's hop checked too (%s)", g_err);
}

static void test_exchanges(void) {
  int listen_fd = socket(AF_INET, SOCK_STREAM, 0);
  struct sockaddr_in addr = {.sin_family = AF_INET,
                             .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
  socklen_t alen = sizeof addr;
  CSERVE_TEST_ASSERT(
      listen_fd >= 0 &&
          bind(listen_fd, (struct sockaddr *)&addr, sizeof addr) == 0 &&
          listen(listen_fd, 8) == 0 &&
          getsockname(listen_fd, (struct sockaddr *)&addr, &alen) == 0,
      "a local server");

  if (listen_fd < 0) {
    return;
  }

  pid_t pid = fork();
  if (pid == 0) {
    serve(listen_fd);
  }

  close(listen_fd);
  char url[128];
  int port = ntohs(addr.sin_port);
  CSERVE_HTTP_REPLY reply;

  snprintf(url, sizeof url, "http://127.0.0.1:%d/redirect", port);
  CSERVE_HTTP_REQ req = {.url = url, .timeout_ms = 3000};
  CSERVE_TEST_ASSERT(cserve_net_http(&req, &reply, g_err, sizeof g_err) == 0 &&
                         reply.status == 200 &&
                         !strcmp(reply.body, "hello world"),
                     "a redirect followed to a chunked reply");
  char where[160];

  snprintf(where, sizeof where, "http://127.0.0.1:%d/chunked", port);
  CSERVE_TEST_ASSERT(reply.url && !strcmp(reply.url, where),
                     "the reply says where the redirect led");
  free(reply.body);

  /* each hop asked of the caller first: refused, or sent elsewhere */
  CSERVE_HTTP_REQ judged = req;
  judged.hop = hop_judge;
  char seen[160] = "";

  judged.hop_ctx = seen;
  CSERVE_TEST_ASSERT(cserve_net_http(&judged, &reply, g_err, sizeof g_err) !=
                             0 &&
                         !strcmp(seen, where) && !strcmp(g_err, "no: /chunked"),
                     "a hop refused: the request fails with the caller's why");
  judged.hop_ctx = NULL;
  snprintf(where, sizeof where, "http://127.0.0.1:%d/missing", port);
  CSERVE_TEST_ASSERT(
      cserve_net_http(&judged, &reply, g_err, sizeof g_err) == 0 &&
          reply.status == 404 && reply.url && !strcmp(reply.url, where),
      "a hop rewritten: asked as the caller said");
  free(reply.body);

  snprintf(url, sizeof url, "http://127.0.0.1:%d/missing", port);
  CSERVE_TEST_ASSERT(cserve_net_http(&req, &reply, g_err, sizeof g_err) == 0 &&
                         reply.status == 404 && !strcmp(reply.body, "nope") &&
                         !reply.url,
                     "a 404 is a reply: its status and body");
  char value[32];

  CSERVE_TEST_ASSERT(
      cserve_http_reply_header(&reply, "content-length", value, sizeof value) &&
          !strcmp(value, "4") && reply.headers == reply.body + 5 &&
          !cserve_http_reply_header(&reply, "Location", value, sizeof value),
      "the reply's headers, after its body, looked up by name");
  free(reply.body);

  test_gzipped(port);

  snprintf(url, sizeof url, "http://127.0.0.1:%d/echo", port);
  CSERVE_HTTP_REQ post = {.method = "POST",
                          .url = url,
                          .content_type = "application/x-www-form-urlencoded",
                          .body = "k=v",
                          .body_len = 3,
                          .timeout_ms = 3000};

  CSERVE_TEST_ASSERT(cserve_net_http(&post, &reply, g_err, sizeof g_err) == 0 &&
                         reply.status == 200 && !strcmp(reply.body, "got!"),
                     "a POST with its body");
  free(reply.body);

  test_signin(port);

  snprintf(url, sizeof url, "http://127.0.0.1:%d/loop", port);
  g_err[0] = '\0';
  CSERVE_TEST_ASSERT(cserve_net_http(&req, &reply, g_err, sizeof g_err) != 0 &&
                         strstr(g_err, "redirects"),
                     "a redirect loop gives up");

  snprintf(url, sizeof url, "http://127.0.0.1:%d/big", port);
  CSERVE_HTTP_REQ big = {.url = url, .timeout_ms = 3000, .max = 16};

  CSERVE_TEST_ASSERT(cserve_net_http(&big, &reply, g_err, sizeof g_err) != 0 &&
                         strstr(g_err, "over 16 bytes"),
                     "a reply over max refused");

  test_checked(port);
  /* before /silent and with /stall last: the server answers one at a
   * time, and those two keep it for 5 s */
  test_streams(port);

  snprintf(url, sizeof url, "http://127.0.0.1:%d/silent", port);
  CSERVE_HTTP_REQ slow = {.url = url, .timeout_ms = 300};
  long begin = cserve_net_now();

  CSERVE_TEST_ASSERT(cserve_net_http(&slow, &reply, g_err, sizeof g_err) != 0 &&
                         !strcmp(g_err, "timed out") &&
                         cserve_net_now() - begin < 2000,
                     "a server that never answers: timed out at the deadline");

  /* the listener is gone with the server: refused */
  kill(pid, SIGKILL);
  waitpid(pid, NULL, 0);
  snprintf(url, sizeof url, "http://127.0.0.1:%d/", port);
  CSERVE_TEST_ASSERT(cserve_net_http(&req, &reply, g_err, sizeof g_err) != 0 &&
                         strstr(g_err, "connecting"),
                     "nothing listening: connecting fails, with why");
}

/* a ClientHello into a socketpair whose far end is gone: the CA bundle
 * parsed, a key share made, the send refused -- no server needed */
static void *tls_start(void *arg) {
  int *failed = arg;
  for (int round = 0; round < 4; round++) {
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, pair) != 0) {
      (*failed)++;
      return NULL;
    }

    close(pair[1]);
    char err[256];
    CSERVE_TLS *tls = cserve_tls_open(pair[0], "example.org",
                                      cserve_net_now() + 2000, err, sizeof err);

    if (tls) {
      cserve_tls_close(tls);
      (*failed)++;
    }

    close(pair[0]);
  }

  return NULL;
}

static void test_tls_threads(void) {
  if (access("/etc/ssl/certs/ca-certificates.crt", R_OK) != 0 &&
      access("/etc/pki/tls/certs/ca-bundle.crt", R_OK) != 0 &&
      access("/etc/ssl/cert.pem", R_OK) != 0) {
    return; /* no CA bundle here: setup fails the same way in each */
  }

  enum { N = 8 };
  pthread_t thread[N];
  int failed[N] = {0};
  int started = 0;

  for (int i = 0; i < N; i++) {
    started += pthread_create(&thread[i], NULL, tls_start, &failed[i]) == 0;
  }

  int bad = 0;
  for (int i = 0; i < started; i++) {
    pthread_join(thread[i], NULL);
    bad += failed[i];
  }

  CSERVE_TEST_ASSERT(started == N && bad == 0,
                     "TLS started from 8 threads at once: each refused, "
                     "none crashed");
}

/* --- the server side --- */

static int head(const char *text, CSERVE_HTTPD_REQ *req) {
  static char buf[CSERVE_HTTPD_HEAD_MAX];
  snprintf(buf, sizeof buf, "%s", text);
  return cserve_httpd_parse(buf, req, g_err, sizeof g_err);
}

/* what cserve_httpd_escape() hands over, gathered */
typedef struct {
  char s[256];
  size_t len;
} ESCAPED;

static void escaped(void *ctx, const char *text, size_t len) {
  ESCAPED *out = ctx;
  if (out->len + len < sizeof out->s) {
    memcpy(out->s + out->len, text, len);
    out->len += len;
    out->s[out->len] = '\0';
  }
}

static void test_httpd_parse(void) {
  CSERVE_HTTPD_REQ req;
  CSERVE_TEST_ASSERT(
      head("GET /a%20b/c?x=1&y HTTP/1.1\r\nHost: h\r\n"
           "X-Thing:  spaced  \r\ncontent-length: 5\r\n",
           &req) == 0 &&
          !strcmp(req.method, "GET") && !strcmp(req.path, "/a b/c") &&
          !strcmp(req.query, "x=1&y") && req.minor == 1 && req.length == 5 &&
          req.keep_alive &&
          !strcmp(cserve_httpd_header(&req, "x-thing"), "spaced") &&
          !cserve_httpd_header(&req, "Cookie"),
      "a request head: path decoded, query, headers trimmed, length");
  CSERVE_TEST_ASSERT(
      head("GET / HTTP/1.1\nHost: h\nConnection: x, Close\n", &req) == 0 &&
          !req.keep_alive && req.length == -1,
      "bare LFs; Connection: close ends keep-alive");
  CSERVE_TEST_ASSERT(
      head("GET / HTTP/1.0\n", &req) == 0 && !req.keep_alive &&
          head("GET / HTTP/1.0\nConnection: keep-alive\n", &req) == 0 &&
          req.keep_alive,
      "HTTP/1.0: no Host needed, kept alive only when asked");
  static const struct {
    const char *head;
    int status;
  } BAD[] = {
      {"GET / HTTP/1.1\n", 400},                  /* no Host */
      {"GET /%zz HTTP/1.1\nHost: h\n", 400},      /* escape */
      {"GET /a%0 HTTP/1.1\nHost: h\n", 400},      /* cut escape */
      {"GET /%00 HTTP/1.1\nHost: h\n", 400},      /* a NUL */
      {"GET http://h/ HTTP/1.1\nHost: h\n", 400}, /* absolute */
      {"GET / HTTP/2.0\nHost: h\n", 505},
      {"GET /  HTTP/1.1\nHost: h\n", 400}, /* two spaces */
      {"G(T / HTTP/1.1\nHost: h\n", 400},
      {"GET / HTTP/1.1\nHost: h\n folded\n", 400},
      {"GET / HTTP/1.1\nHost : h\n", 400},
      {"GET / HTTP/1.1\nHost: h\nContent-Length: 1x\n", 400},
      {"GET / HTTP/1.1\nHost: h\nContent-Length: 1\nContent-Length: 2\n", 400},
      {"POST / HTTP/1.1\nHost: h\nTransfer-Encoding: chunked\n", 411},
      {"POST / HTTP/1.1\nHost: h\nTransfer-Encoding: chunked\n"
       "Content-Length: 3\n",
       400},
      {"GET / HTTP/1.1\nHost: a\x01b\n", 400},
  };
  int ok = 0;

  for (size_t i = 0; i < sizeof BAD / sizeof *BAD; i++) {
    int st = head(BAD[i].head, &req);
    ok += st == BAD[i].status;

    if (st != BAD[i].status) {
      printf("  bad head %zu: %d, not %d (%s)\n", i, st, BAD[i].status, g_err);
    }
  }

  CSERVE_TEST_ASSERT(ok == (int)(sizeof BAD / sizeof *BAD),
                     "bad heads refused with their status (%d of %zu)", ok,
                     sizeof BAD / sizeof *BAD);
  char many[CSERVE_HTTPD_HEAD_MAX];
  int many_len = snprintf(many, sizeof many, "GET / HTTP/1.1\n");

  for (int i = 0; i <= CSERVE_HTTPD_HEADERS; i++) {
    many_len += snprintf(many + many_len, sizeof many - (size_t)many_len,
                         "H%d: v\n", i);
  }

  CSERVE_TEST_ASSERT(head(many, &req) == 431, "too many header lines: 431");
  ESCAPED out = {0};

  cserve_httpd_escape(escaped, &out, "<a href=\"x\">R&D's</a>");
  CSERVE_TEST_ASSERT(!strcmp(out.s, "&lt;a href=&quot;x&quot;&gt;R&amp;D&#39;"
                                    "s&lt;/a&gt;"),
                     "HTML escaped");
}

/* a NUL in a head: refused where it stands, or the parser would stop at it
 * and miss the Content-Length behind */
static void test_frame_nul(void) {
  static const char *const HEADS[] = {
      "GET /@ HTTP/1.1\r\nHost: h\r\n\r\n",
      "POST / HTTP/1.1\r\nHost: h\r\nX: a@b\r\nContent-Length: 3\r\n\r\nabc",
      "POST / HTTP/1.1\r\nHost: h\r\n@\r\nContent-Length: 3\r\n\r\nabc"};
  int refused = 0;

  for (size_t i = 0; i < sizeof HEADS / sizeof *HEADS; i++) {
    char buf[200];
    char out[512];
    char err[100];
    size_t len = strlen(HEADS[i]);

    memcpy(buf, HEADS[i], len);
    *(char *)memchr(buf, '@', len) = '\0';
    CSERVE_HTTPD_FRAME frame = {0};
    int status = 0;

    refused += cserve_httpd_frame(&frame, buf, len, out, sizeof out, &status,
                                  err, sizeof err) == -1 &&
               status == 400;
  }

  CSERVE_TEST_ASSERT(refused == 3, "a NUL in a head: 400 (%d of 3)", refused);
}

typedef struct {
  CSERVE_TLS_SERVER *tls;
  int conns; /* accepted so far */
} SRV;

/* a body in two pulls, then its end; ctx counts them */
static long streamed(void *ctx, char *buf, size_t cap) {
  int *npulls = ctx;
  const char *piece = *npulls == 0 ? "one " : *npulls == 1 ? "two" : "";
  size_t len = strlen(piece);

  (*npulls)++;
  if (len > cap) {
    return -1;
  }

  memcpy(buf, piece, len);
  return (long)len;
}

static void on_page(const CSERVE_HTTPD_REQ *req, const char *body,
                    CSERVE_HTTPD_REPLY *reply, void *ctx) {
  (void)ctx;
  if (!strcmp(req->path, "/echo")) {
    cserve_httpd_text(reply, 200, "text/plain", body ? body : "",
                      body ? (size_t)req->length : 0);
  }

  else if (!strcmp(req->path, "/go")) {
    reply->status = 302;
    snprintf(reply->headers, sizeof reply->headers, "Location: /hi\r\n");
  }

  else if (!strcmp(req->path, "/hi")) {
    cserve_httpd_text(reply, 200, "text/plain", "hi there", 8);
  }

  else if (!strcmp(req->path, "/stream")) {
    reply->status = 200;
    reply->type = "text/plain";
    reply->pull = streamed;
    reply->done = free;
    reply->pull_ud = calloc(1, sizeof(int)); /* freed by done(): ASan checks */
  }

  else if (!strcmp(req->path, "/whoami")) {
    char name[64];
    char fingerprint[65];
    char text[200];
    int has =
        cserve_conn_peer_cert(req->conn, name, sizeof name, fingerprint) == 0;
    int text_len =
        snprintf(text, sizeof text, "%s %s %s", has ? name : "-",
                 has ? fingerprint : "-", req->peer ? "peer" : "nopeer");

    cserve_httpd_text(reply, 200, "text/plain", text, (size_t)text_len);
  }

  else {
    cserve_httpd_text(reply, 404, "text/plain", "none", 4);
  }
}

static void on_conn(CSERVE_CONN *conn, const char *peer, void *ctx) {
  SRV *server = ctx;
  char err[256];

  __atomic_fetch_add(&server->conns, 1, __ATOMIC_SEQ_CST);
  if (server->tls &&
      cserve_conn_accept_tls(conn, server->tls, err, sizeof err) != 0) {
    cserve_conn_close(conn);
    return;
  }

  CSERVE_HTTPD httpd = {.handler = on_page, .server = "test", .idle_ms = 500};
  cserve_httpd_serve(&httpd, conn, peer);
}

typedef struct {
  CSERVE_LISTEN *ls[2];
  int stop;
} SERVE;

static void *serve_run(void *arg) {
  SERVE *serving = arg;
  char err[128];

  cserve_listen_serve(serving->ls, 2, serving->stop, err, sizeof err);
  return NULL;
}

static void *serve_one(void *arg) {
  SERVE *serving = arg;
  char err[128];

  cserve_listen_serve(serving->ls, 1, serving->stop, err, sizeof err);
  return NULL;
}

static int conns(SRV *server) {
  return __atomic_load_n(&server->conns, __ATOMIC_SEQ_CST);
}

/* GETs to one host on one connection; a POST on a new one; one the server
 * closed while idle (its idle_ms is 500) found out and sent again */
static void test_kept(SRV *plain, int port, SRV *tls, int tls_port) {
  char url[128];
  char err[256];
  CSERVE_HTTP_REPLY reply;
  cserve_net_idle_close();
  int conns_before = conns(plain);
  int ok = 1;
  snprintf(url, sizeof url, "http://127.0.0.1:%d/hi", port);
  CSERVE_HTTP_REQ req = {.url = url, .timeout_ms = 3000};

  for (int i = 0; i < 3; i++) {
    ok = ok && cserve_net_http(&req, &reply, err, sizeof err) == 0 &&
         !strcmp(reply.body, "hi there");
    free(ok ? reply.body : NULL);
  }

  CSERVE_TEST_ASSERT(ok && conns(plain) == conns_before + 1 &&
                         cserve_net_idle_count() == 1,
                     "three GETs on one connection, kept after (%d)",
                     conns(plain) - conns_before);

  snprintf(url, sizeof url, "http://127.0.0.1:%d/echo", port);
  CSERVE_HTTP_REQ post = {.url = url,
                          .timeout_ms = 3000,
                          .method = "POST",
                          .body = "x",
                          .body_len = 1};

  CSERVE_TEST_ASSERT(cserve_net_http(&post, &reply, err, sizeof err) == 0 &&
                         !strcmp(reply.body, "x") &&
                         conns(plain) == conns_before + 2,
                     "a POST never goes on a kept connection (it isn't sent "
                     "twice)");
  free(reply.body);

  snprintf(url, sizeof url, "https://localhost:%d/hi", tls_port);
  int tls_before = conns(tls);

  ok = 1;
  for (int i = 0; i < 2; i++) {
    ok = ok && cserve_net_http(&req, &reply, err, sizeof err) == 0 &&
         !strcmp(reply.body, "hi there");
    free(ok ? reply.body : NULL);
  }

  CSERVE_TEST_ASSERT(ok && conns(tls) == tls_before + 1,
                     "over TLS: two GETs, one handshake (%s)", ok ? "" : err);

  /* past the server's idle time: it has closed both */
  nanosleep(&(struct timespec){0, 800000000}, NULL);
  ok = cserve_net_http(&req, &reply, err, sizeof err) == 0 &&
       !strcmp(reply.body, "hi there");
  free(ok ? reply.body : NULL);
  CSERVE_TEST_ASSERT(ok && conns(tls) == tls_before + 2,
                     "over TLS: one the server closed meanwhile, sent again on "
                     "a new one (%s)",
                     ok ? "" : err);
  snprintf(url, sizeof url, "http://127.0.0.1:%d/hi", port);
  int conns_then = conns(plain);

  ok = cserve_net_http(&req, &reply, err, sizeof err) == 0 &&
       !strcmp(reply.body, "hi there");
  free(ok ? reply.body : NULL);
  CSERVE_TEST_ASSERT(ok && conns(plain) == conns_then + 1,
                     "plainly: the same, found closed before sending (%s)",
                     ok ? "" : err);

  /* one kept from an unchecked request isn't taken by a checked one; one
   * kept from a checked one is taken under the same check */
  int left = 100;
  int conns_after = conns(plain);
  CSERVE_HTTP_REQ checked = {
      .url = url, .timeout_ms = 3000, .addr = let_through, .addr_ctx = &left};

  ok = 1;
  for (int i = 0; i < 2; i++) {
    ok = ok && cserve_net_http(&checked, &reply, err, sizeof err) == 0 &&
         !strcmp(reply.body, "hi there");
    free(ok ? reply.body : NULL);
  }

  CSERVE_TEST_ASSERT(ok && conns(plain) == conns_after + 1 && left == 99,
                     "a checked request opens its own connection, checked, "
                     "and reuses it (%d new, %d checked)",
                     conns(plain) - conns_after, 100 - left);
  int other = 100;

  checked.addr_ctx = &other;
  ok = cserve_net_http(&checked, &reply, err, sizeof err) == 0;
  free(ok ? reply.body : NULL);
  CSERVE_TEST_ASSERT(ok && conns(plain) == conns_after + 2 && other == 99,
                     "another check's context doesn't take it");
  cserve_net_idle_close();
  CSERVE_TEST_ASSERT(cserve_net_idle_count() == 0,
                     "kept ones closed on asking");
}

/* req sent on a new plain connection to port, everything back until the
 * server closes into got */
static void raw_exchange(int port, const char *req, char *got, size_t cap) {
  char url[64];
  char err[256];
  CSERVE_URL parsed;

  snprintf(url, sizeof url, "http://127.0.0.1:%d/", port);
  cserve_url_parse(url, &parsed, err, sizeof err);
  CSERVE_CONN *conn =
      cserve_conn_open(&parsed, cserve_net_now() + 3000, err, sizeof err);
  size_t len = 0;

  if (conn && cserve_conn_write(conn, req, strlen(req), err, sizeof err) == 0) {
    ssize_t nread;
    while ((nread = cserve_conn_read(conn, got + len, cap - 1 - len, err,
                                     sizeof err)) > 0) {
      len += (size_t)nread;
    }
  }

  got[len] = '\0';
  cserve_conn_close(conn);
}

/* a body of unknown length: chunked to HTTP/1.1 (our client joins it,
 * the connection kept), until the close to HTTP/1.0, none for HEAD */
static void test_streamed(int port) {
  char url[128];
  char err[256];
  char got[2048];
  CSERVE_HTTP_REPLY reply;
  snprintf(url, sizeof url, "http://127.0.0.1:%d/stream", port);
  CSERVE_HTTP_REQ req = {.url = url, .timeout_ms = 3000};

  CSERVE_TEST_ASSERT(cserve_net_http(&req, &reply, err, sizeof err) == 0 &&
                         reply.status == 200 && !strcmp(reply.body, "one two"),
                     "a streamed body, chunked, read whole (%s)", err);
  free(reply.body);
  raw_exchange(port,
               "GET /stream HTTP/1.1\r\nHost: x\r\nConnection: close\r\n"
               "\r\n",
               got, sizeof got);
  CSERVE_TEST_ASSERT(strstr(got, "Transfer-Encoding: chunked\r\n") &&
                         !strstr(got, "Content-Length") &&
                         strstr(got, "\r\n\r\n4\r\none \r\n3\r\ntwo\r\n0\r\n"
                                     "\r\n"),
                     "HTTP/1.1: a chunk per write, the empty one skipped, then "
                     "the last chunk");
  raw_exchange(port, "GET /stream HTTP/1.0\r\nConnection: keep-alive\r\n\r\n",
               got, sizeof got);
  CSERVE_TEST_ASSERT(!strstr(got, "Transfer-Encoding") &&
                         strstr(got, "Connection: close\r\n") &&
                         strstr(got, "\r\n\r\none two") &&
                         !strstr(got, "two\r\n"),
                     "HTTP/1.0: the body as is, the connection closed after it "
                     "(kept-alive asked for)");
  raw_exchange(port,
               "HEAD /stream HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
               got, sizeof got);
  char *end = strstr(got, "\r\n\r\n");
  CSERVE_TEST_ASSERT(end && end[4] == '\0' && strstr(got, "200 OK"),
                     "HEAD: the head only");
  long begin = cserve_net_now();

  raw_exchange(port, "HEAD /stream HTTP/1.1\r\nHost: x\r\n\r\n", got,
               sizeof got);
  CSERVE_TEST_ASSERT(!strstr(got, "Transfer-Encoding") &&
                         !strstr(got, "Content-Length") &&
                         strstr(got, "Connection: close\r\n") &&
                         cserve_net_now() - begin < 2000,
                     "HEAD kept-alive: no framing, closed at once (curl -X "
                     "HEAD reads it as a GET's)");
}

/* the server asking for a client certificate from its CA: the phone's
 * passes and its name and fingerprint reach the handler; a stranger's
 * (another CA) and none at all end at the handshake */
static void test_mutual(void) {
  char err[256];
  SRV server = {0};

  server.tls = cserve_tls_server_new(
      "tests/data/pki/server.crt", "tests/data/pki/server.key",
      "tests/data/pki/client-ca.crt", err, sizeof err);
  CSERVE_TEST_ASSERT(server.tls != NULL, "a mutual-TLS server's config (%s)",
                     server.tls ? "" : err);
  CSERVE_TEST_ASSERT(!cserve_tls_client_new("tests/data/pki/ca.crt",
                                            "tests/data/pki/phone.crt", NULL,
                                            err, sizeof err),
                     "a client certificate without its key refused");
  SERVE serving = {0};
  serving.ls[0] =
      cserve_listen_new("127.0.0.1", 0, on_conn, &server, err, sizeof err);
  int pfd[2];

  if (!server.tls || !serving.ls[0] || pipe(pfd) != 0) {
    CSERVE_TEST_ASSERT(0, "a listener on port 0 (%s)", err);
    cserve_tls_server_free(server.tls);
    return;
  }

  serving.stop = pfd[0];
  pthread_t thread;
  pthread_create(&thread, NULL, serve_one, &serving);
  struct {
    const char *cert, *key, *want;
  } CASES[] = {
      {"tests/data/pki/phone.crt", "tests/data/pki/phone.key",
       "phone 966a2e84f718869bc9e7aa391fd56ee27c40c8c171f6051253214d90a"
       "ff67ce9 peer"},
      {"tests/data/pki/stranger.crt", "tests/data/pki/stranger.key", NULL},
      {NULL, NULL, NULL}};

  for (size_t i = 0; i < sizeof CASES / sizeof *CASES; i++) {
    CSERVE_TLS_CLIENT *client = cserve_tls_client_new(
        "tests/data/pki/ca.crt", CASES[i].cert, CASES[i].key, err, sizeof err);
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in addr = {.sin_family = AF_INET,
                               .sin_port = htons((uint16_t)serving.ls[0]->port),
                               .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    CSERVE_TLS *tls = NULL;
    char got[512] = "";

    if (client && fd >= 0 &&
        connect(fd, (struct sockaddr *)&addr, sizeof addr) == 0) {
      fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
      long deadline = cserve_net_now() + 3000;
      tls = cserve_tls_connect(fd, "localhost", client, deadline, err,
                               sizeof err);
      const char *request =
          "GET /whoami HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
      size_t len = 0;
      ssize_t nread = 0;

      if (tls && cserve_tls_write(tls, request, strlen(request), deadline, err,
                                  sizeof err) == 0) {
        while ((nread = cserve_tls_read(tls, got + len, sizeof got - 1 - len,
                                        deadline, err, sizeof err)) > 0) {
          len += (size_t)nread;
        }
      }

      got[len] = '\0';
      /* TLS 1.3: the client's handshake is done before the server has
       * checked its certificate; a refusal shows on the first read */
      if (nread < 0 || len == 0) {
        cserve_tls_close(tls);
        tls = NULL;
      }
    }

    if (CASES[i].want) {
      char *body = strstr(got, "\r\n\r\n");
      CSERVE_TEST_ASSERT(tls && body && !strcmp(body + 4, CASES[i].want),
                         "the phone's certificate taken, its name and "
                         "fingerprint at the handler (%s)",
                         tls ? got : err);
    }

    else {
      CSERVE_TEST_ASSERT(
          !tls, "%s refused at the handshake (%s)",
          CASES[i].cert ? "a stranger's certificate" : "no certificate", err);
    }

    cserve_tls_close(tls);
    if (fd >= 0) {
      close(fd);
    }

    cserve_tls_client_free(client);
  }

  ssize_t written = write(pfd[1], "x", 1);
  (void)written;
  pthread_join(thread, NULL);

  for (int i = 0; i < 50 && cserve_listen_active() > 0; i++) {
    nanosleep(&(struct timespec){0, 20000000}, NULL);
  }

  cserve_listen_free(serving.ls[0]);
  cserve_tls_server_free(server.tls);
  close(pfd[0]);
  close(pfd[1]);
}

static void test_server(void) {
  char err[256];
  SRV plain = {0};
  SRV tls = {0};

  tls.tls =
      cserve_tls_server_new("tests/data/pki/server.crt",
                            "tests/data/pki/server.key", NULL, err, sizeof err);
  CSERVE_TEST_ASSERT(tls.tls != NULL, "a TLS server's config (%s)",
                     tls.tls ? "" : err);
  CSERVE_TEST_ASSERT(!cserve_tls_server_new("tests/data/pki/server.crt",
                                            "tests/data/pki/nope.key", NULL,
                                            err, sizeof err) &&
                         strstr(err, "nope.key"),
                     "a missing key refused, named (%s)", err);
  SERVE serving = {0};

  serving.ls[0] =
      cserve_listen_new("127.0.0.1", 0, on_conn, &plain, err, sizeof err);
  serving.ls[1] =
      cserve_listen_new("127.0.0.1", 0, on_conn, &tls, err, sizeof err);
  int pfd[2];

  if (!tls.tls || !serving.ls[0] || !serving.ls[1] || pipe(pfd) != 0) {
    CSERVE_TEST_ASSERT(0, "listeners on port 0 (%s)", err);
    return;
  }

  serving.stop = pfd[0];
  pthread_t thread;
  pthread_create(&thread, NULL, serve_run, &serving);

  char url[128];
  CSERVE_HTTP_REPLY reply;
  snprintf(url, sizeof url, "http://127.0.0.1:%d/go", serving.ls[0]->port);
  CSERVE_HTTP_REQ req = {.url = url, .timeout_ms = 3000};

  CSERVE_TEST_ASSERT(cserve_net_http(&req, &reply, err, sizeof err) == 0 &&
                         reply.status == 200 && !strcmp(reply.body, "hi there"),
                     "our client against our server: a redirect, then a page "
                     "(%s)",
                     err);
  free(reply.body);
  snprintf(url, sizeof url, "http://127.0.0.1:%d/echo", serving.ls[0]->port);
  req = (CSERVE_HTTP_REQ){.url = url,
                          .timeout_ms = 3000,
                          .method = "POST",
                          .body = "posted body",
                          .body_len = 11};
  CSERVE_TEST_ASSERT(cserve_net_http(&req, &reply, err, sizeof err) == 0 &&
                         reply.status == 200 &&
                         !strcmp(reply.body, "posted body"),
                     "a POST's body read by Content-Length (%s)", err);
  free(reply.body);
  snprintf(url, sizeof url, "https://localhost:%d/hi", serving.ls[1]->port);
  req = (CSERVE_HTTP_REQ){.url = url, .timeout_ms = 3000};
  CSERVE_TEST_ASSERT(cserve_net_http(&req, &reply, err, sizeof err) == 0 &&
                         reply.status == 200 && !strcmp(reply.body, "hi there"),
                     "over TLS: the test CA's localhost certificate (%s)", err);
  free(reply.body);
  test_kept(&plain, serving.ls[0]->port, &tls, serving.ls[1]->port);
  test_streamed(serving.ls[0]->port);
  /* the TLS port reached plainly, TLS started with a name its
   * certificate doesn't carry */
  CSERVE_URL parsed;

  snprintf(url, sizeof url, "http://127.0.0.1:%d/", serving.ls[1]->port);
  cserve_url_parse(url, &parsed, err, sizeof err);
  CSERVE_CONN *conn =
      cserve_conn_open(&parsed, cserve_net_now() + 3000, err, sizeof err);
  int bad =
      conn ? cserve_conn_starttls(conn, "wrong.example", err, sizeof err) : 0;

  cserve_conn_close(conn);
  CSERVE_TEST_ASSERT(bad != 0 && strstr(err, "certificate"),
                     "a name the certificate doesn't carry refused (%s)", err);
  /* two requests on one connection, the second asking to close */
  snprintf(parsed.port, sizeof parsed.port, "%d", serving.ls[0]->port);
  conn = cserve_conn_open(&parsed, cserve_net_now() + 3000, err, sizeof err);
  const char *two = "GET /hi HTTP/1.1\r\nHost: x\r\n\r\n"
                    "GET /nope HTTP/1.1\r\nHost: x\r\nConnection: close"
                    "\r\n\r\n";
  char got[1024];
  size_t len = 0;

  if (conn && cserve_conn_write(conn, two, strlen(two), err, sizeof err) == 0) {
    ssize_t nread;
    while ((nread = cserve_conn_read(conn, got + len, sizeof got - 1 - len, err,
                                     sizeof err)) > 0) {
      len += (size_t)nread;
    }
  }

  got[len] = '\0';
  cserve_conn_close(conn);
  CSERVE_TEST_ASSERT(strstr(got, "200 OK") && strstr(got, "hi there") &&
                         strstr(got, "404 Not Found") &&
                         strstr(got, "Connection: close") &&
                         strstr(got, "Server: test"),
                     "keep-alive: two answers on one connection, then closed");
  ssize_t written = write(pfd[1], "x", 1);

  (void)written;
  pthread_join(thread, NULL);

  for (int i = 0; i < 50 && cserve_listen_active() > 0; i++) {
    nanosleep(&(struct timespec){0, 20000000}, NULL);
  }

  CSERVE_TEST_ASSERT(cserve_listen_active() == 0,
                     "every connection's thread done");
  cserve_listen_free(serving.ls[0]);
  cserve_listen_free(serving.ls[1]);
  cserve_tls_server_free(tls.tls);
  close(pfd[0]);
  close(pfd[1]);
}

/* path read the way tls.c reads the CA bundle (cserve_tls_pem_next(),
 * then mbedtls's DER parser): the same certificates, byte for byte, as
 * mbedtls_x509_crt_parse_file() gets. 1: the same */
static int pem_same_as_mbedtls(const char *path, int *count) {
  FILE *file = fopen(path, "rb");
  if (!file) {
    return 0;
  }

  static char buf[1 << 20];
  size_t len = fread(buf, 1, sizeof buf, file);
  fclose(file);
  unsigned char *der = malloc(len);
  mbedtls_x509_crt ours;
  mbedtls_x509_crt ref;

  mbedtls_x509_crt_init(&ours);
  mbedtls_x509_crt_init(&ref);
  size_t pos = 0;
  long der_len;

  while (der && (der_len = cserve_tls_pem_next(buf, len, &pos, der)) != 0) {
    if (der_len > 0) {
      mbedtls_x509_crt_parse_der(&ours, der, (size_t)der_len);
    }
  }

  int same = der && mbedtls_x509_crt_parse_file(&ref, path) >= 0;
  *count = 0;
  const mbedtls_x509_crt *our = &ours;
  const mbedtls_x509_crt *their = &ref;

  for (; same && our && their && our->raw.len && their->raw.len;
       our = our->next, their = their->next, (*count)++) {
    same = our->raw.len == their->raw.len &&
           !memcmp(our->raw.p, their->raw.p, our->raw.len);
  }

  same &= !(our && our->raw.len) && !(their && their->raw.len);
  mbedtls_x509_crt_free(&ours);
  mbedtls_x509_crt_free(&ref);
  free(der);

  return same;
}

static void test_pem(void) {
  int taken = 0;
  int refused = 0;

  psa_crypto_init(); /* mbedtls 4 parses keys through PSA */
  CSERVE_TEST_ASSERT(
      pem_same_as_mbedtls("tests/data/pki/ca.crt", &taken) && taken == 1 &&
          pem_same_as_mbedtls("tests/data/pki/server.crt", &refused) &&
          refused >= 1,
      "the test CA and the server's chain read as mbedtls reads "
      "them (%d, %d certificates)",
      taken, refused);
  const char *bundle = "/etc/ssl/certs/ca-certificates.crt";

  if (access(bundle, R_OK) == 0) {
    CSERVE_TEST_ASSERT(pem_same_as_mbedtls(bundle, &taken) && taken > 50,
                       "the system's CA bundle: the same %d certificates as "
                       "mbedtls's own PEM reader",
                       taken);
  }

  /* "AQID" is 01 02 03; "AQI=" 01 02; "AQ==" 01 */
  static const struct {
    const char *in;
    long want;
    const char *what;
  } cases[] = {
      {"-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----", 3,
       "plain"},
      {"x\r\n-----BEGIN CERTIFICATE-----\r\nAQ  \r\nI=  \n-----END "
       "CERTIFICATE-----\r\n",
       2, "line breaks, spaces before them, one pad"},
      {"-----BEGIN CERTIFICATE-----\nAQ I=\n-----END CERTIFICATE-----", -1,
       "a space inside a line"},
      {"-----BEGIN CERTIFICATE-----\nAQ\rI=\n-----END CERTIFICATE-----", -1,
       "a lone CR"},
      {"-----BEGIN CERTIFICATE-----\nAQ\tI=\n-----END CERTIFICATE-----", -1,
       "a tab"},
      {"-----BEGIN CERTIFICATE-----\nAQ==\n-----END CERTIFICATE-----", 1,
       "two pads"},
      {"-----BEGIN CERTIFICATE-----\nAQ=D\n-----END CERTIFICATE-----", -1,
       "a symbol after a pad"},
      {"-----BEGIN CERTIFICATE-----\nAQ===\n-----END CERTIFICATE-----", -1,
       "three pads"},
      {"-----BEGIN CERTIFICATE-----\nAQI\n-----END CERTIFICATE-----", -1,
       "not a multiple of four"},
      {"-----BEGIN CERTIFICATE-----\nAQ.D\n-----END CERTIFICATE-----", -1,
       "a stray character"},
      {"-----BEGIN CERTIFICATE-----\n\n-----END CERTIFICATE-----", -1, "empty"},
      {"-----BEGIN CERTIFICATE-----\nAQID\n", 0, "no END"},
      {"-----BEGIN PRIVATE KEY-----\nAQID\n-----END PRIVATE KEY-----", 0,
       "not a certificate"},
  };
  int bad = 0;

  for (size_t i = 0; i < sizeof cases / sizeof *cases; i++) {
    unsigned char der[64];
    size_t pos = 0;
    long got = cserve_tls_pem_next(cases[i].in, strlen(cases[i].in), &pos, der);

    if (got != cases[i].want) {
      fprintf(stderr, "  %s: %ld, wanted %ld\n", cases[i].what, got,
              cases[i].want);
      bad++;
    }
  }

  CSERVE_TEST_ASSERT(bad == 0,
                     "PEM blocks by mbedtls's base64 rules: line "
                     "breaks, spaces before them, padding only at the "
                     "end, anything else refused");

  const char two[] = "-----BEGIN CERTIFICATE-----\nA!ID\n-----END "
                     "CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nAQID\n"
                     "-----END CERTIFICATE-----";
  unsigned char der[64];
  size_t pos = 0;
  long first = cserve_tls_pem_next(two, sizeof two - 1, &pos, der);
  long second = cserve_tls_pem_next(two, sizeof two - 1, &pos, der);
  long third = cserve_tls_pem_next(two, sizeof two - 1, &pos, der);

  CSERVE_TEST_ASSERT(first == -1 && second == 3 && der[0] == 1 && der[2] == 3 &&
                         third == 0,
                     "a broken block is skipped, the one after it still read, "
                     "then none left");
}

int main(void) {
  /* before anything starts TLS: the client reads it once per process */
  setenv("SSL_CERT_FILE", "tests/data/pki/ca.crt", 1);
  test_pem();
  test_public();
  test_urls();
  test_format();
  test_replies();
  test_decoder();
  test_coding();
  test_reuse();
  test_exchanges();
  test_tls_threads();
  test_httpd_parse();
  test_frame_nul();
  test_server();
  test_mutual();

  return cserve_test_summary();
}
