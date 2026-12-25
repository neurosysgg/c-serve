/* kit/page.c: a view answered as ViewResponse answers it -- the document
 * or, for the SPA's fetch, the fragment; the language from the cookie
 * before Accept-Language; Content-Language, Cache-Control, ETag and Vary;
 * a 304 for the copy the client holds, never for a 404; a tree that
 * won't render a 500 */
#include "html.h"
#include "page.h"

#include "test.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const CSERVE_LANGUAGES LANGS = {{"en", "de"}, 2};
static const CSERVE_TEXT TITLE = CSERVE_TEXT_IN("home", "start");
static const CSERVE_TEXT WORD = CSERVE_TEXT_IN("hello", "hallo");

static const CSERVE_NODE *shell(CSERVE_ARENA *arena, const CSERVE_VIEW *view,
                                int lang, void *ctx) {
  (void)ctx;
  return cserve_document(
      arena,
      cserve_containing(
          arena,
          cserve_attr(arena, cserve_el(arena, &cserve_tag_html),
                      &cserve_attr_lang, LANGS.tags[lang]),
          cserve_containing(
              arena, cserve_el(arena, &cserve_tag_head),
              cserve_containing(arena, cserve_el(arena, &cserve_tag_title),
                                cserve_tr(arena, view->title))),
          cserve_containing(
              arena, cserve_el(arena, &cserve_tag_body),
              cserve_containing(arena,
                                cserve_attr(arena,
                                            cserve_el(arena, &cserve_tag_main),
                                            &cserve_attr_id, "content"),
                                view->content))));
}

static const CSERVE_SITE SITE = {&LANGS, "lang", shell, NULL};

/* a GET of / with headers (name, value, ..., NULL) */
static CSERVE_HTTPD_REQ request(const char *first, ...) {
  CSERVE_HTTPD_REQ req = {.method = "GET",
                          .target = "/",
                          .path = "/",
                          .query = "",
                          .minor = 1,
                          .length = -1};
  va_list ap;

  va_start(ap, first);
  for (const char *name = first; name && req.n < CSERVE_HTTPD_HEADERS;
       name = va_arg(ap, const char *)) {
    req.h[req.n].name = name;
    req.h[req.n++].value = va_arg(ap, const char *);
  }

  va_end(ap);
  return req;
}

/* req's page (with status, and the caller's headers before), its reply's
 * header named name's value (into value, "" if none) */
static void answer(const CSERVE_HTTPD_REQ *req, int status, const char *before,
                   CSERVE_HTTPD_REPLY *reply) {
  CSERVE_ARENA *arena = cserve_arena_new();
  *reply = (CSERVE_HTTPD_REPLY){0};
  snprintf(reply->headers, sizeof reply->headers, "%s", before ? before : "");
  CSERVE_VIEW view = {&TITLE,
                      cserve_containing(arena, cserve_el(arena, &cserve_tag_p),
                                        cserve_tr(arena, &WORD))};

  cserve_page(&SITE, req, arena, &view, status, reply);
  cserve_arena_free(arena);
}

static const char *header(const CSERVE_HTTPD_REPLY *reply, const char *name,
                          char *out, size_t cap) {
  out[0] = '\0';
  size_t nl = strlen(name);

  for (const char *cur = reply->headers; *cur;) {
    const char *end = strstr(cur, "\r\n");
    if (!end) {
      break;
    }

    if (!strncmp(cur, name, nl) && cur[nl] == ':') {
      snprintf(out, cap, "%.*s", (int)(end - cur - nl - 2), cur + nl + 2);
      return out;
    }

    cur = end + 2;
  }

  return out;
}

static void done(CSERVE_HTTPD_REPLY *reply) {
  if (reply->owned) {
    free(reply->body);
  }
}

static void test_document_and_fragment(void) {
  CSERVE_HTTPD_REQ req = request(NULL);
  CSERVE_HTTPD_REPLY doc;
  CSERVE_HTTPD_REPLY frag;
  char value[256];
  char etag[64];
  char etag2[64];

  answer(&req, 200, NULL, &doc);
  CSERVE_TEST_ASSERT(
      doc.status == 200 && !strcmp(doc.type, "text/html; charset=utf-8") &&
          !strncmp(doc.body, "<!DOCTYPE html>\n<html lang=\"en\">", 32) &&
          strstr(doc.body, "<title>home</title>") &&
          strstr(doc.body, "<p>hello</p>"),
      "a page is its shell's document, in the default language");
  CSERVE_TEST_ASSERT(
      !strcmp(header(&doc, "Content-Language", value, sizeof value), "en") &&
          !strcmp(header(&doc, "Cache-Control", value, sizeof value),
                  "no-cache") &&
          !strcmp(header(&doc, "Vary", value, sizeof value),
                  "X-Requested-With, Accept-Language, Cookie"),
      "Content-Language, Cache-Control: no-cache and the Vary");
  header(&doc, "ETag", etag, sizeof etag);
  CSERVE_TEST_ASSERT(strlen(etag) == 34 && etag[0] == '"' && etag[33] == '"',
                     "a strong validator of 32 hex digits (%s)", etag);
  req = request("X-Requested-With", "xmlhttprequest", NULL);
  answer(&req, 200, NULL, &frag);
  CSERVE_TEST_ASSERT(
      frag.body && !strcmp(frag.body, "<title>home</title>\n<p>hello</p>"),
      "the SPA's fetch gets the title and the content alone "
      "(\"%s\")",
      frag.body ? frag.body : "");
  header(&frag, "ETag", etag2, sizeof etag2);
  CSERVE_TEST_ASSERT(*etag2 && strcmp(etag, etag2),
                     "the fragment's validator isn't the document's");
  done(&doc);
  done(&frag);
}

static void test_language(void) {
  CSERVE_HTTPD_REPLY reply;
  char value[64];
  CSERVE_HTTPD_REQ req = request("Accept-Language", "de-AT, en;q=0.5", NULL);

  answer(&req, 200, NULL, &reply);
  CSERVE_TEST_ASSERT(
      strstr(reply.body, "<p>hallo</p>") &&
          strstr(reply.body, "<title>start</title>") &&
          !strcmp(header(&reply, "Content-Language", value, sizeof value),
                  "de"),
      "Accept-Language chooses German");
  done(&reply);
  req = request("Accept-Language", "de", "Cookie", "theme=dark; lang=en", NULL);
  answer(&req, 200, NULL, &reply);
  CSERVE_TEST_ASSERT(strstr(reply.body, "<p>hello</p>"),
                     "the cookie wins over the header");
  done(&reply);
  req = request("Accept-Language", "de", "Cookie", "lang=DE", NULL);
  answer(&req, 200, NULL, &reply);
  CSERVE_TEST_ASSERT(strstr(reply.body, "<p>hallo</p>"),
                     "a cookie that names nothing offered falls through");
  done(&reply);
}

static void test_validation(void) {
  CSERVE_HTTPD_REQ req = request(NULL);
  CSERVE_HTTPD_REPLY reply;
  char etag[64];
  char value[64];
  char if_none_match[80];

  answer(&req, 200, NULL, &reply);
  header(&reply, "ETag", etag, sizeof etag);
  done(&reply);
  snprintf(if_none_match, sizeof if_none_match, "W/%.*s-gzip\"",
           (int)strlen(etag) - 1, etag);
  req = request("If-None-Match", if_none_match, NULL);
  answer(&req, 200, NULL, &reply);
  CSERVE_TEST_ASSERT(
      reply.status == 304 && !reply.len &&
          !strcmp(header(&reply, "ETag", value, sizeof value), etag) &&
          !*header(&reply, "Content-Language", value, sizeof value) &&
          *header(&reply, "Vary", value, sizeof value),
      "the copy the client holds: a 304, validator and Vary "
      "only");
  done(&reply);
  req = request("If-None-Match", "*", NULL);
  answer(&req, 404, NULL, &reply);
  CSERVE_TEST_ASSERT(reply.status == 404 && reply.len &&
                         !*header(&reply, "ETag", value, sizeof value),
                     "a 404 has no validator and is never a 304");
  done(&reply);
  answer(&req, 200, "Cache-Control: no-store, private\r\n", &reply);
  CSERVE_TEST_ASSERT(
      reply.status == 200 && !*header(&reply, "ETag", value, sizeof value) &&
          !strcmp(header(&reply, "Cache-Control", value, sizeof value),
                  "no-store, private"),
      "a page the caller says how to keep isn't validated");
  done(&reply);
}

static void test_failure(void) {
  CSERVE_ARENA *arena = cserve_arena_new();
  CSERVE_HTTPD_REQ req = request(NULL);
  CSERVE_HTTPD_REPLY reply = {0};
  CSERVE_VIEW view = {&TITLE,
                      cserve_attr(arena, cserve_el(arena, &cserve_tag_a),
                                  &cserve_attr_href, "javascript:alert(1)")};

  cserve_page(&SITE, &req, arena, &view, 200, &reply);
  CSERVE_TEST_ASSERT(
      reply.status == 500 && !strstr(reply.body, "javascript"),
      "a tree that won't render is a 500, and says nothing of it");
  done(&reply);
  cserve_arena_free(arena);
}

int main(void) {
  printf("page_test\n");
  test_document_and_fragment();
  test_language();
  test_validation();
  test_failure();

  return cserve_test_summary();
}
