#include "page.h"

#include "html.h"
#include "log.h"
#include "reading.h"

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <psa/crypto.h>

int cserve_page_language(const CSERVE_SITE *site, const CSERVE_HTTPD_REQ *req) {
  char tag[16];
  if (site->cookie && cserve_cookie_get(cserve_httpd_header(req, "Cookie"),
                                        site->cookie, tag, sizeof tag) == 0) {
    int lang = cserve_language_of(site->languages, tag);
    if (lang >= 0) {
      return lang;
    }
  }

  return cserve_accept_language(cserve_httpd_header(req, "Accept-Language"),
                                site->languages->tags, site->languages->n);
}

static pthread_once_t g_psa = PTHREAD_ONCE_INIT;
static int g_psa_ok;

static void psa_up(void) { g_psa_ok = psa_crypto_init() == PSA_SUCCESS; }

void cserve_page_fingerprint(const char *body, size_t len, char out[33]) {
  unsigned char hash[32];
  size_t hash_len = 0;

  pthread_once(&g_psa, psa_up);
  if (!g_psa_ok ||
      psa_hash_compute(PSA_ALG_SHA_256, (const unsigned char *)body, len, hash,
                       sizeof hash, &hash_len) != PSA_SUCCESS ||
      hash_len != sizeof hash) {
    memset(hash, 0, sizeof hash); /* a validator nothing matches but itself */
  }

  for (int i = 0; i < 16; i++) {
    snprintf(out + 2 * i, 3, "%02x", hash[i]);
  }
}

static void failed(CSERVE_HTTPD_REPLY *reply, const CSERVE_HTTPD_REQ *req,
                   const char *why) {
  cserve_logf(CSERVE_LOG_WARN, "%s %s: the page failed: %s", req->method,
              req->target, why);
  *reply = (CSERVE_HTTPD_REPLY){0};
  static const char TEXT[] = "500 Internal Server Error\n";

  cserve_httpd_text(reply, 500, "text/plain; charset=utf-8", TEXT,
                    sizeof TEXT - 1);
}

void cserve_page(const CSERVE_SITE *site, const CSERVE_HTTPD_REQ *req,
                 CSERVE_ARENA *arena, const CSERVE_VIEW *view, int status,
                 CSERVE_HTTPD_REPLY *reply) {
  int lang = cserve_page_language(site, req);
  const CSERVE_NODE *page;

  if (cserve_requested_xhr(req)) {
    /* led by a <title>, so Navigation reads the new page's title out of
     * it, escaped by the same rule as the rest */
    page = cserve_fragment(
        arena,
        cserve_containing(arena, cserve_el(arena, &cserve_tag_title),
                          cserve_tr(arena, view->title)),
        view->content);
  }

  else {
    page = site->shell(arena, view, lang, site->ud);
  }

  char *body;
  size_t len;

  if (cserve_render(arena, page, site->languages, lang, &body, &len) != 0) {
    failed(reply, req, cserve_arena_error(arena));
    return;
  }

  char etag[36];
  char fingerprint[33];

  cserve_page_fingerprint(body, len, fingerprint);
  snprintf(etag, sizeof etag, "\"%s\"", fingerprint);
  int keeps = cserve_header_has(reply, CSERVE_H_CACHE_CONTROL);
  int validates = status >= 200 && status < 300 && !keeps;
  /* the caller's headers go after the page's, as ViewResponse puts them */
  char theirs[sizeof reply->headers];

  memcpy(theirs, reply->headers, sizeof theirs);
  reply->headers[0] = '\0';
  int bad = 0;

  if (validates &&
      cserve_etag_matches(cserve_httpd_header(req, "If-None-Match"),
                          fingerprint)) {
    free(body);
    reply->status = 304;
    bad = cserve_header(reply, CSERVE_H_CACHE_CONTROL,
                        cserve_cache_value(CSERVE_CACHE_NO_CACHE)) ||
          cserve_header(reply, CSERVE_H_ETAG, etag) ||
          cserve_header(reply, CSERVE_H_VARY,
                        "X-Requested-With, Accept-Language, Cookie");

    if (bad) {
      failed(reply, req, "the 304's headers don't fit");
    }

    return;
  }

  bad = cserve_header(reply, CSERVE_H_CONTENT_LANGUAGE,
                      site->languages->tags[lang]) ||
        (!keeps && cserve_header(reply, CSERVE_H_CACHE_CONTROL,
                                 cserve_cache_value(CSERVE_CACHE_NO_CACHE))) ||
        (validates && cserve_header(reply, CSERVE_H_ETAG, etag)) ||
        cserve_header(reply, CSERVE_H_VARY,
                      "X-Requested-With, Accept-Language, Cookie");
  size_t used = strlen(reply->headers);
  size_t more = strlen(theirs);

  if (bad || used + more >= sizeof reply->headers) {
    free(body);
    failed(reply, req, "the page's headers don't fit");
    return;
  }

  memcpy(reply->headers + used, theirs, more + 1);
  cserve_httpd_take(reply, status, "text/html; charset=utf-8", body, len);
}
