/* acme.h's client pieces: base64url against RFC 4648's vectors, a JSON
 * string's quoting, a key made, written and read back as the same JWK
 * (an RSA one refused), a JWS whose protected header says what RFC 8555
 * wants and whose signature verifies over exactly what it signs, a CSR
 * that parses back with its name, and the readers of the server's
 * objects, each refusing what RFC 8555 doesn't allow. The whole exchange
 * is held to Pebble by tools/acme.sh. */
#define _GNU_SOURCE

#include "acme.h"
#include "json.h"

#include "test.h"

#include <mbedtls/x509_csr.h>
#include <psa/crypto.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* base64url (no padding) back to bytes: their count, or -1 */
static long unb64url(const char *text, unsigned char *out, size_t cap) {
  unsigned pending = 0;
  int bits = 0;
  size_t len = 0;

  for (; *text; text++) {
    const char *alphabet =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    const char *found = strchr(alphabet, *text);

    if (!found) {
      return -1;
    }

    pending = pending << 6 | (unsigned)(found - alphabet);
    bits += 6;

    if (bits >= 8) {
      bits -= 8;
      if (len == cap) {
        return -1;
      }

      out[len++] = (unsigned char)(pending >> bits);
    }
  }

  return (long)len;
}

static void test_b64url(void) {
  static const char *const CASES[][2] = {{"", ""},
                                         {"f", "Zg"},
                                         {"fo", "Zm8"},
                                         {"foo", "Zm9v"},
                                         {"foob", "Zm9vYg"},
                                         {"fooba", "Zm9vYmE"},
                                         {"foobar", "Zm9vYmFy"}};
  char out[32];

  for (size_t i = 0; i < sizeof CASES / sizeof *CASES; i++) {
    long len = cserve_b64url((const unsigned char *)CASES[i][0],
                             strlen(CASES[i][0]), out, sizeof out);
    CSERVE_TEST_ASSERT(len == (long)strlen(CASES[i][1]) &&
                           !strcmp(out, CASES[i][1]),
                       "base64url \"%s\": %s", CASES[i][0], CASES[i][1]);
  }

  static const unsigned char URL[] = {0xfb, 0xff};
  CSERVE_TEST_ASSERT(cserve_b64url(URL, 2, out, sizeof out) == 3 &&
                         !strcmp(out, "-_8"),
                     "base64url: '-' and '_' for 62 and 63, no padding");
  CSERVE_TEST_ASSERT(
      cserve_b64url((const unsigned char *)"foobar", 6, out, 8) == -1 &&
          cserve_b64url((const unsigned char *)"foobar", 6, out, 9) == 8,
      "base64url: refused without room for it and its NUL");
}

static void test_quote(void) {
  char out[64];
  CSERVE_TEST_ASSERT(cserve_json_quote("a\"b\\c", out, sizeof out) == 9 &&
                         !strcmp(out, "\"a\\\"b\\\\c\""),
                     "quote: a quote and a backslash escaped");
  CSERVE_TEST_ASSERT(cserve_json_quote("\x01\n", out, sizeof out) > 0 &&
                         !strcmp(out, "\"\\u0001\\u000a\""),
                     "quote: control bytes as \\u00XX");
  CSERVE_TEST_ASSERT(cserve_json_quote("abc", out, 5) == -1 &&
                         cserve_json_quote("abc", out, 6) == 5,
                     "quote: refused without room");
}

static void test_keys(CSERVE_ACME_KEY *key) {
  char err[200];
  CSERVE_TEST_ASSERT(cserve_acme_key_new(key, err, sizeof err) == 0,
                     "a key made (%s)", err);
  CSERVE_JSON *jwk = cserve_json_parse(key->jwk, err, sizeof err);
  const char *x = cserve_json_str(cserve_json_get(jwk, "x"));
  unsigned char raw[40];

  CSERVE_TEST_ASSERT(
      jwk && jwk->count == 4 && !strcmp(jwk->keys[0], "crv") &&
          !strcmp(jwk->keys[1], "kty") && !strcmp(jwk->keys[2], "x") &&
          !strcmp(jwk->keys[3], "y") && x &&
          unb64url(x, raw, sizeof raw) == 32 &&
          !strcmp(cserve_json_str(cserve_json_get(jwk, "crv")), "P-256"),
      "its JWK: crv, kty, x, y in RFC 7638's order, 32-byte coordinates");
  cserve_json_free(jwk);
  unsigned char hash[32];
  size_t hash_len;
  char want[48];

  psa_hash_compute(PSA_ALG_SHA_256, (const unsigned char *)key->jwk,
                   strlen(key->jwk), hash, sizeof hash, &hash_len);
  cserve_b64url(hash, hash_len, want, sizeof want);
  CSERVE_TEST_ASSERT(!strcmp(key->thumbprint, want) && strlen(want) == 43,
                     "its thumbprint: base64url of the JWK's SHA-256");
  char path[] = "/tmp/cserve-acme-key-XXXXXX";
  int fd = mkstemp(path);

  if (fd >= 0) {
    (void)!write(fd, key->pem, strlen(key->pem));
    close(fd);
  }

  CSERVE_ACME_KEY again;
  int rc = cserve_acme_key_load(&again, path, err, sizeof err);

  CSERVE_TEST_ASSERT(rc == 0 && !strcmp(again.jwk, key->jwk),
                     "written and read back: the same key (%s)", err);
  cserve_acme_key_free(&again);
  unlink(path);
  err[0] = '\0';
  CSERVE_TEST_ASSERT(cserve_acme_key_load(&again,
                                          "tests/data/names/rsa/a.test/key.pem",
                                          err, sizeof err) != 0 &&
                         strstr(err, "not a P-256 key"),
                     "an RSA key refused (%s)", err);
  CSERVE_TEST_ASSERT(
      cserve_acme_key_load(&again, "/nonexistent", err, sizeof err) != 0,
      "no key file: refused");
}

/* the JWS's protected header, decoded and parsed, or NULL */
static CSERVE_JSON *header_of(const CSERVE_JSON *jws) {
  const char *head = cserve_json_str(cserve_json_get(jws, "protected"));
  unsigned char raw[2048];
  long len = head ? unb64url(head, raw, sizeof raw - 1) : -1;

  if (len < 0) {
    return NULL;
  }

  raw[len] = '\0';
  char err[100];
  return cserve_json_parse((const char *)raw, err, sizeof err);
}

static void test_jws(const CSERVE_ACME_KEY *key) {
  char err[200];
  char *signed_text =
      cserve_acme_jws(key, NULL, "n0nce-_", "https://acme.test/new-acct",
                      "{\"termsOfServiceAgreed\":true}", err, sizeof err);
  CSERVE_JSON *jws =
      signed_text ? cserve_json_parse(signed_text, err, sizeof err) : NULL;
  CSERVE_JSON *header = header_of(jws);
  CSERVE_TEST_ASSERT(
      jws && jws->count == 3 && header &&
          !strcmp(cserve_json_str(cserve_json_get(header, "alg")), "ES256") &&
          cserve_json_get(header, "jwk") && !cserve_json_get(header, "kid") &&
          !strcmp(cserve_json_str(cserve_json_get(header, "nonce")),
                  "n0nce-_") &&
          !strcmp(cserve_json_str(cserve_json_get(header, "url")),
                  "https://acme.test/new-acct"),
      "a JWS with no kid: alg, jwk, nonce, url");
  const char *head_b64 = cserve_json_str(cserve_json_get(jws, "protected"));
  const char *payload_b64 = cserve_json_str(cserve_json_get(jws, "payload"));
  const char *sig_b64 = cserve_json_str(cserve_json_get(jws, "signature"));
  unsigned char sig[80];
  unsigned char payload[80];
  long sig_len = sig_b64 ? unb64url(sig_b64, sig, sizeof sig) : -1;
  long payload_len =
      payload_b64 ? unb64url(payload_b64, payload, sizeof payload - 1) : -1;
  char input[2048] = "";

  if (head_b64 && payload_b64) {
    snprintf(input, sizeof input, "%s.%s", head_b64, payload_b64);
  }

  CSERVE_TEST_ASSERT(
      sig_len == 64 && payload_len == 29 &&
          !memcmp(payload, "{\"termsOfServiceAgreed\":true}", 29) &&
          psa_verify_message(key->key_id, PSA_ALG_ECDSA(PSA_ALG_SHA_256),
                             (const unsigned char *)input, strlen(input), sig,
                             64) == PSA_SUCCESS,
      "its signature: 64 bytes of r||s, verifying over protected.payload");
  input[strlen(input) - 1] ^= 1;
  CSERVE_TEST_ASSERT(psa_verify_message(key->key_id,
                                        PSA_ALG_ECDSA(PSA_ALG_SHA_256),
                                        (const unsigned char *)input,
                                        strlen(input), sig, 64) != PSA_SUCCESS,
                     "and not over anything else");
  cserve_json_free(header);
  cserve_json_free(jws);
  free(signed_text);

  signed_text = cserve_acme_jws(key, "https://acme.test/acct/1", "n",
                                "https://acme.test/o", "", err, sizeof err);
  jws = signed_text ? cserve_json_parse(signed_text, err, sizeof err) : NULL;
  header = header_of(jws);
  CSERVE_TEST_ASSERT(
      header && !cserve_json_get(header, "jwk") &&
          !strcmp(cserve_json_str(cserve_json_get(header, "kid")),
                  "https://acme.test/acct/1") &&
          !strcmp(cserve_json_str(cserve_json_get(jws, "payload")), ""),
      "a POST-as-GET with a kid: kid, no jwk, an empty payload");
  cserve_json_free(header);
  cserve_json_free(jws);
  free(signed_text);
  signed_text = cserve_acme_jws(key, NULL, "n\"},\"alg\":\"none", "https://x/",
                                "", err, sizeof err);
  jws = signed_text ? cserve_json_parse(signed_text, err, sizeof err) : NULL;
  header = header_of(jws);
  CSERVE_TEST_ASSERT(
      header && header->count == 4 &&
          !strcmp(cserve_json_str(cserve_json_get(header, "alg")), "ES256"),
      "a nonce that tries to close the header: quoted, the "
      "header still four members");
  cserve_json_free(header);
  cserve_json_free(jws);
  free(signed_text);
}

static void test_csr(const CSERVE_ACME_KEY *key) {
  char err[200];
  char encoded[1500];
  int rc =
      cserve_acme_csr(key, "a.test", encoded, sizeof encoded, err, sizeof err);
  unsigned char der[1200];
  long der_len = rc == 0 ? unb64url(encoded, der, sizeof der) : -1;
  mbedtls_x509_csr csr;
  mbedtls_x509_csr_init(&csr);

  char subject[128] = "";
  int parsed = der_len > 0 &&
               mbedtls_x509_csr_parse_der(&csr, der, (size_t)der_len) == 0;

  if (parsed) {
    mbedtls_x509_dn_gets(subject, sizeof subject, &csr.subject);
  }

  int san = 0;
  for (const mbedtls_x509_sequence *entry = &csr.subject_alt_names;
       parsed && entry; entry = entry->next) {
    san |= entry->buf.len == 6 && !memcmp(entry->buf.p, "a.test", 6);
  }

  CSERVE_TEST_ASSERT(parsed && !strcmp(subject, "CN=a.test") && san,
                     "a CSR: parses back, CN and subjectAltName a.test (%s)",
                     subject);
  mbedtls_x509_csr_free(&csr);
  CSERVE_TEST_ASSERT(cserve_acme_csr(key, "A.test", encoded, sizeof encoded,
                                     err, sizeof err) != 0 &&
                         cserve_acme_csr(key, "a.test,CN=x", encoded,
                                         sizeof encoded, err, sizeof err) != 0,
                     "a CSR for no lowercase DNS name: refused");
}

static void test_readers(void) {
  char err[200];
  CSERVE_ACME_DIRECTORY directory;
  CSERVE_TEST_ASSERT(
      cserve_acme_directory("{\"newNonce\":\"https://a/n\",\"newAccount\":"
                            "\"https://a/a\",\"newOrder\":\"https://a/o\","
                            "\"meta\":{}}",
                            &directory, err, sizeof err) == 0 &&
          !strcmp(directory.new_order, "https://a/o"),
      "the directory: read");
  CSERVE_TEST_ASSERT(
      cserve_acme_directory("{\"newNonce\":\"http://a/n\",\"newAccount\":"
                            "\"https://a/a\",\"newOrder\":\"https://a/o\"}",
                            &directory, err, sizeof err) != 0 &&
          cserve_acme_directory("{\"newNonce\":\"https://a/ n\",\"newAccount\":"
                                "\"https://a/a\",\"newOrder\":\"https://a/o\"}",
                                &directory, err, sizeof err) != 0 &&
          cserve_acme_directory("[1]", &directory, err, sizeof err) != 0 &&
          cserve_acme_directory("{", &directory, err, sizeof err) != 0,
      "the directory: http://, a space, no object, no JSON: refused");
  CSERVE_ACME_ORDER order;
  CSERVE_TEST_ASSERT(
      cserve_acme_order("{\"status\":\"valid\",\"finalize\":\"https://a/f\","
                        "\"certificate\":\"https://a/c\",\"authorizations\":"
                        "[\"https://a/z1\",\"https://a/z2\"]}",
                        &order, err, sizeof err) == 0 &&
          !strcmp(order.status, "valid") && order.nauthz == 2 &&
          !strcmp(order.authz[1], "https://a/z2") &&
          !strcmp(order.certificate, "https://a/c"),
      "an order: read");
  CSERVE_TEST_ASSERT(
      cserve_acme_order("{\"status\":\"pending\",\"finalize\":\"https://a/f\","
                        "\"authorizations\":[]}",
                        &order, err, sizeof err) != 0 &&
          cserve_acme_order(
              "{\"status\":\"pending\",\"finalize\":\"https://a/f\","
              "\"authorizations\":[\"https://1\",\"https://2\",\"https://3\","
              "\"https://4\",\"https://5\",\"https://6\",\"https://7\","
              "\"https://8\",\"https://9\"]}",
              &order, err, sizeof err) != 0 &&
          cserve_acme_order("{\"status\":7,\"finalize\":\"https://a/f\","
                            "\"authorizations\":[\"https://a\"]}",
                            &order, err, sizeof err) != 0 &&
          cserve_acme_order("{\"status\":\"ready\",\"finalize\":\"https://a/f"
                            "\",\"certificate\":\"ftp://x\",\"authorizations"
                            "\":[\"https://a\"]}",
                            &order, err, sizeof err) != 0,
      "an order: no authorizations, nine, a status no string, a "
      "certificate no https URL: refused");
  CSERVE_ACME_AUTHZ authz;
  const char *authz_json =
      "{\"status\":\"pending\",\"identifier\":{\"type\":\"dns\",\"value\":"
      "\"a.test\"},\"challenges\":[{\"type\":\"dns-01\",\"url\":"
      "\"https://a/c1\",\"token\":\"t1\",\"status\":\"pending\"},{\"type\":"
      "\"http-01\",\"url\":\"https://a/c2\",\"token\":\"tok_EN-2\","
      "\"status\":\"pending\"}]}";

  CSERVE_TEST_ASSERT(
      cserve_acme_authz(authz_json, &authz, err, sizeof err) == 0 &&
          !strcmp(authz.name, "a.test") && !strcmp(authz.url, "https://a/c2") &&
          !strcmp(authz.token, "tok_EN-2"),
      "an authorization: its http-01 challenge picked");
  CSERVE_TEST_ASSERT(
      cserve_acme_authz(
          "{\"status\":\"pending\",\"identifier\":{\"value\":\"a.test\"},"
          "\"challenges\":[{\"type\":\"dns-01\",\"url\":\"https://a/c1\","
          "\"token\":\"t1\",\"status\":\"pending\"}]}",
          &authz, err, sizeof err) != 0 &&
          strstr(err, "no http-01"),
      "an authorization with no http-01: refused (%s)", err);
  CSERVE_TEST_ASSERT(
      cserve_acme_authz(
          "{\"status\":\"pending\",\"identifier\":{\"value\":\"a.test\"},"
          "\"challenges\":[{\"type\":\"http-01\",\"url\":\"https://a/c\","
          "\"token\":\"../../etc/passwd\",\"status\":\"pending\"}]}",
          &authz, err, sizeof err) != 0,
      "an authorization whose token isn't base64url: refused");
  CSERVE_ACME_PROBLEM problem;
  cserve_acme_problem("{\"type\":\"urn:ietf:params:acme:error:badNonce\","
                      "\"detail\":\"stale\"}",
                      &problem);
  CSERVE_TEST_ASSERT(
      !strcmp(problem.type, "urn:ietf:params:acme:error:badNonce") &&
          !strcmp(problem.detail, "stale"),
      "a problem: its type and detail");
  cserve_acme_problem("<html>", &problem);
  CSERVE_TEST_ASSERT(!problem.type[0] && !problem.detail[0],
                     "no problem document: \"\"");
}

int main(void) {
  test_b64url();
  test_quote();
  CSERVE_ACME_KEY key;
  test_keys(&key);
  test_jws(&key);
  test_csr(&key);
  cserve_acme_key_free(&key);
  test_readers();

  return cserve_test_summary();
}
