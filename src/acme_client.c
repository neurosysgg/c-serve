/* ACME's client pieces (acme.h): base64url, a JSON string's quoting, a
 * P-256 key in PSA with its JWK and thumbprint, the JWS, the CSR, and the
 * server's objects read through kit/json. cserve-acme is one thread and
 * shares no process with a server, so these call mbedtls without tls.c's
 * lock. */
#include "acme.h"

#include "json.h"
#include "tls.h"

#include <mbedtls/pk.h>
#include <mbedtls/x509.h>
#include <mbedtls/x509_csr.h>
#include <psa/crypto.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

long cserve_b64url(const unsigned char *in, size_t len, char *out, size_t cap) {
  static const char alphabet[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  size_t need = len / 3 * 4 + (len % 3 ? len % 3 + 1 : 0);

  if (need + 1 > cap) {
    return -1;
  }

  size_t out_len = 0;
  for (size_t i = 0; i < len; i += 3) {
    unsigned bits = (unsigned)in[i] << 16;
    if (i + 1 < len) {
      bits |= (unsigned)in[i + 1] << 8;
    }

    if (i + 2 < len) {
      bits |= in[i + 2];
    }

    out[out_len++] = alphabet[bits >> 18 & 63];
    out[out_len++] = alphabet[bits >> 12 & 63];

    if (i + 1 < len) {
      out[out_len++] = alphabet[bits >> 6 & 63];
    }

    if (i + 2 < len) {
      out[out_len++] = alphabet[bits & 63];
    }
  }

  out[out_len] = '\0';
  return (long)out_len;
}

/* --- the key --- */

static int psa_up(char *err, size_t err_cap) {
  if (psa_crypto_init() != PSA_SUCCESS) {
    snprintf(err, err_cap, "the crypto library didn't start");
    return -1;
  }

  return 0;
}

static void attributes(psa_key_attributes_t *attrs) {
  psa_set_key_type(attrs, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
  psa_set_key_bits(attrs, 256);
  psa_set_key_usage_flags(
      attrs, PSA_KEY_USAGE_SIGN_HASH | PSA_KEY_USAGE_SIGN_MESSAGE |
                 PSA_KEY_USAGE_VERIFY_MESSAGE | PSA_KEY_USAGE_EXPORT);
  psa_set_key_algorithm(attrs, PSA_ALG_ECDSA(PSA_ALG_SHA_256));
}

/* key->key_id set: its JWK, thumbprint and PEM filled in. 0, or -1 (the
 * key destroyed) */
static int describe(CSERVE_ACME_KEY *key, char *err, size_t err_cap) {
  unsigned char public_key[65];
  size_t public_len = 0;
  char x[48];
  char y[48];
  mbedtls_pk_context pk;
  mbedtls_pk_init(&pk);

  int ok = psa_export_public_key(key->key_id, public_key, sizeof public_key,
                                 &public_len) == PSA_SUCCESS &&
           public_len == 65 && public_key[0] == 0x04 &&
           cserve_b64url(public_key + 1, 32, x, sizeof x) > 0 &&
           cserve_b64url(public_key + 33, 32, y, sizeof y) > 0;
  ok = ok && snprintf(key->jwk, sizeof key->jwk,
                      "{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"%s\",\"y\":"
                      "\"%s\"}",
                      x, y) < (int)sizeof key->jwk;
  unsigned char hash[32];
  size_t hash_len = 0;

  ok = ok &&
       psa_hash_compute(PSA_ALG_SHA_256, (const unsigned char *)key->jwk,
                        strlen(key->jwk), hash, sizeof hash,
                        &hash_len) == PSA_SUCCESS &&
       cserve_b64url(hash, hash_len, key->thumbprint, sizeof key->thumbprint) >
           0;
  ok = ok && mbedtls_pk_copy_from_psa(key->key_id, &pk) == 0 &&
       mbedtls_pk_write_key_pem(&pk, (unsigned char *)key->pem,
                                sizeof key->pem) == 0;
  mbedtls_pk_free(&pk);

  if (!ok) {
    snprintf(err, err_cap, "the key's public half didn't come out");
    cserve_acme_key_free(key);
    return -1;
  }

  return 0;
}

int cserve_acme_key_new(CSERVE_ACME_KEY *key, char *err, size_t err_cap) {
  memset(key, 0, sizeof *key);
  if (psa_up(err, err_cap) != 0) {
    return -1;
  }

  psa_key_attributes_t attrs = PSA_KEY_ATTRIBUTES_INIT;
  attributes(&attrs);
  mbedtls_svc_key_id_t id;

  if (psa_generate_key(&attrs, &id) != PSA_SUCCESS) {
    snprintf(err, err_cap, "no key was made");
    return -1;
  }

  key->key_id = id;
  return describe(key, err, err_cap);
}

int cserve_acme_key_load(CSERVE_ACME_KEY *key, const char *path, char *err,
                         size_t err_cap) {
  memset(key, 0, sizeof *key);
  if (psa_up(err, err_cap) != 0) {
    return -1;
  }

  mbedtls_pk_context pk;
  mbedtls_pk_init(&pk);

  int ret = mbedtls_pk_parse_keyfile(&pk, path, NULL);
  if (ret != 0) {
    snprintf(err, err_cap, "%s: not a key mbedtls reads (-0x%04x)", path,
             (unsigned)-ret);
    mbedtls_pk_free(&pk);
    return -1;
  }

  if (mbedtls_pk_get_bitlen(&pk) != 256 ||
      mbedtls_pk_get_key_type(&pk) !=
          PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1)) {
    snprintf(err, err_cap, "%s: not a P-256 key", path);
    mbedtls_pk_free(&pk);
    return -1;
  }

  psa_key_attributes_t attrs = PSA_KEY_ATTRIBUTES_INIT;
  attributes(&attrs);
  mbedtls_svc_key_id_t id;
  ret = mbedtls_pk_import_into_psa(&pk, &attrs, &id);
  mbedtls_pk_free(&pk);

  if (ret != 0) {
    snprintf(err, err_cap, "%s: the key didn't go into PSA", path);
    return -1;
  }

  key->key_id = id;
  return describe(key, err, err_cap);
}

void cserve_acme_key_free(CSERVE_ACME_KEY *key) {
  if (key->key_id) {
    psa_destroy_key(key->key_id);
  }

  /* the PEM is the private key: gone from memory too */
  memset(key, 0, sizeof *key);
}

/* --- the JWS --- */

char *cserve_acme_jws(const CSERVE_ACME_KEY *key, const char *kid,
                      const char *nonce, const char *url, const char *payload,
                      char *err, size_t err_cap) {
  char quoted_nonce[256];
  char quoted_url[CSERVE_ACME_URL + 16];
  char quoted_kid[CSERVE_ACME_URL + 16];

  if (cserve_json_quote(nonce, quoted_nonce, sizeof quoted_nonce) < 0 ||
      cserve_json_quote(url, quoted_url, sizeof quoted_url) < 0 ||
      (kid && cserve_json_quote(kid, quoted_kid, sizeof quoted_kid) < 0)) {
    snprintf(err, err_cap, "JWS: a nonce, URL or kid too long");
    return NULL;
  }

  char head[1200];
  int head_len =
      snprintf(head, sizeof head,
               "{\"alg\":\"ES256\",\"%s\":%s,\"nonce\":%s,\"url\":%s}",
               kid ? "kid" : "jwk", kid ? quoted_kid : key->jwk, quoted_nonce,
               quoted_url);
  size_t payload_len = strlen(payload);
  size_t head_b64_cap = sizeof head / 3 * 4 + 8;
  size_t payload_b64_cap = payload_len / 3 * 4 + 8;
  char *head_b64 = malloc(head_b64_cap);
  char *payload_b64 = malloc(payload_b64_cap);
  size_t input_cap = head_b64_cap + payload_b64_cap + 2;
  char *input = malloc(input_cap);
  char *out = NULL;
  long head_b64_len = -1;
  long payload_b64_len = -1;

  if (head_len > 0 && (size_t)head_len < sizeof head && head_b64 &&
      payload_b64 && input) {
    head_b64_len = cserve_b64url((const unsigned char *)head, (size_t)head_len,
                                 head_b64, head_b64_cap);
    payload_b64_len = cserve_b64url((const unsigned char *)payload, payload_len,
                                    payload_b64, payload_b64_cap);
  }

  unsigned char sig[64];
  size_t sig_len = 0;
  char sig_b64[96];

  if (head_b64_len >= 0 && payload_b64_len >= 0) {
    int input_len = snprintf(input, input_cap, "%s.%s", head_b64, payload_b64);
    if (psa_sign_message(key->key_id, PSA_ALG_ECDSA(PSA_ALG_SHA_256),
                         (const unsigned char *)input, (size_t)input_len, sig,
                         sizeof sig, &sig_len) == PSA_SUCCESS &&
        sig_len == sizeof sig &&
        cserve_b64url(sig, sig_len, sig_b64, sizeof sig_b64) > 0) {
      size_t cap = (size_t)head_b64_len + (size_t)payload_b64_len + 160;
      out = malloc(cap);

      if (out) {
        snprintf(out, cap,
                 "{\"protected\":\"%s\",\"payload\":\"%s\",\"signature\":"
                 "\"%s\"}",
                 head_b64, payload_b64, sig_b64);
      }
    }
  }

  if (!out) {
    snprintf(err, err_cap, "JWS: not signed");
  }

  free(head_b64);
  free(payload_b64);
  free(input);

  return out;
}

/* --- the CSR --- */

int cserve_acme_csr(const CSERVE_ACME_KEY *key, const char *name, char *out,
                    size_t cap, char *err, size_t err_cap) {
  if (!cserve_tls_name_ok(name, strlen(name))) {
    snprintf(err, err_cap, "CSR: %s is not a lowercase DNS name", name);
    return -1;
  }

  mbedtls_pk_context pk;
  mbedtls_pk_init(&pk);

  mbedtls_x509write_csr csr;
  mbedtls_x509write_csr_init(&csr);

  char subject[300];
  snprintf(subject, sizeof subject, "CN=%s", name);
  mbedtls_x509_san_list san = {0};

  san.node.type = MBEDTLS_X509_SAN_DNS_NAME;
  san.node.san.unstructured_name.p = (unsigned char *)(uintptr_t)name;
  san.node.san.unstructured_name.len = strlen(name);
  unsigned char der[1024];
  int der_len = -1;

  if (mbedtls_pk_copy_from_psa(key->key_id, &pk) == 0 &&
      mbedtls_x509write_csr_set_subject_name(&csr, subject) == 0 &&
      mbedtls_x509write_csr_set_subject_alternative_name(&csr, &san) == 0) {
    mbedtls_x509write_csr_set_key(&csr, &pk);
    mbedtls_x509write_csr_set_md_alg(&csr, MBEDTLS_MD_SHA256);
    der_len = mbedtls_x509write_csr_der(&csr, der, sizeof der);
  }

  mbedtls_x509write_csr_free(&csr);
  mbedtls_pk_free(&pk);

  /* the DER is written at the buffer's end */
  if (der_len <= 0 || cserve_b64url(der + sizeof der - der_len, (size_t)der_len,
                                    out, cap) < 0) {
    snprintf(err, err_cap, "CSR: not made for %s", name);
    return -1;
  }

  return 0;
}

/* --- the server's objects --- */

/* value's string into out: 0, or -1 (none, or too long) */
static int copy(const CSERVE_JSON *value, char *out, size_t cap) {
  const char *text = cserve_json_str(value);
  if (!text || strlen(text) >= cap) {
    return -1;
  }

  memcpy(out, text, strlen(text) + 1);
  return 0;
}

/* value's string as a URL into out: https://, printable, no space */
static int copy_url(const CSERVE_JSON *value, char *out) {
  if (copy(value, out, CSERVE_ACME_URL) != 0 ||
      strncmp(out, "https://", 8) != 0 || !out[8]) {
    return -1;
  }

  for (const char *cur = out; *cur; cur++) {
    if ((unsigned char)*cur <= 0x20 || (unsigned char)*cur >= 0x7f) {
      return -1;
    }
  }

  return 0;
}

/* json as an object, or NULL with why in err */
static CSERVE_JSON *object(const char *json, const char *what, char *err,
                           size_t err_cap) {
  char why[128];
  CSERVE_JSON *value = cserve_json_parse(json, why, sizeof why);

  if (!value || value->type != CSERVE_JSON_OBJECT) {
    snprintf(err, err_cap, "the %s: %s", what, value ? "not an object" : why);
    cserve_json_free(value);
    return NULL;
  }

  return value;
}

int cserve_acme_directory(const char *json, CSERVE_ACME_DIRECTORY *directory,
                          char *err, size_t err_cap) {
  memset(directory, 0, sizeof *directory);
  CSERVE_JSON *value = object(json, "directory", err, err_cap);

  if (!value) {
    return -1;
  }

  int ok =
      copy_url(cserve_json_get(value, "newNonce"), directory->new_nonce) == 0 &&
      copy_url(cserve_json_get(value, "newAccount"), directory->new_account) ==
          0 &&
      copy_url(cserve_json_get(value, "newOrder"), directory->new_order) == 0;
  cserve_json_free(value);

  if (!ok) {
    snprintf(err, err_cap,
             "the directory: newNonce, newAccount or newOrder is no https URL");
    return -1;
  }

  return 0;
}

int cserve_acme_order(const char *json, CSERVE_ACME_ORDER *order, char *err,
                      size_t err_cap) {
  memset(order, 0, sizeof *order);
  CSERVE_JSON *value = object(json, "order", err, err_cap);

  if (!value) {
    return -1;
  }

  const CSERVE_JSON *authzs = cserve_json_get(value, "authorizations");
  const CSERVE_JSON *cert = cserve_json_get(value, "certificate");
  int ok = copy(cserve_json_get(value, "status"), order->status,
                sizeof order->status) == 0 &&
           copy_url(cserve_json_get(value, "finalize"), order->finalize) == 0 &&
           (!cert || copy_url(cert, order->certificate) == 0) && authzs &&
           authzs->type == CSERVE_JSON_ARRAY && authzs->count >= 1 &&
           authzs->count <= CSERVE_ACME_AUTHZ_MAX;

  for (int i = 0; ok && i < authzs->count; i++) {
    ok = copy_url(&authzs->items[i], order->authz[i]) == 0;
    order->nauthz = i + 1;
  }

  cserve_json_free(value);
  if (!ok) {
    snprintf(err, err_cap,
             "the order: its status, finalize, certificate or "
             "authorizations aren't what RFC 8555 says");
    return -1;
  }

  return 0;
}

int cserve_acme_authz(const char *json, CSERVE_ACME_AUTHZ *authz, char *err,
                      size_t err_cap) {
  memset(authz, 0, sizeof *authz);
  CSERVE_JSON *value = object(json, "authorization", err, err_cap);

  if (!value) {
    return -1;
  }

  const CSERVE_JSON *id = cserve_json_get(value, "identifier");
  const CSERVE_JSON *challenges = cserve_json_get(value, "challenges");
  int ok = copy(cserve_json_get(value, "status"), authz->status,
                sizeof authz->status) == 0 &&
           copy(cserve_json_get(id, "value"), authz->name,
                sizeof authz->name) == 0 &&
           challenges && challenges->type == CSERVE_JSON_ARRAY;
  int found = 0;

  for (int i = 0; ok && !found && i < challenges->count; i++) {
    const CSERVE_JSON *challenge = &challenges->items[i];
    const char *type = cserve_json_str(cserve_json_get(challenge, "type"));

    if (!type || strcmp(type, "http-01") != 0) {
      continue;
    }

    found = 1;
    ok = copy_url(cserve_json_get(challenge, "url"), authz->url) == 0 &&
         copy(cserve_json_get(challenge, "token"), authz->token,
              sizeof authz->token) == 0 &&
         cserve_acme_token_ok(authz->token, strlen(authz->token)) &&
         copy(cserve_json_get(challenge, "status"), authz->challenge,
              sizeof authz->challenge) == 0;
  }

  cserve_json_free(value);
  if (!ok || !found) {
    snprintf(err, err_cap,
             !ok ? "the authorization: its status, identifier or http-01 "
                   "challenge aren't what RFC 8555 says"
                 : "the authorization offers no http-01 challenge");
    return -1;
  }

  return 0;
}

void cserve_acme_problem(const char *json, CSERVE_ACME_PROBLEM *problem) {
  memset(problem, 0, sizeof *problem);
  char why[64];
  CSERVE_JSON *value = cserve_json_parse(json, why, sizeof why);

  if (copy(cserve_json_get(value, "type"), problem->type,
           sizeof problem->type) != 0) {
    problem->type[0] = '\0';
  }

  if (copy(cserve_json_get(value, "detail"), problem->detail,
           sizeof problem->detail) != 0) {
    problem->detail[0] = '\0';
  }

  cserve_json_free(value);
}
