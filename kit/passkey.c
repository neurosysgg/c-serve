/* a passkey checked (passkey.h) */
#include "passkey.h"

#include "json.h"
#include "tls.h"

#include <mbedtls/pk.h>
#include <psa/crypto.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* a P-256 key's SPKI is these 27 bytes, then 04 || x || y */
static const unsigned char SPKI_PREFIX[] = {
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48,
    0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48,
    0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04};
#define SPKI_LEN (sizeof SPKI_PREFIX + 64)

/* the COSE key CTAP2 gives for ES256: {1: 2, 3: -7, -1: 1, -2: x, -3: y}
 * in canonical order -- these 10 bytes, x, then 3 more, then y */
static const unsigned char COSE_HEAD[] = {0xa5, 0x01, 0x02, 0x03, 0x26,
                                          0x20, 0x01, 0x21, 0x58, 0x20};
static const unsigned char COSE_MID[] = {0x22, 0x58, 0x20};
#define COSE_LEN (sizeof COSE_HEAD + 32 + sizeof COSE_MID + 32)

/* 0 when left and right (len bytes) are the same, in a time that is len's alone
 */
static int differ(const unsigned char *left, const unsigned char *right,
                  size_t len) {
  unsigned char bits = 0;
  for (size_t i = 0; i < len; i++) {
    bits |= left[i] ^ right[i];
  }

  return bits != 0;
}

static int psa_up(char *err, size_t err_cap) {
  if (psa_crypto_init() != PSA_SUCCESS) {
    snprintf(err, err_cap, "the crypto library didn't start");
    return -1;
  }

  return 0;
}

int cserve_passkey_spki_ok(const unsigned char *spki, size_t len) {
  if (len != SPKI_LEN || memcmp(spki, SPKI_PREFIX, sizeof SPKI_PREFIX) != 0) {
    return 0;
  }

  /* and the point on the curve: mbedtls reads it or doesn't */
  mbedtls_pk_context pk;
  /* a parsed key may sit in a PSA key slot: the crypto's lock (tls.h) */
  cserve_crypto_lock();
  mbedtls_pk_init(&pk);
  int ok = psa_crypto_init() == PSA_SUCCESS &&
           mbedtls_pk_parse_public_key(&pk, spki, len) == 0 &&
           mbedtls_pk_get_key_type(&pk) ==
               PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_SECP_R1);

  mbedtls_pk_free(&pk);
  cserve_crypto_unlock();
  return ok;
}

int cserve_passkey_client_data(const unsigned char *json, size_t len,
                               const char *type, const char *challenge,
                               const char *origin, char *err, size_t err_cap) {
  if (len == 0 || len > 4096 || memchr(json, '\0', len)) {
    snprintf(err, err_cap, "client data: empty, too long, or with a NUL");
    return -1;
  }

  char *text = malloc(len + 1);
  if (!text) {
    snprintf(err, err_cap, "out of memory");
    return -1;
  }

  memcpy(text, json, len);
  text[len] = '\0';
  char why[128];
  CSERVE_JSON *value = cserve_json_parse(text, why, sizeof why);
  free(text);
  const char *said_type = cserve_json_str(cserve_json_get(value, "type"));
  const char *said_challenge =
      cserve_json_str(cserve_json_get(value, "challenge"));
  const char *said_origin = cserve_json_str(cserve_json_get(value, "origin"));
  const CSERVE_JSON *cross_origin = cserve_json_get(value, "crossOrigin");
  int rc = -1;

  if (!value || value->type != CSERVE_JSON_OBJECT) {
    snprintf(err, err_cap, "client data: %s", value ? "not an object" : why);
  }

  else if (!said_type || strcmp(said_type, type) != 0) {
    snprintf(err, err_cap, "client data: type is not %s", type);
  }

  else if (!said_challenge || strlen(said_challenge) != strlen(challenge) ||
           differ((const unsigned char *)said_challenge,
                  (const unsigned char *)challenge, strlen(said_challenge))) {
    snprintf(err, err_cap, "client data: not the challenge minted");
  }

  else if (!said_origin || strcmp(said_origin, origin) != 0) {
    snprintf(err, err_cap, "client data: origin is not %s", origin);
  }

  else if (cross_origin &&
           (cross_origin->type != CSERVE_JSON_BOOL || cross_origin->boolean)) {
    snprintf(err, err_cap, "client data: cross-origin");
  }

  else {
    rc = 0;
  }

  cserve_json_free(value);
  return rc;
}

int cserve_passkey_auth_data(const unsigned char *auth_data, size_t len,
                             const char *rp_id, unsigned want, uint32_t *count,
                             char *err, size_t err_cap) {
  if (len < 37) {
    snprintf(err, err_cap, "authenticator data: %zu bytes, fewer than 37", len);
    return -1;
  }

  if (psa_up(err, err_cap) != 0) {
    return -1;
  }

  unsigned char hash[32];
  size_t hash_len = 0;

  if (psa_hash_compute(PSA_ALG_SHA_256, (const unsigned char *)rp_id,
                       strlen(rp_id), hash, sizeof hash,
                       &hash_len) != PSA_SUCCESS ||
      differ(auth_data, hash, 32)) {
    snprintf(err, err_cap, "authenticator data: not %s's rpIdHash", rp_id);
    return -1;
  }

  if ((auth_data[32] & want) != want) {
    snprintf(err, err_cap, "authenticator data: flags 0x%02x lack 0x%02x",
             auth_data[32], want);
    return -1;
  }

  *count = (uint32_t)auth_data[33] << 24 | (uint32_t)auth_data[34] << 16 |
           (uint32_t)auth_data[35] << 8 | auth_data[36];
  return 0;
}

int cserve_passkey_register(const CSERVE_PASSKEY_RP *rp, const char *challenge,
                            const unsigned char *client_data,
                            size_t client_data_len,
                            const unsigned char *auth_data,
                            size_t auth_data_len, const unsigned char *spki,
                            size_t spki_len, const unsigned char *cred_id,
                            size_t cred_id_len, uint32_t *count, char *err,
                            size_t err_cap) {
  if (cserve_passkey_client_data(client_data, client_data_len,
                                 "webauthn.create", challenge, rp->origin, err,
                                 err_cap) != 0 ||
      cserve_passkey_auth_data(auth_data, auth_data_len, rp->rp_id,
                               CSERVE_PASSKEY_UP | CSERVE_PASSKEY_UV |
                                   CSERVE_PASSKEY_AT,
                               count, err, err_cap) != 0) {
    return -1;
  }

  if (!cserve_passkey_spki_ok(spki, spki_len)) {
    snprintf(err, err_cap, "the key: not a P-256 public key");
    return -1;
  }

  if (cred_id_len == 0 || cred_id_len > 1023) {
    snprintf(err, err_cap, "the credential id: %zu bytes", cred_id_len);
    return -1;
  }

  /* attested credential data: aaguid (16), the id's length (2), the id,
   * the COSE key; then extensions only when ED says so */
  size_t at = 37 + 16;
  if (auth_data_len < at + 2) {
    snprintf(err, err_cap, "authenticator data: no attested credential");
    return -1;
  }

  size_t len = (size_t)auth_data[at] << 8 | auth_data[at + 1];
  at += 2;

  if (len != cred_id_len || auth_data_len < at + len ||
      memcmp(auth_data + at, cred_id, cred_id_len) != 0) {
    snprintf(err, err_cap, "authenticator data: not the credential posted");
    return -1;
  }

  at += len;
  unsigned char cose[COSE_LEN];
  const unsigned char *x = spki + sizeof SPKI_PREFIX;
  const unsigned char *y = x + 32;

  memcpy(cose, COSE_HEAD, sizeof COSE_HEAD);
  memcpy(cose + sizeof COSE_HEAD, x, 32);
  memcpy(cose + sizeof COSE_HEAD + 32, COSE_MID, sizeof COSE_MID);
  memcpy(cose + sizeof COSE_HEAD + 32 + sizeof COSE_MID, y, 32);

  if (auth_data_len < at + COSE_LEN ||
      memcmp(auth_data + at, cose, COSE_LEN) != 0) {
    snprintf(err, err_cap, "authenticator data: its key is not the one posted");
    return -1;
  }

  at += COSE_LEN;
  if (at != auth_data_len && !(auth_data[32] & CSERVE_PASSKEY_ED)) {
    snprintf(err, err_cap, "authenticator data: bytes after the key");
    return -1;
  }

  return 0;
}

int cserve_passkey_assert(const CSERVE_PASSKEY_RP *rp, const char *challenge,
                          const unsigned char *client_data,
                          size_t client_data_len,
                          const unsigned char *auth_data, size_t auth_data_len,
                          const unsigned char *sig, size_t sig_len,
                          const unsigned char *spki, size_t spki_len,
                          uint32_t stored, uint32_t *count, char *err,
                          size_t err_cap) {
  if (cserve_passkey_client_data(client_data, client_data_len, "webauthn.get",
                                 challenge, rp->origin, err, err_cap) != 0 ||
      cserve_passkey_auth_data(auth_data, auth_data_len, rp->rp_id,
                               CSERVE_PASSKEY_UP | CSERVE_PASSKEY_UV, count,
                               err, err_cap) != 0) {
    return -1;
  }

  if (!(*count > stored || (*count == 0 && stored == 0))) {
    snprintf(err, err_cap, "the count went from %u to %u: a copied key?",
             (unsigned)stored, (unsigned)*count);
    return -1;
  }

  if (sig_len == 0 || sig_len > 80) {
    snprintf(err, err_cap, "the signature: %zu bytes", sig_len);
    return -1;
  }

  /* what's signed: authData || SHA-256(clientDataJSON), hashed again */
  unsigned char client_data_hash[32];
  unsigned char hash[32];
  size_t hash_len = 0;
  unsigned char *message = malloc(auth_data_len + 32);

  if (!message) {
    snprintf(err, err_cap, "out of memory");
    return -1;
  }

  int ok = psa_hash_compute(PSA_ALG_SHA_256, client_data, client_data_len,
                            client_data_hash, sizeof client_data_hash,
                            &hash_len) == PSA_SUCCESS;
  memcpy(message, auth_data, auth_data_len);
  memcpy(message + auth_data_len, client_data_hash, 32);
  ok = ok && psa_hash_compute(PSA_ALG_SHA_256, message, auth_data_len + 32,
                              hash, sizeof hash, &hash_len) == PSA_SUCCESS;
  free(message);
  ok = ok && cserve_passkey_spki_ok(spki, spki_len);
  mbedtls_pk_context pk;

  cserve_crypto_lock();
  mbedtls_pk_init(&pk);
  ok = ok && mbedtls_pk_parse_public_key(&pk, spki, spki_len) == 0 &&
       mbedtls_pk_verify(&pk, MBEDTLS_MD_SHA256, hash, sizeof hash, sig,
                         sig_len) == 0;
  mbedtls_pk_free(&pk);
  cserve_crypto_unlock();

  if (!ok) {
    snprintf(err, err_cap, "the signature doesn't verify");
    return -1;
  }

  return 0;
}
