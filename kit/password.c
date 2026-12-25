#include "password.h"

#include <mbedtls/base64.h>
#include <mbedtls/constant_time.h>
#include <psa/crypto.h>

#include <pthread.h>
#include <stdlib.h>
#include <string.h>

#define PREFIX "$pbkdf2-sha256$"

/* 600 000 iterations of a salt and a hash drawn at random once and never
 * kept for anything: no password is known to give it */
static const char UNMATCHABLE[] =
    PREFIX "600000$jWXwxWGgMNM2dKmTGRBisg==$"
           "bDb5fZLtrtLDo8Z4gNiC4h5z6lYAShkliLFKEZ/JmOU=";

typedef struct {
  unsigned long iter;
  unsigned char salt[64], hash[64];
  size_t salt_len, hash_len;
} DIGEST;

/* the base64 in [from, to) into out (cap bytes): its length, or 0 -- also
 * for base64 that isn't written as encoding its bytes writes it (padding
 * left off, bits set past the end), which PasswordHash refuses too */
static size_t unbase64(const char *from, const char *to, unsigned char *out,
                       size_t cap) {
  size_t out_len = 0;
  size_t again_len = 0;
  size_t len = (size_t)(to - from);
  unsigned char again[96];

  if (to <= from || len >= sizeof again ||
      mbedtls_base64_decode(out, cap, &out_len, (const unsigned char *)from,
                            len) != 0 ||
      mbedtls_base64_encode(again, sizeof again, &again_len, out, out_len) !=
          0 ||
      again_len != len || memcmp(again, from, len) != 0) {
    return 0;
  }

  return out_len;
}

static int parse(const char *digest, DIGEST *parsed) {
  if (!digest || strncmp(digest, PREFIX, sizeof PREFIX - 1) != 0) {
    return -1;
  }

  const char *cur = digest + sizeof PREFIX - 1;
  if (*cur < '1' || *cur > '9') {
    return -1;
  }

  parsed->iter = 0;
  for (; *cur >= '0' && *cur <= '9'; cur++) {
    parsed->iter = parsed->iter * 10 + (unsigned long)(*cur - '0');
    if (parsed->iter > CSERVE_PASSWORD_ITER_MAX) {
      return -1;
    }
  }

  if (*cur != '$' || parsed->iter < CSERVE_PASSWORD_ITER_MIN) {
    return -1;
  }

  const char *salt = cur + 1;
  const char *sep = strchr(salt, '$');

  if (!sep || strchr(sep + 1, '$')) {
    return -1;
  }

  parsed->salt_len = unbase64(salt, sep, parsed->salt, sizeof parsed->salt);
  parsed->hash_len = unbase64(sep + 1, sep + 1 + strlen(sep + 1), parsed->hash,
                              sizeof parsed->hash);
  return parsed->salt_len >= 16 && parsed->hash_len >= 32 ? 0 : -1;
}

static pthread_once_t g_psa = PTHREAD_ONCE_INIT;
static int g_psa_ok;

static void psa_up(void) { g_psa_ok = psa_crypto_init() == PSA_SUCCESS; }

/* PBKDF2 of password under digest's cost and salt, compared with its hash in
 * constant time. (PSA's verify_bytes would compare for us, but takes the
 * password only as a key, and an empty one can't be imported.) */
static int verify(const DIGEST *digest, const char *password, size_t len) {
  psa_key_derivation_operation_t operation = PSA_KEY_DERIVATION_OPERATION_INIT;
  unsigned char out[sizeof digest->hash];
  psa_status_t status = psa_key_derivation_setup(
      &operation, PSA_ALG_PBKDF2_HMAC(PSA_ALG_SHA_256));

  if (status == PSA_SUCCESS) {
    status = psa_key_derivation_input_integer(
        &operation, PSA_KEY_DERIVATION_INPUT_COST, digest->iter);
  }

  if (status == PSA_SUCCESS) {
    status = psa_key_derivation_input_bytes(&operation,
                                            PSA_KEY_DERIVATION_INPUT_SALT,
                                            digest->salt, digest->salt_len);
  }

  if (status == PSA_SUCCESS) {
    status = psa_key_derivation_input_bytes(
        &operation, PSA_KEY_DERIVATION_INPUT_PASSWORD,
        (const unsigned char *)password, len);
  }

  if (status == PSA_SUCCESS) {
    status = psa_key_derivation_output_bytes(&operation, out, digest->hash_len);
  }

  psa_key_derivation_abort(&operation);
  int same = status == PSA_SUCCESS &&
             mbedtls_ct_memcmp(out, digest->hash, digest->hash_len) == 0;

  memset(out, 0, sizeof out);
  return same;
}

int cserve_password_matches(const char *digest, const char *password,
                            size_t len) {
  DIGEST parsed;
  DIGEST decoy;

  pthread_once(&g_psa, psa_up);
  if (!g_psa_ok || parse(UNMATCHABLE, &decoy) != 0) {
    return 0;
  }

  if (parse(digest, &parsed) != 0) {
    (void)verify(&decoy, password, len);
    return 0;
  }

  return verify(&parsed, password, len);
}

int cserve_password_valid(const char *digest) {
  DIGEST parsed;
  return parse(digest, &parsed) == 0;
}

const char *cserve_password_unmatchable(void) { return UNMATCHABLE; }
