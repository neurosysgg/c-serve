/* the vendored mbedtls as it is configured here (vendor/mbedtls/config/):
 * X25519 against RFC 7748's own numbers. Our client and our server share
 * the library, so a handshake between them would agree on a wrong key too */
#include "test.h"

#include <psa/crypto.h>

#include <string.h>

/* RFC 7748, 6.1 */
static const unsigned char ALICE_PRIVATE[32] = {
    0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1,
    0x72, 0x51, 0xb2, 0x66, 0x45, 0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0,
    0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9, 0x2c, 0x2a};
static const unsigned char ALICE_PUBLIC[32] = {
    0x85, 0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54, 0x74, 0x8b, 0x7d,
    0xdc, 0xb4, 0x3e, 0xf7, 0x5a, 0x0d, 0xbf, 0x3a, 0x0d, 0x26, 0x38,
    0x1a, 0xf4, 0xeb, 0xa4, 0xa9, 0x8e, 0xaa, 0x9b, 0x4e, 0x6a};
static const unsigned char BOB_PUBLIC[32] = {
    0xde, 0x9e, 0xdb, 0x7d, 0x7b, 0x7d, 0xc1, 0xb4, 0xd3, 0x5b, 0x61,
    0xc2, 0xec, 0xe4, 0x35, 0x37, 0x3f, 0x83, 0x43, 0xc8, 0x5b, 0x78,
    0x67, 0x4d, 0xad, 0xfc, 0x7e, 0x14, 0x6f, 0x88, 0x2b, 0x4f};
static const unsigned char SHARED[32] = {
    0x4a, 0x5d, 0x9d, 0x5b, 0xa4, 0xce, 0x2d, 0xe1, 0x72, 0x8e, 0x3b,
    0xf4, 0x80, 0x35, 0x0f, 0x25, 0xe0, 0x7e, 0x21, 0xc9, 0x47, 0xd1,
    0x9e, 0x33, 0x76, 0xf0, 0x9b, 0x3c, 0x1e, 0x16, 0x17, 0x42};

static void test_x25519(void) {
  psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
  psa_key_id_t alice = 0;
  unsigned char out[32] = {0};
  size_t len = 0;

  psa_set_key_type(&attributes,
                   PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_MONTGOMERY));
  psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_DERIVE);
  psa_set_key_algorithm(&attributes, PSA_ALG_ECDH);
  CSERVE_TEST_ASSERT(psa_import_key(&attributes, ALICE_PRIVATE,
                                    sizeof ALICE_PRIVATE,
                                    &alice) == PSA_SUCCESS,
                     "a private key is taken");

  CSERVE_TEST_ASSERT(
      psa_export_public_key(alice, out, sizeof out, &len) == PSA_SUCCESS &&
          len == sizeof out && !memcmp(out, ALICE_PUBLIC, sizeof out),
      "its public key is the RFC's");

  memset(out, 0, sizeof out);
  CSERVE_TEST_ASSERT(psa_raw_key_agreement(PSA_ALG_ECDH, alice, BOB_PUBLIC,
                                           sizeof BOB_PUBLIC, out, sizeof out,
                                           &len) == PSA_SUCCESS &&
                         len == sizeof out && !memcmp(out, SHARED, sizeof out),
                     "the key agreed on is the RFC's");

  static const unsigned char zero[32] = {0};
  CSERVE_TEST_ASSERT(psa_raw_key_agreement(PSA_ALG_ECDH, alice, zero,
                                           sizeof zero, out, sizeof out,
                                           &len) != PSA_SUCCESS,
                     "a peer's key that would make the secret zero is refused");
  CSERVE_TEST_ASSERT(psa_raw_key_agreement(PSA_ALG_ECDH, alice, BOB_PUBLIC,
                                           sizeof BOB_PUBLIC - 1, out,
                                           sizeof out, &len) != PSA_SUCCESS,
                     "a short one too");
  psa_destroy_key(alice);
}

int main(void) {
  printf("crypto_test\n");
  CSERVE_TEST_ASSERT(psa_crypto_init() == PSA_SUCCESS, "the crypto starts");
  test_x25519();

  return cserve_test_summary();
}
