/* c-serve's additions to TF-PSA-Crypto's default config
 * (TF_PSA_CRYPTO_USER_CONFIG_FILE): PSA guards its own key slots and RNG, so
 * a worker may sign, verify or draw random bytes while the loop handshakes. */
#define MBEDTLS_THREADING_C
#define MBEDTLS_THREADING_PTHREAD
/* Project Everest's X25519, formally verified and some five times as fast as
 * the built-in one: every handshake agrees on a key with it. It is under the
 * Apache licence alone, not the GPL. */
#define MBEDTLS_ECDH_VARIANT_EVEREST_ENABLED
