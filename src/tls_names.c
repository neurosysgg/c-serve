/* The TLS seam's server of many names (tls.h): a directory of pairs read
 * into a set, the handshake's certificate picked from it by SNI, and the
 * directory read again on a reload. Each name stands alone: one whose
 * files don't load is said and passed over, keeping the pair it had. */
#define _DEFAULT_SOURCE /* PATH_MAX, strncasecmp() */
#include "tls_own.h"

#include <mbedtls/asn1.h>
#include <psa/crypto.h>

#include <dirent.h>
#include <errno.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

#define NAMES_MAX CSERVE_TLS_NAMES_MAX
typedef CSERVE_TLS_NAMED NAMED;
typedef CSERVE_TLS_SET SET;

static void lock(void) { cserve_crypto_lock(); }
static void unlock(void) { cserve_crypto_unlock(); }

int cserve_tls_name_ok(const char *name, size_t n) {
  if (n == 0 || n > 253) {
    return 0;
  }
  size_t label = 0;
  for (size_t i = 0; i < n; i++) {
    char c = name[i];
    if (c == '.') {
      if (label == 0 || name[i - 1] == '-') {
        return 0;
      }
      label = 0;
    } else if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
               (c == '-' && label > 0)) {
      if (++label > 63) {
        return 0;
      }
    } else {
      return 0;
    }
  }
  return label > 0 && name[n - 1] != '-';
}

/* set's entry for host (n bytes, any case), or NULL; under the lock */
static NAMED *find(SET *set, const char *host, size_t n) {
  for (int i = 0; set && i < set->n; i++) {
    if (strlen(set->names[i]->name) == n &&
        strncasecmp(set->names[i]->name, host, n) == 0) {
      return set->names[i];
    }
  }
  return NULL;
}

/* the handshake's certificate, by the name the client asked for: mbedtls
 * calls it (under the lock) once the ClientHello is read, SNI or none */
static int pick(mbedtls_ssl_context *ssl) {
  CSERVE_TLS *t = (CSERVE_TLS *)((char *)ssl - offsetof(CSERVE_TLS, ssl));
  size_t n = 0;
  const unsigned char *sni = mbedtls_ssl_get_hs_sni(ssl, &n);
  NAMED *e = sni ? find(t->set, (const char *)sni, n) : NULL;
  if (!e) {
    return MBEDTLS_ERR_SSL_UNRECOGNIZED_NAME;
  }
  return mbedtls_ssl_set_hs_own_cert(ssl, &e->chain, &e->key);
}

/* 1 when crt's subjectAltName carries name as a DNS name */
static int carries(const mbedtls_x509_crt *crt, const char *name) {
  size_t n = strlen(name);
  for (const mbedtls_x509_sequence *s = &crt->subject_alt_names; s;
       s = s->next) {
    if (s->buf.tag ==
            (MBEDTLS_ASN1_CONTEXT_SPECIFIC | MBEDTLS_X509_SAN_DNS_NAME) &&
        s->buf.len == n && strncasecmp((const char *)s->buf.p, name, n) == 0) {
      return 1;
    }
  }
  return 0;
}

/* dir/name's pair into e: 0, or -1 with why in err; under the lock (e's
 * contexts inited, freed by the caller either way) */
static int named_load(NAMED *e, const char *dir, const char *name, char *err,
                      size_t err_cap) {
  char cert[PATH_MAX], key[PATH_MAX];
  snprintf(e->name, sizeof e->name, "%s", name);
  if (snprintf(cert, sizeof cert, "%s/%s/cert.pem", dir, name) >=
          (int)sizeof cert ||
      snprintf(key, sizeof key, "%s/%s/key.pem", dir, name) >=
          (int)sizeof key) {
    snprintf(err, err_cap, "TLS: %s/%s: too long a path", dir, name);
    return -1;
  }
  const char *files[] = {cert, key};
  for (int i = 0; i < 2; i++) {
    if (access(files[i], R_OK) != 0) {
      snprintf(err, err_cap, "TLS: %s: %s", files[i], strerror(errno));
      return -1;
    }
  }
  int ret = mbedtls_x509_crt_parse_file(&e->chain, cert);
  if (ret != 0) {
    cserve_tls_why(ret, cert, err, err_cap);
    return -1;
  }
  if ((ret = mbedtls_pk_parse_keyfile(&e->key, key, NULL)) != 0) {
    cserve_tls_why(ret, key, err, err_cap);
    return -1;
  }
  if (mbedtls_pk_get_bitlen(&e->key) != 256 ||
      mbedtls_pk_get_key_type(&e->key) !=
          PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1)) {
    snprintf(err, err_cap, "TLS: %s: not a P-256 key", key);
    return -1;
  }
  if (mbedtls_pk_check_pair(&e->chain.pk, &e->key) != 0) {
    snprintf(err, err_cap, "TLS: %s: not the key of %s", key, cert);
    return -1;
  }
  if (!carries(&e->chain, name)) {
    snprintf(err, err_cap, "TLS: %s: not a certificate for %s", cert, name);
    return -1;
  }
  return 0;
}

/* dir/name's pair, or NULL with why in err. The lock is held for this one
 * name, so a reload lets go of it between them. */
static NAMED *named_new(const char *dir, const char *name, char *err,
                        size_t err_cap) {
  if (!cserve_tls_name_ok(name, strlen(name))) {
    snprintf(err, err_cap, "TLS: %s/%s: not a lowercase DNS name", dir, name);
    return NULL;
  }
  NAMED *e = calloc(1, sizeof *e);
  if (!e) {
    snprintf(err, err_cap, "out of memory");
    return NULL;
  }
  e->refs = 1;
  lock();
  mbedtls_x509_crt_init(&e->chain);
  mbedtls_pk_init(&e->key);
  int bad = named_load(e, dir, name, err, err_cap) != 0;
  if (bad) {
    mbedtls_x509_crt_free(&e->chain);
    mbedtls_pk_free(&e->key);
  }
  unlock();
  if (bad) {
    free(e);
    return NULL;
  }
  return e;
}

/* a set of none (one ref), its config made, or NULL with why in err */
static SET *set_new(char *err, size_t err_cap) {
  SET *set = calloc(1, sizeof *set);
  if (!set) {
    snprintf(err, err_cap, "out of memory");
    return NULL;
  }
  set->refs = 1;
  lock();
  mbedtls_ssl_config_init(&set->conf);
  int ret = mbedtls_ssl_config_defaults(&set->conf, MBEDTLS_SSL_IS_SERVER,
                                        MBEDTLS_SSL_TRANSPORT_STREAM,
                                        MBEDTLS_SSL_PRESET_DEFAULT);
  if (ret == 0) {
    cserve_tls_only_13(&set->conf);
    mbedtls_ssl_conf_authmode(&set->conf, MBEDTLS_SSL_VERIFY_NONE);
    mbedtls_ssl_conf_cert_cb(&set->conf, pick);
  } else {
    cserve_tls_why(ret, "config", err, err_cap);
    cserve_tls_set_release(set);
    set = NULL;
  }
  unlock();
  return set;
}

/* dir read into a set (one ref), or NULL with why in err: dir itself
 * can't be read, or holds too many. A name that doesn't load is said to
 * bad, and has old's pair (old NULL: none), or no place in the set. */
static SET *set_load(const char *dir, SET *old, CSERVE_TLS_BAD_NAME *bad,
                     void *ud, char *err, size_t err_cap) {
  if (cserve_crypto_start() != 0) {
    snprintf(err, err_cap, "TLS: the crypto library didn't start");
    return NULL;
  }
  DIR *d = opendir(dir);
  if (!d) {
    snprintf(err, err_cap, "TLS: %s: %s", dir, strerror(errno));
    return NULL;
  }
  SET *set = set_new(err, err_cap);
  for (const struct dirent *de; set && (de = readdir(d));) {
    const char *name = de->d_name;
    if (name[0] == '.') {
      continue; /* ".", "..", and a writer's work in progress */
    }
    char said[512];
    NAMED *e = named_new(dir, name, said, sizeof said);
    if (!e) {
      lock();
      if ((e = find(old, name, strlen(name)))) {
        e->refs++;
      }
      unlock();
      if (bad) {
        bad(ud, said, e != NULL);
      }
    }
    if (!e) {
      continue;
    }
    if (set->n < NAMES_MAX) {
      set->names[set->n++] = e;
      continue;
    }
    snprintf(err, err_cap, "TLS: %s: more than %d names", dir, NAMES_MAX);
    lock();
    cserve_tls_named_release(e);
    cserve_tls_set_release(set);
    unlock();
    set = NULL;
  }
  closedir(d);
  return set;
}

CSERVE_TLS_SERVER *cserve_tls_names_new(const char *dir,
                                        CSERVE_TLS_BAD_NAME *bad, void *ud,
                                        char *err, size_t err_cap) {
  CSERVE_TLS_SERVER *s = calloc(1, sizeof *s);
  if (!s) {
    snprintf(err, err_cap, "out of memory");
    return NULL;
  }
  if (!*dir ||
      snprintf(s->dir, sizeof s->dir, "%s", dir) >= (int)sizeof s->dir) {
    snprintf(err, err_cap, "TLS: %s: not a directory's path", dir);
    free(s);
    return NULL;
  }
  if (!(s->set = set_load(dir, NULL, bad, ud, err, err_cap))) {
    free(s);
    return NULL;
  }
  return s;
}

int cserve_tls_names_reload(CSERVE_TLS_SERVER *s, CSERVE_TLS_BAD_NAME *bad,
                            void *ud, char *err, size_t err_cap) {
  if (!s->dir[0]) {
    snprintf(err, err_cap, "TLS: not a server of names");
    return -1;
  }
  /* s->set changes here alone, so it stays while it's read from */
  SET *set = set_load(s->dir, s->set, bad, ud, err, err_cap);
  if (!set) {
    return -1;
  }
  lock();
  SET *old = s->set;
  s->set = set;
  cserve_tls_set_release(old);
  unlock();
  return 0;
}

int cserve_tls_names_count(CSERVE_TLS_SERVER *s) {
  lock();
  int n = s->dir[0] && s->set ? s->set->n : 0;
  unlock();
  return n;
}

int cserve_tls_names_has(CSERVE_TLS_SERVER *s, const char *host, size_t n) {
  lock();
  int has = s->dir[0] && find(s->set, host, n) != NULL;
  unlock();
  return has;
}
