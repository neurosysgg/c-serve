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

int cserve_tls_name_ok(const char *name, size_t len) {
  if (len == 0 || len > 253) {
    return 0;
  }

  size_t label = 0;
  for (size_t i = 0; i < len; i++) {
    char ch = name[i];
    if (ch == '.') {
      if (label == 0 || name[i - 1] == '-') {
        return 0;
      }

      label = 0;
    }

    else if ((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') ||
             (ch == '-' && label > 0)) {
      if (++label > 63) {
        return 0;
      }
    }

    else {
      return 0;
    }
  }

  return label > 0 && name[len - 1] != '-';
}

/* set's entry for host (len bytes, any case), or NULL; under the lock */
static NAMED *find(SET *set, const char *host, size_t len) {
  for (int i = 0; set && i < set->n; i++) {
    if (strlen(set->names[i]->name) == len &&
        strncasecmp(set->names[i]->name, host, len) == 0) {
      return set->names[i];
    }
  }

  return NULL;
}

/* the handshake's certificate, by the name the client asked for: mbedtls
 * calls it (under the lock) once the ClientHello is read, SNI or none */
static int pick(mbedtls_ssl_context *ssl) {
  CSERVE_TLS *tls = (CSERVE_TLS *)((char *)ssl - offsetof(CSERVE_TLS, ssl));
  size_t sni_len = 0;
  const unsigned char *sni = mbedtls_ssl_get_hs_sni(ssl, &sni_len);
  NAMED *named = sni ? find(tls->set, (const char *)sni, sni_len) : NULL;

  if (!named) {
    return MBEDTLS_ERR_SSL_UNRECOGNIZED_NAME;
  }

  return mbedtls_ssl_set_hs_own_cert(ssl, &named->chain, &named->key);
}

/* 1 when cert's subjectAltName carries name as a DNS name */
static int carries(const mbedtls_x509_crt *cert, const char *name) {
  size_t name_len = strlen(name);
  for (const mbedtls_x509_sequence *entry = &cert->subject_alt_names; entry;
       entry = entry->next) {
    if (entry->buf.tag ==
            (MBEDTLS_ASN1_CONTEXT_SPECIFIC | MBEDTLS_X509_SAN_DNS_NAME) &&
        entry->buf.len == name_len &&
        strncasecmp((const char *)entry->buf.p, name, name_len) == 0) {
      return 1;
    }
  }

  return 0;
}

/* the files cert and key, name's pair, into named: 0, or -1 with why in
 * err; under the lock (named's contexts inited, freed by the caller either
 * way) */
static int pair_load(NAMED *named, const char *cert, const char *key,
                     const char *name, char *err, size_t err_cap) {
  const char *files[] = {cert, key};
  for (int i = 0; i < 2; i++) {
    if (access(files[i], R_OK) != 0) {
      snprintf(err, err_cap, "TLS: %s: %s", files[i], strerror(errno));
      return -1;
    }
  }

  int ret = mbedtls_x509_crt_parse_file(&named->chain, cert);
  if (ret != 0) {
    cserve_tls_why(ret, cert, err, err_cap);
    return -1;
  }

  if ((ret = mbedtls_pk_parse_keyfile(&named->key, key, NULL)) != 0) {
    cserve_tls_why(ret, key, err, err_cap);
    return -1;
  }

  if (mbedtls_pk_get_bitlen(&named->key) != 256 ||
      mbedtls_pk_get_key_type(&named->key) !=
          PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1)) {
    snprintf(err, err_cap, "TLS: %s: not a P-256 key", key);
    return -1;
  }

  if (mbedtls_pk_check_pair(&named->chain.pk, &named->key) != 0) {
    snprintf(err, err_cap, "TLS: %s: not the key of %s", key, cert);
    return -1;
  }

  if (!carries(&named->chain, name)) {
    snprintf(err, err_cap, "TLS: %s: not a certificate for %s", cert, name);
    return -1;
  }

  return 0;
}

/* dir/name's pair into named, as pair_load() */
static int named_load(NAMED *named, const char *dir, const char *name,
                      char *err, size_t err_cap) {
  char cert[PATH_MAX];
  char key[PATH_MAX];

  snprintf(named->name, sizeof named->name, "%s", name);
  if (snprintf(cert, sizeof cert, "%s/%s/cert.pem", dir, name) >=
          (int)sizeof cert ||
      snprintf(key, sizeof key, "%s/%s/key.pem", dir, name) >=
          (int)sizeof key) {
    snprintf(err, err_cap, "TLS: %s/%s: too long a path", dir, name);
    return -1;
  }

  return pair_load(named, cert, key, name, err, err_cap);
}

int cserve_tls_pair_ok(const char *cert, const char *key, const char *name,
                       char *err, size_t err_cap) {
  NAMED named = {0};

  lock();
  mbedtls_x509_crt_init(&named.chain);
  mbedtls_pk_init(&named.key);
  int ok = pair_load(&named, cert, key, name, err, err_cap) == 0;
  mbedtls_x509_crt_free(&named.chain);
  mbedtls_pk_free(&named.key);
  unlock();

  return ok;
}

/* dir/name's pair, or NULL with why in err. The lock is held for this one
 * name, so a reload lets go of it between them. */
static NAMED *named_new(const char *dir, const char *name, char *err,
                        size_t err_cap) {
  if (!cserve_tls_name_ok(name, strlen(name))) {
    snprintf(err, err_cap, "TLS: %s/%s: not a lowercase DNS name", dir, name);
    return NULL;
  }

  NAMED *named = calloc(1, sizeof *named);
  if (!named) {
    snprintf(err, err_cap, "out of memory");
    return NULL;
  }

  named->refs = 1;
  lock();
  mbedtls_x509_crt_init(&named->chain);
  mbedtls_pk_init(&named->key);
  int bad = named_load(named, dir, name, err, err_cap) != 0;

  if (bad) {
    mbedtls_x509_crt_free(&named->chain);
    mbedtls_pk_free(&named->key);
  }

  unlock();
  if (bad) {
    free(named);
    return NULL;
  }

  return named;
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
  }

  else {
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
                     void *ctx, char *err, size_t err_cap) {
  if (cserve_crypto_start() != 0) {
    snprintf(err, err_cap, "TLS: the crypto library didn't start");
    return NULL;
  }

  DIR *opened = opendir(dir);
  if (!opened) {
    snprintf(err, err_cap, "TLS: %s: %s", dir, strerror(errno));
    return NULL;
  }

  SET *set = set_new(err, err_cap);
  for (const struct dirent *entry; set && (entry = readdir(opened));) {
    const char *name = entry->d_name;
    if (name[0] == '.') {
      continue; /* ".", "..", and a writer's work in progress */
    }

    char said[512];
    NAMED *named = named_new(dir, name, said, sizeof said);

    if (!named) {
      lock();
      if ((named = find(old, name, strlen(name)))) {
        named->refs++;
      }

      unlock();
      if (bad) {
        bad(ctx, said, named != NULL);
      }
    }

    if (!named) {
      continue;
    }

    if (set->n < NAMES_MAX) {
      set->names[set->n++] = named;
      continue;
    }

    snprintf(err, err_cap, "TLS: %s: more than %d names", dir, NAMES_MAX);
    lock();
    cserve_tls_named_release(named);
    cserve_tls_set_release(set);
    unlock();
    set = NULL;
  }

  closedir(opened);
  return set;
}

CSERVE_TLS_SERVER *cserve_tls_names_new(const char *dir,
                                        CSERVE_TLS_BAD_NAME *bad, void *ctx,
                                        char *err, size_t err_cap) {
  CSERVE_TLS_SERVER *server = calloc(1, sizeof *server);
  if (!server) {
    snprintf(err, err_cap, "out of memory");
    return NULL;
  }

  if (!*dir || snprintf(server->dir, sizeof server->dir, "%s", dir) >=
                   (int)sizeof server->dir) {
    snprintf(err, err_cap, "TLS: %s: not a directory's path", dir);
    free(server);
    return NULL;
  }

  if (!(server->set = set_load(dir, NULL, bad, ctx, err, err_cap))) {
    free(server);
    return NULL;
  }

  return server;
}

int cserve_tls_names_reload(CSERVE_TLS_SERVER *server, CSERVE_TLS_BAD_NAME *bad,
                            void *ctx, char *err, size_t err_cap) {
  if (!server->dir[0]) {
    snprintf(err, err_cap, "TLS: not a server of names");
    return -1;
  }

  /* server->set changes here alone, so it stays while it's read from */
  SET *set = set_load(server->dir, server->set, bad, ctx, err, err_cap);
  if (!set) {
    return -1;
  }

  lock();
  SET *old = server->set;

  server->set = set;
  cserve_tls_set_release(old);
  unlock();

  return 0;
}

int cserve_tls_names_count(CSERVE_TLS_SERVER *server) {
  lock();
  int count = server->dir[0] && server->set ? server->set->n : 0;

  unlock();
  return count;
}

int cserve_tls_names_has(CSERVE_TLS_SERVER *server, const char *host,
                         size_t len) {
  lock();
  int has = server->dir[0] && find(server->set, host, len) != NULL;

  unlock();
  return has;
}
