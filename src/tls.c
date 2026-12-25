/* The TLS seam's mbedtls 4 side (tls.h): PSA crypto underneath, so no
 * RNG to wire up; the CA bundle parsed once per process, whichever thread
 * gets there first (ctui-mail checks its accounts in parallel). mbedtls
 * as distributions build it has no MBEDTLS_THREADING_C, so PSA's key
 * slots and RNG are unguarded: every mbedtls call runs under one lock,
 * never held across the poll() waits, so connections still overlap on
 * the network and only the crypto takes turns. */
#define _GNU_SOURCE /* memmem */
#include "tls_own.h"

#include "conn.h"

#include <mbedtls/asn1.h>
#include <mbedtls/error.h>
#include <mbedtls/pk.h>
#include <mbedtls/ssl.h>
#include <mbedtls/x509_crt.h>
#include <psa/crypto.h>

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <unistd.h>

/* process-wide: the config and the CAs it points at, set up once; a
 * failed setup stays failed, its reason kept for every later caller */
static pthread_once_t g_once = PTHREAD_ONCE_INIT;
static int g_ready;
static char g_err[200];
static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static mbedtls_ssl_config g_conf;
static mbedtls_x509_crt g_ca;

/* Debian/Arch/Alpine, Fedora, the BSDs and others */
static const char *const CA_FILES[] = {
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/cert.pem",
};

void cserve_tls_why(int ret, const char *what, char *err, size_t err_cap) {
  char msg[160];
  mbedtls_strerror(ret, msg, sizeof msg);
  snprintf(err, err_cap, "TLS: %s: %s", what, msg);
}

/* base64's value of each byte, or what else it is to a PEM body */
enum { B64_BAD = -1, B64_SPACE = -2, B64_LF = -3, B64_CR = -4, B64_PAD = -5 };
/* clang-format off */
static const signed char B64[256] = {
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -3, -1, -1, -4, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -2, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, 62, -1, -1, -1, 63,
    52, 53, 54, 55, 56, 57, 58, 59, 60, 61, -1, -1, -1, -5, -1, -1,
    -1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14,
    15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, -1, -1, -1, -1, -1,
    -1, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40,
    41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
};
/* clang-format on */

long cserve_tls_pem_next(const char *buf, size_t len, size_t *pos,
                         unsigned char *der) {
  static const char BEGIN[] = "-----BEGIN CERTIFICATE-----";
  static const char END[] = "-----END CERTIFICATE-----";

  if (*pos > len) {
    return 0;
  }

  const char *body = memmem(buf + *pos, len - *pos, BEGIN, sizeof BEGIN - 1);
  if (!body) {
    *pos = len;
    return 0;
  }

  body += sizeof BEGIN - 1;
  const char *body_end =
      memmem(body, (size_t)(buf + len - body), END, sizeof END - 1);

  if (!body_end) {
    *pos = len;
    return 0;
  }

  *pos = (size_t)(body_end - buf) + sizeof END - 1;
  /* base64 between them, by mbedtls_base64_decode()'s rules: line breaks
   * (\n, \r\n), spaces only before one or at the end, '=' only at the
   * end (at most two, the symbols a multiple of 4 with them) */
  size_t der_len = 0;
  size_t nsymbols = 0;
  size_t pad = 0;
  unsigned pending = 0;
  int bits = 0;
  int spaces = 0;

  for (const char *cur = body; cur < body_end; cur++) {
    int value = B64[(unsigned char)*cur];
    if (value >= 0 && !spaces && !pad) {
      nsymbols++;
      pending = pending << 6 | (unsigned)value;
      bits += 6;

      if (bits >= 8) {
        bits -= 8;
        der[der_len++] = (unsigned char)(pending >> bits);
      }

      continue;
    }

    if (value == B64_SPACE) {
      spaces = 1;
    }

    else if (value == B64_LF ||
             (value == B64_CR && cur + 1 < body_end && cur[1] == '\n')) {
      cur += value == B64_CR;
      spaces = 0;
    }

    else if (value == B64_PAD && !spaces && pad < 2) {
      pad++;
      nsymbols++;
    }

    else {
      return -1; /* a space inside a line, a symbol after '=', ... */
    }
  }

  return nsymbols % 4 == 0 && der_len > 0 ? (long)der_len : -1;
}

/* path's certificates into ca: >= 0 when any parsed (as
 * mbedtls_x509_crt_parse_file() counts: how many didn't), else < 0. PEM
 * decoded here and handed over as DER: mbedtls's own base64 is constant
 * time (for secret keys), ~7x slower on the system bundle (121
 * certificates 4-8 ms -> 0.6 ms; ctui-wm's notes/self-improving.md (where this
 * began), session 219) -- certificates are public. A file without PEM blocks
 * (one DER certificate) goes to mbedtls whole. */
static int parse_bundle(mbedtls_x509_crt *ca, const char *path) {
  int fd = open(path, O_RDONLY | O_CLOEXEC);
  if (fd < 0) {
    return -1;
  }

  char *buf = NULL;
  size_t len = 0;
  size_t cap = 0;
  int bad = 0;

  for (;;) {
    if (len == cap) {
      cap = cap ? cap * 2 : 256 * 1024;
      char *grown = realloc(buf, cap);

      if (!grown) {
        bad = 1;
        break;
      }

      buf = grown;
    }

    ssize_t got = read(fd, buf + len, cap - len);
    if (got < 0 && errno == EINTR) {
      continue;
    }

    if (got <= 0) {
      bad = got < 0;
      break;
    }

    len += (size_t)got;
  }

  close(fd);
  unsigned char *der = bad ? NULL : malloc(len ? len : 1);
  int ok = 0;
  int failed = 0;
  int blocks = 0;
  size_t pos = 0;
  long der_len;

  while (der && (der_len = cserve_tls_pem_next(buf, len, &pos, der)) != 0) {
    blocks++;
    if (der_len > 0 &&
        mbedtls_x509_crt_parse_der(ca, der, (size_t)der_len) == 0) {
      ok++;
    }

    else {
      failed++;
    }
  }

  free(der);
  free(buf);

  if (bad) {
    return -1;
  }

  if (blocks == 0) {
    return mbedtls_x509_crt_parse_file(ca, path);
  }

  return ok ? failed : -1;
}

static int setup_once(char *err, size_t err_cap) {
  if (psa_crypto_init() != PSA_SUCCESS) {
    snprintf(err, err_cap, "TLS: the crypto library didn't start");
    return -1;
  }

  mbedtls_x509_crt_init(&g_ca);
  const char *env = getenv("SSL_CERT_FILE");
  int loaded = 0;

  if (env && *env) {
    loaded = parse_bundle(&g_ca, env) >= 0;
  }

  for (size_t i = 0; !loaded && i < sizeof CA_FILES / sizeof *CA_FILES; i++) {
    /* > 0: that many certificates in it didn't parse, the rest did */
    loaded =
        access(CA_FILES[i], R_OK) == 0 && parse_bundle(&g_ca, CA_FILES[i]) >= 0;
  }

  if (!loaded || g_ca.raw.len == 0) {
    mbedtls_x509_crt_free(&g_ca);
    snprintf(err, err_cap, "TLS: no CA certificates (set SSL_CERT_FILE)");
    return -1;
  }

  mbedtls_ssl_config_init(&g_conf);
  int ret = mbedtls_ssl_config_defaults(&g_conf, MBEDTLS_SSL_IS_CLIENT,
                                        MBEDTLS_SSL_TRANSPORT_STREAM,
                                        MBEDTLS_SSL_PRESET_DEFAULT);

  if (ret != 0) {
    cserve_tls_why(ret, "config", err, err_cap);
    mbedtls_ssl_config_free(&g_conf);
    mbedtls_x509_crt_free(&g_ca);

    return -1;
  }

  mbedtls_ssl_conf_authmode(&g_conf, MBEDTLS_SSL_VERIFY_REQUIRED);
  mbedtls_ssl_conf_ca_chain(&g_conf, &g_ca, NULL);
  return 0;
}

static void lock(void) { pthread_mutex_lock(&g_lock); }
static void unlock(void) { pthread_mutex_unlock(&g_lock); }

void cserve_crypto_lock(void) { lock(); }
void cserve_crypto_unlock(void) { unlock(); }

int cserve_crypto_start(void) {
  lock();
  int ok = psa_crypto_init() == PSA_SUCCESS;

  unlock();
  return ok ? 0 : -1;
}

static void setup_run(void) { g_ready = setup_once(g_err, sizeof g_err) == 0; }

static int setup(char *err, size_t err_cap) {
  lock();
  pthread_once(&g_once, setup_run);
  unlock();

  if (!g_ready) {
    snprintf(err, err_cap, "%s", g_err);
    return -1;
  }

  return 0;
}

static int bio_send(void *ctx, const unsigned char *buf, size_t len) {
  ssize_t sent = send(*(int *)ctx, buf, len, MSG_NOSIGNAL);
  if (sent < 0) {
    return errno == EAGAIN || errno == EINTR ? MBEDTLS_ERR_SSL_WANT_WRITE
                                             : MBEDTLS_ERR_SSL_INTERNAL_ERROR;
  }

  return (int)sent;
}

static int bio_recv(void *ctx, unsigned char *buf, size_t len) {
  ssize_t got = recv(*(int *)ctx, buf, len, 0);
  if (got < 0) {
    return errno == EAGAIN || errno == EINTR ? MBEDTLS_ERR_SSL_WANT_READ
                                             : MBEDTLS_ERR_SSL_INTERNAL_ERROR;
  }

  return (int)got;
}

/* after a WANT_READ/WANT_WRITE: the socket ready before deadline (0), or
 * -1; any other ret is an error (-1, why in err) */
static int again(CSERVE_TLS *tls, int ret, const char *what, long deadline,
                 char *err, size_t err_cap) {
  if (ret == MBEDTLS_ERR_SSL_WANT_READ) {
    return cserve_net_wait(tls->fd, POLLIN, deadline, err, err_cap);
  }

  if (ret == MBEDTLS_ERR_SSL_WANT_WRITE) {
    return cserve_net_wait(tls->fd, POLLOUT, deadline, err, err_cap);
  }

  cserve_tls_why(ret, what, err, err_cap);
  return -1;
}

/* a connection on fd under conf, its handshake not begun (host: the
 * name the server's certificate must carry, NULL on the server side), or
 * NULL with why in err */
static CSERVE_TLS *start(int fd, const mbedtls_ssl_config *conf,
                         const char *host, char *err, size_t err_cap) {
  CSERVE_TLS *tls = calloc(1, sizeof *tls);
  if (!tls) {
    snprintf(err, err_cap, "out of memory");
    return NULL;
  }

  tls->fd = fd;
  snprintf(tls->host, sizeof tls->host, "%s", host ? host : "");
  lock();
  mbedtls_ssl_init(&tls->ssl);
  int ret = mbedtls_ssl_setup(&tls->ssl, conf);

  if (ret == 0 && host) {
    ret = mbedtls_ssl_set_hostname(&tls->ssl, host);
  }

  mbedtls_ssl_set_bio(&tls->ssl, &tls->fd, bio_send, bio_recv, NULL);
  if (ret != 0) {
    mbedtls_ssl_free(&tls->ssl);
  }

  unlock();
  if (ret != 0) {
    cserve_tls_why(ret, "setup", err, err_cap);
    free(tls);
    return NULL;
  }

  return tls;
}

/* mbedtls's WANT_READ/WANT_WRITE as this seam's */
static int want(int ret) {
  return ret == MBEDTLS_ERR_SSL_WANT_READ    ? CSERVE_TLS_WANT_READ
         : ret == MBEDTLS_ERR_SSL_WANT_WRITE ? CSERVE_TLS_WANT_WRITE
                                             : 0;
}

int cserve_tls_step(CSERVE_TLS *tls, char *err, size_t err_cap) {
  lock();
  int ret = mbedtls_ssl_handshake(&tls->ssl);
  uint32_t verify = mbedtls_ssl_get_verify_result(&tls->ssl);

  /* tls_names.c's pick() refused the name: mbedtls says nothing to the client,
   * so the alert is sent here (as far as the socket takes it at once) */
  if (ret == MBEDTLS_ERR_SSL_UNRECOGNIZED_NAME) {
    (void)mbedtls_ssl_send_alert_message(
        &tls->ssl, MBEDTLS_SSL_ALERT_LEVEL_FATAL,
        MBEDTLS_SSL_ALERT_MSG_UNRECOGNIZED_NAME);
  }

  unlock();
  if (ret == 0) {
    return 0;
  }

  if (want(ret)) {
    return want(ret);
  }

  if (ret == MBEDTLS_ERR_X509_CERT_VERIFY_FAILED) {
    char info[256];
    mbedtls_x509_crt_verify_info(info, sizeof info, "", verify);
    info[strcspn(info, "\n")] = '\0';
    snprintf(err, err_cap, "TLS: %s's certificate: %s",
             tls->host[0] ? tls->host : "the client", info);

    return -1;
  }

  cserve_tls_why(ret, "handshake", err, err_cap);
  return -1;
}

/* tls freed, and its set's ref given back (no close_notify) */
static void tls_free(CSERVE_TLS *tls) {
  lock();
  mbedtls_ssl_free(&tls->ssl);
  cserve_tls_set_release(tls->set);
  unlock();
  free(tls);
}

/* a started connection (or NULL), its handshake done before deadline, or
 * NULL (tls freed) */
static CSERVE_TLS *finish(CSERVE_TLS *tls, long deadline, char *err,
                          size_t err_cap) {
  for (int ret; tls && (ret = cserve_tls_step(tls, err, err_cap)) != 0;) {
    if (ret == -1 ||
        cserve_net_wait(tls->fd, ret == CSERVE_TLS_WANT_READ ? POLLIN : POLLOUT,
                        deadline, err, err_cap) != 0) {
      tls_free(tls);
      return NULL;
    }
  }

  return tls;
}

/* start()'s connection, its handshake done before deadline, or NULL */
static CSERVE_TLS *handshake(int fd, const mbedtls_ssl_config *conf,
                             const char *host, long deadline, char *err,
                             size_t err_cap) {
  return finish(start(fd, conf, host, err, err_cap), deadline, err, err_cap);
}

CSERVE_TLS *cserve_tls_open(int fd, const char *host, long deadline, char *err,
                            size_t err_cap) {
  if (setup(err, err_cap) != 0) {
    return NULL;
  }

  return handshake(fd, &g_conf, host, deadline, err, err_cap);
}

void cserve_tls_only_13(mbedtls_ssl_config *conf) {
  mbedtls_ssl_conf_min_tls_version(conf, MBEDTLS_SSL_VERSION_TLS1_3);
  mbedtls_ssl_conf_max_tls_version(conf, MBEDTLS_SSL_VERSION_TLS1_3);
}

static void side_free(CSERVE_TLS_SIDE *side) {
  lock();
  mbedtls_ssl_config_free(&side->conf);
  mbedtls_x509_crt_free(&side->chain);
  mbedtls_x509_crt_free(&side->ca);
  mbedtls_pk_free(&side->key);
  unlock();
}

/* side set up as endpoint (MBEDTLS_SSL_IS_SERVER/CLIENT) from the PEM files
 * (cert and key: both or neither; ca: NULL = the other side isn't
 * checked; on a client the system's bundle instead): 0, or -1 with why
 * in err (side freed then) */
static int side_init(CSERVE_TLS_SIDE *side, int endpoint, const char *cert,
                     const char *key, const char *ca, char *err,
                     size_t err_cap) {
  /* the client's setup starts PSA crypto; its CA bundle is only needed
   * by a client without a CA of its own */
  if (endpoint == MBEDTLS_SSL_IS_CLIENT && !ca) {
    if (setup(err, err_cap) != 0) {
      return -1;
    }
  }

  else {
    lock();
    int started = psa_crypto_init();

    unlock();
    if (started != PSA_SUCCESS) {
      snprintf(err, err_cap, "TLS: the crypto library didn't start");
      return -1;
    }
  }

  /* mbedtls says a missing file only as a number */
  const char *files[] = {cert, key, ca};
  for (int i = 0; i < 3; i++) {
    if (files[i] && access(files[i], R_OK) != 0) {
      snprintf(err, err_cap, "TLS: %s: %s", files[i], strerror(errno));
      return -1;
    }
  }

  lock();
  mbedtls_ssl_config_init(&side->conf);
  mbedtls_x509_crt_init(&side->chain);
  mbedtls_x509_crt_init(&side->ca);
  mbedtls_pk_init(&side->key);
  int ret = 0;
  const char *what = cert;

  if (cert) {
    ret = mbedtls_x509_crt_parse_file(&side->chain, cert);
  }

  if (ret == 0 && key) {
    what = key;
    ret = mbedtls_pk_parse_keyfile(&side->key, key, NULL);
  }

  if (ret == 0 && ca) {
    what = ca;
    ret = mbedtls_x509_crt_parse_file(&side->ca, ca);
  }

  if (ret == 0) {
    what = "config";
    ret = mbedtls_ssl_config_defaults(&side->conf, endpoint,
                                      MBEDTLS_SSL_TRANSPORT_STREAM,
                                      MBEDTLS_SSL_PRESET_DEFAULT);
  }

  if (ret == 0 && endpoint == MBEDTLS_SSL_IS_SERVER) {
    cserve_tls_only_13(&side->conf);
  }

  if (ret == 0 && cert && key) {
    ret = mbedtls_ssl_conf_own_cert(&side->conf, &side->chain, &side->key);
  }

  if (ret == 0) {
    int checked = ca || endpoint == MBEDTLS_SSL_IS_CLIENT;
    mbedtls_ssl_conf_authmode(&side->conf, checked ? MBEDTLS_SSL_VERIFY_REQUIRED
                                                   : MBEDTLS_SSL_VERIFY_NONE);

    if (checked) {
      mbedtls_ssl_conf_ca_chain(&side->conf, ca ? &side->ca : &g_ca, NULL);
    }
  }

  unlock();
  if (ret != 0) {
    cserve_tls_why(ret, what, err, err_cap);
    side_free(side);
    return -1;
  }

  return 0;
}

CSERVE_TLS_SERVER *cserve_tls_server_new(const char *cert, const char *key,
                                         const char *client_ca, char *err,
                                         size_t err_cap) {
  CSERVE_TLS_SERVER *server = calloc(1, sizeof *server);
  if (!server) {
    snprintf(err, err_cap, "out of memory");
    return NULL;
  }

  if (side_init(&server->side, MBEDTLS_SSL_IS_SERVER, cert, key, client_ca, err,
                err_cap) != 0) {
    free(server);
    return NULL;
  }

  return server;
}

void cserve_tls_server_free(CSERVE_TLS_SERVER *server) {
  if (!server) {
    return;
  }

  if (server->dir[0]) {
    lock();
    cserve_tls_set_release(server->set);
    unlock();
  }

  else {
    side_free(&server->side);
  }

  free(server);
}

void cserve_tls_named_release(CSERVE_TLS_NAMED *named) {
  if (--named->refs == 0) {
    mbedtls_x509_crt_free(&named->chain);
    mbedtls_pk_free(&named->key);
    free(named);
  }
}

void cserve_tls_set_release(CSERVE_TLS_SET *set) {
  if (!set || --set->refs > 0) {
    return;
  }

  mbedtls_ssl_config_free(&set->conf);
  for (int i = 0; i < set->n; i++) {
    cserve_tls_named_release(set->names[i]);
  }

  free(set);
}

/* a server's connection on fd, its handshake not begun: under the set
 * it has now, which it holds to its end */
static CSERVE_TLS *server_start(int fd, CSERVE_TLS_SERVER *server, char *err,
                                size_t err_cap) {
  if (!server->dir[0]) {
    return start(fd, &server->side.conf, NULL, err, err_cap);
  }

  lock();
  CSERVE_TLS_SET *set = server->set;

  set->refs++;
  unlock();
  CSERVE_TLS *tls = start(fd, &set->conf, NULL, err, err_cap);

  if (!tls) {
    lock();
    cserve_tls_set_release(set);
    unlock();

    return NULL;
  }

  tls->set = set;
  return tls;
}

CSERVE_TLS_CLIENT *cserve_tls_client_new(const char *ca, const char *cert,
                                         const char *key, char *err,
                                         size_t err_cap) {
  if (!cert != !key) {
    snprintf(err, err_cap, "TLS: a client certificate needs its key");
    return NULL;
  }

  CSERVE_TLS_CLIENT *client = calloc(1, sizeof *client);
  if (!client) {
    snprintf(err, err_cap, "out of memory");
    return NULL;
  }

  if (side_init(&client->side, MBEDTLS_SSL_IS_CLIENT, cert, key, ca, err,
                err_cap) != 0) {
    free(client);
    return NULL;
  }

  return client;
}

void cserve_tls_client_free(CSERVE_TLS_CLIENT *client) {
  if (!client) {
    return;
  }

  side_free(&client->side);
  free(client);
}

CSERVE_TLS *cserve_tls_connect(int fd, const char *host,
                               CSERVE_TLS_CLIENT *client, long deadline,
                               char *err, size_t err_cap) {
  return handshake(fd, &client->side.conf, host, deadline, err, err_cap);
}

int cserve_tls_peer(CSERVE_TLS *tls, char *name, size_t name_cap,
                    char fingerprint[65]) {
  if (name_cap) {
    name[0] = '\0';
  }

  fingerprint[0] = '\0';
  lock();
  const mbedtls_x509_crt *cert = mbedtls_ssl_get_peer_cert(&tls->ssl);
  unsigned char hash[32];
  size_t hash_len = 0;
  int ok = cert && cert->raw.len &&
           psa_hash_compute(PSA_ALG_SHA_256, cert->raw.p, cert->raw.len, hash,
                            sizeof hash, &hash_len) == PSA_SUCCESS &&
           hash_len == sizeof hash;
  /* the subject's (last) common name, printable bytes only: it ends up in
   * a CGI's environment */
  static const unsigned char OID_CN[] = {0x55, 0x04, 0x03};

  for (const mbedtls_x509_name *part = ok ? &cert->subject : NULL; part;
       part = part->next) {
    if (part->oid.len == sizeof OID_CN && part->oid.p &&
        memcmp(part->oid.p, OID_CN, sizeof OID_CN) == 0 && name_cap) {
      size_t len = 0;
      for (size_t i = 0; i < part->val.len && len + 1 < name_cap; i++) {
        unsigned char ch = part->val.p[i];
        name[len++] = ch < 0x20 || ch == 0x7f ? '?' : (char)ch;
      }

      name[len] = '\0';
    }
  }

  unlock();
  if (!ok) {
    return -1;
  }

  for (size_t i = 0; i < sizeof hash; i++) {
    snprintf(fingerprint + 2 * i, 3, "%02x", hash[i]);
  }

  return 0;
}

CSERVE_TLS *cserve_tls_accept(int fd, CSERVE_TLS_SERVER *server, long deadline,
                              char *err, size_t err_cap) {
  return finish(server_start(fd, server, err, err_cap), deadline, err, err_cap);
}

CSERVE_TLS *cserve_tls_server_start(int fd, CSERVE_TLS_SERVER *server,
                                    char *err, size_t err_cap) {
  return server_start(fd, server, err, err_cap);
}

long cserve_tls_send(CSERVE_TLS *tls, const char *buf, size_t len, char *err,
                     size_t err_cap) {
  lock();
  int sent = mbedtls_ssl_write(&tls->ssl, (const unsigned char *)buf, len);

  unlock();
  if (sent > 0 || want(sent)) {
    return sent > 0 ? sent : want(sent);
  }

  cserve_tls_why(sent, "sending", err, err_cap);
  return -1;
}

long cserve_tls_recv(CSERVE_TLS *tls, char *buf, size_t cap, char *err,
                     size_t err_cap) {
  for (;;) {
    lock();
    int got = mbedtls_ssl_read(&tls->ssl, (unsigned char *)buf, cap);

    unlock();
    if (got >= 0) {
      return got;
    }

    if (got == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY ||
        got == MBEDTLS_ERR_SSL_CONN_EOF) {
      return 0;
    }

    if (got == MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET) {
      continue;
    }

    if (want(got)) {
      return want(got);
    }

    cserve_tls_why(got, "receiving", err, err_cap);
    return -1;
  }
}

int cserve_tls_write(CSERVE_TLS *tls, const char *buf, size_t len,
                     long deadline, char *err, size_t err_cap) {
  while (len > 0) {
    lock();
    int sent = mbedtls_ssl_write(&tls->ssl, (const unsigned char *)buf, len);

    unlock();
    if (sent > 0) {
      buf += sent;
      len -= (size_t)sent;
    }

    else if (again(tls, sent, "sending", deadline, err, err_cap) != 0) {
      return -1;
    }
  }

  return 0;
}

ssize_t cserve_tls_read(CSERVE_TLS *tls, char *buf, size_t cap, long deadline,
                        char *err, size_t err_cap) {
  for (;;) {
    lock();
    int got = mbedtls_ssl_read(&tls->ssl, (unsigned char *)buf, cap);

    unlock();
    if (got >= 0) {
      return got;
    }

    /* the end: with a close_notify, or (as many servers do) without; the
     * HTTP reply's own length tells a cut-off one apart */
    if (got == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY ||
        got == MBEDTLS_ERR_SSL_CONN_EOF) {
      return 0;
    }

    /* TLS 1.3 hands out session tickets after the handshake */
    if (got == MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET) {
      continue;
    }

    if (again(tls, got, "receiving", deadline, err, err_cap) != 0) {
      return -1;
    }
  }
}

size_t cserve_tls_pending(const CSERVE_TLS *tls) {
  lock();
  size_t len = mbedtls_ssl_get_bytes_avail(&tls->ssl);

  unlock();
  return len;
}

void cserve_tls_close(CSERVE_TLS *tls) {
  if (!tls) {
    return;
  }

  lock();
  mbedtls_ssl_close_notify(&tls->ssl);
  mbedtls_ssl_free(&tls->ssl);
  cserve_tls_set_release(tls->set);
  unlock();
  free(tls);
}
