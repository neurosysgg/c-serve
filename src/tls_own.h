#ifndef CSERVE_TLS_OWN_H
#define CSERVE_TLS_OWN_H

/* The TLS seam's insides, shared by tls.c and tls_names.c alone (tls.h is
 * its interface): a connection, a server, a names server's set. tls.c
 * calls nothing of tls_names.c's, so a host that serves one certificate
 * (ctui-wm) compiles without it. */

#include "tls.h"

#include <mbedtls/pk.h>
#include <mbedtls/ssl.h>
#include <mbedtls/x509_crt.h>

#include <limits.h>

#define CSERVE_TLS_NAMES_MAX 32

/* a name's pair. refs is the crypto lock's: one for each set it is in,
 * since a reload carries a pair over when the name's files don't load */
typedef struct {
  int refs;
  char name[254];
  mbedtls_x509_crt chain;
  mbedtls_pk_context key;
} CSERVE_TLS_NAMED;

/* one reading of a names server's directory: freed when its last ref
 * goes -- the server's own, or a connection's that began under it.
 * refs is the lock's. */
typedef struct {
  int refs;
  mbedtls_ssl_config conf;
  int n;
  CSERVE_TLS_NAMED *names[CSERVE_TLS_NAMES_MAX];
} CSERVE_TLS_SET;

struct CSERVE_TLS {
  int fd;
  mbedtls_ssl_context ssl;
  char host[256];      /* the name the server's certificate must carry ("" on
                          the server side: the client's is checked) */
  CSERVE_TLS_SET *set; /* a names server's set it began under (one ref), or
                          NULL */
};

/* one side's own config: its certificate chain and key (a server's, or
 * a client's that presents one), the CA it checks the other side
 * against */
typedef struct {
  mbedtls_ssl_config conf;
  mbedtls_x509_crt chain, ca;
  mbedtls_pk_context key;
} CSERVE_TLS_SIDE;

struct CSERVE_TLS_SERVER {
  CSERVE_TLS_SIDE side; /* a server of one certificate's */
  /* a names server's (cserve_tls_names_new()): its set now (under the
   * lock), and the directory it's read from */
  CSERVE_TLS_SET *set;
  char dir[PATH_MAX];
};

struct CSERVE_TLS_CLIENT {
  CSERVE_TLS_SIDE side;
};

/* in tls.c: mbedtls's error ret about what, into err */
void cserve_tls_why(int ret, const char *what, char *err, size_t err_cap);
/* a server's config: TLS 1.3, nothing older */
void cserve_tls_only_13(mbedtls_ssl_config *conf);
/* a ref given back (set may be NULL); both under the lock */
void cserve_tls_named_release(CSERVE_TLS_NAMED *named);
void cserve_tls_set_release(CSERVE_TLS_SET *set);

#endif
