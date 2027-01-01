/* What a stranger sends before any request: the handshake, against the names
 * server as the web guest runs it (TLS 1.3, certificate by SNI). First byte:
 * even = the rest raw, as the client's whole stream; odd = a real client's
 * handshake, its stream changed on the way: a count, then that many edits of
 * 4 bytes (offset, 2; what to do; with what), then what it sends afterwards. */
#include "fuzz.h"

#include "tls.h"

#include <errno.h>
#include <fcntl.h>
#include <mbedtls/ssl.h>
#include <sys/socket.h>
#include <unistd.h>

static CSERVE_TLS_SERVER *g_server;
static mbedtls_ssl_config g_client;

typedef struct {
  int fd;
  size_t at;
  const uint8_t *edit;
  int n;
} WIRE;

static int wire_send(void *ctx, const unsigned char *buf, size_t len) {
  WIRE *w = ctx;
  unsigned char all[2 * 20000];
  size_t have = 0;
  if (len > 20000) {
    len = 20000;
  }
  for (size_t i = 0; i < len; i++, w->at++) {
    unsigned char out[2] = {buf[i], 0};
    size_t n = 1;
    for (int e = 0; e < w->n; e++) {
      const uint8_t *ed = w->edit + 4 * e;
      if (w->at != (size_t)(ed[0] << 8 | ed[1])) {
        continue;
      }
      switch (ed[2] % 4) {
      case 0:
        out[0] = ed[3];
        break;
      case 1:
        out[0] ^= ed[3];
        break;
      case 2:
        n = 0;
        break;
      default:
        out[1] = ed[3];
        n = 2;
        break;
      }
    }
    memcpy(all + have, out, n);
    have += n;
  }
  if (have && send(w->fd, all, have, MSG_NOSIGNAL) != (ssize_t)have) {
    return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
  }
  return (int)len;
}

static int wire_recv(void *ctx, unsigned char *buf, size_t len) {
  ssize_t n = recv(((WIRE *)ctx)->fd, buf, len, 0);
  if (n < 0) {
    return errno == EAGAIN ? MBEDTLS_ERR_SSL_WANT_READ
                           : MBEDTLS_ERR_SSL_INTERNAL_ERROR;
  }
  return (int)n;
}

/* the server moved as far as it goes: 1 open, 0 handshaking, -1 over */
static int serve(CSERVE_TLS *tls, int *open) {
  char err[256];
  char buf[512];
  if (!*open) {
    int r = cserve_tls_step(tls, err, sizeof err);
    if (r != 0) {
      return r == -1 ? -1 : 0;
    }
    *open = 1;
  }
  for (;;) {
    long n = cserve_tls_recv(tls, buf, sizeof buf, err, sizeof err);
    if (n == CSERVE_TLS_WANT_READ || n == CSERVE_TLS_WANT_WRITE) {
      return 1;
    }
    if (n <= 0) {
      return -1;
    }
    FUZZ_CHECK(n <= (long)sizeof buf, "read %ld", n);
    if (cserve_tls_send(tls, buf, (size_t)n, err, sizeof err) == -1) {
      return -1;
    }
  }
}

static void raw(const uint8_t *data, size_t size, int fd, CSERVE_TLS *tls) {
  int open = 0;
  while (size) {
    ssize_t n = send(fd, data, size, MSG_NOSIGNAL);
    if (n > 0) {
      data += n;
      size -= (size_t)n;
    }
    if (serve(tls, &open) < 0) {
      return;
    }
  }
  shutdown(fd, SHUT_WR);
  for (int i = 0; i < 8 && serve(tls, &open) >= 0; i++) {
  }
  FUZZ_CHECK(!open, "a handshake done from fixed bytes");
}

static void edited(const uint8_t *data, size_t size, int fd, CSERVE_TLS *tls) {
  if (size < 1) {
    return;
  }
  WIRE wire = {.fd = fd, .edit = data + 1, .n = data[0] % 9};
  if (size < 1 + 4 * (size_t)wire.n) {
    return;
  }
  data += 1 + 4 * wire.n;
  size -= 1 + 4 * (size_t)wire.n;
  mbedtls_ssl_context ssl;
  mbedtls_ssl_init(&ssl);
  int open = 0;
  int client = MBEDTLS_ERR_SSL_WANT_READ;
  if (mbedtls_ssl_setup(&ssl, &g_client) == 0 &&
      mbedtls_ssl_set_hostname(&ssl, "a.test") == 0) {
    mbedtls_ssl_set_bio(&ssl, &wire, wire_send, wire_recv, NULL);
    int server = 0;
    for (int i = 0; i < 12 && server >= 0 && client != 0; i++) {
      client = mbedtls_ssl_handshake(&ssl);
      server = serve(tls, &open);
      if (client != 0 && client != MBEDTLS_ERR_SSL_WANT_READ) {
        break;
      }
    }
    if (client == 0 && server >= 0) {
      FUZZ_CHECK(wire.n || open, "an untouched handshake isn't done");
      if (size) {
        (void)mbedtls_ssl_write(&ssl, data, size > 4096 ? 4096 : size);
      }
      (void)serve(tls, &open);
      (void)mbedtls_ssl_close_notify(&ssl);
      (void)serve(tls, &open);
    }
    FUZZ_CHECK(wire.n || client == 0, "an untouched handshake failed: -0x%x",
               (unsigned)-client);
  }
  mbedtls_ssl_free(&ssl);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  char err[256];
  if (!g_server) {
    FUZZ_CHECK(cserve_crypto_start() == 0, "crypto");
    g_server = cserve_tls_names_new("tests/data/names/good", NULL, NULL, err,
                                    sizeof err);
    FUZZ_CHECK(g_server && cserve_tls_names_count(g_server) == 2, "names: %s",
               err);
    mbedtls_ssl_config_init(&g_client);
    FUZZ_CHECK(mbedtls_ssl_config_defaults(&g_client, MBEDTLS_SSL_IS_CLIENT,
                                           MBEDTLS_SSL_TRANSPORT_STREAM,
                                           MBEDTLS_SSL_PRESET_DEFAULT) == 0,
               "client");
    mbedtls_ssl_conf_authmode(&g_client, MBEDTLS_SSL_VERIFY_NONE);
  }
  if (size < 1 || size > 40000) {
    return 0;
  }
  int fds[2];
  FUZZ_CHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, fds) == 0,
             "socketpair");
  CSERVE_TLS *tls = cserve_tls_server_start(fds[0], g_server, err, sizeof err);
  if (tls) {
    (data[0] & 1 ? edited : raw)(data + 1, size - 1, fds[1], tls);
    cserve_tls_close(tls);
  }
  close(fds[0]);
  close(fds[1]);
  return 0;
}
