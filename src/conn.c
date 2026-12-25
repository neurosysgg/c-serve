/* getaddrinfo() and friends are POSIX, not C11 */
#define _POSIX_C_SOURCE 200809L
#include "conn.h"

#include "tls.h"

#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

struct CSERVE_CONN {
  int fd;
  long deadline;
  CSERVE_TLS *tls; /* NULL: plain */
  /* what line() read past its line: in[off, len) */
  char *in;
  size_t off, len, cap;
};

long cserve_net_now(void) {
  struct timespec now;
  clock_gettime(CLOCK_MONOTONIC, &now);
  return (long)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

int cserve_net_wait(int fd, short events, long deadline, char *err,
                    size_t err_cap) {
  for (;;) {
    long left = deadline - cserve_net_now();
    if (left <= 0) {
      snprintf(err, err_cap, "timed out");
      return -1;
    }

    struct pollfd pfd = {.fd = fd, .events = events};
    int nready = poll(&pfd, 1, left > 60000 ? 60000 : (int)left);

    if (nready < 0 && errno != EINTR) {
      snprintf(err, err_cap, "poll: %s", strerror(errno));
      return -1;
    }

    /* an error or hangup: the read/write/connect result says which */
    if (nready > 0) {
      return 0;
    }
  }
}

/* one address, connected before deadline: its fd, or -1 with why in err */
static int connect_one(const struct addrinfo *addr, long deadline, char *err,
                       size_t err_cap) {
  int fd =
      socket(addr->ai_family, addr->ai_socktype | SOCK_NONBLOCK | SOCK_CLOEXEC,
             addr->ai_protocol);
  if (fd < 0) {
    snprintf(err, err_cap, "socket: %s", strerror(errno));
    return -1;
  }

  if (connect(fd, addr->ai_addr, addr->ai_addrlen) != 0) {
    if (errno != EINPROGRESS) {
      snprintf(err, err_cap, "connecting: %s", strerror(errno));
      close(fd);
      return -1;
    }

    if (cserve_net_wait(fd, POLLOUT, deadline, err, err_cap) != 0) {
      close(fd);
      return -1;
    }

    int soerr = 0;
    socklen_t len = sizeof soerr;
    getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &len);

    if (soerr) {
      snprintf(err, err_cap, "connecting: %s", strerror(soerr));
      close(fd);
      return -1;
    }
  }

  return fd;
}

CSERVE_CONN *cserve_conn_open(const CSERVE_URL *url, long deadline, char *err,
                              size_t err_cap) {
  return cserve_conn_open_checked(url, deadline, NULL, NULL, err, err_cap);
}

CSERVE_CONN *cserve_conn_open_checked(const CSERVE_URL *url, long deadline,
                                      CSERVE_ADDR_CHECK check, void *ctx,
                                      char *err, size_t err_cap) {
  struct addrinfo hints = {.ai_family = AF_UNSPEC,
                           .ai_socktype = SOCK_STREAM,
                           .ai_flags = AI_ADDRCONFIG};
  struct addrinfo *addrs = NULL;
  int rc = getaddrinfo(url->host, url->port, &hints, &addrs);

  if (rc != 0) {
    snprintf(err, err_cap, "resolving %s: %s", url->host,
             rc == EAI_SYSTEM ? strerror(errno) : gai_strerror(rc));
    return NULL;
  }

  int fd = -1;
  int tried = 0;
  char why[160] = "";

  for (const struct addrinfo *addr = addrs; addr && fd < 0;
       addr = addr->ai_next) {
    char said[160] = "";
    if (check && check(ctx, addr->ai_addr, said, sizeof said) != 0) {
      if (!why[0]) {
        snprintf(why, sizeof why, "%s", said[0] ? said : "not allowed");
      }

      continue;
    }

    tried = 1;
    fd = connect_one(addr, deadline, err, err_cap);
  }

  freeaddrinfo(addrs);
  if (fd < 0) {
    if (!tried) {
      if (why[0]) {
        snprintf(err, err_cap, "refused: %s", why);
      }

      else {
        snprintf(err, err_cap, "resolving %s: no address", url->host);
      }
    }

    return NULL;
  }

  CSERVE_CONN *conn = calloc(1, sizeof *conn);
  if (!conn) {
    snprintf(err, err_cap, "out of memory");
    close(fd);
    return NULL;
  }

  conn->fd = fd;
  conn->deadline = deadline;

  if (url->tls) {
    conn->tls = cserve_tls_open(fd, url->host, deadline, err, err_cap);
    if (!conn->tls) {
      close(fd);
      free(conn);
      return NULL;
    }
  }

  return conn;
}

int cserve_conn_write(CSERVE_CONN *conn, const char *buf, size_t len, char *err,
                      size_t err_cap) {
  if (conn->tls) {
    return cserve_tls_write(conn->tls, buf, len, conn->deadline, err, err_cap);
  }

  while (len > 0) {
    ssize_t sent = send(conn->fd, buf, len, MSG_NOSIGNAL);
    if (sent < 0 && (errno == EAGAIN || errno == EINTR)) {
      if (cserve_net_wait(conn->fd, POLLOUT, conn->deadline, err, err_cap) !=
          0) {
        return -1;
      }

      continue;
    }

    if (sent < 0) {
      snprintf(err, err_cap, "sending: %s", strerror(errno));
      return -1;
    }

    buf += sent;
    len -= (size_t)sent;
  }

  return 0;
}

/* the socket (or TLS) straight, past the buffer */
static ssize_t raw_read(CSERVE_CONN *conn, char *buf, size_t cap, char *err,
                        size_t err_cap) {
  if (conn->tls) {
    return cserve_tls_read(conn->tls, buf, cap, conn->deadline, err, err_cap);
  }

  for (;;) {
    ssize_t got = recv(conn->fd, buf, cap, 0);
    if (got >= 0) {
      return got;
    }

    if (errno != EAGAIN && errno != EINTR) {
      snprintf(err, err_cap, "receiving: %s", strerror(errno));
      return -1;
    }

    if (cserve_net_wait(conn->fd, POLLIN, conn->deadline, err, err_cap) != 0) {
      return -1;
    }
  }
}

ssize_t cserve_conn_read(CSERVE_CONN *conn, char *buf, size_t cap, char *err,
                         size_t err_cap) {
  if (conn->off < conn->len) {
    size_t len = conn->len - conn->off < cap ? conn->len - conn->off : cap;
    memcpy(buf, conn->in + conn->off, len);
    conn->off += len;

    return (ssize_t)len;
  }

  return raw_read(conn, buf, cap, err, err_cap);
}

void cserve_conn_close(CSERVE_CONN *conn) {
  if (!conn) {
    return;
  }

  if (conn->tls) {
    cserve_tls_close(conn->tls);
  }

  close(conn->fd);
  free(conn->in);
  free(conn);
}

void cserve_conn_deadline(CSERVE_CONN *conn, long deadline) {
  conn->deadline = deadline;
}

void cserve_conn_keepalive(CSERVE_CONN *conn, int idle_s) {
  int on = 1;
  int interval = 30;
  int probes = 4;

  setsockopt(conn->fd, SOL_SOCKET, SO_KEEPALIVE, &on, sizeof on);
  setsockopt(conn->fd, IPPROTO_TCP, TCP_KEEPIDLE, &idle_s, sizeof idle_s);
  setsockopt(conn->fd, IPPROTO_TCP, TCP_KEEPINTVL, &interval, sizeof interval);
  setsockopt(conn->fd, IPPROTO_TCP, TCP_KEEPCNT, &probes, sizeof probes);
}

int cserve_conn_starttls(CSERVE_CONN *conn, const char *host, char *err,
                         size_t err_cap) {
  if (conn->tls) {
    snprintf(err, err_cap, "TLS already");
    return -1;
  }

  /* anything the server sent after its go-ahead would be plaintext
   * injected ahead of the handshake (CVE-2011-0411's class) */
  if (conn->off < conn->len) {
    snprintf(err, err_cap, "the server sent more before TLS started");
    return -1;
  }

  conn->tls = cserve_tls_open(conn->fd, host, conn->deadline, err, err_cap);
  return conn->tls ? 0 : -1;
}

CSERVE_CONN *cserve_conn_adopt(int fd, long deadline) {
  CSERVE_CONN *conn = calloc(1, sizeof *conn);
  if (!conn) {
    close(fd);
    return NULL;
  }

  conn->fd = fd;
  conn->deadline = deadline;
  return conn;
}

int cserve_conn_accept_tls(CSERVE_CONN *conn, CSERVE_TLS_SERVER *server,
                           char *err, size_t err_cap) {
  if (conn->tls) {
    snprintf(err, err_cap, "TLS already");
    return -1;
  }

  /* commands pipelined behind STARTTLS would be plaintext taken as if
   * they came over TLS (the client-side check's mirror) */
  if (conn->off < conn->len) {
    snprintf(err, err_cap, "the client sent more before TLS started");
    return -1;
  }

  conn->tls = cserve_tls_accept(conn->fd, server, conn->deadline, err, err_cap);
  return conn->tls ? 0 : -1;
}

int cserve_conn_tls(const CSERVE_CONN *conn) { return conn->tls != NULL; }

int cserve_conn_peer_cert(const CSERVE_CONN *conn, char *name, size_t name_cap,
                          char fingerprint[65]) {
  if (!conn->tls) {
    if (name_cap) {
      name[0] = '\0';
    }

    fingerprint[0] = '\0';
    return -1;
  }

  return cserve_tls_peer(conn->tls, name, name_cap, fingerprint);
}

int cserve_conn_fd(const CSERVE_CONN *conn) { return conn->fd; }

int cserve_conn_idle_ok(const CSERVE_CONN *conn) {
  if (conn->off < conn->len) {
    return 0;
  }

  struct pollfd pfd = {.fd = conn->fd, .events = POLLIN};
  if (poll(&pfd, 1, 0) < 0 || (pfd.revents & (POLLERR | POLLHUP | POLLNVAL))) {
    return 0;
  }

  /* plainly nothing comes unasked: that's the server's close (or junk).
   * Over TLS it may be a session ticket; a closed one shows when the
   * request finds nothing */
  return !(pfd.revents & POLLIN) || conn->tls != NULL;
}

int cserve_conn_pending(const CSERVE_CONN *conn) {
  return conn->off < conn->len ||
         (conn->tls && cserve_tls_pending(conn->tls) > 0);
}

ssize_t cserve_conn_line(CSERVE_CONN *conn, const char **line, size_t max,
                         char *err, size_t err_cap) {
  /* the last line handed out is used up: keep only what follows it */
  if (conn->off > 0) {
    memmove(conn->in, conn->in + conn->off, conn->len - conn->off);
    conn->len -= conn->off;
    conn->off = 0;
  }

  size_t scanned = 0;
  for (;;) {
    char *newline = conn->len > scanned
                        ? memchr(conn->in + scanned, '\n', conn->len - scanned)
                        : NULL;
    if (newline) {
      size_t line_len = (size_t)(newline - conn->in);
      conn->off = line_len + 1;

      if (line_len > 0 && conn->in[line_len - 1] == '\r') {
        line_len--;
      }

      conn->in[line_len] = '\0';
      *line = conn->in;
      return (ssize_t)line_len;
    }

    scanned = conn->len;
    if (conn->len > max) {
      snprintf(err, err_cap, "a line over %zu bytes", max);
      return -1;
    }

    if (conn->cap - conn->len < 4096) {
      size_t cap = conn->cap ? conn->cap * 2 : 8192;
      char *grown = realloc(conn->in, cap);

      if (!grown) {
        snprintf(err, err_cap, "out of memory");
        return -1;
      }

      conn->in = grown;
      conn->cap = cap;
    }

    /* one byte kept back for the NUL a line gets */
    ssize_t got = raw_read(conn, conn->in + conn->len,
                           conn->cap - conn->len - 1, err, err_cap);
    if (got < 0) {
      return -1;
    }

    if (got == 0) {
      snprintf(err, err_cap, "the server closed the connection");
      return -1;
    }

    conn->len += (size_t)got;
  }
}

int cserve_conn_bytes(CSERVE_CONN *conn, char *buf, size_t len, char *err,
                      size_t err_cap) {
  while (len > 0) {
    ssize_t got = cserve_conn_read(conn, buf, len, err, err_cap);
    if (got < 0) {
      return -1;
    }

    if (got == 0) {
      snprintf(err, err_cap, "the server closed the connection");
      return -1;
    }

    buf += got;
    len -= (size_t)got;
  }

  return 0;
}
