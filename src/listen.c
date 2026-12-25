#define _GNU_SOURCE /* accept4() */
#include "listen.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

typedef struct {
  CSERVE_LISTEN pub;
  atomic_int running;
} LISTENER;

typedef struct {
  LISTENER *l;
  int fd;
  char peer[64];
} JOB;

/* connections running over every listener, those freed too (a
 * connection outlives its listener's free: cserve_listen_active()) */
static atomic_int g_active;

int cserve_listen_socket(const char *host, int port, int *bound, char *err,
                         size_t err_cap) {
  char service[8];
  snprintf(service, sizeof service, "%d", port);
  struct addrinfo hints = {.ai_family = AF_UNSPEC,
                           .ai_socktype = SOCK_STREAM,
                           .ai_flags = AI_PASSIVE | AI_NUMERICSERV};
  struct addrinfo *addrs = NULL;
  int rc = getaddrinfo(host, service, &hints, &addrs);

  if (rc != 0) {
    snprintf(err, err_cap, "resolving %s: %s", host,
             rc == EAI_SYSTEM ? strerror(errno) : gai_strerror(rc));
    return -1;
  }

  int fd = -1;
  for (const struct addrinfo *addr = addrs; addr && fd < 0;
       addr = addr->ai_next) {
    fd = socket(addr->ai_family,
                addr->ai_socktype | SOCK_NONBLOCK | SOCK_CLOEXEC,
                addr->ai_protocol);
    if (fd < 0) {
      snprintf(err, err_cap, "socket: %s", strerror(errno));
      continue;
    }

    int on = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on);

    if (bind(fd, addr->ai_addr, addr->ai_addrlen) != 0 ||
        listen(fd, 512) != 0) {
      snprintf(err, err_cap, "listening on %s:%d: %s", host, port,
               strerror(errno));
      close(fd);
      fd = -1;
    }
  }

  freeaddrinfo(addrs);
  if (fd < 0) {
    return -1;
  }

  struct sockaddr_storage local = {0};
  socklen_t len = sizeof local;

  if (getsockname(fd, (struct sockaddr *)&local, &len) != 0) {
    local.ss_family = AF_UNSPEC;
  }

  *bound = local.ss_family == AF_UNSPEC
               ? port
               : ntohs(local.ss_family == AF_INET6
                           ? ((struct sockaddr_in6 *)&local)->sin6_port
                           : ((struct sockaddr_in *)&local)->sin_port);
  return fd;
}

CSERVE_LISTEN *cserve_listen_new(const char *host, int port,
                                 CSERVE_LISTEN_FN handler, void *ctx, char *err,
                                 size_t err_cap) {
  int bound;
  int fd = cserve_listen_socket(host, port, &bound, err, err_cap);

  if (fd < 0) {
    return NULL;
  }

  LISTENER *listener = calloc(1, sizeof *listener);
  if (!listener) {
    snprintf(err, err_cap, "out of memory");
    close(fd);
    return NULL;
  }

  listener->pub.port = bound;
  listener->pub.fd = fd;
  listener->pub.handler = handler;
  listener->pub.ud = ctx;
  listener->pub.max = 64;
  listener->pub.timeout_ms = 30000;

  return &listener->pub;
}

void cserve_listen_free(CSERVE_LISTEN *listener) {
  if (!listener) {
    return;
  }

  close(listener->fd);
  /* its connections' threads count themselves out of it when done: a
   * moment for them, else it's left to them (a few bytes) */
  LISTENER *whole = (LISTENER *)listener;

  for (int i = 0; i < 100 && atomic_load(&whole->running) > 0; i++) {
    usleep(10000);
  }

  if (atomic_load(&whole->running) == 0) {
    free(listener);
  }
}

int cserve_listen_active(void) { return atomic_load(&g_active); }

void cserve_listen_peer(const struct sockaddr_storage *addr, char *out,
                        size_t cap) {
  char ip[INET6_ADDRSTRLEN] = "?";
  if (addr->ss_family == AF_INET6) {
    const struct sockaddr_in6 *ipv6 = (const struct sockaddr_in6 *)addr;
    inet_ntop(AF_INET6, &ipv6->sin6_addr, ip, sizeof ip);
    snprintf(out, cap, "[%s]:%d", ip, ntohs(ipv6->sin6_port));
  }

  else {
    const struct sockaddr_in *ipv4 = (const struct sockaddr_in *)addr;
    inet_ntop(AF_INET, &ipv4->sin_addr, ip, sizeof ip);
    snprintf(out, cap, "%s:%d", ip, ntohs(ipv4->sin_port));
  }
}

static void *job_run(void *arg) {
  JOB *job = arg;
  LISTENER *listener = job->l;
  CSERVE_CONN *conn =
      cserve_conn_adopt(job->fd, cserve_net_now() + listener->pub.timeout_ms);

  if (conn) {
    listener->pub.handler(conn, job->peer, listener->pub.ud);
  }

  free(job);
  atomic_fetch_sub(&listener->running, 1);
  atomic_fetch_sub(&g_active, 1);

  return NULL;
}

/* every connection waiting on listener accepted and handed to a thread */
static void accept_all(LISTENER *listener) {
  for (;;) {
    struct sockaddr_storage addr = {0};
    socklen_t len = sizeof addr;
    int fd = accept4(listener->pub.fd, (struct sockaddr *)&addr, &len,
                     SOCK_NONBLOCK | SOCK_CLOEXEC);

    if (fd < 0) {
      return; /* EAGAIN: none left; anything else: the next poll again */
    }

    if (atomic_load(&listener->running) >= listener->pub.max) {
      close(fd);
      continue;
    }

    if (addr.ss_family == AF_INET || addr.ss_family == AF_INET6) {
      /* a reply's head and body are separate writes: with Nagle the body
       * waits for the head's ACK, which the peer delays (~40 ms a reply) */
      int on = 1;
      setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof on);
    }

    JOB *job = malloc(sizeof *job);
    if (!job) {
      close(fd);
      continue;
    }

    job->l = listener;
    job->fd = fd;
    cserve_listen_peer(&addr, job->peer, sizeof job->peer);
    atomic_fetch_add(&listener->running, 1);
    atomic_fetch_add(&g_active, 1);
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    pthread_t thread;

    if (pthread_create(&thread, &attr, job_run, job) != 0) {
      atomic_fetch_sub(&listener->running, 1);
      atomic_fetch_sub(&g_active, 1);
      close(fd);
      free(job);
    }

    pthread_attr_destroy(&attr);
  }
}

int cserve_listen_serve(CSERVE_LISTEN *const *listeners, int nlisteners,
                        int stop_fd, char *err, size_t err_cap) {
  struct pollfd *pfd = calloc((size_t)nlisteners + 1, sizeof *pfd);
  if (!pfd) {
    snprintf(err, err_cap, "out of memory");
    return -1;
  }

  for (int i = 0; i < nlisteners; i++) {
    pfd[i] = (struct pollfd){.fd = listeners[i]->fd, .events = POLLIN};
  }

  pfd[nlisteners] = (struct pollfd){.fd = stop_fd, .events = POLLIN};
  int ret = 0;

  for (;;) {
    if (poll(pfd, (nfds_t)nlisteners + 1, -1) < 0) {
      if (errno == EINTR) {
        continue;
      }

      snprintf(err, err_cap, "poll: %s", strerror(errno));
      ret = -1;
      break;
    }

    if (pfd[nlisteners].revents) {
      break;
    }

    for (int i = 0; i < nlisteners; i++) {
      if (pfd[i].revents & POLLIN) {
        accept_all((LISTENER *)listeners[i]);
      }
    }
  }

  free(pfd);
  return ret;
}
