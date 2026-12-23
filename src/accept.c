/* A loop's new connections (loop.h): accepted, their relay's header read,
 * and given a slot or refused by whose network they come from. The rest
 * of the loop is loop.c, whose rule holds here too: cserve_loop_accept()
 * and cserve_loop_relay() are entry points, and close; what they call
 * doesn't, but for make_room(), whose connection is never the caller's. */
#define _GNU_SOURCE /* accept4() */
#include "loop_conn.h"

#include "conn.h"
#include "listen.h"
#include "log.h"
#include "tls.h"

#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <unistd.h>

/* an IPv6 /48 in a /64's bytes: a site, or one customer of a host, and
 * whoever has one has its 65536 /64s */
#define SITE_BYTES 6

/* the address's network (an IPv4 address, an IPv6 /64) into net: its
 * family, 4 or 6; 0 for anything else */
static int addr_net(const struct sockaddr_storage *sa, unsigned char net[16]) {
  memset(net, 0, 16);
  if (sa->ss_family == AF_INET) {
    memcpy(net, &((const struct sockaddr_in *)sa)->sin_addr, 4);
    return 4;
  }
  if (sa->ss_family == AF_INET6) {
    const struct in6_addr *a = &((const struct sockaddr_in6 *)sa)->sin6_addr;
    if (IN6_IS_ADDR_V4MAPPED(a)) {
      memcpy(net, a->s6_addr + 12, 4);
      return 4;
    }
    memcpy(net, a->s6_addr, 8);
    return 6;
  }
  return 0;
}

/* whether net has room for one more: under per_addr, and an IPv6 one's
 * /48 under a quarter of max_conns (never less than per_addr) */
static int has_room(const CSERVE_LOOP *l, int family,
                    const unsigned char net[16]) {
  int own = 0, site = 0, quarter = l->cfg.max_conns / 4;
  int site_max = quarter > l->cfg.per_addr ? quarter : l->cfg.per_addr;
  for (int i = 0; i < l->cfg.max_conns; i++) {
    const CONN *c = l->conns[i];
    if (c && c->family == family) {
      own += !memcmp(c->net, net, 16);
      site += family == 6 && !memcmp(c->net, net, SITE_BYTES);
    }
  }
  return own < l->cfg.per_addr && site < site_max;
}

/* c is sa's, if its network has room: 0, or -1. (c itself isn't counted:
 * its family is still 0.) */
static int belongs_to(const CSERVE_LOOP *l, CONN *c,
                      const struct sockaddr_storage *sa) {
  unsigned char net[16];
  int family = addr_net(sa, net);
  if (!has_room(l, family, net)) {
    return -1;
  }
  c->family = family;
  memcpy(c->net, net, sizeof net);
  cserve_listen_peer(sa, c->peer, sizeof c->peer);
  return 0;
}

/* A slot, when the host is full: the connection that has waited longest
 * without ever sending a whole request is closed for it, else the one
 * longest idle since its last reply. So whoever fills the host with
 * silence loses it to whoever comes to ask. 0, or -1 when every
 * connection is busy. */
static int make_room(CSERVE_LOOP *l) {
  if (l->live < l->cfg.max_conns && l->nfree > 0) {
    return 0;
  }
  CONN *silent = NULL, *idle = NULL;
  for (int i = 0; i < l->cfg.max_conns; i++) {
    CONN *c = l->conns[i];
    if (!c || c->fd < 0) {
      continue;
    }
    if (c->state == S_RELAY || c->state == S_HANDSHAKE ||
        (c->state == S_HEAD && c->requests == 0)) {
      silent = !silent || c->t0 < silent->t0 ? c : silent;
    } else if (c->state == S_HEAD && c->in_len == 0) {
      idle = !idle || c->t0 < idle->t0 ? c : idle;
    }
  }
  CONN *out = silent ? silent : idle;
  if (!out) {
    return -1;
  }
  cserve_loop_close(l, out);
  return 0;
}

/* whose it is is known: its first bytes of TLS or HTTP waited for. 0, or
 * -1 (no memory for its TLS) */
static int begin(CSERVE_LOOP *l, CONN *c) {
  CSERVE_TLS_SERVER *tls = l->ls[c->ls].tls;
  char err[200];
  if (tls && !(c->tls = cserve_tls_server_start(c->fd, tls, err, sizeof err))) {
    return -1;
  }
  c->state = tls ? S_HANDSHAKE : S_HEAD;
  cserve_loop_due(l, c, l->cfg.timeout_ms);
  return 0;
}

/* The relay's header, and not a byte past it: the next is the visitor's.
 * Then the connection is theirs, counted under their network. */
void cserve_loop_relay(CSERVE_LOOP *l, CONN *c) {
  char err[200];
  size_t want = CSERVE_RELAY_FIXED;
  for (;;) {
    if (c->in_len >= CSERVE_RELAY_FIXED) {
      long size = cserve_relay_size(c->in, err, sizeof err);
      if (size < 0) {
        cserve_logf(CSERVE_LOG_WARN, "from the relay: %s", err);
        cserve_loop_close(l, c);
        return;
      }
      want = (size_t)size;
    }
    if (c->in_len == want) {
      break;
    }
    long n = cserve_loop_recv(c, c->in + c->in_len, want - c->in_len);
    if (n == CSERVE_TLS_WANT_READ) {
      return;
    }
    if (n <= 0) {
      cserve_loop_close(l, c);
      return;
    }
    c->in_len += (size_t)n;
  }
  struct sockaddr_storage sa;
  int r = cserve_relay_read(c->in, c->in_len, &sa, err, sizeof err);
  if (r < 0) {
    cserve_logf(CSERVE_LOG_WARN, "from the relay: %s", err);
  }
  /* 0: the relay's own health check, answered by having been accepted */
  if (r <= 0 || belongs_to(l, c, &sa) != 0) {
    cserve_loop_close(l, c);
    return;
  }
  c->in_len = 0;
  l->unheard--;
  c->state = S_HEAD; /* no longer counted as waiting, if begin() fails */
  if (begin(l, c) != 0) {
    cserve_loop_close(l, c);
  }
}

/* how many of the relay's connections may wait for their header at once */
static int unheard_max(const CSERVE_LOOP *l) {
  return l->cfg.max_conns / 4 > 0 ? l->cfg.max_conns / 4 : 1;
}

/* The listeners watched no longer (on), or again. One that can't accept
 * for want of an fd stays readable, and watched it would spin the loop;
 * so they rest until a connection closes (cserve_loop_close()) or
 * REST_MS are over, and the callers wait in the kernel's queue. */
void cserve_loop_rest(CSERVE_LOOP *l, int on) {
  l->resting = on;
  l->rest_until = cserve_net_now() + REST_MS;
  for (int i = 0; i < l->nls; i++) {
    struct epoll_event ev = {.events = on ? 0 : EPOLLIN,
                             .data.u64 = TAG(K_LISTEN, 0, i)};
    epoll_ctl(l->ep, EPOLL_CTL_MOD, l->ls[i].fd, &ev);
  }
}

/* accept4() failed: with e for want of an fd or of memory, a rest */
static void no_accept(CSERVE_LOOP *l, int e) {
  if (e != EMFILE && e != ENFILE && e != ENOBUFS && e != ENOMEM) {
    return; /* none left (or the next readiness tries again) */
  }
  if (!l->starved) {
    l->starved = 1;
    cserve_logf(CSERVE_LOG_WARN, "can't accept a connection: %s", strerror(e));
  }
  cserve_loop_rest(l, 1);
}

void cserve_loop_accept(CSERVE_LOOP *l, int i) {
  /* another listener's event, from before the rest */
  while (!l->resting) {
    struct sockaddr_storage sa = {0};
    socklen_t len = sizeof sa;
    int fd = accept4(l->ls[i].fd, (struct sockaddr *)&sa, &len,
                     SOCK_NONBLOCK | SOCK_CLOEXEC);
    if (fd < 0) {
      no_accept(l, errno);
      return;
    }
    l->starved = 0;
    int relayed = l->has_relay && cserve_relay_is(&l->relay, &sa);
    CONN *c = NULL;
    /* room is made last, so one refused anyway costs nobody theirs */
    if ((relayed && l->unheard >= unheard_max(l)) ||
        !(c = calloc(1, sizeof *c)) ||
        (!relayed && belongs_to(l, c, &sa) != 0) || make_room(l) != 0) {
      free(c);
      close(fd);
      continue;
    }
    int on = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof on);
    c->timer = (CSERVE_HEAP_NODE)CSERVE_HEAP_NODE_INIT;
    c->fd = fd;
    c->ls = i;
    c->slot = l->free_slots[--l->nfree];
    c->gen = ++l->gen;
    l->conns[c->slot] = c;
    l->live++;
    c->state = S_HEAD;
    c->events = EPOLLIN;
    c->t0 = cserve_net_now();
    struct epoll_event ev = {.events = EPOLLIN,
                             .data.u64 = TAG(K_CONN, c->gen, c->slot)};
    if (epoll_ctl(l->ep, EPOLL_CTL_ADD, fd, &ev) != 0) {
      cserve_loop_close(l, c);
      continue;
    }
    if (relayed) {
      c->state = S_RELAY;
      l->unheard++;
      cserve_loop_due(l, c, l->cfg.relay_ms);
      /* mostly it's here already: read now, so a burst of accepts doesn't
       * count as so many waiting */
      cserve_loop_relay(l, c);
    } else if (begin(l, c) != 0) {
      cserve_loop_close(l, c);
    }
  }
}
