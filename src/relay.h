#ifndef CSERVE_RELAY_H
#define CSERVE_RELAY_H

#include <stddef.h>
#include <sys/socket.h>

/* The PROXY protocol, version 2 (HAProxy's send-proxy-v2): a TCP relay in
 * front of the host says whose connection it passes on, in a binary header
 * ahead of everything else, TLS included. Pure, on buffers; the loop reads
 * the bytes and decides whom to believe (loop.h's relay).
 *
 *   0..11  a fixed signature
 *   12     version (2) and command (LOCAL: the relay's own, a health
 *          check; PROXY: a visitor's)
 *   13     address family and transport (TCP over IPv4 or IPv6 here)
 *   14..15 how many bytes follow, big-endian: the addresses, then TLVs
 *
 * Read in two steps, so never a byte past the header is taken: the one
 * after it is the visitor's own first (a ClientHello's). */

#define CSERVE_RELAY_FIXED 16 /* the part every header has */
/* a whole header's limit: the addresses take 52, the rest is TLVs, which
 * are skipped; the length is only the sender's word */
#define CSERVE_RELAY_MAX (CSERVE_RELAY_FIXED + 512)

/* the first CSERVE_RELAY_FIXED bytes read: the whole header's length,
 * those included (at most CSERVE_RELAY_MAX), or -1 with why in err */
long cserve_relay_size(const char *head, char *err, size_t err_cap);
/* a whole header, len bytes of it as size() said: 1 with the visitor's
 * address and port in *from, 0 for LOCAL (no visitor; *from cleared), or
 * -1 with why in err */
int cserve_relay_read(const char *head, size_t len,
                      struct sockaddr_storage *from, char *err, size_t err_cap);

/* An address whole, an IPv4 one as IPv6 maps it: what a relay is known
 * by. (The limits count an IPv6 /64 as one; trust never does.) */
typedef struct {
  unsigned char b[16];
} CSERVE_RELAY_ADDR;

/* text ("10.66.0.1", "fd00::1"; no brackets, no port) into *relay: 0, or -1
 * with why in err */
int cserve_relay_addr(const char *text, CSERVE_RELAY_ADDR *relay, char *err,
                      size_t err_cap);
/* whether addr is that very address, whatever its port */
int cserve_relay_is(const CSERVE_RELAY_ADDR *relay,
                    const struct sockaddr_storage *addr);

#endif
