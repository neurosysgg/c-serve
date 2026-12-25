/* The PROXY protocol's header read (relay.h). */
#include "relay.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>

static const char SIGNATURE[12] = {'\r', '\n', '\r', '\n', '\0', '\r',
                                   '\n', 'Q',  'U',  'I',  'T',  '\n'};

enum { LOCAL = 0x20, PROXY = 0x21 }; /* version 2 and the command */
enum { TCP4 = 0x11, TCP6 = 0x21 };   /* the family and the transport */
/* both addresses, then both ports */
enum { TCP4_LEN = 4 + 4 + 2 + 2, TCP6_LEN = 16 + 16 + 2 + 2 };

long cserve_relay_size(const char *head, char *err, size_t err_cap) {
  const unsigned char *bytes = (const unsigned char *)head;
  if (memcmp(head, SIGNATURE, sizeof SIGNATURE) != 0) {
    snprintf(err, err_cap, "no PROXY v2 header");
    return -1;
  }

  if (bytes[12] != LOCAL && bytes[12] != PROXY) {
    snprintf(err, err_cap, "a PROXY header of version %d, command %d",
             bytes[12] >> 4, bytes[12] & 15);
    return -1;
  }

  long len = CSERVE_RELAY_FIXED + ((long)bytes[14] << 8 | bytes[15]);
  if (len > CSERVE_RELAY_MAX) {
    snprintf(err, err_cap, "a PROXY header of %ld bytes (at most %d)", len,
             CSERVE_RELAY_MAX);
    return -1;
  }

  return len;
}

int cserve_relay_read(const char *head, size_t len,
                      struct sockaddr_storage *from, char *err,
                      size_t err_cap) {
  const unsigned char *bytes = (const unsigned char *)head;
  memset(from, 0, sizeof *from);

  if (len < CSERVE_RELAY_FIXED) {
    snprintf(err, err_cap, "a PROXY header cut short");
    return -1;
  }

  long size = cserve_relay_size(head, err, err_cap);
  if (size < 0) {
    return -1;
  }

  if ((size_t)size != len) {
    snprintf(err, err_cap, "a PROXY header of %ld bytes, not %zu", size, len);
    return -1;
  }

  if (bytes[12] == LOCAL) {
    return 0; /* what else it says is to be ignored */
  }

  const unsigned char *addrs = bytes + CSERVE_RELAY_FIXED;
  size_t left = len - CSERVE_RELAY_FIXED;

  /* the visitor's address and port; where they connected to is skipped */
  if (bytes[13] == TCP4 && left >= TCP4_LEN) {
    struct sockaddr_in *ipv4 = (struct sockaddr_in *)from;
    ipv4->sin_family = AF_INET;
    memcpy(&ipv4->sin_addr, addrs, 4);
    memcpy(&ipv4->sin_port, addrs + 8, 2);

    return 1;
  }

  if (bytes[13] == TCP6 && left >= TCP6_LEN) {
    struct sockaddr_in6 *ipv6 = (struct sockaddr_in6 *)from;
    ipv6->sin6_family = AF_INET6;
    memcpy(&ipv6->sin6_addr, addrs, 16);
    memcpy(&ipv6->sin6_port, addrs + 32, 2);

    return 1;
  }

  if (bytes[13] == TCP4 || bytes[13] == TCP6) {
    snprintf(err, err_cap, "a PROXY header too short for its addresses");
  }

  else {
    snprintf(err, err_cap, "a PROXY header with no TCP address (0x%02x)",
             bytes[13]);
  }

  return -1;
}

static void mapped(CSERVE_RELAY_ADDR *relay, const void *ipv4) {
  memset(relay->b, 0, 10);
  memset(relay->b + 10, 0xff, 2);
  memcpy(relay->b + 12, ipv4, 4);
}

int cserve_relay_addr(const char *text, CSERVE_RELAY_ADDR *relay, char *err,
                      size_t err_cap) {
  struct in_addr ipv4;
  if (inet_pton(AF_INET, text, &ipv4) == 1) {
    mapped(relay, &ipv4);
    return 0;
  }

  if (inet_pton(AF_INET6, text, relay->b) == 1) {
    return 0;
  }

  snprintf(err, err_cap, "the relay \"%s\" is not an IP address", text);
  return -1;
}

int cserve_relay_is(const CSERVE_RELAY_ADDR *relay,
                    const struct sockaddr_storage *addr) {
  CSERVE_RELAY_ADDR other;
  if (addr->ss_family == AF_INET) {
    mapped(&other, &((const struct sockaddr_in *)addr)->sin_addr);
  }

  else if (addr->ss_family == AF_INET6) {
    memcpy(other.b, &((const struct sockaddr_in6 *)addr)->sin6_addr, 16);
  }

  else {
    return 0;
  }

  return !memcmp(relay->b, other.b, sizeof other.b);
}
