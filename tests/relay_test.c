/* src/relay.c: the PROXY v2 header byte by byte -- a visitor's address over
 * IPv4 and IPv6, TLVs skipped, the relay's own health check, and every way
 * it can be refused (the signature, the version, the command, the length,
 * the family, addresses cut short) -- and a relay known by its whole
 * address, never by its network. */
#include "relay.h"

#include "test.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <string.h>

static const char V4[] = "\r\n\r\n\0\r\nQUIT\n\x21\x11\0\x0c"
                         "\xc0\x00\x02\x07\x0a\x42\x00\x01\x30\x39\x01\xbb";

static void test_read(void) {
  char err[200] = "", h[CSERVE_RELAY_MAX] = {0};
  struct sockaddr_storage sa;
  const struct sockaddr_in *s4 = (const struct sockaddr_in *)&sa;
  const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)&sa;
  memcpy(h, V4, 28);
  CSERVE_TEST_ASSERT(cserve_relay_size(h, err, sizeof err) == 28 &&
                         cserve_relay_read(h, 28, &sa, err, sizeof err) == 1 &&
                         sa.ss_family == AF_INET &&
                         s4->sin_addr.s_addr == inet_addr("192.0.2.7") &&
                         ntohs(s4->sin_port) == 12345,
                     "TCP over IPv4: the visitor's address and port");
  h[15] = 12 + 7; /* TLVs after the addresses */
  CSERVE_TEST_ASSERT(cserve_relay_size(h, err, sizeof err) == 35 &&
                         cserve_relay_read(h, 35, &sa, err, sizeof err) == 1 &&
                         s4->sin_addr.s_addr == inet_addr("192.0.2.7"),
                     "TLVs after the addresses: counted, skipped");
  CSERVE_TEST_ASSERT(cserve_relay_read(h, 34, &sa, err, sizeof err) == -1,
                     "fewer bytes than it says: refused");
  h[15] = 11;
  CSERVE_TEST_ASSERT(cserve_relay_read(h, 27, &sa, err, sizeof err) == -1 &&
                         strstr(err, "too short"),
                     "addresses cut short: refused (%s)", err);

  h[13] = 0x21;
  h[15] = 36;
  memset(h + 16, 0, 36);
  inet_pton(AF_INET6, "2001:db8::7", h + 16);
  h[48] = 0x30;
  h[49] = 0x39;
  struct in6_addr want;
  inet_pton(AF_INET6, "2001:db8::7", &want);
  CSERVE_TEST_ASSERT(cserve_relay_read(h, 52, &sa, err, sizeof err) == 1 &&
                         sa.ss_family == AF_INET6 &&
                         !memcmp(&s6->sin6_addr, &want, 16) &&
                         ntohs(s6->sin6_port) == 12345,
                     "TCP over IPv6: the same");
  h[15] = 35;
  CSERVE_TEST_ASSERT(cserve_relay_read(h, 51, &sa, err, sizeof err) == -1,
                     "IPv6 addresses cut short: refused");

  h[12] = 0x20;
  h[13] = 0;
  h[15] = 0;
  CSERVE_TEST_ASSERT(cserve_relay_size(h, err, sizeof err) == 16 &&
                         cserve_relay_read(h, 16, &sa, err, sizeof err) == 0,
                     "LOCAL: no visitor");
}

static void test_refused(void) {
  static const struct {
    int at;
    unsigned char is;
    const char *what;
  } BAD[] = {{0, 'G', "another signature"},
             {11, 0, "a signature wrong in its last byte"},
             {12, 0x11, "version 1"},
             {12, 0x31, "version 3"},
             {12, 0x22, "a command there isn't"},
             {13, 0x00, "PROXY with no family"},
             {13, 0x12, "UDP over IPv4"},
             {13, 0x22, "UDP over IPv6"},
             {13, 0x31, "a Unix socket"},
             {14, 0x02, "more bytes than the limit"}};
  for (size_t i = 0; i < sizeof BAD / sizeof *BAD; i++) {
    char h[28], err[200] = "";
    struct sockaddr_storage sa;
    memcpy(h, V4, sizeof h);
    h[BAD[i].at] = (char)BAD[i].is;
    CSERVE_TEST_ASSERT(
        cserve_relay_read(h, sizeof h, &sa, err, sizeof err) == -1 && err[0],
        "%s: refused (%s)", BAD[i].what, err);
  }
  char h[16], err[200];
  memcpy(h, V4, sizeof h);
  h[14] = 2;
  h[15] = 0;
  CSERVE_TEST_ASSERT(cserve_relay_size(h, err, sizeof err) == CSERVE_RELAY_MAX,
                     "512 bytes after the fixed part: the most there may be");
  h[15] = 1;
  CSERVE_TEST_ASSERT(cserve_relay_size(h, err, sizeof err) == -1,
                     "and one more: refused");
}

static int is(const char *relay, const char *peer) {
  CSERVE_RELAY_ADDR a;
  char err[200];
  struct sockaddr_storage sa = {0};
  struct sockaddr_in *s4 = (struct sockaddr_in *)&sa;
  struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)&sa;
  if (cserve_relay_addr(relay, &a, err, sizeof err) != 0) {
    return -1;
  }
  if (inet_pton(AF_INET, peer, &s4->sin_addr) == 1) {
    s4->sin_family = AF_INET;
  } else {
    s6->sin6_family = AF_INET6;
    inet_pton(AF_INET6, peer, &s6->sin6_addr);
  }
  return cserve_relay_is(&a, &sa);
}

static void test_whose(void) {
  CSERVE_TEST_ASSERT(is("10.66.0.1", "10.66.0.1") == 1 &&
                         is("10.66.0.1", "10.66.0.2") == 0 &&
                         is("fd00::1", "fd00::1") == 1,
                     "the relay's address, and another");
  CSERVE_TEST_ASSERT(is("10.66.0.1", "::ffff:10.66.0.1") == 1 &&
                         is("::ffff:10.66.0.1", "10.66.0.1") == 1,
                     "IPv4 as IPv6 maps it: the same address");
  CSERVE_TEST_ASSERT(is("fd00::1", "fd00::2") == 0,
                     "another address in the relay's own /64: a stranger");
  CSERVE_TEST_ASSERT(is("", "::1") == -1 && is("relay.test", "::1") == -1 &&
                         is("[::1]", "::1") == -1 &&
                         is("10.66.0.1:80", "::1") == -1 &&
                         is("10.66.0.0/24", "::1") == -1,
                     "a name, brackets, a port, a network: no address");
}

int main(void) {
  test_read();
  test_refused();
  test_whose();
  return cserve_test_summary();
}
