/* src/tarpit.c on a clock the test moves: the wait doubling to its cap,
 * a request during the wait making it longer, the decay, a success
 * clearing the account and not the network, keys apart by account and
 * by network (an IPv6 /64 as one), the network's own count past its free
 * failures, an IPv6 /48's past its own, and a full table giving up the entry
 * with the least wait -- so a flood of junk keys can't wash a real penalty
 * away. kit/login.c on top: the 429 and its Retry-After, the reply held back, a
 * peer nobody named left alone. */
#include "tarpit.h"

#include "login.h"

#include "test.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static long g_now = 1000000;
static long now(void) { return g_now; }

static const unsigned char NET_A[16] = {192, 0, 2, 1};
static const unsigned char NET_B[16] = {192, 0, 2, 2};
static const unsigned char NET6[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1};

#define BASE CSERVE_TARPIT_BASE_MS
#define CAP CSERVE_TARPIT_CAP_MS

static void test_doubling(void) {
  char err[200];
  CSERVE_TARPIT *tarpit = cserve_tarpit_new(1024, now, err, sizeof err);
  CSERVE_TARPIT_API api = cserve_tarpit_api(tarpit);
  long wait1 = api.failed(tarpit, 4, NET_A, "demo");
  g_now += wait1;
  long wait2 = api.failed(tarpit, 4, NET_A, "demo");
  g_now += wait2;
  long wait3 = api.failed(tarpit, 4, NET_A, "demo");

  CSERVE_TEST_ASSERT(wait1 == BASE && wait2 == 2 * BASE && wait3 == 4 * BASE,
                     "each failure doubles the wait: %ld, %ld, %ld", wait1,
                     wait2, wait3);
  CSERVE_TEST_ASSERT(api.waiting(tarpit, 4, NET_A, "demo", 0) == wait3 &&
                         api.waiting(tarpit, 4, NET_A, "other", 0) == 0 &&
                         api.waiting(tarpit, 4, NET_B, "demo", 0) == 0,
                     "the wait is the key's: another account, another network "
                     "free");
  long extended = api.waiting(tarpit, 4, NET_A, "demo", 1);

  CSERVE_TEST_ASSERT(extended == wait3 + BASE,
                     "asking during the wait makes it a step longer (%ld)",
                     extended);
  for (int i = 0; i < 30; i++) {
    g_now += CAP;
    (void)api.failed(tarpit, 4, NET_A, "demo");
  }

  CSERVE_TEST_ASSERT(api.waiting(tarpit, 4, NET_A, "demo", 0) == CAP &&
                         api.waiting(tarpit, 4, NET_A, "demo", 1) == CAP,
                     "the wait stops at its cap, extended or not");
  api.passed(tarpit, 4, NET_A, "demo");
  g_now += CAP;
  CSERVE_TEST_ASSERT(api.failed(tarpit, 4, NET_A, "demo") == CAP,
                     "a success clears the account, not the network's count");
  cserve_tarpit_free(tarpit);
}

static void test_decay(void) {
  char err[200];
  CSERVE_TARPIT *tarpit = cserve_tarpit_new(1024, now, err, sizeof err);
  CSERVE_TARPIT_API api = cserve_tarpit_api(tarpit);

  for (int i = 0; i < 4; i++) {
    g_now += CAP;
    (void)api.failed(tarpit, 4, NET_B, "x");
  }

  g_now += 2 * CSERVE_TARPIT_DECAY_MS;
  long wait = api.failed(tarpit, 4, NET_B, "x");

  CSERVE_TEST_ASSERT(wait == 4 * BASE,
                     "two quiet stretches take two failures off (%ld)", wait);
  cserve_tarpit_free(tarpit);
}

static void test_network(void) {
  char err[200];
  CSERVE_TARPIT *tarpit = cserve_tarpit_new(1024, now, err, sizeof err);
  CSERVE_TARPIT_API api = cserve_tarpit_api(tarpit);
  char account[16];
  long wait = 0;

  for (int i = 0; i < CSERVE_TARPIT_PREFIX_FREE; i++) {
    snprintf(account, sizeof account, "acct%d", i);
    g_now += CAP;
    wait = api.failed(tarpit, 6, NET6, account);
  }

  CSERVE_TEST_ASSERT(wait == BASE,
                     "spread over accounts, the network's free failures cost "
                     "the account's first step only");
  g_now += CAP;
  wait = api.failed(tarpit, 6, NET6, "fresh");
  unsigned char same64[16];

  memcpy(same64, NET6, 16);
  CSERVE_TEST_ASSERT(wait == BASE &&
                         api.waiting(tarpit, 6, same64, "untried", 0) == BASE,
                     "past them the network waits too, for every account");
  cserve_tarpit_free(tarpit);
}

/* a /48's own count: guesses from a /64 each */
static void test_site(void) {
  char err[200];
  CSERVE_TARPIT *tarpit = cserve_tarpit_new(4096, now, err, sizeof err);
  CSERVE_TARPIT_API api = cserve_tarpit_api(tarpit);
  unsigned char net[16];
  unsigned char other[16];

  memcpy(net, NET6, 16);
  memcpy(other, NET6, 16);
  other[5] = 1; /* the next /48 */
  long wait = 0;

  for (int i = 0; i < CSERVE_TARPIT_SITE_FREE; i++) {
    net[6] = 1;
    net[7] = (unsigned char)i;
    wait = api.failed(tarpit, 6, net, "demo");
  }

  net[6] = 2;
  CSERVE_TEST_ASSERT(wait == BASE &&
                         api.waiting(tarpit, 6, net, "demo", 0) == 0,
                     "a /64 for each guess: the /48's free failures cost each "
                     "its first step only");
  (void)api.failed(tarpit, 6, net, "demo");
  net[6] = 3;
  wait = api.failed(tarpit, 6, net, "demo");
  net[6] = 4;
  CSERVE_TEST_ASSERT(wait == 2 * BASE &&
                         api.waiting(tarpit, 6, net, "untried", 1) ==
                             2 * BASE &&
                         api.waiting(tarpit, 6, net, "untried", 0) == 2 * BASE,
                     "past them every /64 of it waits, and longer each time "
                     "(%ld), but not for asking",
                     wait);
  CSERVE_TEST_ASSERT(api.waiting(tarpit, 6, other, "demo", 0) == 0,
                     "the next /48 doesn't");
  unsigned char ipv4[16] = {192, 0, 2, 1};

  for (int i = 0; i <= CSERVE_TARPIT_SITE_FREE; i++) {
    ipv4[3] = (unsigned char)i;
    (void)api.failed(tarpit, 4, ipv4, "demo");
  }

  ipv4[3] = 200;
  CSERVE_TEST_ASSERT(api.waiting(tarpit, 4, ipv4, "demo", 0) == 0,
                     "an IPv4 address answers for itself alone");
  cserve_tarpit_free(tarpit);
}

static void test_flood(void) {
  char err[200];
  /* one set: every key competes for 8 entries */
  CSERVE_TARPIT *tarpit = cserve_tarpit_new(8, now, err, sizeof err);
  CSERVE_TARPIT_API api = cserve_tarpit_api(tarpit);

  for (int i = 0; i < 5; i++) {
    g_now += CAP;
    (void)api.failed(tarpit, 4, NET_A, "target");
  }

  long before = api.waiting(tarpit, 4, NET_A, "target", 0);
  unsigned char junk[16] = {10};
  char account[16];

  for (int i = 0; i < 200; i++) {
    junk[1] = (unsigned char)i;
    snprintf(account, sizeof account, "j%d", i);
    (void)api.failed(tarpit, 4, junk, account);
  }

  CSERVE_TEST_ASSERT(before == 16 * BASE &&
                         api.waiting(tarpit, 4, NET_A, "target", 0) == before,
                     "200 junk keys in a full table: the real penalty stays");
  cserve_tarpit_free(tarpit);
}

static void test_kit(void) {
  char err[200];
  CSERVE_TARPIT *tarpit = cserve_tarpit_new(1024, now, err, sizeof err);
  CSERVE_TARPIT_API api = cserve_tarpit_api(tarpit);
  cserve_login_use(&api);
  CSERVE_HTTPD_REQ *req = calloc(1, sizeof *req);

  req->peer_family = 4;
  memcpy(req->peer_net, NET_B, 16);
  CSERVE_HTTPD_REPLY reply = {0};

  g_now += CAP;
  CSERVE_TEST_ASSERT(cserve_login_check(req, "k", &reply) == 0 && !reply.status,
                     "a key that needn't wait: through");
  cserve_httpd_text(&reply, 401, "text/plain", "", 0);
  cserve_login_fail(req, "k", &reply);
  CSERVE_TEST_ASSERT(reply.delay_ms == BASE, "a failure: its 401 held back");
  cserve_httpd_release(&reply);
  memset(&reply, 0, sizeof reply);
  g_now += 200;
  CSERVE_TEST_ASSERT(cserve_login_check(req, "k", &reply) == 1 &&
                         reply.status == 429 &&
                         strstr(reply.headers, "Retry-After: 2\r\n") &&
                         strstr(reply.headers, "Cache-Control: no-store"),
                     "during the wait: 429, Retry-After in whole seconds, "
                     "made longer (%s)",
                     reply.headers);
  cserve_httpd_release(&reply);
  memset(&reply, 0, sizeof reply);
  req->peer_family = 0;
  CSERVE_TEST_ASSERT(cserve_login_check(req, "k", &reply) == 0,
                     "a peer the server didn't name: left alone");
  cserve_login_fail(req, "k", &reply);
  CSERVE_TEST_ASSERT(reply.delay_ms == 0, "and never held back");
  cserve_login_use(NULL);
  req->peer_family = 4;
  CSERVE_TEST_ASSERT(cserve_login_check(req, "k", &reply) == 0,
                     "no tarpit at all (--no-tarpit): every call does nothing");
  free(req);
  cserve_tarpit_free(tarpit);
}

int main(void) {
  test_doubling();
  test_decay();
  test_network();
  test_site();
  test_flood();
  test_kit();

  return cserve_test_summary();
}
