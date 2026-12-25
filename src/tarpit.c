#define _GNU_SOURCE /* getrandom() */
#include "tarpit.h"

#include "conn.h"

#include <psa/crypto.h>

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>

#define WAYS 8

typedef struct {
  unsigned char key[16];
  int used;
  int fails;
  long until; /* the wait ends */
  long last;  /* the last failure (the decay counts from it) */
} ENTRY;

struct CSERVE_TARPIT {
  pthread_mutex_t lock;
  long (*now)(void);
  unsigned char secret[32];
  int nsets;
  ENTRY *e; /* nsets * WAYS */
};

/* which of a request's keys: the account's on its network, the network's,
 * and an IPv6 one's /48's (the first SITE_BYTES of net) */
enum { K_ACCOUNT = 'a', K_NETWORK = 'n', K_SITE = 's' };
#define KEYS 3
#define SITE_BYTES 6

/* a request's keys, in that order, and each one's set */
typedef struct {
  int n;
  int set[KEYS];
  unsigned char key[KEYS][16];
} REQ_KEYS;

CSERVE_TARPIT *cserve_tarpit_new(int entries, long (*now)(void), char *err,
                                 size_t err_cap) {
  CSERVE_TARPIT *tarpit = calloc(1, sizeof *tarpit);
  int sets = entries / WAYS > 0 ? entries / WAYS : 1;

  if (!tarpit ||
      !(tarpit->e = calloc((size_t)sets * WAYS, sizeof *tarpit->e))) {
    free(tarpit);
    snprintf(err, err_cap, "out of memory");
    return NULL;
  }

  if (getrandom(tarpit->secret, sizeof tarpit->secret, 0) !=
          (ssize_t)sizeof tarpit->secret ||
      psa_crypto_init() != PSA_SUCCESS) {
    free(tarpit->e);
    free(tarpit);
    snprintf(err, err_cap, "the tarpit's secret: no randomness, or no crypto");

    return NULL;
  }

  tarpit->nsets = sets;
  tarpit->now = now ? now : cserve_net_now;
  pthread_mutex_init(&tarpit->lock, NULL);

  return tarpit;
}

void cserve_tarpit_free(CSERVE_TARPIT *tarpit) {
  if (!tarpit) {
    return;
  }

  pthread_mutex_destroy(&tarpit->lock);
  free(tarpit->e);
  free(tarpit);
}

/* the key's 16 bytes and its set: a SHA-256 of the secret, which key it
 * is, the network and (for the account's) the account. A hash, not a
 * MAC: nobody ever sees one, so what's hidden is the secret alone. */
static int key_of(const CSERVE_TARPIT *tarpit, int kind, int family,
                  const unsigned char *net, const char *account,
                  unsigned char key[16]) {
  size_t account_len = kind == K_ACCOUNT && account ? strlen(account) : 0;
  size_t len = sizeof tarpit->secret + 2 + 16 + account_len;
  unsigned char *input = malloc(len);

  if (!input) {
    return -1;
  }

  memcpy(input, tarpit->secret, sizeof tarpit->secret);
  input[32] = (unsigned char)kind;
  input[33] = (unsigned char)family;
  memcpy(input + 34, net, 16);
  memcpy(input + 50, account ? account : "", account_len);
  unsigned char digest[32];
  size_t digest_len = 0;
  psa_status_t st = psa_hash_compute(PSA_ALG_SHA_256, input, len, digest,
                                     sizeof digest, &digest_len);

  free(input);
  if (st != PSA_SUCCESS) {
    return -1;
  }

  memcpy(key, digest, 16);
  unsigned set = (unsigned)digest[16] << 24 | (unsigned)digest[17] << 16 |
                 (unsigned)digest[18] << 8 | digest[19];
  return (int)(set % (unsigned)tarpit->nsets);
}

/* a request's keys into keys: 0, or -1 */
static int keys_of(const CSERVE_TARPIT *tarpit, int family,
                   const unsigned char *net, const char *account,
                   REQ_KEYS *keys) {
  unsigned char site[16] = {0};
  memcpy(site, net, SITE_BYTES);
  keys->n = family == 6 ? KEYS : KEYS - 1;
  keys->set[0] = key_of(tarpit, K_ACCOUNT, family, net, account, keys->key[0]);
  keys->set[1] = key_of(tarpit, K_NETWORK, family, net, NULL, keys->key[1]);
  keys->set[2] = keys->n > 2
                     ? key_of(tarpit, K_SITE, family, site, NULL, keys->key[2])
                     : 0;

  return keys->set[0] < 0 || keys->set[1] < 0 || keys->set[2] < 0 ? -1 : 0;
}

/* the failures a quiet stretch has taken off */
static void decay(ENTRY *entry, long now) {
  long drops =
      entry->fails > 0 ? (now - entry->last) / CSERVE_TARPIT_DECAY_MS : 0;
  if (drops > 0) {
    entry->fails = drops >= entry->fails ? 0 : entry->fails - (int)drops;
    entry->last += drops * CSERVE_TARPIT_DECAY_MS;
  }
}

/* the wait fails earn, past the free ones */
static long wait_for(int fails, int grace) {
  int counted = fails - grace;
  if (counted <= 0) {
    return 0;
  }

  if (counted - 1 >= 20) {
    return CSERVE_TARPIT_CAP_MS;
  }

  long ms = (long)CSERVE_TARPIT_BASE_MS << (counted - 1);
  return ms < CSERVE_TARPIT_CAP_MS ? ms : CSERVE_TARPIT_CAP_MS;
}

static ENTRY *find(CSERVE_TARPIT *tarpit, int set,
                   const unsigned char key[16]) {
  ENTRY *ways = tarpit->e + (size_t)set * WAYS;
  for (int i = 0; i < WAYS; i++) {
    if (ways[i].used && !memcmp(ways[i].key, key, 16)) {
      return &ways[i];
    }
  }

  return NULL;
}

/* key's entry, or a new one: a free one, else the one with the least
 * wait left (and of those, the fewest failures) */
static ENTRY *claim(CSERVE_TARPIT *tarpit, int set, const unsigned char key[16],
                    long now) {
  ENTRY *entry = find(tarpit, set, key);
  if (entry) {
    return entry;
  }

  ENTRY *ways = tarpit->e + (size_t)set * WAYS;
  ENTRY *pick = NULL;

  for (int i = 0; i < WAYS && !(pick && !pick->used); i++) {
    if (ways[i].used) {
      decay(&ways[i], now);
    }

    long left = ways[i].until > now ? ways[i].until - now : 0;
    long pick_left = pick && pick->until > now ? pick->until - now : 0;

    if (!pick || !ways[i].used || left < pick_left ||
        (left == pick_left && ways[i].fails < pick->fails)) {
      pick = &ways[i];
    }
  }

  *pick = (ENTRY){.used = 1};
  memcpy(pick->key, key, 16);
  return pick;
}

static long api_waiting(CSERVE_TARPIT *tarpit, int family,
                        const unsigned char *net, const char *account,
                        int extend) {
  REQ_KEYS keys;
  if (keys_of(tarpit, family, net, account, &keys) != 0) {
    return 0;
  }

  pthread_mutex_lock(&tarpit->lock);
  long now = tarpit->now();
  long left = 0;

  for (int i = 0; i < keys.n; i++) {
    ENTRY *entry = find(tarpit, keys.set[i], keys.key[i]);
    if (!entry || entry->until <= now) {
      continue;
    }

    if (extend && i < 2) { /* never the /48's (tarpit.h) */
      long until = entry->until + CSERVE_TARPIT_BASE_MS;
      entry->until = until < now + CSERVE_TARPIT_CAP_MS
                         ? until
                         : now + CSERVE_TARPIT_CAP_MS;
    }

    left = entry->until - now > left ? entry->until - now : left;
  }

  pthread_mutex_unlock(&tarpit->lock);
  return left;
}

static long api_failed(CSERVE_TARPIT *tarpit, int family,
                       const unsigned char *net, const char *account) {
  REQ_KEYS keys;
  if (keys_of(tarpit, family, net, account, &keys) != 0) {
    return CSERVE_TARPIT_BASE_MS; /* no key: at least the first step */
  }

  pthread_mutex_lock(&tarpit->lock);
  long now = tarpit->now();
  long left = 0;
  static const int GRACE[KEYS] = {0, CSERVE_TARPIT_PREFIX_FREE,
                                  CSERVE_TARPIT_SITE_FREE};

  for (int i = 0; i < keys.n; i++) {
    ENTRY *entry = claim(tarpit, keys.set[i], keys.key[i], now);
    decay(entry, now);
    entry->fails++;
    entry->last = now;
    long until = now + wait_for(entry->fails, GRACE[i]);

    entry->until = until > entry->until ? until : entry->until;
    left = entry->until - now > left ? entry->until - now : left;
  }

  pthread_mutex_unlock(&tarpit->lock);
  return left;
}

static void api_passed(CSERVE_TARPIT *tarpit, int family,
                       const unsigned char *net, const char *account) {
  unsigned char key[16];
  int set = key_of(tarpit, K_ACCOUNT, family, net, account, key);

  if (set < 0) {
    return;
  }

  pthread_mutex_lock(&tarpit->lock);
  ENTRY *entry = find(tarpit, set, key);

  if (entry) {
    *entry = (ENTRY){0};
  }

  pthread_mutex_unlock(&tarpit->lock);
}

CSERVE_TARPIT_API cserve_tarpit_api(CSERVE_TARPIT *tarpit) {
  return (CSERVE_TARPIT_API){.t = tarpit,
                             .waiting = api_waiting,
                             .failed = api_failed,
                             .passed = api_passed};
}
