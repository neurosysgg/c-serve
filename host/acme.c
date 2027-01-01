/* cserve-acme: certificates from an ACME server (RFC 8555), by HTTP-01,
 * for the names cserve serves (tls.h's --certs). Run it now and then (a
 * timer): each --name whose certificate is missing, ends within --days, isn't
 * the name's or its key's, or came from another --directory (a test server's)
 * gets a new one -- its own order, its own fresh P-256 key -- and the
 * rest are left alone. Its answers to the challenges go into --challenges
 * as files named by their token, which cserve's plain listener serves
 * (--acme-dir there); the certificate and its key go into
 * --certs/NAME/{cert,key}.pem, each written beside its place and renamed
 * into it, the key first, and the --directory it came from beside them
 * (issuer). It signals nobody: whatever runs it tells cserve
 * (SIGHUP) once it's done, so the account key never shares a process
 * with what faces the internet.
 *
 * Exit: 0 when every name has a certificate good for --days (one made
 * now or one already there), 1 when any doesn't, 2 for usage. */
/* setenv, mkdtemp, fsync: POSIX, not C11 */
#define _GNU_SOURCE
#include "acme.h"
#include "http.h"
#include "net.h"
#include "tls.h"

#include <mbedtls/x509_crt.h>
#include <psa/crypto.h>

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define NAMES_MAX 32
#define POLLS 60 /* a status asked again at most this many times */

typedef struct {
  const char *certs, *challenges;
  CSERVE_ACME_KEY account;
  CSERVE_ACME_DIRECTORY dir;
  char kid[CSERVE_ACME_URL];
  char nonce[256];
} CLIENT;

static int usage(void) {
  fprintf(stderr,
          "usage: cserve-acme --directory URL [--ca FILE] --account KEY\n"
          "       --certs DIR --challenges DIR --name NAME... [--days N]\n"
          "       [--force]\n");
  return 2;
}

/* the reply's Replay-Nonce kept for the next request, when it has one */
static void keep_nonce(CLIENT *client, const CSERVE_HTTP_REPLY *reply) {
  char fresh[256];
  if (cserve_http_reply_header(reply, "Replay-Nonce", fresh, sizeof fresh) &&
      cserve_acme_token_ok(fresh, strlen(fresh))) {
    memcpy(client->nonce, fresh, sizeof fresh);
  }
}

/* a GET of url: 0 with reply filled, or -1 with why in err */
static int get(const char *url, CSERVE_HTTP_REPLY *reply, char *err,
               size_t err_cap) {
  CSERVE_HTTP_REQ req = {.url = url, .agent = "c-serve-acme"};
  memset(reply, 0, sizeof *reply);
  return cserve_net_http(&req, reply, err, err_cap);
}

static int fresh_nonce(CLIENT *client, char *err, size_t err_cap) {
  CSERVE_HTTP_REPLY reply;
  if (get(client->dir.new_nonce, &reply, err, err_cap) != 0) {
    return -1;
  }

  client->nonce[0] = '\0';
  keep_nonce(client, &reply);
  free(reply.body);

  if (!client->nonce[0]) {
    snprintf(err, err_cap, "newNonce gave no Replay-Nonce");
    return -1;
  }

  return 0;
}

/* payload POSTed to url as a JWS (the account's kid once it has one, else
 * its JWK), a badNonce retried once with the nonce it came with: 0 with
 * reply filled (any status), or -1 with why in err */
static int post(CLIENT *client, const char *url, const char *payload,
                CSERVE_HTTP_REPLY *reply, char *err, size_t err_cap) {
  /* nothing of an earlier reply left in it, whichever way this returns */
  memset(reply, 0, sizeof *reply);
  for (int attempt = 0;; attempt++) {
    if (!client->nonce[0] && fresh_nonce(client, err, err_cap) != 0) {
      return -1;
    }

    char *jws =
        cserve_acme_jws(&client->account, client->kid[0] ? client->kid : NULL,
                        client->nonce, url, payload, err, err_cap);
    if (!jws) {
      return -1;
    }

    client->nonce[0] = '\0'; /* spent */
    static const char *const accept[] = {
        "Accept: application/pem-certificate-chain, application/json", NULL};
    CSERVE_HTTP_REQ req = {.method = "POST",
                           .url = url,
                           .content_type = "application/jose+json",
                           .body = jws,
                           .body_len = strlen(jws),
                           .headers = accept,
                           .agent = "c-serve-acme"};
    memset(reply, 0, sizeof *reply);
    int rc = cserve_net_http(&req, reply, err, err_cap);

    free(jws);
    if (rc != 0) {
      return -1;
    }

    keep_nonce(client, reply);
    CSERVE_ACME_PROBLEM problem;
    cserve_acme_problem(reply->body, &problem);

    if (reply->status == 400 && attempt == 0 &&
        !strcmp(problem.type, "urn:ietf:params:acme:error:badNonce")) {
      free(reply->body);
      memset(reply, 0, sizeof *reply);
      continue;
    }

    return 0;
  }
}

/* a reply that isn't status (nor 200 when ok200): -1 with the server's
 * problem in err */
static int expect(const CSERVE_HTTP_REPLY *reply, int status, int ok200,
                  const char *what, char *err, size_t err_cap) {
  if (reply->status == status || (ok200 && reply->status == 200)) {
    return 0;
  }

  CSERVE_ACME_PROBLEM problem;
  cserve_acme_problem(reply->body, &problem);
  snprintf(err, err_cap, "%s: %d %s%s%s", what, reply->status,
           problem.type[0] ? problem.type : "", problem.detail[0] ? ": " : "",
           problem.detail);

  return -1;
}

static int account(CLIENT *client, char *err, size_t err_cap) {
  CSERVE_HTTP_REPLY reply;
  if (post(client, client->dir.new_account, "{\"termsOfServiceAgreed\":true}",
           &reply, err, err_cap) != 0) {
    return -1;
  }

  int rc = expect(&reply, 201, 1, "newAccount", err, err_cap);
  if (rc == 0 && (!cserve_http_reply_header(&reply, "Location", client->kid,
                                            sizeof client->kid) ||
                  strncmp(client->kid, "https://", 8) != 0)) {
    snprintf(err, err_cap, "newAccount: no account URL in its Location");
    rc = -1;
  }

  free(reply.body);
  return rc;
}

static void pause_ms(long ms) {
  struct timespec span = {ms / 1000, ms % 1000 * 1000000L};
  nanosleep(&span, NULL);
}

/* how long the reply says to wait before asking again (Retry-After, in
 * seconds, 1-10), else a second */
static long retry_after(const CSERVE_HTTP_REPLY *reply) {
  char value[16];
  long seconds =
      cserve_http_reply_header(reply, "Retry-After", value, sizeof value)
          ? strtol(value, NULL, 10)
          : 1;
  return (seconds < 1 ? 1 : seconds > 10 ? 10 : seconds) * 1000;
}

/* path written whole (mode), synced: 0, or -1 with why in err */
static int write_file(const char *path, const char *text, size_t len,
                      mode_t mode, char *err, size_t err_cap) {
  int fd =
      open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, mode);
  ssize_t written = fd >= 0 ? write(fd, text, len) : -1;
  int ok = written == (ssize_t)len && fchmod(fd, mode) == 0 && fsync(fd) == 0;

  if (fd >= 0) {
    ok = close(fd) == 0 && ok;
  }

  if (!ok) {
    snprintf(err, err_cap, "%s: %s", path, strerror(errno ? errno : EIO));
    return -1;
  }

  return 0;
}

/* name's authorization (at url) answered and valid: 0, or -1 */
static int authorize(CLIENT *client, const char *url, const char *name,
                     char *err, size_t err_cap) {
  CSERVE_HTTP_REPLY reply;
  CSERVE_ACME_AUTHZ authz;

  if (post(client, url, "", &reply, err, err_cap) != 0) {
    return -1;
  }

  int rc = expect(&reply, 200, 0, "an authorization", err, err_cap);
  if (rc == 0) {
    rc = cserve_acme_authz(reply.body, &authz, err, err_cap);
  }

  free(reply.body);
  reply.body = NULL;

  if (rc != 0) {
    return -1;
  }

  if (strcmp(authz.name, name) != 0) {
    snprintf(err, err_cap, "an authorization for %s, not %s", authz.name, name);
    return -1;
  }

  if (!strcmp(authz.status, "valid")) {
    return 0;
  }

  char file[PATH_MAX];
  char answer[256];
  int answer_len = snprintf(answer, sizeof answer, "%s.%s", authz.token,
                            client->account.thumbprint);

  if (snprintf(file, sizeof file, "%s/%s", client->challenges, authz.token) >=
          (int)sizeof file ||
      write_file(file, answer, (size_t)answer_len, 0644, err, err_cap) != 0) {
    return -1;
  }

  /* the server is told to look, then asked until it has */
  rc = post(client, authz.url, "{}", &reply, err, err_cap);
  if (rc == 0) {
    rc = expect(&reply, 200, 0, "the challenge", err, err_cap);
    free(reply.body);
    reply.body = NULL;
  }

  for (int i = 0; rc == 0 && i < POLLS; i++) {
    if (post(client, url, "", &reply, err, err_cap) != 0) {
      rc = -1;
      break;
    }

    long wait = retry_after(&reply);
    rc = expect(&reply, 200, 0, "an authorization", err, err_cap);

    if (rc == 0) {
      rc = cserve_acme_authz(reply.body, &authz, err, err_cap);
    }

    free(reply.body);
    reply.body = NULL;

    if (rc == 0 && !strcmp(authz.status, "valid")) {
      break;
    }

    if (rc == 0 && strcmp(authz.status, "pending") != 0) {
      snprintf(err, err_cap, "%s's authorization: %s", name, authz.status);
      rc = -1;
    }

    else if (rc == 0 && i == POLLS - 1) {
      snprintf(err, err_cap, "%s's authorization: still pending", name);
      rc = -1;
    }

    else if (rc == 0) {
      pause_ms(wait);
    }
  }

  unlink(file);
  return rc;
}

/* the order at url asked until its status isn't was (and is want): 0 with
 * order filled, or -1 */
static int await_order(CLIENT *client, const char *url, const char *was,
                       const char *want, CSERVE_ACME_ORDER *order, char *err,
                       size_t err_cap) {
  for (int i = 0; i < POLLS; i++) {
    CSERVE_HTTP_REPLY reply;
    if (post(client, url, "", &reply, err, err_cap) != 0) {
      return -1;
    }

    long wait = retry_after(&reply);
    int rc = expect(&reply, 200, 0, "the order", err, err_cap);

    if (rc == 0) {
      rc = cserve_acme_order(reply.body, order, err, err_cap);
    }

    free(reply.body);
    if (rc != 0) {
      return -1;
    }

    if (!strcmp(order->status, want)) {
      return 0;
    }

    if (strcmp(order->status, was) != 0) {
      snprintf(err, err_cap, "the order: %s, not %s", order->status, want);
      return -1;
    }

    pause_ms(wait);
  }

  snprintf(err, err_cap, "the order: still %s", was);
  return -1;
}

/* the days name's certificate (certs/NAME/cert.pem) has left: < 0 when
 * there's none, or it doesn't parse */
static long days_left(const char *certs, const char *name) {
  char path[PATH_MAX];
  snprintf(path, sizeof path, "%s/%s/cert.pem", certs, name);
  mbedtls_x509_crt cert;
  mbedtls_x509_crt_init(&cert);

  long days = -1;
  if (access(path, R_OK) == 0 &&
      mbedtls_x509_crt_parse_file(&cert, path) == 0) {
    struct tm ends = {.tm_year = cert.valid_to.year - 1900,
                      .tm_mon = cert.valid_to.mon - 1,
                      .tm_mday = cert.valid_to.day,
                      .tm_hour = cert.valid_to.hour,
                      .tm_min = cert.valid_to.min,
                      .tm_sec = cert.valid_to.sec};
    time_t end = timegm(&ends);
    time_t now = time(NULL);

    days = end > now ? (long)((end - now) / 86400) : 0;
  }

  mbedtls_x509_crt_free(&cert);
  return days;
}

/* a name's files, in certs/NAME */
typedef struct {
  char dir[PATH_MAX];
  char key[PATH_MAX + 16], cert[PATH_MAX + 16];
  char new_key[PATH_MAX + 16], new_cert[PATH_MAX + 16];
  char issuer[PATH_MAX + 16]; /* the --directory the pair came from */
} PLACES;

static void places(PLACES *at, const char *certs, const char *name) {
  snprintf(at->dir, sizeof at->dir, "%s/%s", certs, name);
  snprintf(at->key, sizeof at->key, "%s/key.pem", at->dir);
  snprintf(at->cert, sizeof at->cert, "%s/cert.pem", at->dir);
  snprintf(at->new_key, sizeof at->new_key, "%s/key.pem.new", at->dir);
  snprintf(at->new_cert, sizeof at->new_cert, "%s/cert.pem.new", at->dir);
  snprintf(at->issuer, sizeof at->issuer, "%s/issuer", at->dir);
}

/* whether name's pair can be kept, its days apart: one a server would
 * serve, from directory; else 0 with why in err */
static int keepable(const char *certs, const char *name, const char *directory,
                    char *err, size_t err_cap) {
  PLACES at;
  places(&at, certs, name);

  if (!cserve_tls_pair_ok(at.cert, at.key, name, err, err_cap)) {
    return 0;
  }

  char from[CSERVE_ACME_URL] = "";
  FILE *file = fopen(at.issuer, "re");

  if (file) {
    if (!fgets(from, sizeof from, file)) {
      from[0] = '\0';
    }

    (void)fclose(file);
  }

  from[strcspn(from, "\n")] = '\0';
  if (strcmp(from, directory) != 0) {
    snprintf(err, err_cap, "from %s", from[0] ? from : "nobody knows where");
    return 0;
  }

  return 1;
}

/* name's certificate got for key and left at at->new_cert: 0, or -1 */
static int order_cert(CLIENT *client, const char *name, CSERVE_ACME_KEY *key,
                      const PLACES *at, char *err, size_t err_cap) {
  char payload[400];
  snprintf(payload, sizeof payload,
           "{\"identifiers\":[{\"type\":\"dns\",\"value\":\"%s\"}]}", name);
  CSERVE_HTTP_REPLY reply;

  if (post(client, client->dir.new_order, payload, &reply, err, err_cap) != 0) {
    return -1;
  }

  char url[CSERVE_ACME_URL];
  CSERVE_ACME_ORDER order;
  int rc = expect(&reply, 201, 0, "newOrder", err, err_cap);

  if (rc == 0) {
    rc = cserve_acme_order(reply.body, &order, err, err_cap);
  }

  if (rc == 0 &&
      (!cserve_http_reply_header(&reply, "Location", url, sizeof url) ||
       strncmp(url, "https://", 8) != 0)) {
    snprintf(err, err_cap, "newOrder: no order URL in its Location");
    rc = -1;
  }

  free(reply.body);
  for (int i = 0; rc == 0 && i < order.nauthz; i++) {
    rc = authorize(client, order.authz[i], name, err, err_cap);
  }

  if (rc == 0 && strcmp(order.status, "ready") != 0) {
    rc = await_order(client, url, "pending", "ready", &order, err, err_cap);
  }

  if (rc != 0) {
    return -1;
  }

  char csr[1500];
  char finalize[1600];
  rc = cserve_acme_csr(key, name, csr, sizeof csr, err, err_cap);

  if (rc == 0) {
    snprintf(finalize, sizeof finalize, "{\"csr\":\"%s\"}", csr);
    rc = post(client, order.finalize, finalize, &reply, err, err_cap);

    if (rc == 0) {
      rc = expect(&reply, 200, 0, "finalize", err, err_cap);
      free(reply.body);
    }
  }

  if (rc == 0) {
    rc = await_order(client, url, "processing", "valid", &order, err, err_cap);
  }

  if (rc == 0 && !order.certificate[0]) {
    snprintf(err, err_cap, "the order is valid but names no certificate");
    rc = -1;
  }

  reply.body = NULL;
  if (rc == 0) {
    rc = post(client, order.certificate, "", &reply, err, err_cap);
  }

  if (rc == 0) {
    rc = expect(&reply, 200, 0, "the certificate", err, err_cap);
  }

  if (rc == 0) {
    rc = write_file(at->new_cert, reply.body, reply.len, 0644, err, err_cap);
  }

  free(reply.body);
  return rc;
}

/* name's certificate got and put in place: 0, or -1 with why in err. What
 * this disk can refuse, it refuses before an order is made: the ACME server
 * counts those. */
static int issue(CLIENT *client, const char *name, const char *directory,
                 char *err, size_t err_cap) {
  PLACES at;
  places(&at, client->certs, name);

  if (mkdir(at.dir, 0755) != 0 && errno != EEXIST) {
    snprintf(err, err_cap, "%s: %s", at.dir, strerror(errno));
    return -1;
  }

  /* the certificate's key: new each time, never the account's. It is 0640:
   * the server reading it runs as another user than this, so the
   * directory's group says who reads it, and the account key (0600) stays
   * this process's alone */
  CSERVE_ACME_KEY key;
  if (cserve_acme_key_new(&key, err, err_cap) != 0) {
    (void)rmdir(at.dir);
    return -1;
  }

  char issuer[CSERVE_ACME_URL + 1];
  int issuer_len = snprintf(issuer, sizeof issuer, "%s\n", directory);
  int rc = write_file(at.new_key, key.pem, strlen(key.pem), 0640, err, err_cap);

  if (rc == 0) {
    rc = order_cert(client, name, &key, &at, err, err_cap);
  }

  /* what came is looked at before it replaces a pair that works */
  if (rc == 0 &&
      !cserve_tls_pair_ok(at.new_cert, at.new_key, name, err, err_cap)) {
    rc = -1;
  }

  /* renamed in, the key first, so a reload between the two sees a pair that
   * doesn't match and keeps the one the name had (tls.h); so does the next
   * run of this, and gets another */
  if (rc == 0 &&
      (rename(at.new_key, at.key) != 0 || rename(at.new_cert, at.cert) != 0)) {
    snprintf(err, err_cap, "%s: %s", at.dir, strerror(errno));
    rc = -1;
  }

  if (rc == 0) {
    rc = write_file(at.issuer, issuer, (size_t)issuer_len, 0644, err, err_cap);
  }

  cserve_acme_key_free(&key);
  if (rc != 0) {
    (void)unlink(at.new_key);
    (void)unlink(at.new_cert);
    (void)rmdir(at.dir); /* only a name that has nothing yet */
  }

  return rc;
}

int main(int argc, char **argv) {
  const char *directory = NULL;
  const char *ca = NULL;
  const char *account_path = NULL;
  const char *names[NAMES_MAX];
  int nnames = 0;
  int force = 0;
  long days = 30;
  CLIENT client = {0};

  for (int i = 1; i < argc; i++) {
    const char *arg = argv[i];
    int more = i + 1 < argc;

    if (!strcmp(arg, "--directory") && more) {
      directory = argv[++i];
    }

    else if (!strcmp(arg, "--ca") && more) {
      ca = argv[++i];
    }

    else if (!strcmp(arg, "--account") && more) {
      account_path = argv[++i];
    }

    else if (!strcmp(arg, "--certs") && more) {
      client.certs = argv[++i];
    }

    else if (!strcmp(arg, "--challenges") && more) {
      client.challenges = argv[++i];
    }

    else if (!strcmp(arg, "--name") && more && nnames < NAMES_MAX &&
             cserve_tls_name_ok(argv[i + 1], strlen(argv[i + 1]))) {
      names[nnames++] = argv[++i];
    }

    else if (!strcmp(arg, "--days") && more) {
      char *end;
      days = strtol(argv[++i], &end, 10);

      if (*end || days < 1 || days > 365) {
        return usage();
      }
    }

    else if (!strcmp(arg, "--force")) {
      force = 1;
    }

    else {
      return usage();
    }
  }

  if (!directory || !account_path || !client.certs || !client.challenges ||
      !nnames || strncmp(directory, "https://", 8) != 0 ||
      strlen(directory) >= CSERVE_ACME_URL - 1) {
    return usage();
  }

  /* the ACME server's CA, for a test's (Pebble's): the process's bundle */
  if (ca && setenv("SSL_CERT_FILE", ca, 1) != 0) {
    return 1;
  }

  /* mbedtls 4 reads an EC certificate through PSA: without it, every
   * certificate on disk would look missing and be issued again */
  if (psa_crypto_init() != PSA_SUCCESS) {
    fprintf(stderr, "cserve-acme: the crypto library didn't start\n");
    return 1;
  }

  char err[600] = "";
  int todo[NAMES_MAX];
  int any = 0;

  for (int i = 0; i < nnames; i++) {
    long left = days_left(client.certs, names[i]);
    todo[i] = force || left < days;

    if (!todo[i] &&
        !keepable(client.certs, names[i], directory, err, sizeof err)) {
      printf("%s: %ld days left, but not kept: %s\n", names[i], left, err);
      todo[i] = 1;
    }

    any |= todo[i];

    if (!todo[i]) {
      printf("%s: %ld days left, kept\n", names[i], left);
    }
  }

  if (!any) {
    return 0;
  }

  /* the account's key: made the first time (0600, never overwritten), beside
   * its place, so a run cut short leaves none rather than half of one */
  if (access(account_path, F_OK) != 0) {
    CSERVE_ACME_KEY key;
    char fresh[PATH_MAX];
    snprintf(fresh, sizeof fresh, "%s.new", account_path);

    if (cserve_acme_key_new(&key, err, sizeof err) != 0 ||
        write_file(fresh, key.pem, strlen(key.pem), 0600, err, sizeof err) !=
            0) {
      fprintf(stderr, "cserve-acme: the account key: %s\n", err);
      return 1;
    }

    cserve_acme_key_free(&key);
    if (rename(fresh, account_path) != 0) {
      fprintf(stderr, "cserve-acme: %s: %s\n", account_path, strerror(errno));
      return 1;
    }
  }

  if (cserve_acme_key_load(&client.account, account_path, err, sizeof err) !=
      0) {
    fprintf(stderr, "cserve-acme: %s\n", err);
    return 1;
  }

  CSERVE_HTTP_REPLY reply;
  int rc = get(directory, &reply, err, sizeof err);

  if (rc == 0) {
    rc = reply.status == 200
             ? cserve_acme_directory(reply.body, &client.dir, err, sizeof err)
             : (snprintf(err, sizeof err, "the directory: %d", reply.status),
                -1);
    free(reply.body);
  }

  if (rc != 0 || account(&client, err, sizeof err) != 0) {
    fprintf(stderr, "cserve-acme: %s: %s\n", directory, err);
    cserve_acme_key_free(&client.account);
    return 1;
  }

  int failed = 0;
  for (int i = 0; i < nnames; i++) {
    if (!todo[i]) {
      continue;
    }

    err[0] = '\0';
    if (issue(&client, names[i], directory, err, sizeof err) != 0) {
      fprintf(stderr, "cserve-acme: %s: %s\n", names[i], err);
      failed = 1;
    }

    else {
      printf("%s: issued, %ld days left\n", names[i],
             days_left(client.certs, names[i]));
    }
  }

  cserve_acme_key_free(&client.account);
  cserve_net_idle_close();
  return failed;
}
