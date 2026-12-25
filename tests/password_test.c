/* kit/password.c: a PBKDF2 digest read as phpanta's PasswordHash reads
 * it, and a password matched against it -- every case's answer is
 * Phpanta's own (data/goldens.h); bcrypt, which PHP alone still reads,
 * is no digest here */
#include "password.h"

#include "data/goldens.h"
#include "test.h"

#include <stdio.h>
#include <string.h>

#define COUNT(array) (sizeof(array) / sizeof *(array))

static void test_goldens(void) {
  int bad = 0;
  for (size_t i = 0; i < COUNT(GOLD_PASSWORD); i++) {
    const char *digest = GOLD_PASSWORD[i].digest;
    const char *password = GOLD_PASSWORD[i].password;
    int valid = cserve_password_valid(digest);
    int match = cserve_password_matches(digest, password, strlen(password));

    if (valid != GOLD_PASSWORD[i].valid || match != GOLD_PASSWORD[i].match) {
      printf("    %s / %s: valid %d match %d\n", digest, password, valid,
             match);
      bad++;
    }
  }

  CSERVE_TEST_ASSERT(!bad,
                     "digests and passwords as PasswordHash decides (%zu)",
                     COUNT(GOLD_PASSWORD));
}

static void test_unmatchable(void) {
  const char *digest = cserve_password_unmatchable();
  CSERVE_TEST_ASSERT(
      cserve_password_valid(digest) &&
          !strncmp(digest, "$pbkdf2-sha256$600000$", 22) &&
          !cserve_password_matches(digest, "", 0) &&
          !cserve_password_matches(digest, digest, strlen(digest)),
      "the unmatchable digest is a real one at the default cost, matching "
      "nothing");
  CSERVE_TEST_ASSERT(!cserve_password_matches(NULL, "x", 1),
                     "no digest matches nothing");
}

int main(void) {
  printf("password_test\n");
  test_goldens();
  test_unmatchable();

  return cserve_test_summary();
}
