/* ACME's shared parts (acme.h) */
#include "acme.h"

int cserve_acme_token_ok(const char *token, size_t len) {
  if (len == 0 || len > 128) {
    return 0;
  }

  for (size_t i = 0; i < len; i++) {
    char ch = token[i];
    if (!((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') ||
          (ch >= '0' && ch <= '9') || ch == '-' || ch == '_')) {
      return 0;
    }
  }

  return 1;
}
