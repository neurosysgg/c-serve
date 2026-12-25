#ifndef CSERVE_FUZZ_H
#define CSERVE_FUZZ_H

/* libFuzzer harnesses for the parsers that read what other programs
 * write (`make FUZZ=1 fuzz-NAME`, tools/fuzz.py, which documents them).
 * Each tools/fuzz/NAME.c is one LLVMFuzzerTestOneInput; the input is cut
 * into NUL-separated parts where a parser takes several strings. */

#define _GNU_SOURCE /* strdup, strsep under -std=c11 */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* libFuzzer's entry, each target's one function */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

/* a property of the parser's that the input broke: says which (the
 * first line tools/fuzz.py --triage groups by), then crashes */
#define FUZZ_CHECK(cond, ...)                                                  \
  do {                                                                         \
    if (!(cond)) {                                                             \
      fprintf(stderr, "check failed: " __VA_ARGS__);                           \
      fprintf(stderr, "\n");                                                   \
      abort();                                                                 \
    }                                                                          \
  } while (0)

/* data cut at NUL bytes into up to nparts malloc'd strings (the last takes the
 * rest, NULs and all cut off at its first); missing ones are "". Free
 * with fuzz_free(). */
static inline void fuzz_split(const uint8_t *data, size_t size, char **part,
                              int nparts) {
  size_t at = 0;
  for (int i = 0; i < nparts; i++) {
    size_t end = at;
    while (end < size && data[end] != 0) {
      end++;
    }

    part[i] = malloc(end - at + 1);
    memcpy(part[i], data + at, end - at);
    part[i][end - at] = '\0';
    at = end < size ? end + 1 : size;
  }
}

static inline void fuzz_free(char **part, int nparts) {
  for (int i = 0; i < nparts; i++) {
    free(part[i]);
  }
}

/* the whole input as one string (cut at its first NUL) */
static inline char *fuzz_str(const uint8_t *data, size_t size) {
  char *text = malloc(size + 1);
  memcpy(text, data, size);
  text[size] = '\0';

  return text;
}

/* text[0..len) is well-formed UTF-8 */
static inline int fuzz_utf8_ok(const char *text, size_t len) {
  const unsigned char *bytes = (const unsigned char *)text;
  for (size_t i = 0; i < len;) {
    unsigned char lead = bytes[i];
    size_t char_len = lead < 0x80                    ? 1
                      : lead >= 0xc2 && lead <= 0xdf ? 2
                      : lead >= 0xe0 && lead <= 0xef ? 3
                      : lead >= 0xf0 && lead <= 0xf4 ? 4
                                                     : 0;

    if (!char_len || i + char_len > len) {
      return 0;
    }

    for (size_t k = 1; k < char_len; k++) {
      if ((bytes[i + k] & 0xc0) != 0x80) {
        return 0;
      }
    }

    i += char_len;
  }

  return 1;
}

#endif
