#include "arena.h"

#include <stdalign.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHUNK 16384

typedef struct CHUNK_HEAD {
  struct CHUNK_HEAD *next;
  size_t used, cap;
  alignas(max_align_t) unsigned char data[];
} CHUNK_HEAD;

struct CSERVE_ARENA {
  CHUNK_HEAD *head;
  char error[512];
  int failed;
};

CSERVE_ARENA *cserve_arena_new(void) { return calloc(1, sizeof(CSERVE_ARENA)); }

void cserve_arena_free(CSERVE_ARENA *arena) {
  if (!arena) {
    return;
  }

  for (CHUNK_HEAD *chunk = arena->head, *next; chunk; chunk = next) {
    next = chunk->next;
    free(chunk);
  }

  free(arena);
}

void *cserve_arena_alloc(CSERVE_ARENA *arena, size_t len) {
  const size_t align = alignof(max_align_t);
  if (len > ((size_t)-1 >> 1)) {
    cserve_arena_fail(arena, "an allocation of %zu bytes", len);
    return NULL;
  }

  len = len ? (len + align - 1) / align * align : align;
  CHUNK_HEAD *chunk = arena->head;

  if (!chunk || chunk->cap - chunk->used < len) {
    size_t cap = len > CHUNK ? len : CHUNK;
    if (!(chunk = malloc(sizeof *chunk + cap))) {
      cserve_arena_fail(arena, "out of memory (%zu bytes)", len);
      return NULL;
    }

    chunk->used = 0;
    chunk->cap = cap;

    /* a big one goes behind the current chunk, which keeps its room */
    if (arena->head && cap > CHUNK) {
      chunk->next = arena->head->next;
      arena->head->next = chunk;
    }

    else {
      chunk->next = arena->head;
      arena->head = chunk;
    }
  }

  void *room = chunk->data + chunk->used;
  chunk->used += len;
  memset(room, 0, len);

  return room;
}

char *cserve_arena_strndup(CSERVE_ARENA *arena, const char *text, size_t len) {
  char *copy = len < (size_t)-1 ? cserve_arena_alloc(arena, len + 1) : NULL;
  if (!copy) {
    return "";
  }

  memcpy(copy, text, len);
  return copy;
}

char *cserve_arena_strdup(CSERVE_ARENA *arena, const char *text) {
  return cserve_arena_strndup(arena, text, strlen(text));
}

char *cserve_arena_printf(CSERVE_ARENA *arena, const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  int len = vsnprintf(NULL, 0, fmt, ap);
  va_end(ap);
  char *text = len >= 0 ? cserve_arena_alloc(arena, (size_t)len + 1) : NULL;

  if (!text) {
    if (len < 0) {
      cserve_arena_fail(arena, "an unformattable \"%s\"", fmt);
    }

    return "";
  }

  va_start(ap, fmt);
  vsnprintf(text, (size_t)len + 1, fmt, ap);
  va_end(ap);

  return text;
}

void cserve_arena_fail(CSERVE_ARENA *arena, const char *fmt, ...) {
  if (arena->failed) {
    return;
  }

  arena->failed = 1;
  va_list ap;

  va_start(ap, fmt);
  vsnprintf(arena->error, sizeof arena->error, fmt, ap);
  va_end(ap);
}

const char *cserve_arena_error(const CSERVE_ARENA *arena) {
  return arena->failed ? arena->error : NULL;
}
