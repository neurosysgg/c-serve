#include "text.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

int cserve_language_of(const CSERVE_LANGUAGES *langs, const char *tag) {
  for (int i = 0; tag && i < langs->n; i++) {
    if (!strcmp(langs->tags[i], tag)) {
      return i;
    }
  }

  return -1;
}

static int blank(const char *text) {
  for (; *text; text++) {
    if (*text != ' ' && *text != '\t' && *text != '\n' && *text != '\r') {
      return 0;
    }
  }

  return 1;
}

int cserve_texts_complete(const CSERVE_TEXT *const *texts, int ntexts,
                          int nlangs, char *err, size_t err_cap) {
  for (int i = 0; i < ntexts; i++) {
    for (int lang = 0; lang < nlangs && lang < CSERVE_LANG_MAX; lang++) {
      const char *words = texts[i]->in[lang];
      if (texts[i]->kind != CSERVE_TR_CATALOG || !words || blank(words)) {
        snprintf(err, err_cap,
                 "entry %d of the catalog has no words in "
                 "language %d (\"%s\" in the first)",
                 i, lang, texts[i]->in[0] ? texts[i]->in[0] : "");
        return -1;
      }
    }
  }

  return 0;
}

const CSERVE_TR *cserve_verbatim(CSERVE_ARENA *arena, const char *text) {
  CSERVE_TR *tr = cserve_arena_alloc(arena, sizeof *tr);
  if (!tr) {
    static const CSERVE_TR NONE = {.kind = CSERVE_TR_VERBATIM, .s = ""};
    return &NONE;
  }

  tr->kind = CSERVE_TR_VERBATIM;
  tr->s = cserve_arena_strdup(arena, text);
  return tr;
}

const CSERVE_TR *cserve_joined_(CSERVE_ARENA *arena, const char *glue, ...) {
  va_list ap;
  int nparts = 0;

  va_start(ap, glue);
  while (va_arg(ap, const CSERVE_TR *)) {
    nparts++;
  }

  va_end(ap);
  CSERVE_TR *tr = cserve_arena_alloc(arena, sizeof *tr);
  const CSERVE_TR **parts =
      cserve_arena_alloc(arena, (size_t)(nparts ? nparts : 1) * sizeof *parts);

  if (!tr || !parts) {
    static const CSERVE_TR NONE = {.kind = CSERVE_TR_VERBATIM, .s = ""};
    return &NONE;
  }

  va_start(ap, glue);
  for (int i = 0; i < nparts; i++) {
    parts[i] = va_arg(ap, const CSERVE_TR *);
  }

  va_end(ap);
  tr->kind = CSERVE_TR_JOINED;
  tr->s = cserve_arena_strdup(arena, glue);
  tr->parts = parts;
  tr->n = nparts;

  return tr;
}

const CSERVE_TR *cserve_phrase_(CSERVE_ARENA *arena, const CSERVE_TEXT *entry,
                                ...) {
  static const CSERVE_TR NONE = {.kind = CSERVE_TR_VERBATIM, .s = ""};
  va_list ap;
  int nargs = 0;

  va_start(ap, entry);
  while (va_arg(ap, const char *)) {
    nargs++;
  }

  va_end(ap);
  if (nargs % 2 || entry->kind != CSERVE_TR_CATALOG) {
    cserve_arena_fail(arena,
                      "a phrase is a catalog entry and name, value pairs "
                      "(\"%s\")",
                      entry->in[0] ? entry->in[0] : "");
    return &NONE;
  }

  CSERVE_TR *tr = cserve_arena_alloc(arena, sizeof *tr);
  const char **args =
      cserve_arena_alloc(arena, (size_t)(nargs ? nargs : 1) * sizeof *args);

  if (!tr || !args) {
    return &NONE;
  }

  va_start(ap, entry);
  for (int i = 0; i < nargs; i++) {
    args[i] = cserve_arena_strdup(arena, va_arg(ap, const char *));
  }

  va_end(ap);
  tr->kind = CSERVE_TR_PHRASE;
  tr->base = entry;
  tr->args = args;
  tr->n = nargs / 2;

  return tr;
}

/* a growing string in the arena */
typedef struct {
  CSERVE_ARENA *a;
  char *s;
  size_t len, cap;
} STR;

static void add(STR *str, const char *text, size_t len) {
  if (str->len + len + 1 > str->cap) {
    size_t cap = str->cap ? str->cap * 2 : 64;
    while (cap < str->len + len + 1) {
      cap *= 2;
    }

    char *grown = cserve_arena_alloc(str->a, cap);
    if (!grown) {
      return;
    }

    if (str->len) {
      memcpy(grown, str->s, str->len);
    }

    str->s = grown;
    str->cap = cap;
  }

  memcpy(str->s + str->len, text, len);
  str->len += len;
  str->s[str->len] = '\0';
}

static int name_start(int ch) { return ch >= 'a' && ch <= 'z'; }

static int name_char(int ch) {
  return name_start(ch) || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9');
}

/* pattern with tr's values in it, into str: 0, or -1 failed into arena */
static int format(CSERVE_ARENA *arena, const CSERVE_TR *tr, const char *pattern,
                  STR *str) {
  unsigned used = 0; /* a bit per value */
  if (tr->n > 32) {
    cserve_arena_fail(arena, "a phrase with more than 32 values");
    return -1;
  }

  for (const char *cur = pattern; *cur;) {
    size_t plain = strcspn(cur, "{}'");
    add(str, cur, plain);
    cur += plain;

    if (!*cur) {
      break;
    }

    if (*cur == '\'') {
      cserve_arena_fail(arena,
                        "'%s' has an apostrophe, which ICU reads as "
                        "quoting: write \xe2\x80\x99",
                        pattern);
      return -1;
    }

    const char *name = cur + 1;
    const char *name_end = name;

    while (name_char((unsigned char)*name_end)) {
      name_end++;
    }

    if (*cur == '}' || !name_start((unsigned char)*name) || *name_end != '}') {
      cserve_arena_fail(arena, "'%s' has a brace that isn't a {name}", pattern);
      return -1;
    }

    int found = -1;
    for (int i = 0; i < tr->n && found < 0; i++) {
      if (strlen(tr->args[2 * i]) == (size_t)(name_end - name) &&
          !memcmp(tr->args[2 * i], name, (size_t)(name_end - name))) {
        found = i;
      }
    }

    if (found < 0) {
      cserve_arena_fail(arena, "'%s' uses {%.*s}, and nothing was bound to it",
                        pattern, (int)(name_end - name), name);
      return -1;
    }

    used |= 1u << found;
    add(str, tr->args[2 * found + 1], strlen(tr->args[2 * found + 1]));
    cur = name_end + 1;
  }

  for (int i = 0; i < tr->n; i++) {
    if (!(used & (1u << i))) {
      cserve_arena_fail(arena, "'%s' doesn't use the %s it was given", pattern,
                        tr->args[2 * i]);
      return -1;
    }
  }

  return 0;
}

static int resolve(CSERVE_ARENA *arena, const CSERVE_TR *tr, int lang, STR *str,
                   int depth) {
  if (depth > 32) {
    cserve_arena_fail(arena, "a translatable nested past 32");
    return -1;
  }

  switch (tr->kind) {
  case CSERVE_TR_VERBATIM:
    add(str, tr->s, strlen(tr->s));
    return 0;
  case CSERVE_TR_JOINED:
    for (int i = 0; i < tr->n; i++) {
      if (i) {
        add(str, tr->s, strlen(tr->s));
      }

      if (resolve(arena, tr->parts[i], lang, str, depth + 1) != 0) {
        return -1;
      }
    }

    return 0;
  case CSERVE_TR_CATALOG:
  case CSERVE_TR_PHRASE: {
    const CSERVE_TR *entry = tr->kind == CSERVE_TR_PHRASE ? tr->base : tr;
    const char *words =
        lang >= 0 && lang < CSERVE_LANG_MAX ? entry->in[lang] : NULL;

    if (lang < 0) {
      cserve_arena_fail(arena, "\"%s\" was rendered with no language in scope",
                        entry->in[0] ? entry->in[0] : "");
      return -1;
    }

    if (!words) {
      cserve_arena_fail(arena, "\"%s\" has no words in language %d",
                        entry->in[0] ? entry->in[0] : "", lang);
      return -1;
    }

    if (tr->kind == CSERVE_TR_CATALOG) {
      add(str, words, strlen(words));
      return 0;
    }

    return format(arena, tr, words, str);
  }
  }

  cserve_arena_fail(arena, "a translatable of no kind");
  return -1;
}

const char *cserve_tr_in(CSERVE_ARENA *arena, const CSERVE_TR *tr, int lang) {
  if (tr->kind == CSERVE_TR_CATALOG && lang >= 0 && lang < CSERVE_LANG_MAX &&
      tr->in[lang]) {
    return tr->in[lang];
  }

  if (tr->kind == CSERVE_TR_VERBATIM) {
    return tr->s;
  }

  STR str = {.a = arena};
  if (resolve(arena, tr, lang, &str, 0) != 0 || !str.s) {
    return "";
  }

  return str.s;
}
