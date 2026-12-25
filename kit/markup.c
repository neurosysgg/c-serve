#include "markup.h"

#include "html.h"

#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

typedef enum { N_ELEMENT, N_TEXT, N_TR, N_FRAGMENT, N_DOCUMENT } KIND;

typedef struct {
  const CSERVE_ATTR *attr;
  const char *value;   /* or */
  const CSERVE_TR *tr; /* or neither: written bare */
} ATTRV;

struct CSERVE_NODE {
  KIND kind;
  const CSERVE_TAG *tag; /* an element's */
  const ATTRV *attrs;    /* an element's, in the order set */
  int nattrs;
  const CSERVE_NODE *const *kids; /* an element's, a fragment's */
  int nkids;
  const char *s;           /* a text's */
  const CSERVE_TR *tr;     /* a translatable's */
  const CSERVE_NODE *html; /* a document's */
};

static CSERVE_NODE NOTHING = {.kind = N_FRAGMENT};

CSERVE_NODE *cserve_nothing(void) { return &NOTHING; }

static CSERVE_NODE *node(CSERVE_ARENA *arena, KIND kind) {
  CSERVE_NODE *made = cserve_arena_alloc(arena, sizeof *made);
  if (!made) {
    return &NOTHING;
  }

  made->kind = kind;
  return made;
}

CSERVE_NODE *cserve_el(CSERVE_ARENA *arena, const CSERVE_TAG *tag) {
  CSERVE_NODE *made = node(arena, N_ELEMENT);
  if (made != &NOTHING) {
    made->tag = tag;
  }

  return made;
}

/* elem's copy (its arrays shared until a builder replaces one) */
static CSERVE_NODE *copy(CSERVE_ARENA *arena, const CSERVE_NODE *elem,
                         const char *what) {
  if (elem->kind != N_ELEMENT) {
    if (elem != &NOTHING) {
      cserve_arena_fail(arena, "%s on a node that isn't an element", what);
    }

    return &NOTHING;
  }

  CSERVE_NODE *made = cserve_arena_alloc(arena, sizeof *made);
  if (!made) {
    return &NOTHING;
  }

  *made = *elem;
  return made;
}

/* elem with entry set: where an attribute of its name was, or last;
 * entry.attr NULL after the name: taken away */
static CSERVE_NODE *set(CSERVE_ARENA *arena, const CSERVE_NODE *elem,
                        const CSERVE_ATTR *attr, ATTRV entry, int remove) {
  CSERVE_NODE *made = copy(arena, elem, "an attribute");
  if (made == &NOTHING) {
    return made;
  }

  ATTRV *attrs =
      cserve_arena_alloc(arena, (size_t)(elem->nattrs + 1) * sizeof *attrs);
  if (!attrs) {
    return &NOTHING;
  }

  int count = 0;
  int placed = 0;

  for (int i = 0; i < elem->nattrs; i++) {
    if (strcmp(elem->attrs[i].attr->name, attr->name)) {
      attrs[count++] = elem->attrs[i];
    }

    else if (!remove && !placed) {
      attrs[count++] = entry;
      placed = 1;
    }
  }

  if (!remove && !placed) {
    attrs[count++] = entry;
  }

  made->attrs = attrs;
  made->nattrs = count;
  return made;
}

CSERVE_NODE *cserve_attr(CSERVE_ARENA *arena, const CSERVE_NODE *elem,
                         const CSERVE_ATTR *attr, const char *value) {
  return set(arena, elem, attr,
             (ATTRV){.attr = attr, .value = cserve_arena_strdup(arena, value)},
             0);
}

CSERVE_NODE *cserve_attr_tr(CSERVE_ARENA *arena, const CSERVE_NODE *elem,
                            const CSERVE_ATTR *attr, const CSERVE_TR *value) {
  return set(arena, elem, attr, (ATTRV){.attr = attr, .tr = value}, 0);
}

CSERVE_NODE *cserve_attr_bool(CSERVE_ARENA *arena, const CSERVE_NODE *elem,
                              const CSERVE_ATTR *attr, int on) {
  return set(arena, elem, attr, (ATTRV){.attr = attr}, !on);
}

/* the NULL-terminated nodes in ap, after the nbefore in before, as one array */
static const CSERVE_NODE *const *gather(CSERVE_ARENA *arena,
                                        const CSERVE_NODE *const *before,
                                        int nbefore, va_list ap, int *total) {
  va_list count;
  va_copy(count, ap);
  int more = 0;

  while (va_arg(count, const CSERVE_NODE *)) {
    more++;
  }

  va_end(count);
  const CSERVE_NODE **kids =
      cserve_arena_alloc(arena, (size_t)(nbefore + more + 1) * sizeof *kids);

  if (!kids) {
    *total = 0;
    return NULL;
  }

  if (nbefore) {
    memcpy(kids, before, (size_t)nbefore * sizeof *kids);
  }

  for (int i = 0; i < more; i++) {
    kids[nbefore + i] = va_arg(ap, const CSERVE_NODE *);
  }

  *total = nbefore + more;
  return kids;
}

/* whether tag may hold anything: 0, or -1 failed into a */
static int may_hold(CSERVE_ARENA *arena, const CSERVE_TAG *tag) {
  if (tag->flags & CSERVE_TAG_VOID) {
    cserve_arena_fail(
        arena, "<%s> is a void element and cannot contain anything", tag->name);
    return -1;
  }

  if (tag->flags & CSERVE_TAG_RAW_TEXT) {
    cserve_arena_fail(arena,
                      "<%s> holds raw text, which a browser reads without "
                      "decoding; give it a src instead",
                      tag->name);
    return -1;
  }

  return 0;
}

CSERVE_NODE *cserve_containing_(CSERVE_ARENA *arena, const CSERVE_NODE *elem,
                                ...) {
  CSERVE_NODE *made = copy(arena, elem, "children");
  if (made == &NOTHING || may_hold(arena, elem->tag) != 0) {
    return &NOTHING;
  }

  va_list ap;
  va_start(ap, elem);
  const CSERVE_NODE *const *kids =
      gather(arena, elem->kids, elem->nkids, ap, &made->nkids);

  va_end(ap);
  if (!kids) {
    return &NOTHING;
  }

  made->kids = kids;
  return made;
}

CSERVE_NODE *cserve_text(CSERVE_ARENA *arena, const char *text) {
  CSERVE_NODE *made = node(arena, N_TEXT);
  if (made != &NOTHING) {
    made->s = cserve_arena_strdup(arena, text);
  }

  return made;
}

CSERVE_NODE *cserve_tr(CSERVE_ARENA *arena, const CSERVE_TR *tr) {
  CSERVE_NODE *made = node(arena, N_TR);
  if (made != &NOTHING) {
    made->tr = tr;
  }

  return made;
}

CSERVE_NODE *cserve_fragment_(CSERVE_ARENA *arena, ...) {
  CSERVE_NODE *made = node(arena, N_FRAGMENT);
  if (made == &NOTHING) {
    return made;
  }

  va_list ap;
  va_start(ap, arena);
  made->kids = gather(arena, NULL, 0, ap, &made->nkids);
  va_end(ap);

  return made->kids ? made : &NOTHING;
}

CSERVE_NODE *cserve_document(CSERVE_ARENA *arena, const CSERVE_NODE *html) {
  CSERVE_NODE *made = node(arena, N_DOCUMENT);
  if (made != &NOTHING) {
    made->html = html;
  }

  return made;
}

struct CSERVE_LIST {
  CSERVE_ARENA *a;
  CSERVE_NODE *frag;
  const CSERVE_NODE **kids;
  int cap;
};

CSERVE_LIST *cserve_list(CSERVE_ARENA *arena) {
  CSERVE_LIST *list = cserve_arena_alloc(arena, sizeof *list);
  if (list) {
    list->a = arena;
    list->frag = node(arena, N_FRAGMENT);
  }

  return list;
}

void cserve_list_add(CSERVE_LIST *list, CSERVE_NODE *node) {
  if (!list || list->frag == &NOTHING) {
    return;
  }

  if (list->frag->nkids == list->cap) {
    int cap = list->cap ? list->cap * 2 : 8;
    const CSERVE_NODE **kids =
        cserve_arena_alloc(list->a, (size_t)cap * sizeof *kids);

    if (!kids) {
      return;
    }

    if (list->frag->nkids) {
      memcpy(kids, list->kids, (size_t)list->frag->nkids * sizeof *kids);
    }

    list->kids = kids;
    list->cap = cap;
    list->frag->kids = kids;
  }

  list->kids[list->frag->nkids++] = node;
}

CSERVE_NODE *cserve_list_node(const CSERVE_LIST *list) {
  return list ? list->frag : &NOTHING;
}

/* -- escaping ----------------------------------------------------------- */

static int utf8_lead(unsigned byte) {
  return byte < 0x80 || (byte >= 0xC2 && byte <= 0xF4);
}

static int utf8_trail(unsigned byte) { return byte >= 0x80 && byte <= 0xBF; }

/* how many bytes at bytes (avail of them) are one character: > 0, or < 0 for
 * a sequence that isn't one and how many bytes of it to replace with one
 * U+FFFD -- PHP's get_next_char() (ext/standard/html.c) for UTF-8, so
 * the replacements fall where htmlspecialchars' do */
static int next_char(const unsigned char *bytes, size_t avail) {
  unsigned lead = bytes[0];
  if (lead < 0x80) {
    return 1;
  }

  if (lead < 0xC2) {
    return -1;
  }

  if (lead < 0xE0) {
    if (avail < 2) {
      return -1;
    }

    if (!utf8_trail(bytes[1])) {
      return utf8_lead(bytes[1]) ? -1 : -2;
    }

    return 2;
  }

  if (lead < 0xF0) {
    if (avail < 3 || !utf8_trail(bytes[1]) || !utf8_trail(bytes[2])) {
      if (avail < 2 || utf8_lead(bytes[1])) {
        return -1;
      }

      if (avail < 3 || utf8_lead(bytes[2])) {
        return -2;
      }

      return -3;
    }

    unsigned cp =
        ((lead & 0x0F) << 12) | ((bytes[1] & 0x3Fu) << 6) | (bytes[2] & 0x3Fu);
    if (cp < 0x800 || (cp >= 0xD800 && cp <= 0xDFFF)) {
      return -3;
    }

    return 3;
  }

  if (lead < 0xF5) {
    if (avail < 4 || !utf8_trail(bytes[1]) || !utf8_trail(bytes[2]) ||
        !utf8_trail(bytes[3])) {
      if (avail < 2 || utf8_lead(bytes[1])) {
        return -1;
      }

      if (avail < 3 || utf8_lead(bytes[2])) {
        return -2;
      }

      if (avail < 4 || utf8_lead(bytes[3])) {
        return -3;
      }

      return -4;
    }

    unsigned cp = ((lead & 0x07) << 18) | ((bytes[1] & 0x3Fu) << 12) |
                  ((bytes[2] & 0x3Fu) << 6) | (bytes[3] & 0x3Fu);
    if (cp < 0x10000 || cp > 0x10FFFF) {
      return -4;
    }

    return 4;
  }

  return -1;
}

void cserve_escape(void (*add)(void *ctx, const char *text, size_t len),
                   void *ctx, const char *text, size_t len) {
  const unsigned char *cur = (const unsigned char *)text;
  const unsigned char *end = cur + len;
  const unsigned char *run = cur; /* bytes passed through, not yet added */

  while (cur < end) {
    const char *entity = NULL;
    size_t skip = 1;

    switch (*cur) {
    case '&':
      entity = "&amp;";
      break;
    case '<':
      entity = "&lt;";
      break;
    case '>':
      entity = "&gt;";
      break;
    case '"':
      entity = "&quot;";
      break;
    case '\'':
      entity = "&#039;";
      break;
    default:
      if (*cur >= 0x80) {
        int char_len = next_char(cur, (size_t)(end - cur));
        if (char_len < 0) {
          entity = "\xEF\xBF\xBD";
          skip = (size_t)-char_len;
        }

        else {
          skip = (size_t)char_len;
        }
      }
    }

    if (entity) {
      add(ctx, (const char *)run, (size_t)(cur - run));
      add(ctx, entity, strlen(entity));
      cur += skip;
      run = cur;
    }

    else {
      cur += skip;
    }
  }

  add(ctx, (const char *)run, (size_t)(cur - run));
}

/* -- addresses ---------------------------------------------------------- */

static int alpha(int ch) { return (ch | 32) >= 'a' && (ch | 32) <= 'z'; }

int cserve_stays_on_origin(const char *value) {
  /* what a URL parser reads: no tab, CR or LF anywhere, and the leading
   * C0 controls and spaces gone */
  const char *begin = value;
  while (*begin && (unsigned char)*begin <= 0x20) {
    begin++;
  }

  char first[2];
  int nread = 0;
  const char *scheme_end = NULL;
  int scheme_ok = 1; /* still inside a possible scheme */

  for (const char *cur = begin; *cur && (nread < 2 || scheme_ok); cur++) {
    if (*cur == '\t' || *cur == '\n' || *cur == '\r') {
      continue;
    }

    if (nread < 2) {
      first[nread] = *cur;
    }

    if (scheme_ok) {
      if (*cur == ':' && nread > 0) {
        scheme_end = cur;
        scheme_ok = 0;
      }

      else if (!(nread == 0 ? alpha((unsigned char)*cur)
                            : alpha((unsigned char)*cur) ||
                                  (*cur >= '0' && *cur <= '9') || *cur == '+' ||
                                  *cur == '-' || *cur == '.')) {
        scheme_ok = 0;
      }
    }

    nread++;
  }

  if (scheme_end) {
    return 0; /* an address of its own: a host, or a scheme with none */
  }

  return !(nread >= 2 && (first[0] == '/' || first[0] == '\\') &&
           (first[1] == '/' || first[1] == '\\'));
}

/* -- render ------------------------------------------------------------- */

typedef struct {
  CSERVE_ARENA *a;
  const CSERVE_LANGUAGES *langs;
  char *s;
  size_t len, cap;
  int failed;
} OUT;

static void put(void *ctx, const char *text, size_t len) {
  OUT *out = ctx;
  if (out->failed || !len) {
    return;
  }

  if (out->len + len + 1 > out->cap) {
    size_t cap = out->cap ? out->cap : 4096;
    while (cap < out->len + len + 1) {
      cap *= 2;
    }

    char *grown = realloc(out->s, cap);
    if (!grown) {
      cserve_arena_fail(out->a, "out of memory rendering (%zu bytes)", cap);
      out->failed = 1;
      return;
    }

    out->s = grown;
    out->cap = cap;
  }

  memcpy(out->s + out->len, text, len);
  out->len += len;
}

static void puts_(OUT *out, const char *text) { put(out, text, strlen(text)); }

static void pad(OUT *out, int depth) {
  for (int i = 0; i < depth; i++) {
    put(out, "  ", 2);
  }
}

static void escaped(OUT *out, const char *text) {
  cserve_escape(put, out, text, strlen(text));
}

static int writes_text(const CSERVE_NODE *node);

static int is_inline(const CSERVE_NODE *frag) {
  for (int i = 0; i < frag->nkids; i++) {
    if (writes_text(frag->kids[i])) {
      return 1;
    }
  }

  return 0;
}

static int writes_text(const CSERVE_NODE *node) {
  return node->kind == N_TEXT || node->kind == N_TR ||
         (node->kind == N_FRAGMENT && is_inline(node));
}

static int phrasing(const CSERVE_NODE *node) {
  return node->kind == N_ELEMENT && (node->tag->flags & CSERVE_TAG_PHRASING);
}

#define DEPTH_MAX 256

static void render(OUT *out, const CSERVE_NODE *node, int depth, int lang);

static void render_inline(OUT *out, const CSERVE_NODE *frag, int depth,
                          int lang) {
  for (int i = 0; i < frag->nkids; i++) {
    const CSERVE_NODE *kid = frag->kids[i];
    if (kid->kind == N_FRAGMENT) {
      if (depth > DEPTH_MAX) {
        cserve_arena_fail(out->a, "fragments nested past %d", DEPTH_MAX);
        return;
      }

      render_inline(out, kid, depth, lang);
    }

    else {
      render(out, kid, depth, lang);
    }
  }
}

/* Fragment::lines(): the nodes, fragments opened, a line each at depth,
 * except two phrasing elements in a row; *prev carries the last across
 * the fragments it opens */
static void lines(OUT *out, const CSERVE_NODE *frag, int depth, int lang,
                  const CSERVE_NODE **prev, int nesting) {
  if (nesting > DEPTH_MAX) {
    cserve_arena_fail(out->a, "fragments nested past %d", DEPTH_MAX);
    return;
  }

  for (int i = 0; i < frag->nkids; i++) {
    const CSERVE_NODE *kid = frag->kids[i];
    if (kid->kind == N_FRAGMENT) {
      lines(out, kid, depth, lang, prev, nesting + 1);
      continue;
    }

    if (*prev && !(phrasing(*prev) && phrasing(kid))) {
      put(out, "\n", 1);
      pad(out, depth);
    }

    render(out, kid, depth, lang);
    *prev = kid;
  }
}

static void attributes(OUT *out, const CSERVE_NODE *elem, int lang) {
  for (int i = 0; i < elem->nattrs; i++) {
    const ATTRV *entry = &elem->attrs[i];
    put(out, " ", 1);
    puts_(out, entry->attr->name);

    if (!entry->value && !entry->tr) {
      continue;
    }

    const char *value =
        entry->tr ? cserve_tr_in(out->a, entry->tr, lang) : entry->value;
    if (entry->attr->url) {
      int ok = value[0] == '/' || value[0] == '#'
                   ? cserve_stays_on_origin(value)
                   : !strncasecmp(value, "https:", 6) ||
                         !strncasecmp(value, "mailto:", 7);
      if (!ok) {
        cserve_arena_fail(out->a,
                          "<%s %s=\"%s\"> is not a URL this site may "
                          "emit. Allowed: a site-relative path, a "
                          "#fragment of the page, or https: / mailto:",
                          elem->tag->name, entry->attr->name, value);
      }
    }

    put(out, "=\"", 2);
    escaped(out, value);
    put(out, "\"", 1);
  }
}

static void render(OUT *out, const CSERVE_NODE *node, int depth, int lang) {
  if (depth > DEPTH_MAX) {
    cserve_arena_fail(out->a, "elements nested past %d", DEPTH_MAX);
    return;
  }

  switch (node->kind) {
  case N_TEXT:
    escaped(out, node->s);
    return;
  case N_TR:
    escaped(out, cserve_tr_in(out->a, node->tr, lang));
    return;
  case N_FRAGMENT:
    if (is_inline(node)) {
      render_inline(out, node, depth, lang);
    }

    else {
      const CSERVE_NODE *prev = NULL;
      lines(out, node, depth, lang, &prev, 0);
    }

    return;
  case N_DOCUMENT:
    puts_(out, "<!DOCTYPE html>\n");
    pad(out, depth);
    render(out, node->html, depth, lang);
    return;
  case N_ELEMENT:
    break;
  }

  const CSERVE_TAG *tag = node->tag;
  for (int i = 0; i < node->nattrs; i++) {
    if (!strcmp(node->attrs[i].attr->name, cserve_attr_lang.name) &&
        node->attrs[i].value) {
      int own = cserve_language_of(out->langs, node->attrs[i].value);
      lang = own >= 0 ? own : lang;
    }
  }

  put(out, "<", 1);
  puts_(out, tag->name);
  attributes(out, node, lang);
  put(out, ">", 1);

  if (tag->flags & CSERVE_TAG_VOID) {
    if (node->nkids) {
      may_hold(out->a, tag);
    }

    return;
  }

  if (node->nkids) {
    if (tag->flags & CSERVE_TAG_RAW_TEXT) {
      may_hold(out->a, tag);
      return;
    }

    int inline_ = (tag->flags & CSERVE_TAG_INLINE) != 0;
    for (int i = 0; i < node->nkids && !inline_; i++) {
      inline_ = writes_text(node->kids[i]);
    }

    if (inline_) {
      render_inline(out, node, depth, lang);
    }

    else {
      put(out, "\n", 1);
      pad(out, depth + 1);
      const CSERVE_NODE *prev = NULL;

      lines(out, node, depth + 1, lang, &prev, 0);
      put(out, "\n", 1);
      pad(out, depth);
    }
  }

  put(out, "</", 2);
  puts_(out, tag->name);
  put(out, ">", 1);
}

int cserve_render(CSERVE_ARENA *arena, const CSERVE_NODE *node,
                  const CSERVE_LANGUAGES *langs, int lang, char **out,
                  size_t *len) {
  *out = NULL;
  *len = 0;
  OUT output = {.a = arena, .langs = langs};

  if (!cserve_arena_error(arena)) {
    render(&output, node, 0, lang);
  }

  if (cserve_arena_error(arena)) {
    free(output.s);
    return -1;
  }

  put(&output, "", 0);
  if (!output.s) {
    output.s = malloc(1);
    if (!output.s) {
      cserve_arena_fail(arena, "out of memory rendering");
      return -1;
    }
  }

  output.s[output.len] = '\0';
  *out = output.s;
  *len = output.len;

  return 0;
}
