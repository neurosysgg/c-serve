#include "heap.h"

#include <stdlib.h>

int cserve_heap_init(CSERVE_HEAP *heap, int cap) {
  heap->n = 0;
  heap->cap = cap > 0 ? cap : 1;
  heap->v = calloc((size_t)heap->cap, sizeof *heap->v);

  return heap->v ? 0 : -1;
}

void cserve_heap_free(CSERVE_HEAP *heap) {
  for (int i = 0; i < heap->n; i++) {
    heap->v[i]->index = -1;
  }

  free(heap->v);
  heap->v = NULL;
  heap->n = heap->cap = 0;
}

static void place(CSERVE_HEAP *heap, int i, CSERVE_HEAP_NODE *node) {
  heap->v[i] = node;
  node->index = i;
}

/* node, at i, moved up while it's due before its parent */
static void up(CSERVE_HEAP *heap, int i) {
  CSERVE_HEAP_NODE *node = heap->v[i];
  while (i > 0) {
    int parent = (i - 1) / 2;
    if (heap->v[parent]->at <= node->at) {
      break;
    }

    place(heap, i, heap->v[parent]);
    i = parent;
  }

  place(heap, i, node);
}

/* node, at i, moved down while a child is due before it */
static void down(CSERVE_HEAP *heap, int i) {
  CSERVE_HEAP_NODE *node = heap->v[i];
  for (;;) {
    int child = 2 * i + 1;
    if (child >= heap->n) {
      break;
    }

    if (child + 1 < heap->n && heap->v[child + 1]->at < heap->v[child]->at) {
      child++;
    }

    if (node->at <= heap->v[child]->at) {
      break;
    }

    place(heap, i, heap->v[child]);
    i = child;
  }

  place(heap, i, node);
}

int cserve_heap_set(CSERVE_HEAP *heap, CSERVE_HEAP_NODE *node, long at) {
  if (node->index < 0) {
    if (heap->n == heap->cap) {
      return -1;
    }

    node->at = at;
    place(heap, heap->n++, node);
    up(heap, node->index);

    return 0;
  }

  long was = node->at;
  node->at = at;

  if (at < was) {
    up(heap, node->index);
  }

  else {
    down(heap, node->index);
  }

  return 0;
}

void cserve_heap_remove(CSERVE_HEAP *heap, CSERVE_HEAP_NODE *node) {
  int i = node->index;
  if (i < 0 || i >= heap->n || heap->v[i] != node) {
    return;
  }

  node->index = -1;
  CSERVE_HEAP_NODE *last = heap->v[--heap->n];

  if (i == heap->n) {
    return;
  }

  /* the last one takes its place, and goes whichever way it must */
  place(heap, i, last);
  if (i > 0 && heap->v[(i - 1) / 2]->at > last->at) {
    up(heap, i);
  }

  else {
    down(heap, i);
  }
}

CSERVE_HEAP_NODE *cserve_heap_min(const CSERVE_HEAP *heap) {
  return heap->n > 0 ? heap->v[0] : NULL;
}
