/* src/heap.c: the loop's timers, checked against the plainest reference
 * there is -- every node's deadline in an array, the minimum found by
 * looking at all of them -- over many random sequences of sets, moves
 * and removals, with the heap's own invariants checked after each step */
#include "heap.h"

#include "test.h"

#include <stdlib.h>

#define NODES 64
#define STEPS 20000

/* every parent due no later than its children, every node where its
 * index says */
static int sound(const CSERVE_HEAP *heap) {
  for (int i = 0; i < heap->n; i++) {
    if (heap->v[i]->index != i) {
      return 0;
    }

    if (i > 0 && heap->v[(i - 1) / 2]->at > heap->v[i]->at) {
      return 0;
    }
  }

  return 1;
}

static unsigned g_seed = 12345;
static unsigned next(void) {
  g_seed = g_seed * 1103515245u + 12345u;
  return (g_seed >> 8) & 0xffffff;
}

static void test_random(void) {
  CSERVE_HEAP heap;
  CSERVE_HEAP_NODE nodes[NODES];
  int in[NODES] = {0};
  long ref[NODES] = {0};

  for (int i = 0; i < NODES; i++) {
    nodes[i] = (CSERVE_HEAP_NODE)CSERVE_HEAP_NODE_INIT;
  }

  int ok = cserve_heap_init(&heap, NODES) == 0;
  int bad_step = -1;

  for (int step = 0; ok && step < STEPS; step++) {
    int which = (int)(next() % NODES);
    unsigned action = next() % 4;

    if (action < 3) {
      /* a small range of deadlines, so ties come up often */
      long at = (long)(next() % 50);
      ok = cserve_heap_set(&heap, &nodes[which], at) == 0;
      in[which] = 1;
      ref[which] = at;
    }

    else {
      cserve_heap_remove(&heap, &nodes[which]);
      in[which] = 0;
    }

    int count = 0;
    long min = 0;

    for (int i = 0; i < NODES; i++) {
      if (in[i]) {
        min = count++ == 0 || ref[i] < min ? ref[i] : min;
      }

      ok = ok && (in[i] ? nodes[i].index >= 0 && nodes[i].at == ref[i]
                        : nodes[i].index == -1);
    }

    const CSERVE_HEAP_NODE *least = cserve_heap_min(&heap);
    ok = ok && sound(&heap) && heap.n == count &&
         (count ? least && least->at == min : least == NULL);

    if (!ok) {
      bad_step = step;
    }
  }

  CSERVE_TEST_ASSERT(ok,
                     "%d random sets, moves and removals match the "
                     "reference (first wrong at step %d)",
                     STEPS, bad_step);
  cserve_heap_free(&heap);
}

static void test_drain_in_order(void) {
  CSERVE_HEAP heap;
  CSERVE_HEAP_NODE nodes[NODES];
  int ok = cserve_heap_init(&heap, NODES) == 0;

  for (int i = 0; ok && i < NODES; i++) {
    nodes[i] = (CSERVE_HEAP_NODE)CSERVE_HEAP_NODE_INIT;
    ok = cserve_heap_set(&heap, &nodes[i], (long)(next() % 1000)) == 0;
  }

  long last = -1;
  int taken = 0;

  for (CSERVE_HEAP_NODE *least; ok && (least = cserve_heap_min(&heap));) {
    ok = least->at >= last;
    last = least->at;
    cserve_heap_remove(&heap, least);
    ok = ok && least->index == -1 && sound(&heap);
    taken++;
  }

  CSERVE_TEST_ASSERT(ok && taken == NODES,
                     "taking the minimum each time drains in deadline order");
  cserve_heap_free(&heap);
}

static void test_limits(void) {
  CSERVE_HEAP heap;
  CSERVE_HEAP_NODE first = CSERVE_HEAP_NODE_INIT;
  CSERVE_HEAP_NODE second = CSERVE_HEAP_NODE_INIT;
  CSERVE_HEAP_NODE third = CSERVE_HEAP_NODE_INIT;
  int ok = cserve_heap_init(&heap, 2) == 0 &&
           cserve_heap_set(&heap, &first, 5) == 0 &&
           cserve_heap_set(&heap, &second, 3) == 0;

  CSERVE_TEST_ASSERT(ok && cserve_heap_set(&heap, &third, 1) == -1 &&
                         third.index == -1 && cserve_heap_min(&heap) == &second,
                     "a full heap refuses a new node and is left as it was");
  CSERVE_TEST_ASSERT(cserve_heap_set(&heap, &first, 1) == 0 &&
                         cserve_heap_min(&heap) == &first,
                     "a full heap still moves a node it holds");
  cserve_heap_remove(&heap, &third);
  CSERVE_TEST_ASSERT(heap.n == 2,
                     "removing a node it doesn't hold does nothing");
  cserve_heap_free(&heap);
  CSERVE_TEST_ASSERT(first.index == -1 && second.index == -1,
                     "freeing the heap leaves its nodes in none");
}

int main(void) {
  test_random();
  test_drain_in_order();
  test_limits();

  return cserve_test_summary();
}
