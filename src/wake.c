/* tags from any thread to the loop's (wake.h): a mutex, a ring, an
 * eventfd -- the pool's way of handing back finished jobs, for tags */
#define _GNU_SOURCE /* eventfd's flags */
#include "wake.h"

#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <unistd.h>

struct CSERVE_WAKE {
  pthread_mutex_t lock;
  uint64_t *ring;
  size_t cap, head, n;
  int overflowed;
  int fd;
};

CSERVE_WAKE *cserve_wake_new(size_t cap, char *err, size_t err_cap) {
  CSERVE_WAKE *wake = calloc(1, sizeof *wake);
  if (wake) {
    wake->ring = calloc(cap ? cap : 1, sizeof *wake->ring);
    wake->cap = cap ? cap : 1;
    wake->fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
  }

  if (!wake || !wake->ring || wake->fd < 0) {
    snprintf(err, err_cap, "%s",
             wake && wake->ring ? strerror(errno) : "out of memory");
    cserve_wake_free(wake);
    return NULL;
  }

  pthread_mutex_init(&wake->lock, NULL);
  return wake;
}

void cserve_wake_free(CSERVE_WAKE *wake) {
  if (!wake) {
    return;
  }

  if (wake->fd >= 0) {
    close(wake->fd);
    pthread_mutex_destroy(&wake->lock);
  }

  free(wake->ring);
  free(wake);
}

int cserve_wake_fd(const CSERVE_WAKE *wake) { return wake->fd; }

void cserve_wake_post(CSERVE_WAKE *wake, uint64_t tag) {
  pthread_mutex_lock(&wake->lock);
  int first = wake->n == 0 && !wake->overflowed;

  if (wake->n == wake->cap) {
    wake->overflowed = 1;
  }

  else {
    wake->ring[(wake->head + wake->n) % wake->cap] = tag;
    wake->n++;
  }

  pthread_mutex_unlock(&wake->lock);
  if (first) {
    uint64_t one = 1;
    (void)!write(wake->fd, &one, sizeof one);
  }
}

size_t cserve_wake_take(CSERVE_WAKE *wake, uint64_t *out, size_t cap,
                        int *overflowed) {
  pthread_mutex_lock(&wake->lock);
  size_t taken = 0;

  while (taken < cap && wake->n > 0) {
    out[taken++] = wake->ring[wake->head];
    wake->head = (wake->head + 1) % wake->cap;
    wake->n--;
  }

  *overflowed = wake->overflowed;
  wake->overflowed = 0;

  if (wake->n == 0) {
    uint64_t count;
    (void)!read(wake->fd, &count, sizeof count);
  }

  pthread_mutex_unlock(&wake->lock);
  return taken;
}
