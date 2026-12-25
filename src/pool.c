#define _GNU_SOURCE /* eventfd's flags */
#include "pool.h"

#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <unistd.h>

/* a ring of job pointers: at most cap in it */
typedef struct {
  void **v;
  int cap, head, n;
} RING;

static void ring_put(RING *ring, void *job) {
  ring->v[(ring->head + ring->n++) % ring->cap] = job;
}

static void *ring_get(RING *ring) {
  if (ring->n == 0) {
    return NULL;
  }

  void *job = ring->v[ring->head];
  ring->head = (ring->head + 1) % ring->cap;
  ring->n--;

  return job;
}

struct CSERVE_POOL {
  CSERVE_POOL_FN run;
  void *ud;
  pthread_mutex_t lock;
  pthread_cond_t work;
  RING queued, finished; /* each holds limit at most: out <= limit */
  int out, limit, stopping;
  int fd; /* eventfd: counts finished jobs not yet taken */
  int nthreads;
  pthread_t *threads;
};

static void *worker(void *arg) {
  CSERVE_POOL *pool = arg;
  pthread_mutex_lock(&pool->lock);

  for (;;) {
    void *job = ring_get(&pool->queued);
    if (!job) {
      if (pool->stopping) {
        break;
      }

      pthread_cond_wait(&pool->work, &pool->lock);
      continue;
    }

    pthread_mutex_unlock(&pool->lock);
    pool->run(job, pool->ud);
    pthread_mutex_lock(&pool->lock);
    ring_put(&pool->finished, job);
    uint64_t one = 1;

    (void)!write(pool->fd, &one, sizeof one);
  }

  pthread_mutex_unlock(&pool->lock);
  return NULL;
}

CSERVE_POOL *cserve_pool_new(int workers, int limit, CSERVE_POOL_FN run,
                             void *ctx, char *err, size_t err_cap) {
  workers = workers > 0 ? workers : 1;
  limit = limit < workers ? workers : limit;
  CSERVE_POOL *pool = calloc(1, sizeof *pool);

  if (!pool) {
    snprintf(err, err_cap, "out of memory");
    return NULL;
  }

  pool->run = run;
  pool->ud = ctx;
  pool->limit = limit;
  pool->queued =
      (RING){.v = calloc((size_t)limit, sizeof(void *)), .cap = limit};
  pool->finished =
      (RING){.v = calloc((size_t)limit, sizeof(void *)), .cap = limit};
  pool->threads = calloc((size_t)workers, sizeof *pool->threads);
  pool->fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);

  if (!pool->queued.v || !pool->finished.v || !pool->threads || pool->fd < 0) {
    snprintf(err, err_cap, "%s",
             pool->fd < 0 ? strerror(errno) : "out of memory");
    if (pool->fd >= 0) {
      close(pool->fd);
    }

    free(pool->queued.v);
    free(pool->finished.v);
    free(pool->threads);
    free(pool);

    return NULL;
  }

  pthread_mutex_init(&pool->lock, NULL);
  pthread_cond_init(&pool->work, NULL);

  for (int i = 0; i < workers; i++) {
    int rc = pthread_create(&pool->threads[i], NULL, worker, pool);
    if (rc != 0) {
      snprintf(err, err_cap, "starting a worker: %s", strerror(rc));
      cserve_pool_free(pool);
      return NULL;
    }

    pool->nthreads++;
  }

  return pool;
}

int cserve_pool_submit(CSERVE_POOL *pool, void *job) {
  pthread_mutex_lock(&pool->lock);
  int ok = pool->out < pool->limit && !pool->stopping;

  if (ok) {
    pool->out++;
    ring_put(&pool->queued, job);
    pthread_cond_signal(&pool->work);
  }

  pthread_mutex_unlock(&pool->lock);
  return ok ? 0 : -1;
}

int cserve_pool_fd(const CSERVE_POOL *pool) { return pool->fd; }

void *cserve_pool_take(CSERVE_POOL *pool) {
  pthread_mutex_lock(&pool->lock);
  void *job = ring_get(&pool->finished);

  if (job) {
    pool->out--;
    if (pool->finished.n == 0) {
      /* nothing left: the fd quiet again until the next one */
      uint64_t count;
      (void)!read(pool->fd, &count, sizeof count);
    }
  }

  pthread_mutex_unlock(&pool->lock);
  return job;
}

int cserve_pool_out(CSERVE_POOL *pool) {
  pthread_mutex_lock(&pool->lock);
  int out = pool->out;

  pthread_mutex_unlock(&pool->lock);
  return out;
}

void cserve_pool_free(CSERVE_POOL *pool) {
  if (!pool) {
    return;
  }

  pthread_mutex_lock(&pool->lock);
  pool->stopping = 1;
  pthread_cond_broadcast(&pool->work);
  pthread_mutex_unlock(&pool->lock);

  for (int i = 0; i < pool->nthreads; i++) {
    pthread_join(pool->threads[i], NULL);
  }

  pthread_cond_destroy(&pool->work);
  pthread_mutex_destroy(&pool->lock);
  close(pool->fd);
  free(pool->queued.v);
  free(pool->finished.v);
  free(pool->threads);
  free(pool);
}
