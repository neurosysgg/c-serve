/* A loop's streams (loop.h, httpd.h): a reply that stays open, parked
 * while it has nothing to say, woken from any thread or by its heartbeat
 * and pulled again. A wake carries no news, only "look again", and names
 * its connection by slot and generation, so one for a stream that has
 * gone lands on nothing. The rest of the loop is loop.c. */
#include "loop_conn.h"

#include "tls.h"

#include <sys/epoll.h>

/* a waiting stream readable: the client went (or sent what a stream
 * doesn't take, which ends it too); a TLS record that was only the
 * protocol's own is waited past */
void cserve_loop_stream_read(CSERVE_LOOP *loop, CONN *conn) {
  char buf[512];
  long got = cserve_loop_recv(conn, buf, sizeof buf);

  if (got == CSERVE_TLS_WANT_READ) {
    return;
  }

  cserve_loop_close(loop, conn);
}

/* a waiting stream pulled again: woken, or its heartbeat due */
void cserve_loop_resume(CSERVE_LOOP *loop, CONN *conn) {
  conn->state = S_WRITE;
  cserve_loop_due(loop, conn, loop->cfg.timeout_ms);
  cserve_loop_wait_for(loop, conn, EPOLLOUT);
  cserve_loop_write(loop, conn);
}

void cserve_stream_wake(CSERVE_STREAM stream) {
  CSERVE_LOOP *loop = stream.loop;
  if (loop && stream.slot >= 0 && stream.slot < loop->cfg.max_conns) {
    cserve_wake_post(loop->wake, TAG(K_CONN, stream.gen, stream.slot));
  }
}

/* the wakes posted since the last: each waiting stream they name pulled
 * again; a wake for a slot now someone else's, or one not waiting, lands
 * on nothing. Overflowed: every waiting stream is pulled. */
void cserve_loop_on_wake(CSERVE_LOOP *loop) {
  uint64_t tags[256];
  int overflowed = 0;
  int any_over = 0;

  for (size_t ntags;
       (ntags = cserve_wake_take(loop->wake, tags, 256, &overflowed)) > 0 ||
       overflowed;) {
    any_over |= overflowed;
    for (size_t i = 0; i < ntags; i++) {
      int slot = TAG_INDEX(tags[i]);
      CONN *conn = slot < loop->cfg.max_conns ? loop->conns[slot] : NULL;

      if (conn && conn->fd >= 0 && conn->state == S_STREAM &&
          (conn->gen & 0xffffff) == TAG_GEN(tags[i])) {
        cserve_loop_resume(loop, conn);
      }
    }

    if (ntags < 256) {
      break;
    }
  }

  for (int i = 0; any_over && i < loop->cfg.max_conns; i++) {
    CONN *conn = loop->conns[i];
    if (conn && conn->fd >= 0 && conn->state == S_STREAM) {
      cserve_loop_resume(loop, conn);
    }
  }
}
