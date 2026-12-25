#define _POSIX_C_SOURCE 200809L
#include "file.h"

#include "headers.h"
#include "reading.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

typedef struct {
  int fd;
  long long at, left;
} PART;

/* the range out, a block at a time: -1 when the file gives fewer bytes
 * than were promised (it shrank) */
static long part_pull(void *ctx, char *buf, size_t cap) {
  PART *part = ctx;
  if (part->left <= 0) {
    return 0;
  }

  size_t want = part->left < (long long)cap ? (size_t)part->left : cap;
  ssize_t got = pread(part->fd, buf, want, (off_t)part->at);

  if (got <= 0) {
    return -1;
  }

  part->at += got;
  part->left -= got;
  return (long)got;
}

static void part_done(void *ctx) {
  PART *part = ctx;
  close(part->fd);
  free(part);
}

int cserve_file_reply(const CSERVE_HTTPD_REQ *req, const char *path,
                      const char *type, CSERVE_HTTPD_REPLY *reply) {
  int fd = open(path, O_RDONLY | O_CLOEXEC);
  struct stat st;

  if (fd < 0) {
    return -1;
  }

  if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
    close(fd);
    return -1;
  }

  long long size = st.st_size;
  long long first = 0;
  long long last = size - 1;
  /* Range is a GET's alone (Request::range()) */
  CSERVE_RANGE range =
      strcmp(req->method, "GET") == 0
          ? cserve_range(cserve_httpd_header(req, "Range"), size, &first, &last)
          : CSERVE_RANGE_NONE;
  long long length = range == CSERVE_RANGE_PARTIAL       ? last - first + 1
                     : range == CSERVE_RANGE_UNSATISFIED ? 0
                                                         : size;
  char value[80];

  if (range == CSERVE_RANGE_PARTIAL) {
    snprintf(value, sizeof value, "bytes %lld-%lld/%lld", first, last, size);
  }

  else {
    snprintf(value, sizeof value, "bytes */%lld", size);
  }

  if (cserve_header(reply, CSERVE_H_ACCEPT_RANGES, "bytes") != 0 ||
      cserve_header(reply, CSERVE_H_CACHE_CONTROL,
                    cserve_cache_value(CSERVE_CACHE_NO_STORE)) != 0 ||
      (range != CSERVE_RANGE_NONE &&
       cserve_header(reply, CSERVE_H_CONTENT_RANGE, value) != 0)) {
    close(fd);
    reply->headers[0] = '\0';
    cserve_httpd_text(reply, 500, "text/plain; charset=utf-8", "", 0);

    return -1;
  }

  int status = range == CSERVE_RANGE_PARTIAL       ? 206
               : range == CSERVE_RANGE_UNSATISFIED ? 416
                                                   : 200;
  PART *part = length > 0 ? malloc(sizeof *part) : NULL;

  if (!part) {
    close(fd);
    if (length > 0) {
      reply->headers[0] = '\0';
      cserve_httpd_text(reply, 500, "text/plain; charset=utf-8", "", 0);
      return -1;
    }

    cserve_httpd_text(reply, status, type, "", 0);
    return 0;
  }

  *part = (PART){fd, first, length};
  reply->status = status;
  reply->type = type;
  reply->pull = part_pull;
  reply->done = part_done;
  reply->pull_ud = part;
  reply->stream_length = length;

  return 0;
}
