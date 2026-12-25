/* cserve-precompress ROOT: every text-like file under ROOT (by static.c's
 * types: text, JavaScript, JSON, SVG, XML) given a gzip copy beside it,
 * FILE.gz, which cserve serves to a client that takes gzip (static.h).
 * Run once per deploy, after the files are in place: a copy older than
 * its file is never served, so a forgotten run costs bytes, never
 * correctness. Symlinks are not followed, a file under 256 bytes or one
 * that gzip doesn't make smaller gets no copy, a fresh copy is left as it
 * is, and a copy is written beside its file and renamed into place. */
#define _XOPEN_SOURCE 700 /* nftw() */
#include "static.h"

#include <errno.h>
#include <fcntl.h>
#include <ftw.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <zlib.h>

static int g_made, g_fresh, g_failed;

static int compressible(const char *path) {
  const char *type = cserve_static_mime(path);
  return !strncmp(type, "text/", 5) || strstr(type, "javascript") ||
         strstr(type, "json") || strstr(type, "svg") || strstr(type, "xml");
}

/* path's bytes, all of them (malloc'd; *len its length), or NULL */
static unsigned char *slurp(const char *path, size_t *len) {
  int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  struct stat st;

  if (fd < 0 || fstat(fd, &st) != 0) {
    if (fd >= 0) {
      close(fd);
    }

    return NULL;
  }

  unsigned char *buf = malloc((size_t)st.st_size + 1);
  size_t got = 0;

  while (buf && got < (size_t)st.st_size) {
    ssize_t count = read(fd, buf + got, (size_t)st.st_size - got);
    if (count < 0 && errno == EINTR) {
      continue;
    }

    if (count <= 0) {
      break;
    }

    got += (size_t)count;
  }

  close(fd);
  if (buf && got != (size_t)st.st_size) {
    free(buf);
    return NULL;
  }

  *len = got;
  return buf;
}

/* in as gzip into a buffer (malloc'd; *out_len its length), or NULL */
static unsigned char *gzip(const unsigned char *in, size_t len,
                           size_t *out_len) {
  z_stream stream = {0};
  if (deflateInit2(&stream, 9, Z_DEFLATED, 15 + 16, 9, Z_DEFAULT_STRATEGY) !=
      Z_OK) {
    return NULL;
  }

  size_t cap = deflateBound(&stream, (uLong)len);
  unsigned char *out = malloc(cap);

  stream.next_in = (unsigned char *)in;
  stream.avail_in = (uInt)len;
  stream.next_out = out;
  stream.avail_out = (uInt)cap;
  int ok = out && deflate(&stream, Z_FINISH) == Z_STREAM_END;

  *out_len = stream.total_out;
  deflateEnd(&stream);

  if (!ok) {
    free(out);
    return NULL;
  }

  return out;
}

static int visit(const char *path, const struct stat *st, int type,
                 struct FTW *ftw) {
  (void)ftw;
  size_t len = strlen(path);

  if (type != FTW_F || !S_ISREG(st->st_mode) || st->st_size < 256 ||
      (len > 3 && !strcmp(path + len - 3, ".gz")) || !compressible(path)) {
    return 0;
  }

  char copy[4096];
  char tmp[4200];
  struct stat copy_st;

  if (snprintf(copy, sizeof copy, "%s.gz", path) >= (int)sizeof copy) {
    g_failed++;
    return 0;
  }

  if (lstat(copy, &copy_st) == 0 && S_ISREG(copy_st.st_mode) &&
      (copy_st.st_mtim.tv_sec > st->st_mtim.tv_sec ||
       (copy_st.st_mtim.tv_sec == st->st_mtim.tv_sec &&
        copy_st.st_mtim.tv_nsec >= st->st_mtim.tv_nsec))) {
    g_fresh++;
    return 0;
  }

  size_t in_len = 0;
  size_t zipped_len = 0;
  unsigned char *in = slurp(path, &in_len);
  unsigned char *zipped = in ? gzip(in, in_len, &zipped_len) : NULL;

  free(in);
  if (!zipped) {
    fprintf(stderr, "cserve-precompress: %s: unreadable\n", path);
    g_failed++;
    return 0;
  }

  if (zipped_len >= in_len) {
    free(zipped);
    return 0; /* no smaller: no copy */
  }

  snprintf(tmp, sizeof tmp, "%s.%d.tmp", copy, (int)getpid());
  int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
  int ok = fd >= 0 && write(fd, zipped, zipped_len) == (ssize_t)zipped_len;

  if (fd >= 0) {
    ok = close(fd) == 0 && ok;
  }

  free(zipped);
  if (!ok || rename(tmp, copy) != 0) {
    fprintf(stderr, "cserve-precompress: %s: %s\n", copy, strerror(errno));
    unlink(tmp);
    g_failed++;

    return 0;
  }

  g_made++;
  return 0;
}

int main(int argc, char **argv) {
  if (argc != 2) {
    fprintf(stderr, "usage: cserve-precompress ROOT\n");
    return 2;
  }

  if (nftw(argv[1], visit, 32, FTW_PHYS) != 0) {
    fprintf(stderr, "cserve-precompress: %s: %s\n", argv[1], strerror(errno));
    return 1;
  }

  printf("%d written, %d fresh already, %d failed\n", g_made, g_fresh,
         g_failed);
  return g_failed ? 1 : 0;
}
