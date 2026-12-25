#ifndef CSERVE_NET_H
#define CSERVE_NET_H

#include "http_types.h"

#include <stddef.h>

/* The HTTP client: http.h's request and reply over conn.h's connection,
 * redirects followed, one deadline for all of it; a gathered body asked
 * for gzip'd or deflated and handed back decoded (coding.h). Blocking: its
 * callers run it in a child of their own or a thread. */

/* req, following up to 5 redirects (a GET's; a POST's 301 / 302 / 303 as a
 * GET without its body, as browsers do; others come back as they are). 0
 * when a reply came, whatever its status (reply filled), or -1 with why in
 * err ("resolving X: ...", "timed out", "TLS: ...") */
int cserve_net_http(const CSERVE_HTTP_REQ *req, CSERVE_HTTP_REPLY *reply,
                    char *err, size_t err_cap);
/* req the same way, its body handed to sink as it arrives instead of
 * gathered: no size limit (req->max unused); req->timeout_ms covers
 * everything up to the headers, then each wait for more of the body (an
 * endless one runs until the sink stops it). reply gets the status and
 * headers (body ""; free() it). 0 when the body came to its end or the
 * sink stopped it, -1 with why in err (a body cut short too: "the reply
 * ended inside its body") */
int cserve_net_http_stream(const CSERVE_HTTP_REQ *req,
                           const CSERVE_HTTP_SINK *sink,
                           CSERVE_HTTP_REPLY *reply, char *err, size_t err_cap);

/* Connections are kept open between requests (keep-alive, at most a few
 * per process, briefly): a GET to the same host goes on one. These close
 * them all, and count them (the tests) */
void cserve_net_idle_close(void);
int cserve_net_idle_count(void);

/* Whether an address is public: global unicast, reachable across the
 * internet. Not 0/8, 10/8, 100.64/10, 127/8, 169.254/16, 172.16/12,
 * 192.0.0/24, 192.168/16, 198.18/15, the documentation ranges, multicast,
 * 240/4 and the broadcast address; not ::, ::1, fc00::/7, fe80::/10,
 * multicast, 2001:db8::/32 or anything outside 2000::/3. One standing for
 * an IPv4 address (::ffff:0:0/96, 64:ff9b::/96, 6to4's 2002::/16) is
 * judged as that address. nonpublic() says why one isn't ("loopback",
 * "private", ...), NULL when it is. */
const char *cserve_net_nonpublic(const struct sockaddr *addr);
int cserve_net_public(const struct sockaddr *addr);
/* req->addr for public addresses only (ctx unused): a fetch of an
 * outside URL never reaching this machine or its network ("127.0.0.1 is
 * loopback" into why) */
int cserve_net_public_only(void *ctx, const struct sockaddr *addr, char *why,
                           size_t why_cap);

#endif
