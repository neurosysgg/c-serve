# The short names, in plain words

Most names here say what they hold (`conn`, `line_len`, `value_begin`). Some
stay short: the words of HTTP, TLS and the standards themselves, so that the
code can be held against them; and the fields of the structs, which other
repos use. This page says what those are.

- [All over](#all-over)
- [HTTP](#http)
- [Connections and the loop](#connections-and-the-loop)
- [TLS, keys and certificates](#tls-keys-and-certificates)
- [Passwords, passkeys and the tarpit](#passwords-passkeys-and-the-tarpit)
- [Pages (`kit/`)](#pages-kit)
- [The tests](#the-tests)
- [Fields with one letter](#fields-with-one-letter)

## All over

| Name | What it is |
|---|---|
| `CSERVE_`, `cserve_` | the library's prefix |
| `g_...` | one for the whole file, not a function's own |
| `n...` (`nroutes`, `nready`) | how many of them |
| `cap`, `..._cap` | how many bytes there's room for |
| `len`, `..._len` | how many bytes there are |
| `off`, `at`, `pos` | how far into something we are |
| `[a, b)`, `[a..b)` in a comment | from `a` up to `b`, `b` itself not in it |
| `err`, `err_cap` | where a function writes why it failed, and the room there |
| `rc`, `ret` | a function's result: 0 went well, -1 didn't |
| `why` | the reason, as text |
| `i` `j` `k` | loop counters |
| `buf`, `cur` | a buffer; the place being read |
| `ch`, `cp` | a character; its Unicode number (code point) |
| `lo`, `hi` | the lower and the upper of two (a range's ends, a byte's halves) |
| `got`, `sent`, `written` | how many bytes a call really read or wrote |
| `ap`, `fmt` | a printf-like function's arguments and its format |
| `ctx`, or `ud` as a field | the caller's own pointer: a callback gets it back untouched |
| `fd` | an open file or socket, as the kernel numbers it |
| `st` | what `stat()` says about a file: its size, its age |
| `ms` | milliseconds |

## HTTP

| Name | What it is |
|---|---|
| `req`, `reply` (`rep` as a field) | a request, and the answer to it |
| head, body | the first line with the headers; what comes after them |
| `target`, `path`, `query` | what's asked for as it was sent (`/a%20b?c`); the part before `?`, decoded; the part after |
| `peer` | the other side of a connection, as its address |
| `chunked` | a body sent in pieces, each with its size before it |
| `coding` | a body's compression (gzip, deflate) |
| `decoder` | what puts a reply together from the bytes as they come |
| `pull`, `done`, `pull_ud` | a body fetched a piece at a time: the function that gives one, the one called at the end, their pointer |
| `etag` | a file's or a page's fingerprint: the browser sends it back to ask whether it changed |
| `quality`, `q=` | how much a browser wants a language or a coding, 0 to 1 |
| `hop` | one step of a redirect |
| `ex` | one request and its reply, as `net.c` carries them along |
| `jar` | where cookies are kept |
| `seg` | a path's piece between two `/`; in the loop, the piece of the reply going out |
| `ext`, `rel` | a file's ending; a path from the web root on |
| CGI, `cgi` | running a program for each request (`php-cgi`) |
| `env`, `cwd` | a program's environment; the directory it starts in |

## Connections and the loop

| Name | What it is |
|---|---|
| `conn` | a connection |
| `loop` | the one thread that waits on all connections at once (`epoll`) |
| `ep` | the loop's own fd, the one it waits on |
| `event`, `ready`, `nready` | what the kernel reports; the connections with something to do; how many |
| `slot`, `gen` | a connection's place in the table, and how often the place was used anew, so that late news for the one before is noticed |
| `tag` | kind, `gen` and place packed in one number, which the kernel hands back |
| `S_...`, `P_...`, `K_...` | what a connection is doing now; which piece of the reply goes out; what an event is about |
| `ls`, `nls`; `ws`, `nws` | the listeners and the watched fds, and how many |
| `pool`, `job` | the workers, and one piece of work for them |
| `heap`, `node` | the deadlines, the nearest on top |
| `due` | the one whose time has come; `cserve_loop_due()` sets a time |
| `limit`, `need` | how many open files we may have, how many it takes |
| linger | after the last reply, reading a while longer so that it isn't cut off |
| relay | a proxy in front (HAProxy), which says who the visitor is |
| `net`, `family` | the part of an address that names a network; 4 or 6, for IPv4 or IPv6 |
| `on` | a switch: 1 turns it on, 0 off |

## TLS, keys and certificates

| Name | What it is |
|---|---|
| `tls` | an encrypted connection, or whether there is one |
| `ssl`, `conf`, `ret` | mbedtls's own words: its connection, its settings, its result |
| `ca` | the authority whose signature we trust |
| `cert`, `chain` | a certificate; it with those between it and the authority |
| `pk` | mbedtls's holder for a key, public or private |
| PSA, `psa_...` | the crypto library under mbedtls |
| `sni` | the name a client asks for before the encryption starts |
| `set`, `named` | the certificates loaded together; one name's among them |
| PEM, `der` | the two ways to write a certificate or a key: as text, as bytes |
| base64, `..._b64` | bytes written with 64 plain characters |
| `pending`, `bits`, `pad` | in base64: bits read and not yet made into bytes, how many, and the `=` at the end |
| SPKI | a public key written as a standard says (in `der`) |
| `x`, `y` | a public key: a point on a curve |
| ACME | how a server gets its certificates by itself (RFC 8555) |
| `order`, `authz`, `challenge` | what's asked of the authority; its proof that a name is ours; the task we solve for it |
| `jws`, `jwk`, `kid` | a signed message; the key in it; or the account's address in place of the key |
| `nonce`, `token` | a number used once; the name of a challenge's file |
| `csr`, `san` | the request for a certificate; the names it's for |
| `sig` | a signature; in `on_signal()` the signal that came |

## Passwords, passkeys and the tarpit

| Name | What it is |
|---|---|
| `digest`, `hash` | a password or some bytes, turned into a number that doesn't turn back |
| `salt`, `iter` | random bytes mixed in; how often it's hashed, to make guessing slow |
| `decoy` | a digest no password fits, checked so that a wrong name takes as long as a wrong password |
| `rp`, `rp_id` | the site a passkey is for ("relying party"), its name |
| `auth_data`, `client_data` | what the device says, what the browser says |
| COSE, CBOR | how a passkey's device writes its key |
| tarpit | makes the next try wait longer after each wrong password |
| `ways`, `set` | in the tarpit's table: the places a key may be in, the group they're in |
| `/64`, `/48` | an IPv6 network by how much of the address is fixed: a home, a site |

## Pages (`kit/`)

| Name | What it is |
|---|---|
| `arena` | memory for one request, all freed at once |
| `node`, `elem`, `kid` | a piece of a page; an element; one inside another |
| `cserve_el()`, `cserve_tr()` | make an element; make a text to translate |
| `made` | the node a function is making |
| `tag`, `attr` | an element's kind (`<p>`), one of its attributes |
| `tr` | a text in every language |
| `lang`, `langs` | a language, as its place in the list; the list |
| `view`, `site` | what a page shows; what all pages share |
| `entity` | a character written safely for HTML (`&amp;`) |
| SSE | a page's open line for news from the server |
| `X(...)`, `TAG`, `ATTR` | the list of tags and attributes, and what's made of each line of it |

## The tests

| Name | What it is |
|---|---|
| `GOLD_...` | what phpanta answers to the same input: generated, never edited |
| `CASES`, `BAD`, `OK` | tables of inputs: all kinds, ones to refuse, ones to take |
| `COUNT(array)` | how many entries a table has |
| `ref` | a second way to the same answer, to compare with |
| `size`, `data` | in `fuzz/`: the random input and its length |

## Fields with one letter

In the structs; other repos use some of them, so they stay.

| Name | What it is |
|---|---|
| `h`, `n` of a request | its headers, and how many |
| `p`, `n` of a route's match | what the pattern caught, and how many |
| `p` of the JSON reader | the place being read |
| `s` | a text; in a growing buffer, its bytes |
| `a` | in `kit/`, the arena it grows in |
| `v` | an array that grows, or a ring of pointers |
| `n` elsewhere | how many are in it |
| `e` of the tarpit | its table of entries |
| `t` of the tarpit's API | the tarpit |
| `b` of a relay | its address's 16 bytes |
| `c`, `d` in `net.c` | a kept connection; the decoder of a reply |
| `z` | zlib's stream |
| `l` in `listen.c` | the listener a connection came in on |
