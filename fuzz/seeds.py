#!/usr/bin/env python3
"""The fuzzers' seeds: fuzz/seeds.py DIR [NAME] writes fuzz-NAME's (http
when not said) into DIR (made if missing), one file per seed. libFuzzer
starts from them and grows DIR as it finds more:

    fuzz/seeds.py build/corpus && build/O2-fuzz/bin/fuzz-http build/corpus
    fuzz/seeds.py build/corpus-kit kit && build/O2-fuzz/bin/fuzz-kit build/corpus-kit

The first byte picks what fuzz/NAME.c does with the rest."""
import gzip
import hashlib
import os
import sys
import zlib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

PROXY = b"\r\n\r\n\0\r\nQUIT\n"


def j(*parts):
    return b"\0".join(p if isinstance(p, bytes) else p.encode()
                      for p in parts)


def http():
    with open(os.path.join(ROOT, "tests/data/pki/ca.crt"), "rb") as f:
        ca = f.read()
    return [b"\x00HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
            b"Content-Length: 11\r\n\r\n{\"a\": 1.5}",
            b"\x00HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\n"
            b"Transfer-Encoding: chunked\r\n\r\n4;x=y\r\nWiki\r\n"
            b"0\r\nTrailer: t\r\n\r\n",
            b"\x00HTTP/1.0 302 Found\nLocation: /next?a=1\n\nbody",
            j(b"\x01https://api.open-meteo.com/v1/forecast?latitude=1",
              "//geocoding-api.open-meteo.com/v1/search"),
            j(b"\x01http://[::1]:8080/dir/page#frag", "../other"),
            b"\x02\x07HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\n"
            b"Transfer-Encoding: chunked\r\n\r\n4;x=y\r\nWiki\r\n"
            b"5\r\npedia\r\n0\r\n\r\n",
            b"\x02\x2aHTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhelloXX",
            b"\x03GET /a%20b/c?x=1 HTTP/1.1\r\nHost: h\r\n"
            b"Connection: keep-alive, x\r\nContent-Length: 12\r\n",
            b"\x03POST /clear HTTP/1.0\nTransfer-Encoding: chunked\n"
            b"X:  y \n",
            # a body under gzip, zlib's deflate, raw deflate
            b"\x04\x07" + gzip.compress(b"<p>hello, hello, hello</p>" * 9,
                                         mtime=0),
            b"\x04\x06" + zlib.compress(b"{\"a\": [1, 2, 3]}" * 20),
            b"\x04\x0a" + zlib.compress(b"body { color: red }" * 30)[2:-4],
            # a CGI's reply head (php-cgi's, ctui-remote's)
            b"\x05Content-type: text/html; charset=UTF-8\r\n"
            b"Set-Cookie: s=1; HttpOnly\r\nX-Powered-By: PHP\r\n\r\n<p>",
            b"\x05Status: 404 Not Found\nLocation: /x\nConnection: "
            b"close\nContent-Length: 3\n\nabc",
            b"\x05Location: /there\r\n\n",
            # CA bundles' PEM: the test CA, padding, a broken block
            b"\x06" + ca,
            b"\x06x\n-----BEGIN CERTIFICATE-----\r\nAQ  \r\nI=\r\n-----END "
            b"CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nAQ=D\n"
            b"-----END CERTIFICATE-----\n",
            # paths routed: a method byte, then the path
            b"\x07\x00/assets/js/v-0123abcd/main.js",
            b"\x07\x00/a.css",
            b"\x07\x02/releases/ill/flac",
            b"\x07\x03/assets/js/v-00000000/../../index.php",
            b"\x07\x00//sub//page.html",
            b"\x07\x04/x/y/z/rest/of/it",
            b"\x07\x00/releases/.user.ini",
            # a head framed whole and in pieces: blank lines first, LF and
            # CRLF, a pipelined second request, a line past the cap
            b"\x08\x05\r\n\r\nGET / HTTP/1.1\r\nHost: x\r\n\r\nGET /2 HTTP/1.1\r\n",
            b"\x08\x09POST /p HTTP/1.0\nContent-Length: 3\n\nabc",
            b"\x08\x11GET / HTTP/1.1\r\nX: " + b"a" * 600 + b"\r\n\r\n",
            b"\x08\x01\n\n\n\n\nGET / HTTP/1.1\r\n\r\n",
            # a NUL that would hide the Content-Length behind it
            b"\x08\x05POST / HTTP/1.1\r\nX: a\0b\r\nContent-Length: 3\r\n\r\nabc",
            # an Accept-Encoding: lists, q values, the wildcard
            b"\x09gzip, deflate, br",
            b"\x09br;q=1.0, gzip;q=0.8, *;q=0.1",
            b"\x09*;q=0, x-gzip; q=0.000",
            b"\x09identity",
            # names and tokens, asked both ways
            b"\x0aneurosys.gg",
            b"\x0aA.test",
            b"\x0aa..b",
            b"\x0a-a.b-",
            b"\x0aLoqXcYV8q5ONbJQxbmR7SCTNo3tiAXDfowyjxAjEuX0",
            b"\x0a..%2f",
            b"\x0a" + b"a" * 64 + b".b",
            # an ACME server's objects
            b'\x0b{"newNonce":"https://a/n","newAccount":"https://a/a","newOrder":"https://a/o"}',
            b'\x0b{"status":"valid","finalize":"https://a/f","certificate":"https://a/c",'
            b'"authorizations":["https://a/z1","https://a/z2"]}',
            b'\x0b{"status":"pending","identifier":{"type":"dns","value":"a.test"},'
            b'"challenges":[{"type":"http-01","url":"https://a/c","token":"tok","status":"pending"}]}',
            b'\x0b{"type":"urn:ietf:params:acme:error:badNonce","detail":"x"}',
            # a relay's PROXY v2 header: IPv4 with a TLV, IPv6, a health
            # check, a length past the limit
            b"\x0c" + PROXY + b"\x21\x11\x00\x10" + bytes(12) + b"\x04\x00\x01x",
            b"\x0c" + PROXY + b"\x21\x21\x00\x24" + bytes(36) + b"\x16\x03\x01",
            b"\x0c" + PROXY + b"\x20\x00\x00\x00",
            b"\x0c" + PROXY + b"\x21\x11\xff\xff" + bytes(12)]


def kit():
    return [b"\x00a=1&b=two+words&c=%C3%BC",
            b"\x00a&a=2&%61=%FF",
            b"\x01theme=dark; lang=\"de\"; x",
            b"\x01 lang = en ;lang=de",
            b"\x02de-AT, en;q=0.9, *;q=0.1",
            b"\x02fr;q=0, *, en;Q=1.000;level=1",
            b"\x03W/\"abc-gzip\", \"0123456789abcdef0123456789abcdef\"",
            b"\x03 * ",
            b"\x04\x01\x00bytes=0-99",
            b"\x04\x00\x0aBYTES=-5",
            b"\x04\x00\x00bytes=9223372036854775808-",
            j(b"\x05a < b & 'c' \"d\" \xc3\xbc \xc3", "/releases/ill"),
            j(b"\x05\xed\xa0\x80\xf4\x90\x80\x80", "/\t/evil.example"),
            j(b"\x05x", "mailto:x@y"),
            j(b"\x05x", " \\\\host"),
            j(b"\x05x", "javascript:alert(1)"),
            b'\x06{"wna-bootleg": {"title": "t\\u00fc", "tracks": '
            b'[{"label": "v3", "file": "v3.mp3", "seconds": 212}]}}',
            b'\x06[1, -0.5e+3, true, null, "\\ud834\\udd1e"]',
            b"\x07Basic ZGVtbzpwdw==",
            b"\x07basic  ZG Vt bzp wdw",
            b"\x08$pbkdf2-sha256$600000$jWXwxWGgMNM2dKmTGRBisg==$"
            b"bDb5fZLtrtLDo8Z4gNiC4h5z6lYAShkliLFKEZ/JmOU=",
            b"\x09wna-bootleg \xc3\xbc\"%",
            b'\x0a{"type":"webauthn.get","challenge":"Y2hhbGxlbmdl",'
            b'"origin":"https://chat.test","crossOrigin":false}',
            b"\x0b\x04abcd" + bytes(37),
            b"\x0cline one\nline two\r\nid: 9\revent: x",
            b"\x0dZm9vYmFy",
            b"\x0d__Host-s=abc"]


def hello(name, shares, groups, versions=(0x0304,)):
    """a TLS ClientHello in its record: name its SNI (None: none), shares the
    groups it sends a key for, groups all it offers"""
    def n16(data):
        return len(data).to_bytes(2, "big") + data

    def words(values):
        return b"".join(v.to_bytes(2, "big") for v in values)

    def extension(kind, data):
        return kind.to_bytes(2, "big") + n16(data)

    # an X25519 key is any 32 bytes; P-256's must be on the curve: its generator
    keys = {X25519: bytes(range(1, 33)), P256: bytes.fromhex(
        "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"
        "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"),
            X25519MLKEM768: bytes(1184) + bytes(range(1, 33))}
    extensions = b"" if name is None else extension(0, n16(b"\0" + n16(name)))
    extensions += extension(10, n16(words(groups)))
    extensions += extension(13, n16(words((0x0403, 0x0804))))
    extensions += extension(16, n16(b"\x08http/1.1"))
    extensions += extension(43, bytes([2 * len(versions)]) + words(versions))
    extensions += extension(45, b"\x01\x01")
    extensions += extension(51, n16(b"".join(
        g.to_bytes(2, "big") + n16(keys[g]) for g in shares)))
    body = (b"\x03\x03" + bytes(32) + b"\x20" + bytes(32) + n16(words((0x1301, 0x1302, 0x1303)))
            + b"\x01\x00" + n16(extensions))
    return b"\x16\x03\x01" + n16(b"\x01" + len(body).to_bytes(3, "big") + body)


P256, X25519, X25519MLKEM768 = 0x0017, 0x001D, 0x11EC


def tls():
    hellos = [hello(b"a.test", [X25519], [X25519, P256]),
              hello(b"b.test", [P256], [P256]),
              # a browser's today: the hybrid first, which we don't have
              hello(b"a.test", [X25519MLKEM768, X25519], [X25519MLKEM768, X25519, P256]),
              # no key for a group we know: a HelloRetryRequest; then none at all
              hello(b"a.test", [X25519MLKEM768], [X25519MLKEM768, X25519]),
              hello(b"a.test", [X25519MLKEM768], [X25519MLKEM768]),
              hello(b"c.test", [X25519], [X25519]),
              hello(None, [X25519], [X25519]),
              hello(b"a.test", [X25519], [X25519], (0x0303,))]
    # a real client's handshake: untouched, then a byte of it changed
    return [b"\x00" + h for h in hellos] + [
        b"\x00" + hellos[3] + hellos[0],
        b"\x01\x00GET / HTTP/1.1\r\n\r\n"] + [
        b"\x01\x01" + at.to_bytes(2, "big") + b"\x01\x01GET /"
        for at in (0, 3, 5, 9, 43, 44, 80, 120, 200, 300, 400)]


SEEDS = {"http": http, "kit": kit, "tls": tls}


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and
                                         sys.argv[2] not in SEEDS):
        sys.exit("usage: fuzz/seeds.py DIR [http|kit|tls]")
    out = sys.argv[1]
    os.makedirs(out, exist_ok=True)
    for seed in SEEDS[sys.argv[2] if len(sys.argv) == 3 else "http"]():
        name = hashlib.sha1(seed).hexdigest()
        with open(os.path.join(out, name), "wb") as f:
            f.write(seed)


if __name__ == "__main__":
    main()
