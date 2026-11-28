#!/usr/bin/env python3
"""Serve real bytes over HTTPS, with the certificate chain, at an address the unit can reach.

This is the piece `tools/tls-serve.py` was meant to be and never was: it loaded no
certificate, and this machine's Python is 3.10, which has neither the newer
`add_ssl_cert` nor `x509_full_chains`. What this Python does have is measured
rather than assumed - `load_cert_chain` on a file holding several certificates, used
through `wrap_socket(server_side=True)`, puts all of them on the wire in order.

Which certificates to put in that file is a property of the CLIENT, not of this
server, and it was measured, not guessed (see `findings.md`, twenty-eighth pass). The
unit's platform trust store - `/system/etc/security/cacerts`, 135 anchors - holds
`AAA Certificate Services` and no eMudhra root, so a JVM client (the Appstore client,
anything on `HttpURLConnection`) needs the **AAA cross-signed** `EM DV TLS CA - G3B`:
`data/2026-11-11-firmware/aaa-served-chain.pem` with `serve-leaf-key.pem`, two
certificates. Silk brings its own bundle, which has the eMudhra roots and lost AAA in
2025, so a browser read wants the **emSign** form instead. Do not serve both forms of
G3B and hope the client chooses: a verifier picks one certificate per subject and does
not backtrack, so a second same-subject intermediate can break a path that worked.

The answer is routed by path, because the two reads a unit can do are different
kinds of content: a page it *renders* is a browser read, while a binary it
cannot open comes back as "Downloading not supported at this time" and says
nothing. So one listener answers `/` with a page and any other path with bytes.

Two measured facts make a first round possible with no DNS at all:

  * a leaf whose subject is the dotted-IP address verifies here (curl and openssl
    both accept `https://192.168.1.30/` against it), so the unit can type the
    address it shows in Settings and get a certificate named for exactly that;
  * port 443 can be bound through this machine's passwordless sudo, and 443 is
    the port a client uses when the URL carries no port - which is what the
    unit's own clients do too.

    sudo -n python3 tools/https-serve.py --serve 192.168.1.30 --port 443 \
        --chain data/2026-10-31-emudhra/chain-ip/served-chain.pem \
        --key   data/2026-10-31-emudhra/chain-ip/ip-own-key.pem \
        --respond '/=data/2026-11-01-https/page.html' \
        --respond '/candidate.apk=data/2026-10-31-serve/candidate.apk' \
        --log data/2026-11-01-https/listen-443.log

Every request is logged - the method and path the client asked for, its own
`Host` header and `User-Agent` exactly as it sent them, and what we answered -
so a round is readable even when the client gives up before reading anything.
"""
import argparse
import http.client
import re
import socket
import ssl
import struct
import time


def main():
    ap = argparse.ArgumentParser(description="serve bytes over https, sending the chain")
    ap.add_argument("--serve", default="192.168.1.30",
                    help="address to answer at; measure it each round, do not carry it")
    ap.add_argument("--port", type=int, default=443,
                    help="443 is the port a client uses when the URL has no port; 443 needs root, which this machine's sudo gives")
    ap.add_argument("--chain", required=True,
                    help="PEM holding leaf, intermediate, cross-signed root, cross-signer (emSign family only)")
    ap.add_argument("--key", required=True, help="the leaf's own private key")
    ap.add_argument("--respond", action="append", required=True, metavar="PATH=FILE",
                    help="answer PATH with the bytes of FILE; repeatable. The path a browser types first should be a page. "
                         "Prefix with \"METHOD:\" (e.g. POST:/=app.json) to answer only that method: the store client POSTs "
                         "JSON service bodies to the same path a browser GETs, and its parser dies on anything else")
    ap.add_argument("--respond-host", action="append", default=[], metavar="HOST=FILE",
                    help="answer ANY request whose TLS ClientHello names HOST with the bytes of FILE, whatever the path "
                         "or method. A content-distribution host serves exactly one kind of bytes (the APK bytes of a "
                         "store install are fetched from such a host, at a signed path no one can predict), so there "
                         "the NAME is what identifies the bytes, not the path")
    ap.add_argument("--relay-host", action="append", default=[], metavar="NAME=REALHOST",
                    help="terminate TLS for NAME with OUR chain, forward the request to REALHOST:443, and answer with "
                         "exactly what the real server said - while logging both bodies here. Point the name at us in "
                         "DNS and a service conversation the unit only shows as an 'Install Failure' toast becomes "
                         "bytes we can actually read")
    ap.add_argument("--upstream-dns", metavar="IP",
                    help="ask THIS resolver for a relay target's address instead of the system one. The machine "
                         "that relays is usually also the machine the VLAN asks about every name (it answers DNS "
                         "itself), so the system resolver would hand the relay its own address and it would "
                         "handshake with itself: measured 2026-11-14, every relayed call timed out that way")
    ap.add_argument("--patch-relay", action="append", default=[], metavar="PATH=KEY=VALUE",
                    help="in a relayed JSON answer, replace the top-level KEY with VALUE before handing it to the "
                         "client, and log both what the real server said and what the client was given. A relay "
                         "that changes nothing keeps the service honest; a field this tool rewrites is a field the "
                         "round decided to control, so it has to be visible which one the client actually saw")
    ap.add_argument("--content-type", default="text/html",
                    help="content-type for every answer; a page needs text/html so the browser renders instead of downloading")
    ap.add_argument("--log", help="also append each request here")
    ap.add_argument("--fallback", metavar="PATH",
                    help="answer paths we do not know with the bytes registered for this path; a store client asks a path we cannot know (its request was TLS), so the APK is what it gets")
    args = ap.parse_args()

    types = {"html": "text/html", "apk": "application/vnd.android.package-archive",
             "txt": "text/plain; charset=utf-8", "bin": "application/octet-stream",
             # the store's service calls are answered with JSON: `getAppBundleActivityUnmarshaller.
             # UnmarshalOutput` is literally `gson.fromJson(body, GetAppBundleResponse.class)`, so
             # the body must parse and no certificate check cares about this header.
             "json": "application/json"}
    answers = {}
    by_method = {}
    for spec in args.respond:
        spec_method = ""
        path, _, file = spec.partition("=")
        if ":" in path.split("/")[0]:
            # "POST:/=app.json": the store's JSON service calls share a path with the page a
            # browser GETs, and each needs bytes of a different shape, so an answer can be
            # scoped to one method instead of the path alone.
            spec_method, _, path = path.partition(":")
        if not path.startswith("/"):
            path = "/" + path
        with open(file, "rb") as handle:
            payload = handle.read()
        # a page has to be text/html or the browser offers to download it instead of rendering it,
        # and an APK is named the way an installer expects, so the type follows the file, not one flag
        suffix = file.rsplit(".", 1)[-1].lower()
        pair = (payload, types.get(suffix, args.content_type))
        if spec_method:
            by_method[(spec_method.upper(), path)] = pair
        else:
            answers[path] = pair
        print("answer for %s%s = %d bytes of %s, as %s"
              % (spec_method.upper() + " " if spec_method else "", path,
                 len(pair[0]), file, pair[1]))

    def log(text):
        # every line carries its wall-clock time: a log read after a unit round has to say
        # *when* each thing arrived, or a line cannot be attributed to one of the round's steps
        line = "%s  %s" % (time.strftime("%Y-%m-%d %H:%M:%S"), text)
        print(line, flush=True)
        if args.log:
            with open(args.log, "a") as handle:
                handle.write(line + "\n")

    host_answers = {}
    for spec in args.respond_host:
        host, _, file = spec.partition("=")
        host = host.lower().strip().rstrip(".")
        with open(file, "rb") as handle:
            payload = handle.read()
        suffix = file.rsplit(".", 1)[-1].lower()
        host_answers[host] = (payload, types.get(suffix, args.content_type))
        print("any request naming %s = %d bytes of %s, as %s"
              % (host, len(payload), file, host_answers[host][1]))

    relays = {}
    for spec in args.relay_host:
        name, _, real = spec.partition("=")
        relays[name.lower().strip().rstrip(".")] = real.strip()
    if relays:
        # The unit reaches these names THROUGH US on our certificate, and we forward what it
        # sent to the real server and hand its answer back untouched - so the service stays
        # real, but both directions of the conversation are logged here in cleartext. The
        # upstream leg is verified normally, against this host's own trust store.
        print("relayed through our certificate: %s" % ", ".join("%s -> %s" % kv for kv in sorted(relays.items())))
    upstream_ctx = ssl.create_default_context()

    patches = {}
    for spec in args.patch_relay:
        path, _, rest = spec.partition("=")
        key, _, value = rest.partition("=")
        if not path.startswith("/"):
            path = "/" + path
        patches.setdefault(path.split("?")[0], {})[key.strip()] = value.strip()
    if patches:
        print("relay answers that will be rewritten before the client sees them: %s"
              % "; ".join("%s: %s" % (p, ", ".join("%s -> %s" % kv for kv in sorted(fs.items())))
                          for p, fs in sorted(patches.items())))

    def skip_name(packet, offset):
        """Position past a DNS name in wire format (labels, or a compression pointer)."""
        while offset < len(packet):
            length = packet[offset]
            if length == 0:
                return offset + 1
            if length & 0xC0:
                return offset + 2
            offset += 1 + length
        return None

    def real_addresses(name):
        """A records for name, asked of --upstream-dns directly - never of getaddrinfo.

        A relay target is a name THIS host has pointed at itself, so the system resolver is
        exactly the wrong thing to ask; this is the same question the device would have asked
        its resolver, sent to the resolver behind it.
        """
        tid = struct.pack(">H", (int(time.time() * 1000) & 0xFFFF))
        query = (tid + b"\x01\x00" + struct.pack(">HHHH", 1, 0, 0, 0)
                 + b"".join(bytes([len(label)]) + label.encode()
                            for label in name.rstrip(".").split("."))
                 + b"\x00" + struct.pack(">HH", 1, 1))
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(3.0)
        try:
            sock.sendto(query, (args.upstream_dns, 53))
            answer, _ = sock.recvfrom(65535)
        finally:
            sock.close()
        if len(answer) < 12 or answer[:2] != tid:
            return []
        qdcount, ancount = struct.unpack(">HH", answer[4:8])
        offset = 12
        for _ in range(qdcount):
            offset = skip_name(answer, offset)
            if offset is None or offset + 4 > len(answer):
                return []
            offset += 4
        found = []
        for _ in range(ancount):
            offset = skip_name(answer, offset)
            if offset is None or offset + 10 > len(answer):
                return found
            rtype, _, _, rdlen = struct.unpack(">HHIH", answer[offset:offset + 10])
            offset += 10
            if rtype == 1 and rdlen == 4 and offset + 4 <= len(answer):
                found.append(socket.inet_ntoa(answer[offset:offset + 4]))
            offset += rdlen
        return found

    def relay(real, raw_head, body):
        """One request to the real server, its whole answer back. http.client does the
        framing; the unit's own request line and headers pass through, minus the
        connection-control ones this hop is responsible for."""
        target = real
        if args.upstream_dns:
            addresses = real_addresses(real)
            if not addresses:
                raise RuntimeError("%s named no address for %s" % (args.upstream_dns, real))
            target = addresses[0]
        conn = http.client.HTTPSConnection(target, 443, context=upstream_ctx, timeout=15)
        # The socket reaches an address, but the certificate is checked against the NAME -
        # connecting by IP without this would demand the certificate name the IP.
        conn.sock = upstream_ctx.wrap_socket(
            socket.create_connection((target, 443), timeout=15), server_hostname=real)
        lines = raw_head.split(b"\r\n")
        verb = lines[0].split(b" ")[0].decode("latin1")
        target_b = lines[0].split(b" ")[1]
        headers = {}
        for line in lines[1:]:
            if not line:
                continue
            k, _, v = line.partition(b":")
            if k.lower().strip() not in (b"connection", b"content-length", b"accept-encoding"):
                headers[k.decode("latin1")] = v.decode("latin1").strip()
        conn.request(verb, target_b.decode("latin1"),
                     body=body if body else None, headers=headers)
        resp = conn.getresponse()
        data = resp.read()
        head = ("HTTP/1.1 %d %s\r\n" % (resp.status, resp.reason)).encode()
        head += b"".join(b"%s: %s\r\n" % (k.lower().encode("latin1"), v.encode("latin1"))
                         for k, v in resp.getheaders())
        conn.close()
        return head + b"Connection: close\r\n\r\n", data

    ctx = ssl.SSLContext()
    ctx.load_cert_chain(args.chain, args.key)
    # The name a client means to reach is in its ClientHello, before any path exists - a download
    # distribution's URL is a signed token no one can predict, so the name is the only handle. The
    # callback fires during wrap_socket, single-threaded like everything here, so one dict cleared
    # per connection is exact, not racy.
    hello = {}

    def remember_name(conn, server_name, context):
        hello["sni"] = (server_name or "").lower()

    ctx.sni_callback = remember_name
    log("chain from %s: the leaf is the first certificate in it, and the leaf's name is what the client must type"
        % args.chain)

    listener = socket.socket()
    # Without this, restarting the round within ~60 s of killing the previous one fails with
    # `OSError: [Errno 98] Address already in use` on :443 (the old socket's TIME_WAIT).
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind((args.serve, args.port))
    listener.listen(8)
    log("https at %s:%d - what to type on the unit: https://%s%s"
        % (args.serve, args.port, args.serve, sorted(answers)[0]))

    while True:
        try:
            peer, where = listener.accept()
        except OSError as why:
            log("accept failed: %s" % why)
            time.sleep(1)
            continue
        try:
            hello.clear()
            tls = ctx.wrap_socket(peer, server_side=True)
            tls.settimeout(20)
        except OSError as why:
            log("handshake from %s failed before any request: %s" % (where[0], why))
            continue
        sni = hello.get("sni", "")

        # A client may reset at any point - the store's downloader measured doing exactly that
        # between its attempts - and a reset mid-read must end THAT connection, not the server:
        # one unguarded recv killed a live round when a probe connection dropped.
        try:
            headers = b""
            while b"\r\n\r\n" not in headers:
                chunk = tls.recv(4096)
                if not chunk:
                    break
                headers += chunk
        except OSError as why:
            log("connection from %s reset before any request (%s)" % (where[0], why))
            tls.close()
            continue
        asked = headers.decode("latin1", "replace").replace("\r\n", " | ").strip()
        log("request from %s%s: %s" % (where[0], " naming %s" % sni if sni else "",
                                       asked or "(no request line read)"))

        method, path = "", ""
        parts = asked.split()
        if len(parts) >= 2:
            method, path = parts[0].upper(), parts[1]
        if sni in relays:
            # Forward verbatim and answer with the real server's bytes, but log both bodies.
            # The request may have bled past the header terminator into our buffer, so the
            # body starts from whatever we already hold and only then waits for more.
            head_end = headers.find(b"\r\n\r\n") + 4
            body = headers[head_end:]
            size = re.search(rb"content-length:\s*(\d+)", headers[:head_end], re.I)
            if size:
                while len(body) < int(size.group(1)):
                    chunk = tls.recv(65536)
                    if not chunk:
                        break
                    body += chunk
            log("  body from the client (%d bytes): %s"
                % (len(body), body[:4000].decode("utf-8", "replace").replace("\r", " ").replace("\n", " ")))
            try:
                head, out = relay(relays[sni], headers[:head_end], body)
            except Exception as why:
                log("  relay to %s failed: %r" % (relays[sni], why))
                try:
                    tls.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                except OSError:
                    pass
                tls.close()
                continue
            log("  real server answered %s(%d body bytes): %s"
                % (head.split(b"\r\n")[0].decode("latin1"), len(out),
                   out[:8000].decode("utf-8", "replace").replace("\r", " ").replace("\n", " ")))
            for key, value in patches.get(path.split("?")[0], {}).items():
                # Rewrite ONE top-level string field of a real answer, in place, in the text.
                # Text rather than json.loads + dumps on purpose: the rest of the body - its
                # signature, its tokens, its key order - must reach the client EXACTLY as the
                # real service wrote it, and a non-JSON answer must pass through untouched
                # rather than end the round as an exception.
                pattern = rb'("' + re.escape(key.encode()) + rb'"\s*:\s*)"[^"]*"'
                patched, hits = re.subn(pattern, lambda m: m.group(1) + b'"' + value.encode() + b'"',
                                        out, count=1)
                if hits:
                    out = patched
                    head = re.sub(rb"(?i)content-length:\s*\d+", b"Content-Length: %d" % len(out),
                                  head, count=1)
                    log("  WE CHANGED %s to %r in that answer before sending it (%d body bytes out)"
                        % (key, value, len(out)))
                else:
                    log("  asked to change %s, but that answer carries no such field" % key)
            try:
                tls.sendall(head + out)
            except OSError as why:
                log("  the client would not take the relayed answer: %s" % why)
            tls.close()
            continue


        # distribution's path is unguessable, so path tables cannot reach it anyway.
        pair = host_answers.get(sni)
        if pair is None:
            # a method-scoped answer wins over the path's default one
            pair = (by_method.get((method, path)) or by_method.get((method, path.split("?")[0]))
                    or answers.get(path) or answers.get(path.split("?")[0]))
        if pair is None:
            # a store client asks a path we cannot know in advance (its request was TLS in the
            # capture), so --fallback says which bytes it should get; the path is still logged
            fb = args.fallback if args.fallback in answers else sorted(answers)[0]
            log("  the client asked a path we do not answer (%s); it gets the bytes registered for %s"
                % (path or "(none)", fb))
            pair = answers[fb]
        payload, content_type = pair
        # The store's downloader opens its FIRST attempt with a Range header (measured
        # 2026-11-14 21:09:04: `GET /prod/...bin?... | Range: bytes=...` closed by the
        # client, then a second, range-free GET went through). Ignoring Range and answering
        # 200 is legal, but this client hung up on it, so when we can we answer the range
        # exactly: 206, Content-Range, sliced bytes.
        status = "200"
        reply = None
        sent = payload
        m = re.search(rb"range:\s*bytes=(\d+)-(\d*)", headers, re.I)
        if m and int(m.group(1)) < len(payload):
            start = int(m.group(1))
            end = int(m.group(2)) if m.group(2) else len(payload) - 1
            end = min(end, len(payload) - 1)
            part = payload[start:end + 1]
            sent = part
            reply = ("HTTP/1.1 206 Partial Content\r\nContent-Type: %s\r\nContent-Length: %d\r\n"
                     "Content-Range: bytes %d-%d/%d\r\nConnection: close\r\n\r\n"
                     % (content_type, len(part), start, end, len(payload))).encode() + part
            status = "206 %d-%d/%d" % (start, end, len(payload))
        if reply is None:
            reply = ("HTTP/1.1 200 OK\r\nContent-Type: %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n"
                     % (content_type, len(payload))).encode() + payload
        try:
            tls.sendall(reply)
        except OSError as why:
            log("  the client would not take the answer: %s" % why)
        tls.close()
        log("  answered %d bytes (HTTP %s, content-type %s)" % (len(sent), status, content_type))


main()
