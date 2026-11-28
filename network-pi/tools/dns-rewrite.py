#!/usr/bin/env python3
"""A DNS server at an address the unit can reach, whose answers point at this machine.

The gateway could only mask one name and answer the plain-HTTP connectivity probe.
This can make *any* name resolve to *this machine's* address, so the unit's real
request (its real Host header, path, method, body) arrives at our listener intact
- and we can then answer it over HTTPS with a certificate minted for that exact
domain name.

What this version does, and why:

  * every question is relayed to the upstream first, and its answer packet is
    returned **byte-for-byte** - that half was measured to work: `dig
    defengine.com @192.168.1.30` gave the same records as asking the gateway.
  * for a name in the rewrite table, the addresses inside that real answer
    packet are replaced with this machine's address. The packet stays the
    upstream's own bytes everywhere else, which is what the first version got
    wrong: its hand-built answer packets were read by nobody, because a client
    here speaks DNS/1999 framing (a TTL field sits between the record's class
    and its length, the answer count is in the packet's second short, and the
    "query response" flag is a *set* bit) - twelve guessed shapes were tried
    before that was known. See findings.md, "Twenty-first pass".

A name the upstream cannot resolve has no answer to point at us, so nothing can
be answered for it and the round says so. Pointing a *real* host the unit asks
for at this machine is the useful half: it delivers the unit's real request, and
the certificate for that host can then be minted locally (a host the unit's
client pins would still refuse it, so the first name picked should be an
un-pinned one - a CRL/asset/download host, not an API host).

    sudo -n python3 tools/dns-rewrite.py --serve 192.168.1.30:53 \
        --log data/.../dns-53.log --upstream 192.168.5.1:53 \
        --rewrite defengine.com=192.168.1.30

Port 53 is privileged; this machine's sudo is passwordless, which is how it is
started. Both addresses (the unit's, and this machine's) are measured every
round - do not carry them here.
"""
import argparse
import subprocess
import socket
import struct
import sys
import time


def dotted_name_bytes(data, offset):
    """Return the (dotted-text, byte-length) of the compressed name at offset.

    Question packets carry an uncompressed name (length-prefixed labels,
    terminated by a zero byte); answer packets may carry a compression pointer,
    which only ever refers backwards, so following it is safe.
    """
    labels = []
    jumped = False
    total = 0
    i = offset
    while True:
        if i >= len(data):
            return None, total
        length = data[i]
        if length == 0:
            total += 1
            break
        if (length & 0xC0) == 0xC0:  # compression pointer (may appear in an answer only)
            if jumped:
                return None, total  # a pointer inside a pointer: the packet is not well-formed
            target = ((length & 0x3F) << 8) | data[i + 1]
            total += 2
            name, _ = dotted_name_bytes(data, target)
            return name, total
        labels.append(data[i + 1 : i + 1 + length].decode("latin1"))
        total += 1 + length
        i += 1 + length
    return ".".join(labels), total


def question_names(packet):
    """[(offset, dotted-text, offset-after)] for the names a question packet asks for."""
    count = struct.unpack(">H", packet[4:6])[0]
    offset = 12
    found = []
    for _ in range(count):
        name, size = dotted_name_bytes(packet, offset)
        if name is None:
            break
        found.append((offset, name, offset + size))
        offset += size
    return found


def question_types(packet):
    """The types the question asks for, in order (1 = A, 28 = AAAA), or [] if unreadable."""
    count = struct.unpack(">H", packet[4:6])[0]
    offset = 12
    found = []
    for _ in range(count):
        name, size = dotted_name_bytes(packet, offset)
        if name is None:
            return found
        offset += size
        if offset + 4 > len(packet):
            return found
        qtype, _qclass = struct.unpack(">HH", packet[offset:offset + 4])
        found.append(qtype)
        offset += 4
    return found


def empty_answer_for_question(packet, rcode=0):
    """The same question, answered with no records; rcode 0 = "nothing of that type", 3 = NXDOMAIN.

    rcode 0 is what a resolver says when a name exists but has nothing of that type, and a client
    that is happy with either family takes it as "no IPv6 here" and uses the A record it also
    asked for. Needed because pointing is about the A record only - relaying a real AAAA answer
    for a pointed name hands the client an address that is not ours, and a dual-stack client
    (measured on the unit: it holds an fd24::/64 address) will pick it first.

    rcode 3 is a refusal: the name does not exist as far as this responder is concerned, which is
    how a DNS-level blocklist works (see --refuse)."""
    count = struct.unpack(">H", packet[4:6])[0]
    offset = 12
    for _ in range(count):
        name, size = dotted_name_bytes(packet, offset)
        if name is None:
            return None
        offset += size + 4                       # qname, then qtype and qclass
        if offset > len(packet):
            return None
    # QR and RA set, the client's own recursion-desired bit kept, its rcode replaced (measured:
    # a real 0-byte-question reply from the upstream carries the question's flags back)
    flags = ((struct.unpack(">H", packet[2:4])[0] | 0x8100) & 0xFFF0) | rcode
    header = struct.pack(">HHHHHH", struct.unpack(">H", packet[0:2])[0],
                         flags, count, 0, 0, 0)
    return header + packet[12:offset]


def answer_records(packet, records_start):
    """Walk a DNS answer's records from the layout the measured bytes show.

    A record is: its name (label form, or a compression pointer whose top two bits are set, which
    only ever refers backwards so following it is safe), then u16 type, u16 flag (always 1 in this
    resolver's answers), u32 TTL, u16 value length, then the value. The standard two-field layout
    (type, length) is not what these bytes show: reading them that way gives a CNAME record whose
    value is one byte long and a name out of the next record, so the six extra bytes are real and
    are kept, not guessed away. The record count comes from the packet's own header, and the
    records start after the question, which the answer echoes whole.

    Returns [(name start, record end, type, value)] or None if the walk cannot finish.
    """
    count = struct.unpack(">H", packet[6:8])[0]
    records, i = [], records_start
    for _ in range(count):
        start = i
        if i >= len(packet):
            return None
        if (packet[i] & 0xC0) == 0xC0:
            i += 2
        else:
            while i < len(packet) and packet[i]:
                i += 1 + packet[i]
            i += 1
        if i + 10 > len(packet):
            return None
        rtype, _flag, _ttl, length = struct.unpack(">HHIH", packet[i:i + 10])
        i += 10
        value = packet[i:i + length]
        if len(value) != length:
            return None
        i += length
        records.append((start, i, rtype, value))
    return records


def answer_record_start(packet, asked_names):
    """Where an answer's records start, found by walking rather than by the question's length.

    The first guess was that an answer echoes the whole question, so the records begin where the
    question ends. The measured bytes say otherwise (see --log-wire): the question dig wrote is 71
    bytes, but this resolver's answer starts its records at 48 - it echoes the asked name and only
    a short trailer, and puts the question's additional question (the OPT flags dig adds) at the END
    of the packet instead. So the question's length cannot be used; the records are found by trying
    offsets until one yields exactly the record count the header claims, and the offset is accepted
    only when the first record is about a name that was actually asked, which is what rules out the
    later offsets that also finish a walk.

    Returns (offset, records) or (None, []).
    """
    for candidate in range(12, len(packet)):
        records = answer_records(packet, candidate)
        if not records:
            continue
        name, _ = dotted_name_bytes(packet, records[0][0])
        if name and name in asked_names:
            return candidate, records
    return None, []


def answer_with_one_a_record(question, answer, address):
    """The upstream's own answer, cut to a single A record for the name that was asked.

    An answer for a name like the store's is a chain: it answers the asked name with a CNAME record
    whose value is another name, and the A records hang off the name at the end of that chain. Pointing
    only the A records does not decide what a client does: a client that resolves names rather than
    reading records follows the CNAME, asks the next name, and if that name is not in the table it
    gets the real address and connects to the real server (measured with the store's own client, which
    asked the pointed name and then fetched from the real one). Answering the asked name directly
    removes that hop.

    The packet is built from the upstream's own bytes - the record fields are copied verbatim and only
    its name becomes a compression pointer to offset 12, where the question's own name starts - so the
    framing a real client accepts is not guessed. Two hand-built attempts did fail for that reason
    ("Message parser reports malformed message packet", "Question section mismatch", "Got bad packet:
    unexpected end of input"); this one is read by dig and by nslookup.

    Returns (packet, changed offsets); (answer, []) when the answer has no A record to cut to.
    """
    asked = [name for _, name, _ in question_names(question)]
    start, records = answer_record_start(answer, asked)
    if not records:
        return answer, []
    last_a = next((r for r in reversed(records) if r[2] == 1 and len(r[3]) == 4), None)
    if not last_a or (answer[last_a[0]] & 0xC0) != 0xC0:
        # the record's name has to be a pointer to rewrite; label names would need re-encoding
        return answer, []
    header = bytearray(answer[0:12])
    header[6:8] = struct.pack(">H", 1)      # RTYPE: one record
    record = (b"\xc0\x0c" + answer[last_a[0] + 2:last_a[1] - 4]   # the record minus its name and value
              + socket.inet_aton(address))                         # our address, as its value
    suffix = answer[last_a[1]:]             # the additional-question echo, kept where it was
    out = bytes(header) + answer[12:start] + record + suffix
    return out, [len(out) - len(suffix) - 4]


def cname_targets(answer, asked_names=()):
    """The names an answer's CNAME records point at, in the order they appear.

    An answer for a name like the store's is a chain: it answers the asked name with a CNAME record
    whose value is another name, and the A records hang off the name at the end of that chain. Pointing
    only the A records does not decide what a client does: a client that resolves names rather than
    reading records follows the CNAME, asks the next name, and if that name is not in the table it
    gets the real address and connects to the real server (measured with the store's own client).
    Finding these names is what makes the pointing actually point, so every name in the chain gets
    pointed at our address too.

    The records are walked (see answer_record_start) rather than searched by byte pattern: the type
    bytes also appear in the count and flag fields, so a byte search reads names that are not there.
    """
    _start, records = answer_record_start(answer, asked_names or [None])
    names = []
    for _s, _e, rtype, value in records:
        if rtype != 5:
            continue
        name, _ = dotted_name_bytes(value, 0)
        if name and "." in name and all(c.isalnum() or c in ".-_" for c in name):
            names.append(name)
    return names


def point_at_our_address(answer, address):
    """Take the upstream's own answer packet and change only the addresses in it.

    The four octets after a record's `\x00\x04` length field are its IPv4 value;
    in the measured gateway answer that is exactly where `104.21.53.35` and
    `172.67.208.87` sat. Record regions only, so the search starts after the
    name the question asked for. Returns (packet, [offsets changed]).
    """
    value = socket.inet_aton(address)
    out = bytearray(answer)
    changed = []
    where = answer.find(b"\x00\x04", 12)
    while where != -1 and where + 6 <= len(answer) - 9:   # the 9-byte answer trailer
        out[where + 2:where + 6] = value
        changed.append(where + 2)
        where = answer.find(b"\x00\x04", where + 6)
    return bytes(out), changed


def question_for(name, rtype):
    """A minimal well-formed query for NAME and record type RTYPE, built by us, not copied.

    This is the question the responder asks the upstream for itself: what are the real addresses
    of a name it has just refused (see --refuse-nft). The client's own packet cannot be reused
    for that when it asked only one family, and asking after the refusal was sent means the
    client never waits for it.
    """
    wire = b"".join(bytes([len(label)]) + label.encode("latin1")
                    for label in name.split(".") if label) + b"\x00"
    # RD=1, asking to be given the answer rather than a referral: measured on this network,
    # the router's resolver answered this same name SERVFAIL (flags 8082) with RD=0 and the
    # full chain with RD=1 (flags 8180). A name already in its cache answered either way,
    # which is why one refused name learned its addresses while the others did not.
    return struct.pack(">HHHHHH", 0x4F4B, 0x0100, 1, 0, 0, 0) + wire + struct.pack(">HH", rtype, 1)


def addresses_in_answer(answer, asked):
    """Every A/AAAA address inside an upstream answer, whichever name of its chain it hangs under.

    An answer for a name is a chain (the addresses often sit under a CNAME target's name); for
    "what addresses does this refused name resolve to" every one of them counts.
    """
    start, records = answer_record_start(answer, asked)
    found = []
    for _start, _end, rtype, value in records:
        if rtype == 1 and len(value) == 4:
            found.append(socket.inet_ntoa(value))
        elif rtype == 28 and len(value) == 16:
            found.append(socket.inet_ntop(socket.AF_INET6, value))
    return found


def main():
    ap = argparse.ArgumentParser(description="answer DNS at an address we choose")
    ap.add_argument("--serve", default="192.168.1.30:53", help="address:port to answer at")
    ap.add_argument("--rewrite", action="append", default=[], metavar="NAME=ADDRESS",
                    help="point NAME at ADDRESS; repeatable. Any other name is relayed unchanged.")
    ap.add_argument("--rewrite-file", help="read NAME=ADDRESS lines from this file too")
    ap.add_argument("--refuse", action="append", default=[], metavar="NAME",
                    help="answer NAME with NXDOMAIN instead of relaying, for every question type: "
                         "a blocklist, here because the unit resolves through this responder and "
                         "not the router, and a router rule keyed on the unit's address cannot see "
                         "traffic that left this box under our address. Repeatable.")
    ap.add_argument("--refuse-file", help="read one blocked NAME per line from this file too")
    ap.add_argument("--refuse-nft", default="", metavar="FAMILY TABLE",
                    help="keep the refused names past the DNS layer too: when a refused name is "
                         "asked, look its real addresses up from the upstream (after the refusal "
                         "is already sent to the client, at most once per name per 15 minutes) "
                         "and add them to the nftables sets FAMILY/TABLE/updates and updates6, "
                         "whose forward-drop chain the round script owns and tears down. Here "
                         "because forwarding through this box passes no proxy that could filter "
                         "it: a client holding a cached or hardcoded address would otherwise "
                         "reach the real server untouched. Needs nft(8), so it resolves through "
                         "the sudo PATH this responder runs under.")
    ap.add_argument("--upstream", default="192.168.5.1:53",
                    help="the gateway the unit resolves through, measured reachable from here")
    ap.add_argument("--no-pass-through", action="store_true",
                    help="do not relay names outside the table: the unit reads those as no answer")
    ap.add_argument("--log-wire", action="store_true",
                    help="for a table hit, also log the raw bytes both ways (the question as the client wrote it, and the upstream's answer): the record framing a real client accepts is then readable instead of guessed")
    ap.add_argument("--keep-chain", action="store_true",
                    help="answer a table name by pointing the upstream's own records (this keeps its CNAME chain in the packet, which a client that resolves names follows to the next hop); without this flag the answer is cut to the upstream's own final A record for the asked name")
    ap.add_argument("--no-follow-cname", action="store_true",
                    help="do not add a table answer's CNAME targets to the table: without this, pointing a name whose answer is a CNAME chain points the whole chain, which is what a client that resolves names needs")
    ap.add_argument("--tcp", action="store_true",
                    help="also serve TCP-framed DNS at that port. On Linux a TCP client needs a *stream* socket listening at the port: a datagram socket bound at :53 never receives a TCP connection (measured here: a TCP connect to 192.168.1.30:53 gave Connection refused while the UDP one answered). Run it as a second process with this flag.")
    ap.add_argument("--log", help="append every query here, one per line")
    ap.add_argument("--self-test", metavar="NAME",
                   help="ask upstream NAME and print what a client at this address would read")
    args = ap.parse_args()

    rewrites = {}
    for spec in args.rewrite:
        name, _, address = spec.partition("=")
        rewrites[name.lower().strip(".")] = address
    if args.rewrite_file:
        with open(args.rewrite_file) as handle:
            for line in handle:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                name, _, address = line.partition("=")
                rewrites[name.lower().strip(".")] = address

    refused = set()
    for spec in args.refuse:
        refused.add(spec.lower().strip("."))
    if args.refuse_file:
        with open(args.refuse_file) as handle:
            for line in handle:
                line = line.strip()
                if line and not line.startswith("#"):
                    refused.add(line.lower().strip("."))

    serve_address, _, serve_port_text = args.serve.partition(":")
    serve_port = int(serve_port_text)
    upstream_address, _, upstream_port_text = args.upstream.partition(":")
    upstream_port = int(upstream_port_text)

    def log(text):
        # a DNS log read after a unit round has to say when each question arrived, so a line
        # can be tied to the step of the round that caused it
        line = "%s  %s" % (time.strftime("%Y-%m-%d %H:%M:%S"), text)
        print(line, flush=True)
        if args.log:
            with open(args.log, "a") as handle:
                handle.write(line + "\n")

    def ask_upstream(name):
        """A question built the modern way (four count shorts) - which this network's
        resolver does *not* answer, as measured; its own client (dig) asks in DNS/1999
        framing. So the self-test reports what the upstream did with a hand-built
        question, and the real path (the unit's client's own bytes, relayed) is what
        `dig ... @<this address>` measures."""
        question = struct.pack(">HHHHHH", 0x1234, 0x8000, 1, 0, 0, 0)
        for part in name.split("."):
            question += bytes([len(part)]) + part.encode("ascii")
        question += b"\x00" + b"\x00" * 6
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(6)
        sock.connect((upstream_address, upstream_port))
        sock.send(question)
        try:
            return sock.recv(4096)
        except socket.timeout:
            return None

    if args.self_test:
        name = args.self_test.lower().strip(".")
        answer = ask_upstream(name)
        if answer is None:
            log("self-test %s: the upstream gave nothing back for a hand-built question; "
                "its answers only come back for questions its own client writes, so test the "
                "real path with `dig %s @%s` while this responder runs"
                % (name, name, serve_address))
            return
        source = "upstream %s:%d" % (upstream_address, upstream_port)
        changed = []
        if name in rewrites:
            answer, changed = point_at_our_address(answer, rewrites[name])
            source += ", then its A-record addresses rewritten at %s" % (
                ",".join(str(at) for at in changed) or "nothing - no A record in it")
        asked, records = struct.unpack(">HH", answer[4:6] + answer[6:8])
        what, _ = dotted_name_bytes(answer, 12)
        log("self-test %s: %d bytes back from %s; %d record(s) changed at %s"
            % (name, len(answer), source, len(changed),
               ",".join(str(at) for at in changed) or "-"))
        log("   the name that answer is about: %s" % (what or "?"))
        return

    # The forward side of --refuse, for a client that already holds an address. A DNS refusal only
    # stops names; anything reaching the forward path with a cached address needs the forward path
    # itself to drop it, and here there is no proxy to put that filter in. So: when a refused name
    # is asked, ask the upstream what it resolves to (after the client was already refused, so it
    # never waits for this), and hand those addresses to the nftables sets the round script made.
    nft_target = None
    if args.refuse_nft:
        nft_family, _, nft_table = args.refuse_nft.partition(" ")
        if nft_table:
            nft_target = (nft_family, nft_table)
        else:
            log("--refuse-nft wants \"family table\" (for example \"inet hoya\"); "
                "refusing stays DNS-only for now")
    nft_installed = set()  # addresses already handed over; asking twice changes nothing
    nft_learned_at = {}  # name -> monotonic time of the last lookup: the unit polls update hosts
    # every minute or two, and a CDN rotates addresses on the scale of hours, so once per name per
    # quarter hour keeps the sets current without a probe per poll
    NFT_LEARN_EVERY = 900

    def forward_block(name):
        if nft_target is None:
            return
        now = time.monotonic()
        if now - nft_learned_at.get(name, 0.0) < NFT_LEARN_EVERY:
            return
        nft_learned_at[name] = now
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        probe.settimeout(3)
        probe.connect((upstream_address, upstream_port))
        addresses = []
        for rtype in (1, 28):
            try:
                probe.send(question_for(name, rtype))
                answer = probe.recv(2048)
            except OSError:
                continue
            addresses.extend(a for a in addresses_in_answer(answer, [name]) if a not in nft_installed)
        probe.close()
        if not addresses:
            log("  forward-block: %s gave no addresses to block" % name)
            return
        by_family = {}
        for a in addresses:
            set_name = "updates6" if ":" in a else "updates"
            by_family.setdefault(set_name, []).append(a)
        for set_name, values in sorted(by_family.items()):
            cmd = ["nft", "add", "element", nft_target[0], nft_target[1], set_name,
                   "{" + ",".join(values) + "}"]
            r = subprocess.run(cmd, capture_output=True, text=True)
            if r.returncode == 0:
                nft_installed.update(values)
                log("  forward-block: %s -> dropping %s in table %s"
                    % (name, ", ".join(values), nft_target[1]))
            else:
                log("  forward-block: %s failed: %s" % (" ".join(cmd[:5]), r.stderr.strip()))

    listener = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind((serve_address, serve_port))
    listener.settimeout(10)
    log("DNS responder at %s:%d, pointing %s, refusing %s, relaying everything else to %s:%d"
        % (serve_address, serve_port,
           ", ".join("%s -> %s" % item for item in sorted(rewrites.items())) or "(nothing)",
           ", ".join(sorted(refused)) or "(nothing)",
           upstream_address, upstream_port))
    if nft_target:
        log("refused names are forward-blocked too: when one is asked, its real addresses are "
            "looked up here and dropped in nftables %s table %s (the round script makes and "
            "removes that table)" % nft_target)

    relay = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    relay.settimeout(6)
    relay.connect((upstream_address, upstream_port))

    def handle(packet, framing, peer_ip, reply):
        """One DNS question, however it arrived: relay it to the upstream, keep the upstream's
        own answer bytes, and point the A records of a rewritten name at our address."""
        tid = struct.unpack(">H", packet[0:2])[0]
        names = [name for _, name, _ in question_names(packet)]
        if not names:
            # an unreadable question is still a fact about a client: log the bytes it sent
            log("%-8s tid=%d (a question I cannot read, %d bytes%s): %s"
                % (peer_ip, tid, len(packet), ", tcp-framed" if framing else "",
                   packet[:48].hex(" ")))
            return
        hit = [name for name in names if name in rewrites]
        if args.no_pass_through and not hit:
            log("%-8s tid=%d %s -> no answer (no pass-through)" % (peer_ip, tid, " ".join(names) or "?"))
            return
        refused_hit = [name for name in names if name in refused]
        if refused_hit:
            # A name the unit must not reach - the update services, so the build under test stays
            # the build under test. Answered ourselves, never relayed: the router's own block list
            # cannot see this traffic (the unit asks this responder directly, and anything
            # forwarded onward leaves under our address, not the unit's), and every one of these
            # names is reached by resolving it first. NXDOMAIN, not an empty NOERROR, because that
            # is what the router's block returns and what makes an updater say "unable to check"
            # instead of retrying. A client holding a cached address is beyond any DNS block.
            refusal = empty_answer_for_question(packet, 3)
            if refusal is not None:
                reply(refusal)
                log("%-8s tid=%d %s -> REFUSED (NXDOMAIN): blocked here so the unit cannot "
                    "fetch an update or a new build through it" % (peer_ip, tid, " ".join(refused_hit)))
                for name in refused_hit:
                    forward_block(name)
            return
        if hit:
            # A pointed name asked for a type we cannot point at - in practice AAAA. Measured on
            # 2026-11-14: the unit's AAAA question for a pointed name logged `no A record found to
            # cut` and was relayed, so the client got a real address of another family back while
            # its A question for the same name was pointed. A client with both families available
            # prefers the one it has, so that answer sends it to the real server and past us.
            types = question_types(packet)
            if types and 1 not in types:
                blank = empty_answer_for_question(packet)
                if blank is not None:
                    reply(blank)
                    log("%-8s tid=%d %s -> ANSWERED EMPTY for qtype %s: a pointed name must not "
                        "hand back a real address of another family, or the client prefers it over "
                        "the A record that points here"
                        % (peer_ip, tid, " ".join(hit), "/".join(str(t) for t in types)))
                    return
        try:
            relay.send(packet)
            answer = relay.recvfrom(4096)[0]
        except OSError as why:
            log("%-8s tid=%d %s -> upstream failed: %s" % (peer_ip, tid, " ".join(names) or "?", why))
            return
        if hit and args.log_wire:
            # the whole packet, so the record framing a real client accepts can be read from the
            # log instead of guessed
            log("  question as written by %s (%d bytes): %s"
                % (peer_ip, len(packet), packet.hex(" ")))
            log("  answer from %s:%d (%d bytes): %s"
                % (upstream_address, upstream_port, len(answer), answer.hex(" ")))
        if hit and not args.no_follow_cname:
            # an answer for a table name is a chain: its CNAME records name the next hops, and a
            # client that resolves names will ask those. Point them too, so the chain ends at us.
            # This runs before the rest so a question that already asks a chain name (a client may
            # ask two at once) is seen as a table hit too.
            target = rewrites[hit[0]]
            found = [name for name in cname_targets(answer, names) if name not in rewrites]
            for name in found:
                rewrites[name] = target
            if found:
                log("%-8s tid=%d %s -> and the %d CNAME name(s) in its answer are pointed at %s too: %s"
                    % (peer_ip, tid, " ".join(hit), len(found), target, ", ".join(found)))
            hit = [name for name in names if name in rewrites]
        addresses = set(rewrites[name] for name in hit)
        if hit and len(addresses) == 1 and not args.keep_chain:
            # the answer the upstream wrote, cut to the one A record it ends with, whose name
            # points at the asked name: a client that resolves names follows a CNAME to the next
            # hop, so leaving the chain in the packet leaves that hop to the real server
            address = addresses.pop()
            cut, changed = answer_with_one_a_record(packet, answer, address)
            if changed:
                reply(cut)
                log("%-8s tid=%d %s -> ANSWERED DIRECTLY with the upstream's own last A record for %s "
                    "(%d of %d bytes, no CNAME in the packet, framing taken from the upstream)"
                    % (peer_ip, tid, " ".join(hit), address, len(cut), len(answer)))
                return
            log("%-8s tid=%d %s -> no A record found to cut to %s, so falling back to the chain below"
                % (peer_ip, tid, " ".join(hit), address))
        if hit and not args.no_follow_cname:
            # an answer for a table name is a chain: its CNAME records name the next hops, and a
            # client that resolves names will ask those. Point them too, so the chain ends at us.
            target = rewrites[hit[0]]
            found = [name for name in cname_targets(answer, names) if name not in rewrites]
            for name in found:
                rewrites[name] = target
            if found:
                log("%-8s tid=%d %s -> and the %d CNAME name(s) in its answer are pointed at %s too: %s"
                    % (peer_ip, tid, " ".join(hit), len(found), target, ", ".join(found)))
        if not hit or len(hit) != len(names) or len(addresses) != 1:
            reply(answer)
            log("%-8s tid=%d %s -> relayed unchanged from %s:%d (%d bytes back)"
                % (peer_ip, tid, " ".join(names) or "?", upstream_address, upstream_port, len(answer)))
            return
        address = addresses.pop()
        patched, changed = point_at_our_address(answer, address)
        if not changed:
            reply(answer)
            log("%-8s tid=%d %s -> the upstream had no A record, so nothing could be pointed at %s"
                % (peer_ip, tid, " ".join(names), address))
            return
        reply(patched)
        log("%-8s tid=%d %s -> POINTED AT %s (%d address(es) in the upstream's answer rewritten at %s)"
            % (peer_ip, tid, " ".join(names), address, len(changed),
               ",".join(str(at) for at in changed)))

    if args.tcp:
        # a stream socket at the same port: this is what a TCP-framed client needs, and on Linux
        # nothing less is enough (a datagram socket bound there never sees a TCP connection)
        stream = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        stream.bind((serve_address, serve_port))
        # a bound stream socket is not a listener until listen() is called: without it, every TCP
        # connection to the port is refused (measured: accept-only gave Connection refused)
        stream.listen(1)
        stream.settimeout(10)
        log("TCP-framed DNS responder at %s:%d, pointing %s, refusing %s, relaying everything else to %s:%d"
            % (serve_address, serve_port,
               ", ".join("%s -> %s" % item for item in sorted(rewrites.items())) or "(nothing)",
               ", ".join(sorted(refused)) or "(nothing)",
               upstream_address, upstream_port))
        while True:
            try:
                conn, peer = stream.accept()
            except socket.timeout:
                continue
            try:
                conn.settimeout(10)
                head = conn.recv(2)
                if not head:
                    conn.close()
                    continue
                want = struct.unpack(">H", head)[0]
                packet = b""
                while len(packet) < want:
                    more = conn.recv(want - len(packet))
                    if not more:
                        break
                    packet += more
                if len(packet) != want:
                    log("%-8s (a TCP question that stopped at %d of %d bytes)"
                        % (peer[0], len(packet), want))
                    conn.close()
                    continue
                handle(packet, "tcp", peer[0],
                       lambda payload: conn.sendall(struct.pack(">H", len(payload)) + payload))
            except OSError as why:
                log("TCP question failed: %s" % why)
            try:
                conn.close()
            except UnboundLocalError:
                pass
        return

    while True:
        try:
            packet, peer = listener.recvfrom(2048)
        except socket.timeout:
            continue
        # a UDP question arrives whole; nothing here is TCP-framed, since a TCP connection
        # cannot reach a datagram socket at all (see --tcp)
        handle(packet, None, peer[0], lambda payload: listener.sendto(payload, peer))


if __name__ == "__main__":     # so the helpers can be imported and tested without binding a port
    main()
