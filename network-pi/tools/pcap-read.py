#!/usr/bin/env python3
"""What a packet capture says a device did, by endpoint and in the clear.

    ./tools/pcap-read.py data/2026-10-31-pcap/br3.pcap 192.168.5.249

The capture is read as its own record. Its packets are read in four ways.

 1. every endpoint the unit exchanged bytes with, with the port it used, how many
    of the unit's own sockets reached it, the packet and byte counts and the time range.
    This names the *addresses* the unit's clients reached, which is what a route
    needs before it can stand in for any of them, and it separates local ones
    (another device's own mount) from the internet ones.
 2. what the unit asked its own network to resolve: the DNS questions it sent,
    in the clear, and whether each of them was answered. This is how the capture
    gets the *names* the unit's clients wanted -- a client that speaks TLS hides
    its request, but the lookup that produced the address it then used is a plain
    DNS packet whose labels are the host name, so a device whose DNS goes through
    its gateway leaves its host names readable even in a capture with no clear
    text in it at all. The answer records are counted, not decoded, so this does
    not say which address a name resolved to.
 3. what went over the wire as text: a request line, its headers, a response
    status. Only a plain-HTTP client leaves these, so this section is that
    client's whole set, and it is what a gateway rule could answer at all.
 4. the protocol of each connection, guessed from the port and the readable
    handshake: a TLS connection is what a gateway cannot read or rewrite, which
    is why a gateway rule is a mask for such a client and an answer only for a
    plain-HTTP one.

A truncated capture (a snap length that keeps only part of each packet) is still
readable for these questions: the start of a request is in the first bytes, and
lengths come from the packet metadata rather than from the kept bytes. `tshark`
is used as the reader and nothing else.
"""
import argparse
import collections
import re
import subprocess

PORTS = {  # what each of the unit's own port set is, from the project's notes
    5541: "the web server's own mount",
    8009: "a configuration mount",
    9091: "the DAVS poll server",
    60000: "the diagnostics mount",
}

FIELDS = [
    "frame.number",
    "frame.time_epoch",
    "ip.src",
    "ip.dst",
    "tcp.srcport",
    "tcp.dstport",
    "udp.srcport",
    "udp.dstport",
    "tcp.len",
]

MARKERS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"PROPFIND ", b"OPTIONS ",
           b"HTTP/1.", b"HTTP/2", b"HTTP/3")

LOCAL = re.compile(r"^(10|192|172)\.")


def rows(pcappath, filter_expression, wanted=FIELDS):
    """One pass, fields tab-separated, tolerant of a tshark that lacks one."""
    args = ["tshark", "-r", pcappath, "-T", "fields"]
    for field in wanted:
        args += ["-e", field]
    args += ["-Y", filter_expression]
    got = subprocess.run(args, capture_output=True, text=True)
    if not got.stdout:
        raise SystemExit("tshark read no packets: %s" % got.stderr.strip()[:400])
    for line in got.stdout.splitlines():
        yield line.split("\t")


PAYLOAD = ["frame.number", "ip.src", "ip.dst", "tcp.payload"]
UDP_PAYLOAD = ["frame.number", "ip.src", "ip.dst", "udp.srcport", "udp.dstport", "udp.payload"]


def dns_questions(payload):
    """The names a DNS packet asks for, and how many answers it says it carries.

    The question names are read as the wire has them: length-prefixed labels, no
    compression. A name whose labels the kept bytes cut off is marked.

    The answer records are *counted*, not decoded: this is what says the lookup
    completed rather than timing out. Which address the resolver gave back is not
    read here, so a name and an address above are not joined.
    """
    raw = bytes.fromhex(re.sub(r"[^0-9a-fA-F]", "", payload))
    if len(raw) < 12:
        return [], 0
    questions = []

    def name_at(offset):
        """One length-prefixed name, whether the kept bytes ended mid-name, and how
        many bytes of the packet its own encoding takes (which is not the length of
        the dotted text: the dots are length bytes, and the name ends with a zero)."""
        parts, cut = [], False
        while offset < len(raw):
            length = raw[offset]
            if length == 0:
                offset += 1
                break
            if length >= 0xC0:  # a compression pointer: the name was already sent
                cut = True
                break
            offset += 1
            chunk = raw[offset:offset + length]
            if len(chunk) < length:
                cut = True
                break
            parts.append(chunk.decode("latin1", "replace"))
            offset += length
        return (".".join(parts), cut, offset)

    i = 12
    for _ in range(int.from_bytes(raw[4:6], "big") or 1):  # question count
        if i >= len(raw):
            break
        text, cut, after = name_at(i)
        if text:
            questions.append((text, cut))
        i = after
        if cut:
            break
    return questions, int.from_bytes(raw[6:8], "big")  # answer count


def unit_dns(pcappath, unit):
    """The host names the unit looked up, and whether each lookup completed.

    A device that asks a *local* resolver -- its gateway -- to resolve a name
    leaves that name in the clear whatever the client that later uses it speaks:
    the question is a plain DNS packet, and its labels are the host name. So the
    capture says which hosts the unit wanted during the window, including the
    ones whose clients then spoke TLS. The answer records are only counted, not
    decoded, so this does not join a name to one of the addresses above.

    The pairs are keyed by the relay port and the DNS transaction id, which both
    ends of a question and its answer carry: that is how an answer packet is
    matched to the question it answers.
    """
    asked = {}
    for row in rows(pcappath, "udp && ip.src == %s" % unit, UDP_PAYLOAD):
        if len(row) < 6:
            continue
        number, source, target, sport, dport, payload = row
        raw = bytes.fromhex(re.sub(r"[^0-9a-fA-F]", "", payload))
        if len(raw) < 14:
            continue
        questions, _ = dns_questions(payload)
        if not questions:
            continue
        for text, cut in questions:
            asked[(dport, raw[0:2])] = (number, target, text, cut)

    answered = {}
    for row in rows(pcappath, "udp && ip.dst == %s" % unit, UDP_PAYLOAD):
        if len(row) < 6:
            continue
        number, source, target, sport, dport, payload = row
        raw = bytes.fromhex(re.sub(r"[^0-9a-fA-F]", "", payload))
        if len(raw) < 14:
            continue
        questions, answer_count = dns_questions(payload)
        if not answer_count:
            continue
        answered[(sport, raw[0:2])] = (number, source, answer_count)

    pairs = []
    for key, (number, resolver, name, cut) in sorted(asked.items()):
        answer = answered.get((key[0], key[1]))
        pairs.append((name, resolver, number, answer, cut))
    return pairs


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("pcappath")
    parser.add_argument("unit", nargs="?",
                        help="the address the capture is about; the other end is what it reached")
    parser.add_argument("--ports", help="only these remote ports (comma-separated)")
    args = parser.parse_args()

    connections = {}
    stamps = []
    for row in rows(args.pcappath, "ip"):
        if len(row) < 9:
            continue
        number, stamp, source, target = row[0], row[1], row[2], row[3]
        ports = row[4:8]
        length = row[8]
        tcp_pair = [ports[0], ports[1]]
        udp_pair = [ports[2], ports[3]]
        if not source or not target:
            continue
        try:
            when = float(stamp)
        except ValueError:
            continue
        stamps.append(when)
        pair = [(source, tcp_pair[0] or udp_pair[0]), (target, tcp_pair[1] or udp_pair[1])]
        if args.unit:
            others = [end for end in pair if end[0] != args.unit]
            mine = [end for end in pair if end[0] == args.unit]
            if not others or not mine:
                continue
            address, port = others[0]
            local_port = mine[0][1]
        else:
            address, port = pair[1]
            local_port = pair[0][1]
        if args.ports and port not in args.ports.split(","):
            continue
        bucket = connections.setdefault(
            (address, port), {"peers": set(), "packets": 0, "bytes": 0,
                              "first": when, "last": when, "kinds": set()})
        bucket["peers"].add(local_port)
        bucket["packets"] += 1
        try:
            bucket["bytes"] += int(length)
        except ValueError:
            pass
        bucket["first"] = min(bucket["first"], when)
        bucket["last"] = max(bucket["last"], when)
        bucket["kinds"].add("tcp" if tcp_pair[0] or tcp_pair[1] else "udp")

    if not stamps:
        print("no IP traffic in this capture")
        return
    start = min(stamps)

    print("%d IP packets over %.1f s, %d endpoints" % (len(stamps), max(stamps) - start, len(connections)))
    print("\n--- endpoints, most traffic first")
    for (address, port), bucket in sorted(
            connections.items(), key=lambda item: (-item[1]["packets"], item[0][0])):
        print("%-18s %-6s %s  %5d %s  %6d packets  %10d bytes  "
              "starts %6.2f s in, runs %6.2f s"
              % (address, port, "/".join(sorted(bucket["kinds"])), len(bucket["peers"]),
                 "unit socket" if len(bucket["peers"]) == 1 else "unit sockets",
                 bucket["packets"], bucket["bytes"], bucket["first"] - start,
                 bucket["last"] - bucket["first"]))
        if LOCAL.match(address):
            print("    ^ a local address, on the same network as the unit and this machine")
        elif port == "443":
            print("    ^ port 443: a TLS connection; nothing of its request is in the log")

    if args.unit:
        print("\n--- the host names the unit looked up, in DNS order")
        pairs = unit_dns(args.pcappath, args.unit)
        for name, resolver, number, answer, cut in sorted(pairs, key=lambda item: int(item[2])):
            if name.endswith(".local") or resolver == "224.0.0.251":
                kind = "service discovery (the SSDP broadcast), not the internet"
            else:
                kind = "asked of the resolver at %s" % resolver
            if cut:
                kind += ", only part of the name kept"
            if answer:
                answer_frame, source, count = answer
                print("frame %s: %s  %s -> %s answered it, %d %s (frame %s)"
                      % (number, name, kind, source, count, "record" if count == 1 else "records", answer_frame))
            else:
                print("frame %s: %s  %s -> no answer packet with that id and port is in the log"
                      % (number, name, kind))
        print("%d lookups in all, %d of them answered"
              % (len(pairs), sum(1 for item in pairs if item[3])))
        print("the names are in the clear because DNS is: they are the hosts the unit's clients "
              "wanted, whatever those clients then spoke; which address each name resolved to is "
              "not read here, so the names and the addresses above are not joined")

    print("\n--- what went in the clear")
    found = 0
    for row in rows(args.pcappath, "tcp.payload", PAYLOAD):
        if len(row) < 4:
            continue
        number, source, target, payload = row[0], row[1], row[2], row[3]
        digits = re.sub(r"[^0-9a-fA-F]", "", payload)
        if len(digits) % 2:
            continue  # a lone nibble is not a byte; nothing to say about it
        raw = bytes(int(digits[i:i + 2], 16) for i in range(0, len(digits), 2))
        if not any(marker in raw for marker in MARKERS):
            continue
        found += 1
        print("frame %s: %s -> %s" % (number, source, target))
        for text in re.findall(rb"[\x20-\x7e]{6,}", raw)[:10]:
            print("   %s" % text.decode("latin1", "replace"))
    if not found:
        print("nothing: no client here sent a request in the clear, so every one of them "
              "that carried a request spoke TLS and its path and headers are not in the "
              "log. Its host name may still be, in the DNS section above.")
    else:
        print("\n%d packets carried text; only a plain-HTTP client does, so these are the "
              "route's whole plain-HTTP set" % found)


if __name__ == "__main__":
    main()
