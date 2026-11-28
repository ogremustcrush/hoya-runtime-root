#!/usr/bin/env python3
# What did this capture actually ask for, and did each TLS connection survive its certificate?
#
#   tls-sni.py <file.pcap> [--unit A.B.C.D] [--full]
#
# A passive capture sees every TLS connection whether or not we are in a position to decrypt it, so it is
# how the whole name set gets recorded rather than only the names we point at us. It reads three things out
# of the packets themselves:
#
#   ClientHello   -> the server_name (SNI) extension, which is the name the client meant, in the clear
#   ServerHello   -> the server accepted the connection at all
#   alert record  -> who killed it and why, in TLS 1.2, where the alert is still plaintext
#
# The alert that matters here is description 46 (certificate_unknown): that is what a Conscrypt/OpenSSL
# client sends when it cannot path-build the chain we served. In TLS 1.3 alerts after the server's Finished
# are encrypted, so a TLS 1.3 rejection shows up instead as a connection closed with no application data,
# and this tool reports that case separately rather than pretending it saw an alert.
#
# Snap length matters: a ClientHello carries the SNI after the random, session id and cipher suites, so
# anything under ~200 bytes truncates it. 512 is what the round captures and what this expects.
import sys, struct, collections

ALERTS = {0: "close_notify", 10: "unexpected_message", 20: "bad_record_mac", 21: "decryption_failed",
          22: "record_overflow", 40: "handshake_failure", 42: "bad_certificate",
          43: "unsupported_certificate", 44: "certificate_revoked", 45: "certificate_expired",
          46: "certificate_unknown", 47: "illegal_parameter", 48: "unknown_ca",
          49: "access_denied", 50: "decode_error", 51: "decrypt_error", 70: "protocol_version",
          71: "insufficient_security", 74: "bad_certificate_status_response",
          76: "unsupported_extension", 80: "internal_error", 86: "inappropriate_fallback",
          100: "no_application_protocol", 109: "missing_extension", 120: "no_renegotiation"}


def packets(path):
    data = open(path, "rb").read()
    magic = data[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        endian = "<"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        endian = ">"
    else:
        sys.exit("not a classic libpcap file (magic %s); pcapng needs a different reader" % magic.hex())
    # after the magic: ver_major, ver_minor, thiszone, sigfigs, snaplen, network — 20 bytes, not 24
    _, _, _, _, snaplen, linktype = struct.unpack(endian + "HHiIII", data[4:24])
    off = 24
    while off + 16 <= len(data):
        ts_s, ts_us, caplen, _ = struct.unpack(endian + "IIII", data[off:off + 16])
        off += 16
        yield ts_s + ts_us / 1e6, data[off:off + caplen], linktype, snaplen
        off += caplen


def transport(frame, linktype=1):
    """(proto, src, dst, sport, dport, payload) after the link layer and IPv4/TCP or UDP, or None.

    Two link layers are worth carrying: Ethernet (what `-i eth0` writes) and Linux's cooked v2
    (what `-i any` writes, link type 276). `-i any` is what a round on a two-homed machine
    should use, because it is the only view that sees the unit whichever port its traffic
    arrives on - measured 2026-11-12: a self-test from the other VLAN reached the round host on wlan0,
    so the same handshake was invisible in a capture on eth0.
    """
    if linktype == 1:                                  # Ethernet: 14-byte header, ethertype at 12
        if len(frame) < 14:
            return None
        eth_type = struct.unpack("!H", frame[12:14])[0]
        l3 = 14
    elif linktype == 276:                              # LINUX_SLL2: 20 bytes, ethertype at 0, IP next
        if len(frame) < 20:
            return None
        eth_type = struct.unpack("!H", frame[0:2])[0]
        l3 = 20
    elif linktype == 113:                              # LINUX_SLL: 16 bytes, ethertype at 14, IP next
        if len(frame) < 16:
            return None
        eth_type = struct.unpack("!H", frame[14:16])[0]
        l3 = 16
    else:
        return None
    while eth_type in (0x8100, 0x88a8):            # QinQ happens on real switches
        if len(frame) < l3 + 4:
            return None
        eth_type = struct.unpack("!H", frame[l3 + 2:l3 + 4])[0]
        l3 += 4
    if eth_type != 0x0800 or len(frame) < l3 + 20:
        return None                                # IPv6 is not parsed; say so rather than guess
    ihl = (frame[l3] & 0x0F) * 4
    if len(frame) < l3 + ihl:
        return None
    proto = frame[l3 + 9]
    frag = struct.unpack("!H", frame[l3 + 6:l3 + 8])[0]
    if frag & 0x1FFF:
        return None                                # not the first fragment: its ports are not here
    src = ".".join(str(b) for b in frame[l3 + 12:l3 + 16])
    dst = ".".join(str(b) for b in frame[l3 + 16:l3 + 20])
    if proto == 6:
        off = l3 + ihl
        if len(frame) < off + 20:
            return None
        doff = (frame[off + 12] >> 4) * 4
        sport, dport = struct.unpack("!HH", frame[off + 0:off + 4])
        return ("tcp", src, dst, sport, dport, frame[off + doff:])
    if proto == 17:
        off = l3 + ihl
        if len(frame) < off + 8:
            return None
        sport, dport, ulen = struct.unpack("!HHH", frame[off:off + 6])
        return ("udp", src, dst, sport, dport, frame[off + 8:off + max(8, ulen)])
    return None


def sni_in_client_hello(payload):
    """The host_name of the server_name extension, or None. Walks the extension list, never guesses."""
    if len(payload) < 6 or payload[0] != 0x16 or payload[1] != 0x03:
        return None
    hs_type = payload[5]
    if hs_type != 0x01:                            # 1 = ClientHello
        return None
    o = 5 + 4                                      # handshake header is 1 + 3 length
    o += 2 + 32                                    # version + random
    if o + 1 > len(payload):
        return None
    o += 1 + payload[o]                            # session id
    if o + 2 > len(payload):
        return None
    o += 2 + struct.unpack("!H", payload[o:o + 2])[0]   # cipher suites
    if o + 1 > len(payload):
        return None
    o += 1 + payload[o]                            # compression methods
    if o + 2 > len(payload):
        return None
    ext_end = o + 2 + struct.unpack("!H", payload[o:o + 2])[0]
    o += 2
    while o + 4 <= min(ext_end, len(payload)):
        etype, elen = struct.unpack("!HH", payload[o:o + 4])
        body = payload[o + 4:o + 4 + elen]
        if etype == 0 and len(body) >= 5:          # server_name
            namelen = struct.unpack("!H", body[3:5])[0]
            return body[5:5 + namelen].decode("latin1")
        o += 4 + elen
    return None


def record_types(payload):
    """(content_type, alert_description) for every complete-enough record in this segment."""
    out, o = [], 0
    while o + 5 <= len(payload):
        ctype, vmaj, vmin, rlen = struct.unpack("!BBBH", payload[o:o + 5])
        if ctype > 23 or rlen == 0 or rlen > 1 << 14:
            break
        body = payload[o + 5:o + 5 + rlen]
        desc = None
        if ctype == 21 and len(body) >= 2:
            desc = body[1]
        out.append((ctype, desc))
        o += 5 + rlen
    return out


def main():
    argv = [a for a in sys.argv[1:]]
    if not argv:
        sys.exit(__doc__)
    path = argv[0]
    unit = None
    ports = {443}
    if "--unit" in argv:
        unit = argv[argv.index("--unit") + 1]
    if "--port" in argv:                      # a self-test on another port is still a TLS handshake
        ports = {int(p) for p in argv[argv.index("--port") + 1].split(",")}
    show_all = "--full" in argv
    snap_hint = None

    conns = {}
    order = []
    for ts, frame, linktype, snaplen in packets(path):
        t = transport(frame, linktype)
        if not t:
            continue
        proto, src, dst, sport, dport, payload = t
        if proto != "tcp":
            continue
        # One connection must be one row whichever direction a packet goes: the endpoint whose
        # port is not one of ours is the client.
        if dport in ports:
            client, server, cport = src, dst, sport
        elif sport in ports:
            client, server, cport = dst, src, dport
        else:
            continue
        key = (client, server, cport)
        if key not in conns:
            conns[key] = {"ts": ts, "sni": None, "hello": False, "serverhello": False,
                          "alerts": [], "bytes": 0, "data": False}
            order.append(key)
        c = conns[key]
        c["bytes"] += len(payload)
        if not payload:
            continue
        if dport in ports:
            name = sni_in_client_hello(payload)
            if name:
                c["sni"], c["hello"] = name, True
            for ctype, desc in record_types(payload):
                if ctype == 21:
                    c["alerts"].append(("client", desc))
            if any(ct == 23 for ct, _ in record_types(payload)) or (
                    any(ct == 22 and c["serverhello"] for ct, _ in record_types(payload))):
                c["data"] = True
        else:
            for ctype, desc in record_types(payload):
                if ctype == 2:
                    c["serverhello"] = True
                elif ctype == 21:
                    c["alerts"].append(("server", desc))
        if snap_hint is None and len(payload) and dport == 443 and len(payload) < 40:
            snap_hint = len(payload)

    by_name = collections.OrderedDict()
    for key in order:
        c = conns[key]
        client, server, cport = key
        if unit and client != unit:
            continue
        name = c["sni"] or "(no ClientHello in the captured bytes)"
        row = by_name.setdefault(name, {"conns": 0, "clients": set(), "server": set(), "verdicts": collections.Counter(), "first": c["ts"]})
        row["conns"] += 1
        row["clients"].add(client)
        row["server"].add(server)
        if c["data"]:
            row["verdicts"]["handshake completed, application data seen"] += 1
        elif c["serverhello"]:
            row["verdicts"]["server answered, client never sent data"] += 1
        elif c["hello"]:
            row["verdicts"]["client hello, no answer"] += 1
        else:
            row["verdicts"]["connection without a ClientHello"] += 1
        for who, desc in c["alerts"]:
            row["verdicts"]["%s alert: %s" % (who, ALERTS.get(desc, "code %s" % desc))] += 1

    import datetime
    print("# %s: %d TLS connections, %d distinct names" % (path, len(order), len(by_name)))
    if snap_hint:
        print("# some TLS records are only %d bytes: if the SNI is missing, re-capture with -s 512" % snap_hint)
    if unit:
        print("# filtered to the unit at %s" % unit)
    print()
    for name, row in sorted(by_name.items(), key=lambda kv: kv[1]["first"]):
        when = datetime.datetime.fromtimestamp(row["first"]).strftime("%H:%M:%S")
        print("%s  %s" % (when, name))
        if not show_all:
            continue
        print("        %d connection(s) from %s to %s" % (row["conns"], ",".join(sorted(row["clients"])),
                                                          ",".join(sorted(row["server"]))))
        for verdict, n in row["verdicts"].most_common():
            print("        - %s x%d" % (verdict, n))
    if not show_all:
        print("\n(--full adds the per-name outcome lines)")


main()
