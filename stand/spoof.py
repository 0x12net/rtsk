#!/usr/bin/env python3
"""Forge, capture and replay rtsk datagrams for the spoof scenario.

The functions build and classify datagrams of the wire format in
docs/PROTOCOL.md. The commands run inside stand namespaces:

  capture OUT SECONDS   in the hub: datagrams between members on the bridge
  send FILE             in the attacker: raw IPv4 with any source address
  listen OUT ADDR       in the attacker: every IPv4 datagram sent to ADDR
"""
import json
import os
import socket
import struct
import sys
import time

PORT = 7400
PROTO = 1
PREFIX = 30   # proto, type, sender, epoch, counter
MAC = 16
HELLO = 8
KINDS = {1: "REC", 2: "FRAG", 3: "ACK", 4: "SUM", 5: "SUMFULL", 6: "WANT", 7: "DONE", 8: "HELLO"}
PACKET_OUTGOING = 4


def header(kind, sender, epoch, counter, proto=PROTO):
    return bytes([proto, kind]) + sender + epoch.to_bytes(4, "big") + counter.to_bytes(8, "big")


def forged(kind, sender, body, epoch=2**32 - 1, counter=2**63, proto=PROTO):
    """A datagram from `sender` with a random MAC: a higher epoch and a far
    counter, so that it would reset pair state if it were accepted."""
    if kind == HELLO:
        return header(kind, sender, epoch, 0, proto) + body
    return header(kind, sender, epoch, counter, proto) + body + os.urandom(MAC)


def bodies(record, authors):
    """One body of every type: `record` is a signed record of another member,
    `authors` the member IDs that SUMFULL claims to hold up to the maximum."""
    big = 2**64 - 1
    return {
        1: struct.pack("!II", 1, 0) + struct.pack("!I", len(record)) + record,
        2: struct.pack("!II", 1, 0) + os.urandom(16) + struct.pack("!II", 4096, 0) + bytes(512),
        3: struct.pack("!IHH", 1, 1024, 0),   # acknowledge 1..1024, credit 0
        4: os.urandom(16),
        5: bytes([0, 1]) + b"".join(a + big.to_bytes(8, "big") for a in authors),
        6: struct.pack("!I", 1) + authors[0] + bytes(8),
        7: struct.pack("!II", 1, 1) + authors[0] + bytes(8) + big.to_bytes(8, "big"),
        8: bytes(40),                         # a HELLO must be empty
    }


def head(datagram):
    """(proto, kind, sender, epoch, counter) of a datagram, None if shorter."""
    if len(datagram) < PREFIX:
        return None
    return (datagram[0], datagram[1], datagram[2:18],
            int.from_bytes(datagram[18:22], "big"), int.from_bytes(datagram[22:30], "big"))


def records(datagram):
    """The records carried by an authenticated REC datagram."""
    h = head(datagram)
    if not h or h[1] != 1:
        return []
    body, found = datagram[PREFIX + 8:-MAC], []
    while len(body) >= 4:
        n = int.from_bytes(body[:4], "big")
        if n > len(body) - 4:
            break
        found.append(body[4:4 + n])
        body = body[4 + n:]
    return found


def expected(datagram, members, replayed=False):
    """The drop reason a member must count for a forged or replayed datagram,
    in the order of the receiver's checks: version, type, sender, MAC, replay."""
    h = head(datagram)
    if not datagram:
        return "format"
    if datagram[0] != PROTO:
        return "version"
    if h is None:
        return "format"
    _, kind, sender, _, counter = h
    if kind == HELLO:
        return "format" if counter or len(datagram) > PREFIX else (
            None if sender in members else "member")
    if not 1 <= kind < HELLO:
        return "format"
    if sender not in members:
        return "member"
    if len(datagram) < PREFIX + MAC:
        return "format"
    return "replay" if replayed else "mac"


def plan(captured, ip, member, targets, evil, sources=4):
    """Packets of one attack round and the drop counts they must cause per
    target. `ip` and `member` map node numbers to addresses and IDs,
    `captured` holds datagrams between members. Each target gets from the
    addresses of up to `sources` other members a forgery of every type under
    the member's ID with a wrong MAC, a wrong version and a truncated header;
    from the attacker's address every type under an unknown ID; and every
    captured datagram addressed to it, from its original source and from
    the attacker."""
    known = set(member.values())
    node = {a: i for i, a in ip.items()}
    # A HELLO is not authenticated: replaying one is forging it.
    captured = [p for p in captured if (head(bytes.fromhex(p["data"])) or (0, HELLO))[1] != HELLO]
    recs = [(node[p["src"]], r) for p in captured for r in records(bytes.fromhex(p["data"]))]
    if not recs:
        raise RuntimeError("no REC datagram captured")
    packets, expect = [], {t: {} for t in targets}

    def add(src, t, data, replayed=False):
        packets.append(packet(src, ip[t], data))
        reason = expected(data, known, replayed)
        expect[t][reason] = expect[t].get(reason, 0) + 1

    for t in targets:
        others = [s for s in sorted(ip) if s != t]
        k = t % len(others)
        for s in (others[k:] + others[:k])[:sources]:
            rec = next((r for a, r in recs if a != s), None) or recs[0][1]
            for kind, body in bodies(rec, [member[x] for x in sorted(member)]).items():
                add(ip[s], t, forged(kind, member[s], body))
            add(ip[s], t, forged(4, member[s], os.urandom(16), proto=PROTO + 1))
            add(ip[s], t, header(4, member[s], 1, 1)[:20])
        stranger = os.urandom(16)
        for kind, body in bodies(recs[0][1], [stranger]).items():
            add(evil, t, forged(kind, stranger, body))
        add(evil, t, forged(HELLO, stranger, b""))
    for p in captured:
        t = node[p["dst"]]
        if t in expect:
            for src in (p["src"], evil):
                add(src, t, bytes.fromhex(p["data"]), replayed=True)
    return packets, expect


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def ip_udp(src, sport, dst, dport, payload):
    """An IPv4 packet with a UDP datagram from any source address."""
    s, d = socket.inet_aton(src), socket.inet_aton(dst)
    length = 8 + len(payload)
    pseudo = s + d + struct.pack("!BBH", 0, 17, length)
    udp = struct.pack("!HHHH", sport, dport, length, 0) + payload
    udp = udp[:6] + struct.pack("!H", checksum(pseudo + udp) or 0xFFFF) + udp[8:]
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + length, 0, 0x4000, 64, 17, 0, s, d)
    return ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:] + udp


def ip_frame(frame):
    """(src, protocol, sport, dst, dport, payload) of an Ethernet frame with
    an unfragmented IPv4 packet; ports are zero outside UDP."""
    if len(frame) < 34 or frame[12:14] != b"\x08\x00" or frame[14] >> 4 != 4:
        return None
    ip = frame[14:]
    ihl = (ip[0] & 15) * 4
    total, flags = struct.unpack("!H", ip[2:4])[0], struct.unpack("!H", ip[6:8])[0]
    if flags & 0x3FFF or total > len(ip) or total < ihl:
        return None
    src, dst = socket.inet_ntoa(ip[12:16]), socket.inet_ntoa(ip[16:20])
    if ip[9] != 17:
        return src, ip[9], 0, dst, 0, b""
    sport, dport = struct.unpack("!HH", ip[ihl:ihl + 4])
    return src, 17, sport, dst, dport, bytes(ip[ihl + 8:total])


def packet(src, dst, data, sport=PORT, dport=PORT, **extra):
    return dict(src=src, sport=sport, dst=dst, dport=dport, data=data.hex(), **extra)


def capture(out, seconds):
    """Datagrams between rtsk ports seen entering the bridge, each once."""
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    sock.settimeout(.2)
    seen, end = set(), time.monotonic() + seconds
    with open(out, "w") as f:
        while time.monotonic() < end:
            try:
                frame, where = sock.recvfrom(70000)
            except TimeoutError:
                continue
            ip = ip_frame(frame) if where[2] != PACKET_OUTGOING else None
            if not ip or ip[1] != 17 or ip[2] != PORT or ip[4] != PORT:
                continue
            key = (ip[0], ip[3], ip[5])
            if key not in seen:
                seen.add(key)
                f.write(json.dumps(packet(ip[0], ip[3], ip[5], t=time.time())) + "\n")


def send(path):
    sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    sent = 0
    for p in json.loads(open(path).read()):
        sock.sendto(ip_udp(p["src"], p["sport"], p["dst"], p["dport"], bytes.fromhex(p["data"])),
                    (p["dst"], 0))
        sent += 1
        # Stay well below the receivers' input queue.
        time.sleep(.0005)
    print("sent", sent)


def listen(out, addr):
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    sock.bind(("eth0", 0))
    with open(out, "a") as f:
        while True:
            frame, where = sock.recvfrom(70000)
            ip = ip_frame(frame) if where[2] != PACKET_OUTGOING else None
            if ip and ip[3] == addr:
                f.write(json.dumps(dict(src=ip[0], proto=ip[1], sport=ip[2], dport=ip[4],
                                        size=len(ip[5]), t=time.time())) + "\n")
                f.flush()


if __name__ == "__main__":
    command = sys.argv[1:2]
    if command == ["capture"] and len(sys.argv) == 4:
        capture(sys.argv[2], float(sys.argv[3]))
    elif command == ["send"] and len(sys.argv) == 3:
        send(sys.argv[2])
    elif command == ["listen"] and len(sys.argv) == 4:
        listen(sys.argv[2], sys.argv[3])
    else:
        sys.exit(__doc__)
