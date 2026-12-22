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
PREFIX = 30   # proto, type, sender, session tag, counter
MAC = 16
INIT, RESP, CONF = 8, 9, 10
HANDSHAKE = 78  # INIT, RESP and CONF
SYNC = 4
KINDS = {1: "REC", 2: "FRAG", 3: "ACK", 4: "SYNC", 8: "INIT", 9: "RESP", 10: "CONF"}
# Types 5 to 7 are unused: `format` before the sender is looked up.
UNUSED = 5
PACKET_OUTGOING = 4


def header(kind, sender, tag, counter, proto=PROTO):
    return bytes([proto, kind]) + sender + tag + counter.to_bytes(8, "big")


def forged(kind, sender, body, tag=None, counter=2**63, proto=PROTO):
    """A datagram from `sender` with a random MAC (none for INIT), in the
    session `tag` (random if None) with a far counter; INIT and RESP carry
    tag and counter zero."""
    if kind in (INIT, RESP):
        tail = b"" if kind == INIT else os.urandom(MAC)
        return header(kind, sender, bytes(4), 0, proto) + body + tail
    return header(kind, sender, tag or os.urandom(4), counter, proto) + body + os.urandom(MAC)


def init(sender):
    """A well-formed INIT: a member answers it with a RESP to its source."""
    return forged(INIT, sender, os.urandom(16) + bytes(32))


def sync(op, fields):
    """The body of a SYNC query (op 1-3) or reply (op 4-7) with message ID 1."""
    return struct.pack("!IIB", 1, 0 if op <= 3 else 1, op) + fields


def vertex(path):
    return struct.pack("!H", len(path)) + path


def bodies(record, authors):
    """(kind, body) of one forgery of every type and of every SYNC op, and
    of the unused type 5: `record` is a signed record of another member,
    `authors` member IDs the sync ops name."""
    big = (2**64 - 1).to_bytes(8, "big")
    author = authors[0]
    return [
        (1, struct.pack("!II", 1, len(record)) + record),
        (2, struct.pack("!I", 1) + os.urandom(16) + struct.pack("!II", 4096, 0) + bytes(512)),
        (3, struct.pack("!IHH", 1, 1024, 0)),   # acknowledge 1..1024, credit 0
        # OPEN claiming the newest manifest, DESC of the root and WANT of a
        # whole author; ROOT busy, NODE listing every author, FLAT with a
        # maximal sequence, DONE.
        (SYNC, sync(1, big + os.urandom(16) + b"\0")),
        (SYNC, sync(2, vertex(b"") + bytes(1))),
        (SYNC, sync(3, vertex(author) + b"\1")),
        (SYNC, sync(4, big + os.urandom(16) + b"\1")),
        (SYNC, sync(5, b"\0\0" + b"".join(bytes([16]) + a + os.urandom(16) for a in sorted(authors)))),
        (SYNC, sync(6, struct.pack("!H", 1) + b"x" + big + os.urandom(16))),
        (SYNC, sync(7, b"")),
        (UNUSED, struct.pack("!I", 1) + author + big),
        (INIT, os.urandom(16) + b"\1" + bytes(31)),  # an INIT ends with 32 zero bytes
        (RESP, os.urandom(32)),                   # RESP for a nonce no series holds
        (CONF, os.urandom(32)),                   # CONF with a wrong responder nonce
    ]


def head(datagram):
    """(proto, kind, sender, tag, counter) of a datagram, None if shorter."""
    if len(datagram) < PREFIX:
        return None
    return (datagram[0], datagram[1], datagram[2:18], datagram[18:22],
            int.from_bytes(datagram[22:30], "big"))


def records(datagram):
    """The records carried by an authenticated REC datagram."""
    h = head(datagram)
    if not h or h[1] != 1:
        return []
    body, found = datagram[PREFIX + 4:-MAC], []
    while len(body) >= 4:
        n = int.from_bytes(body[:4], "big")
        if n > len(body) - 4:
            break
        found.append(body[4:4 + n])
        body = body[4 + n:]
    return found


def expected(datagram, members, current=False, replayed=False):
    """The drop reason a member must count for a forged or replayed datagram,
    in the order of the receiver's checks, None for an INIT it answers.
    `current` says the tag is that of the receiver's current session with
    the sender."""
    h = head(datagram)
    if not datagram:
        return "format"
    if datagram[0] != PROTO:
        return "version"
    if h is None:
        return "format"
    _, kind, sender, tag, counter = h
    if kind in (INIT, RESP, CONF):
        ok = len(datagram) == HANDSHAKE and (
            counter > 0 if kind == CONF else tag == bytes(4) and counter == 0)
        if not ok or kind == INIT and any(datagram[PREFIX + 16:]):
            return "format"
    elif not 1 <= kind <= SYNC or len(datagram) < PREFIX + MAC or counter == 0:
        return "format"
    if sender not in members:
        return "member"
    if kind == INIT:
        return None
    # A RESP names no open series; a CONF of another tag names a responder
    # nonce the receiver does not give now.
    if kind == RESP or kind == CONF and not current:
        return "replay"
    if not current:
        return "session"
    return "replay" if replayed else "mac"


def plan(captured, ip, member, targets, evil, sources=4, restarted=()):
    """Packets of one attack round, the drop counts they must cause per node
    and the number of RESPs they draw to the attacker. `ip` and `member` map
    node numbers to addresses and IDs, `captured` holds datagrams between
    members, `restarted` the nodes restarted since the capture, whose
    sessions are new. Each target gets from the addresses of up to `sources`
    other members a forgery of every type under the member's ID, in a
    random session and in the captured one (every SYNC op, and the unused
    type 5, which is `format`), a wrong version, a truncated header and an
    INIT; from the attacker's address every type under an
    unknown ID and an INIT under a member's ID; and every captured datagram
    addressed to it, from its original source and from the attacker. An
    INIT is answered with a RESP to its source: a member drops it as
    `replay`, the attacker counts it."""
    known = set(member.values())
    node = {a: i for i, a in ip.items()}
    recs = [(node[p["src"]], r) for p in captured for r in records(bytes.fromhex(p["data"]))]
    if not recs:
        raise RuntimeError("no REC datagram captured")
    # The tag of each captured session; a restarted node has new ones.
    tags = {}
    for p in captured:
        h = head(bytes.fromhex(p["data"]))
        if h and (1 <= h[1] < INIT or h[1] == CONF):
            tags[frozenset((node[p["src"]], node[p["dst"]]))] = h[3]
    packets, expect, replies = [], {i: {} for i in ip}, 0

    def count(i, reason):
        expect[i][reason] = expect[i].get(reason, 0) + 1

    def add(src, t, data, current=False, replayed=False):
        nonlocal replies
        packets.append(packet(src, ip[t], data))
        reason = expected(data, known, current, replayed)
        if reason:
            count(t, reason)
        elif src in node:
            count(node[src], "replay")
        else:
            replies += 1

    def live(s, t):
        return not {s, t} & set(restarted)

    for t in targets:
        others = [s for s in sorted(ip) if s != t]
        k = t % len(others)
        for s in (others[k:] + others[:k])[:sources]:
            rec = next((r for a, r in recs if a != s), None) or recs[0][1]
            for kind, body in bodies(rec, [member[x] for x in sorted(member)]):
                add(ip[s], t, forged(kind, member[s], body))
                tag = tags.get(frozenset((s, t)))
                if tag and kind < INIT:
                    add(ip[s], t, forged(kind, member[s], body, tag), current=live(s, t))
            add(ip[s], t, forged(SYNC, member[s], sync(7, b""), proto=PROTO + 1))
            add(ip[s], t, header(SYNC, member[s], bytes(4), 1)[:20])
            add(ip[s], t, init(member[s]))
        stranger = os.urandom(16)
        for kind, body in bodies(recs[0][1], [stranger]):
            add(evil, t, forged(kind, stranger, body))
        add(evil, t, init(stranger))
        add(evil, t, init(member[others[0]]))
    for p in captured:
        t, s = node[p["dst"]], node[p["src"]]
        if t in targets:
            for src in (p["src"], evil):
                add(src, t, bytes.fromhex(p["data"]), current=live(s, t), replayed=True)
    return packets, expect, replies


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
                                        size=len(ip[5]), kind=ip[5][1] if len(ip[5]) > 1 else None,
                                        t=time.time())) + "\n")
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
