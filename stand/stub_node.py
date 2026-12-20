#!/usr/bin/env python3
"""A node stub for the stand self-test.

Every --interval seconds it sends all other nodes a UDP packet
(sender number, sequence number, send time); it receives the same
packets and counts, per sender, the number received and the one-way
delay (all stand processes share the clock). Every --tcp-interval seconds
it tries to open a TCP connection to each node and exchange a line.
Once a second it writes the counters to <data>/stats.json (cumulative since start).
Losses are counted from one receiver file: received against the growth of
the highest number (maxseq).
On SIGTERM it writes <data>/snapshot.json ("snapshot", as H1) and exits with code 0;
at start it reads the snapshot if there is one.

A packet with sender number 0 is "foreign" (a check of incoming ones): it is counted
separately in rx_foreign.
"""

import argparse
import json
import os
import selectors
import signal
import socket
import struct
import sys
import threading
import time

PKT = struct.Struct('!HIq')  # sender, number, send time, ns
HIST_STEP_MS = 0.25
HIST_LEN = 2000              # up to 500 ms, beyond that the last bucket


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--id', type=int, required=True)
    p.add_argument('--bind', required=True)
    p.add_argument('--nodes', required=True)
    p.add_argument('--data', required=True)
    p.add_argument('--udp-port', type=int, default=7000)
    p.add_argument('--tcp-port', type=int, default=7001)
    p.add_argument('--interval', type=float, default=0.05)
    p.add_argument('--tcp-interval', type=float, default=2.0)
    a = p.parse_args()

    with open(a.nodes) as f:
        nodes = json.load(f)['nodes']
    peers = {nd['id']: nd['pub'] for nd in nodes if nd['id'] != a.id}
    lock = threading.RLock()
    st = {
        'id': a.id, 'pid': os.getpid(), 'start': time.time(), 'restored': None,
        'sent': {i: 0 for i in peers}, 'send_err': 0,
        'rx': {i: 0 for i in peers}, 'dsum_ms': {i: 0.0 for i in peers},
        'maxseq': {i: 0 for i in peers},
        'rx_addr': {}, 'rx_foreign': 0, 'hist': [0] * HIST_LEN,
        'tcp_ok': {i: 0 for i in peers}, 'tcp_fail': {i: 0 for i in peers},
        'tcp_last': {i: None for i in peers}, 'tcp_in': {},
    }
    snap = os.path.join(a.data, 'snapshot.json')
    if os.path.exists(snap):
        with open(snap) as f:
            st['restored'] = json.load(f)
        print(f'node {a.id}: snapshot restored from {st["restored"]["saved_at"]}', flush=True)

    def save_stats():
        with lock:
            js = json.dumps(st)
        tmp = os.path.join(a.data, 'stats.json.tmp')
        with open(tmp, 'w') as f:
            f.write(js)
        os.replace(tmp, os.path.join(a.data, 'stats.json'))

    def on_term(*_):
        with lock:
            snapshot = {'saved_at': time.time(), 'id': a.id,
                        'sent_total': sum(st['sent'].values())}
        tmp = snap + '.tmp'
        with open(tmp, 'w') as f:
            json.dump(snapshot, f)
        os.replace(tmp, snap)
        save_stats()
        print(f'node {a.id}: SIGTERM, snapshot written', flush=True)
        os._exit(0)
    signal.signal(signal.SIGTERM, on_term)

    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind((a.bind, a.udp_port))
    tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    tcp.bind((a.bind, a.tcp_port))
    tcp.listen(128)
    print(f'node {a.id}: {a.bind} udp {a.udp_port} tcp {a.tcp_port}, neighbors {len(peers)}',
          flush=True)

    def udp_rx():
        while True:
            data, (addr, _port) = udp.recvfrom(2048)
            t = time.time_ns()
            if len(data) < PKT.size:
                continue
            src, seq, ts = PKT.unpack_from(data)
            with lock:
                if src == 0:
                    st['rx_foreign'] += 1
                    continue
                if src not in st['rx']:
                    continue
                d = (t - ts) / 1e6
                st['rx'][src] += 1
                st['maxseq'][src] = max(st['maxseq'][src], seq)
                st['dsum_ms'][src] += d
                st['rx_addr'][src] = addr
                st['hist'][min(HIST_LEN - 1, max(0, int(d / HIST_STEP_MS)))] += 1

    def udp_tx():
        seq = 0
        nxt = time.monotonic()
        while True:
            seq += 1
            for i, ip in peers.items():
                try:
                    udp.sendto(PKT.pack(a.id, seq, time.time_ns()), (ip, a.udp_port))
                    with lock:
                        st['sent'][i] += 1
                except OSError:
                    with lock:
                        st['send_err'] += 1
            nxt += a.interval
            time.sleep(max(0, nxt - time.monotonic()))

    def tcp_srv():
        while True:
            c, (addr, _port) = tcp.accept()
            c.settimeout(2)
            try:
                c.recv(64)
                c.sendall(f'ok {a.id}\n'.encode())
            except OSError:
                pass
            c.close()
            with lock:
                st['tcp_in'][addr] = st['tcp_in'].get(addr, 0) + 1

    def tcp_probe():
        while True:
            t0 = time.monotonic()
            sel = selectors.DefaultSelector()
            pending = {}
            for i, ip in peers.items():
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.setblocking(False)
                s.connect_ex((ip, a.tcp_port))
                sel.register(s, selectors.EVENT_WRITE, i)
                pending[i] = s
            res = {}
            deadline = time.monotonic() + 1.0
            while pending and time.monotonic() < deadline:
                for key, ev in sel.select(max(0, deadline - time.monotonic())):
                    i, s = key.data, key.fileobj
                    if ev & selectors.EVENT_WRITE:
                        if s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR):
                            res[i] = False
                        else:
                            try:
                                s.send(f'hi {a.id}\n'.encode())
                                sel.modify(s, selectors.EVENT_READ, i)
                                continue
                            except OSError:
                                res[i] = False
                    else:
                        try:
                            res[i] = s.recv(64).startswith(b'ok')
                        except OSError:
                            res[i] = False
                    sel.unregister(s)
                    s.close()
                    pending.pop(i)
            for i, s in pending.items():
                res[i] = False
                sel.unregister(s)
                s.close()
            sel.close()
            with lock:
                for i, ok in res.items():
                    st['tcp_ok' if ok else 'tcp_fail'][i] += 1
                    st['tcp_last'][i] = ok
            time.sleep(max(0, a.tcp_interval - (time.monotonic() - t0)))

    for fn in (udp_rx, udp_tx, tcp_srv, tcp_probe):
        threading.Thread(target=fn, daemon=True).start()
    while True:
        time.sleep(1)
        save_stats()


if __name__ == '__main__':
    sys.exit(main())
