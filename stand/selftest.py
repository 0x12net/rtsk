#!/usr/bin/env python3
"""Self-check of the stand on the stub_node.py stub (without rtsk).

Brings up the stand (by default 20 nodes, node 20 behind NAT), then checks in turn
connectivity, netem, a partition, a one-way link, disabled
inbound, NAT, a node stop and crash, exec, stand shutdown, and prints the
measured numbers. The exit code is 1 if any check failed.

    python3 stand/selftest.py [--n 20] [--run DIR] [--window 20]
"""

import argparse
import json
import os
import subprocess
import sys
import time

from stand import RUNS

HERE = os.path.dirname(os.path.abspath(__file__))
STAND = [sys.executable, os.path.join(HERE, 'stand.py')]
HIST_STEP_MS = 0.25

results = []


def sh(*args, check=True, capture=True):
    r = subprocess.run([*STAND, '--run', RUN, *args], capture_output=capture, text=True)
    if check and r.returncode != 0:
        raise SystemExit(f'stand.py {" ".join(args)}: {r.returncode}\n{r.stdout}{r.stderr}')
    return r


def check(name, ok, detail):
    results.append((name, ok, detail))
    print(f'[{"OK" if ok else "FAIL"}] {name}: {detail}', flush=True)


def snap():
    out = {}
    for i in range(1, N + 1):
        p = os.path.join(RUN, 'data', f'node-{i:0{W}d}', 'stats.json')
        try:
            with open(p) as f:
                out[i] = json.load(f)
        except (OSError, ValueError):
            pass
    return out


def window(sec):
    a = snap()
    time.sleep(sec)
    return a, snap()


def pairs_stats(a, b, src=None, dst=None):
    """By pairs (from, to): expected (growth of maxseq at the receiver), received, sum of delays,
    sent (from the sender file, for pairs where nothing arrived)."""
    res = {}
    for r in b:
        if r not in a or a[r]['pid'] != b[r]['pid'] or (dst and r not in dst):
            continue
        for s_, rx in b[r]['rx'].items():
            s = int(s_)
            if src and s not in src:
                continue
            exp = b[r]['maxseq'][s_] - a[r]['maxseq'][s_]
            got = rx - a[r]['rx'][s_]
            dsum = b[r]['dsum_ms'][s_] - a[r]['dsum_ms'][s_]
            sent = (b[s]['sent'][str(r)] - a[s]['sent'][str(r)]
                    if s in a and s in b and a[s]['pid'] == b[s]['pid'] else None)
            res[(s, r)] = (exp, got, dsum, sent)
    return res


def sent_of(ps):
    return sum(v[3] or 0 for v in ps.values())


def loss_of(ps):
    exp = sum(v[0] for v in ps.values())
    got = sum(v[1] for v in ps.values())
    return (1 - got / exp) if exp > 0 else None, exp, got


def hist_of(a, b, dst=None):
    h = None
    for r in b:
        if r not in a or a[r]['pid'] != b[r]['pid'] or (dst and r not in dst):
            continue
        d = [x - y for x, y in zip(b[r]['hist'], a[r]['hist'])]
        h = d if h is None else [x + y for x, y in zip(h, d)]
    return h or []


def pct(h, p):
    tot = sum(h)
    if not tot:
        return None
    acc = 0
    for k, c in enumerate(h):
        acc += c
        if acc >= p * tot:
            return (k + 0.5) * HIST_STEP_MS
    return None


def hist_desc(h):
    tot = sum(h)
    if not tot:
        return 'no data'
    mean = sum((k + 0.5) * HIST_STEP_MS * c for k, c in enumerate(h)) / tot
    lo = next(k for k, c in enumerate(h) if c) * HIST_STEP_MS
    hi = (max(k for k, c in enumerate(h) if c) + 1) * HIST_STEP_MS
    return (f'min {lo:.2f}, p1 {pct(h, .01):.2f}, p50 {pct(h, .5):.2f}, mean {mean:.2f}, '
            f'p99 {pct(h, .99):.2f}, max {hi:.2f} ms ({tot} packets)'), mean, lo, hi


def tcp_matrix(st, src=None, dst=None):
    """(from, to) -> the last TCP probe result of node "from" to "to"."""
    m = {}
    for s, d in st.items():
        if src and s not in src:
            continue
        for k, v in d['tcp_last'].items():
            if dst and int(k) not in dst:
                continue
            m[(s, int(k))] = v
    return m


def wait_tcp_cycle():
    time.sleep(3.5)  # TCP probe period 2 s, timeout 1 s


def exec_out(target, *cmd):
    r = sh('exec', str(target), '--', *cmd, check=False)
    return r.returncode, r.stdout + r.stderr


def ip_of(i):
    return f'10.77.{i >> 8}.{i & 255}'


def roles(nat, *want):
    """Node numbers for a check: the wanted ones (as with 20 nodes) if such a node exists, is not behind
    NAT and is not yet taken in this check, otherwise the lowest free node not behind NAT.
    So selftest works for any --n from 4."""
    free = [i for i in range(1, N + 1) if i != nat]
    out = [w if 1 <= w <= N and w != nat else None for w in want]
    for k, w in enumerate(out):
        if w is not None and w in out[:k]:
            out[k] = None
    for k, w in enumerate(out):
        if w is None:
            out[k] = next(i for i in free if i not in out)
    return out


def foreign_udp(target_from, ip, count=50):
    code = ('import socket,struct,time\n'
            's=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\n'
            f'for k in range({count}):\n'
            f'    s.sendto(struct.pack("!HIq",0,k,time.time_ns()),("{ip}",7000)); time.sleep(0.002)\n')
    return exec_out(target_from, sys.executable, '-c', code)


def main():
    global RUN, N, W
    p = argparse.ArgumentParser()
    p.add_argument('--n', type=int, default=20)
    p.add_argument('--run', default=os.path.join(RUNS, 'selftest-'
                                                 + time.strftime('%Y%m%d-%H%M%S')))
    p.add_argument('--window', type=float, default=20, help='netem measurement window, s')
    a = p.parse_args()
    RUN, N, W = os.path.abspath(a.run), a.n, max(2, len(str(a.n)))
    if not 4 <= N <= 250:
        raise SystemExit('selftest: --n from 4 to 250 (node N is behind NAT, 3 more nodes are needed)')
    nat = N
    every = set(range(1, N + 1))

    t0 = time.monotonic()
    sh('up', str(N), '--nat', str(nat), '-q')
    up_s = time.monotonic() - t0
    st = json.loads(sh('status', '--json').stdout)
    check('bring-up', all(r['state'] == 'running' for r in st['nodes']),
          f'{N} nodes in {up_s:.2f} s, run {RUN}')
    time.sleep(4)

    # 1. connectivity without netem
    a_, b_ = window(10)
    ps = pairs_stats(a_, b_)
    zero = [k for k, v in ps.items() if v[1] == 0]
    loss, exp, got = loss_of(ps)
    desc, *_ = hist_desc(hist_of(a_, b_))
    check('everyone sees everyone (UDP)', len(ps) == N * (N - 1) and not zero,
          f'pairs {len(ps)} of {N * (N - 1)}, without packets {len(zero)}, loss {loss:.4%} '
          f'({got}/{exp}); delay {desc}')
    tm = tcp_matrix(b_)
    to_nat = [k for k, v in tm.items() if k[1] == nat]
    ok_rest = [k for k, v in tm.items() if k[1] != nat and v]
    check('everyone sees everyone (TCP)', len(ok_rest) == (N - 1) * (N - 2) + (N - 1)
          and not any(tm[k] for k in to_nat),
          f'successful {len(ok_rest)} of {(N - 1) * (N - 2) + (N - 1)} (to nodes not behind NAT); '
          f'to node {nat} behind NAT: {sum(1 for k in to_nat if tm[k])} of {len(to_nat)}')

    # 2. netem on all: loss 5%, delay 1-20 ms
    sh('netem', 'all', 'loss', '5%', 'delay', '1-20ms')
    time.sleep(2)
    a_, b_ = window(a.window)
    ps = pairs_stats(a_, b_)
    loss, exp, got = loss_of(ps)
    per = sorted((1 - v[1] / v[0]) for v in ps.values() if v[0])
    desc, mean, lo, hi = hist_desc(hist_of(a_, b_))
    check('netem loss 5% delay 1-20ms', 0.045 < loss < 0.055 and 9.5 < mean < 11.5
          and lo >= 0.75 and pct(hist_of(a_, b_), .99) <= 20.5,
          f'loss {loss:.2%} ({got}/{exp}), by pairs {per[0]:.1%}..{per[-1]:.1%}; '
          f'delay {desc}')
    code, out = exec_out(1, 'ping', '-q', '-c', '300', '-i', '0.01', ip_of(2))
    line = [x for x in out.splitlines() if 'loss' in x or 'rtt' in x]
    check('ping 1->2 through netem (both ends, expected RTT ~21 ms, loss ~9.75%)', code in (0, 1),
          ' | '.join(line))

    # 3. selective: loss 30% to node L (5), delay 50 ms from node D (6)
    nl, nd = roles(nat, 5, 6)
    sh('netem', 'all', 'off')
    sh('netem', str(nl), 'loss', '30%')
    sh('netem', str(nd), '--dir', 'out', 'delay', '50ms')
    time.sleep(1)
    a_, b_ = window(10)
    l5, *_ = loss_of(pairs_stats(a_, b_, dst={nl}))
    lrest, *_ = loss_of(pairs_stats(a_, b_, dst=every - {nl}))
    d6 = pairs_stats(a_, b_, src={nd})
    m6 = sum(v[2] for v in d6.values()) / max(1, sum(v[1] for v in d6.values()))
    dr = pairs_stats(a_, b_, src=every - {nd})
    mr = sum(v[2] for v in dr.values()) / max(1, sum(v[1] for v in dr.values()))
    check('netem selective', 0.27 < l5 < 0.33 and lrest < 0.005 and 49 < m6 < 53 and mr < 2,
          f'loss to {nl}: {l5:.1%}, to the others: {lrest:.2%}; delay from {nd}: {m6:.1f} ms, '
          f'from the others: {mr:.2f} ms')
    sh('netem', str(nl), 'off')
    sh('netem', str(nd), '--dir', 'out', 'off')

    # 4. a partition into two groups with automatic recovery
    half = N // 2
    g1, g2 = set(range(1, half + 1)), every - set(range(1, half + 1))
    split_for = 20
    t_split = time.monotonic()
    sh('split', f'1-{half}', f'{half + 1}-{N}', '--for', f'{split_for}s')
    time.sleep(1)
    a_, b_ = window(8)
    cross = {**pairs_stats(a_, b_, src=g1, dst=g2), **pairs_stats(a_, b_, src=g2, dst=g1)}
    inner = {**pairs_stats(a_, b_, src=g1, dst=g1), **pairs_stats(a_, b_, src=g2, dst=g2)}
    lc, ec, gc = loss_of(cross)
    li, *_ = loss_of(inner)
    tm = tcp_matrix(b_)
    tcp_cross = [v for (s, d), v in tm.items() if (s in g1) != (d in g1)]
    check(f'partition 1-{half} | {half + 1}-{N}', gc == 0 and sent_of(cross) > 0 and li < 0.005
          and not any(tcp_cross),
          f'across the partition received {gc} of {sent_of(cross)} sent, within the groups loss '
          f'{li:.2%}; '
          f'TCP across the partition successful {sum(map(bool, tcp_cross))} of {len(tcp_cross)}')
    time.sleep(max(0, split_for - (time.monotonic() - t_split)))
    # recovery: when all pairs across the partition receive packets again
    t_heal = time.monotonic()
    base = snap()
    healed_at = None
    while time.monotonic() - t_heal < 10:
        time.sleep(0.25)
        cur = snap()
        ps = {**pairs_stats(base, cur, src=g1, dst=g2), **pairs_stats(base, cur, src=g2, dst=g1)}
        if ps and all(v[1] > 0 for v in ps.values()):
            healed_at = time.monotonic() - t_heal
            break
    wait_tcp_cycle()
    tm = tcp_matrix(snap())
    tcp_cross = [v for (s, d), v in tm.items() if (s in g1) != (d in g1) and d != nat]
    check('recovery after the partition (--for)', healed_at is not None and all(tcp_cross),
          f'all pairs across the partition receive UDP again {healed_at} s after the end '
          f'(counting stats.json written once a second); TCP across the partition (except incoming to NAT) '
          f'successful {sum(map(bool, tcp_cross))} of {len(tcp_cross)}')

    # 5. a one-way link A -> B (3 -> 4: 4 -> 3 passes, 3 -> 4 does not)
    ua, ub, dd = roles(nat, 3, 4, 7)
    sh('block', str(ua), str(ub))
    time.sleep(1)
    a_, b_ = window(5)
    wait_tcp_cycle()
    s34 = pairs_stats(a_, b_, src={ua}, dst={ub})[(ua, ub)]
    s43 = pairs_stats(a_, b_, src={ub}, dst={ua})[(ub, ua)]
    tm = tcp_matrix(snap())
    check(f'one-way {ub} -> {ua} (block {ua} {ub})', s34[1] == 0 and s34[3] > 0
          and s43[1] == s43[0] > 0,
          f'UDP {ua}->{ub} received {s34[1]} of {s34[3]} sent, {ub}->{ua} — {s43[1]} of {s43[0]}; '
          f'TCP {ua}->{ub} {tm[(ua, ub)]}, {ub}->{ua} {tm[(ub, ua)]} (TCP needs the return path)')
    sh('unblock', str(ua), str(ub))
    # diode: nothing reaches node dd (7), everything comes from it
    sh('block', 'all', str(dd))
    time.sleep(1)
    a_, b_ = window(5)
    ps7 = pairs_stats(a_, b_, dst={dd})
    l_to7, _, g7 = loss_of(ps7)
    e7 = sent_of(ps7)
    l_from7, *_ = loss_of(pairs_stats(a_, b_, src={dd}))
    check(f'diode: block all {dd}', g7 == 0 and e7 > 0 and l_from7 < 0.005,
          f'to {dd} received {g7} of {e7}, from {dd} loss {l_from7:.2%}')
    sh('heal')

    # 6. inbound is off at node ib (8; a firewall in the node namespace); foreign UDP
    # is sent by fs (2) to ib and, for comparison, to ic (9)
    ib, ic, fs = roles(nat, 8, 9, 2)
    sh('inbound', str(ib), 'off')
    wait_tcp_cycle()
    a_ = snap()
    foreign_udp(fs, ip_of(ib))
    foreign_udp(fs, ip_of(ic))
    time.sleep(2.5)
    b_ = snap()
    tm = tcp_matrix(b_)
    to8 = [tm[(s, ib)] for s in every - {ib}]
    from8 = [tm[(ib, d)] for d in every - {ib, nat}]
    p8 = loss_of(pairs_stats(a_, b_, dst={ib}))
    f8 = b_[ib]['rx_foreign'] - a_[ib]['rx_foreign']
    f9 = b_[ic]['rx_foreign'] - a_[ic]['rx_foreign']
    check(f'inbound off at {ib}', not any(to8) and all(from8) and f8 == 0 and f9 == 50,
          f'TCP to {ib}: {sum(to8)} of {len(to8)}, from {ib}: {sum(from8)} of {len(from8)}; '
          f'UDP from a new port to {ib}: {f8} of 50 (to {ic} — {f9} of 50); '
          f'UDP of neighbors to {ib} from the port {ib} itself sends to: loss {p8[0]:.2%} '
          f'(they pass as replies by conntrack)')
    sh('inbound', str(ib), 'strict')
    time.sleep(1)
    a_, b_ = window(4)
    p8 = pairs_stats(a_, b_, dst={ib})
    tm = tcp_matrix(b_)
    check(f'inbound strict at {ib}', sum(v[1] for v in p8.values()) == 0 and sent_of(p8) > 0
          and all(tm[(ib, d)] for d in every - {ib, nat}),
          f'UDP of neighbors to {ib}: received {sum(v[1] for v in p8.values())} of {sent_of(p8)}; '
          f'TCP from {ib}: {sum(bool(tm[(ib, d)]) for d in every - {ib, nat})} of {N - 2}')
    sh('inbound', str(ib), 'on')
    wait_tcp_cycle()
    tm = tcp_matrix(snap())
    check(f'inbound on at {ib}', all(tm[(s, ib)] for s in every - {ib}),
          f'TCP to {ib}: {sum(tm[(s, ib)] for s in every - {ib})} of {N - 1}')

    # 7. NAT
    a_ = snap()
    foreign_udp(fs, ip_of(nat))
    time.sleep(2.5)
    b_ = snap()
    tm = tcp_matrix(b_)
    seen = {b_[s]['rx_addr'].get(str(nat)) for s in every - {nat}}
    code, out = exec_out(nat, 'ip', '-br', 'addr', 'show', 'eth0')
    fn = b_[nat]['rx_foreign'] - a_[nat]['rx_foreign']
    check(f'NAT at {nat}', not any(tm[(s, nat)] for s in every - {nat})
          and all(tm[(nat, d)] for d in every - {nat}) and seen == {ip_of(nat)} and fn == 0,
          f'address in the node namespace: {out.split()[-1] if out.split() else "?"}, neighbors see it '
          f'as {seen}; TCP to it {sum(bool(tm[(s, nat)]) for s in every - {nat})} of {N - 1}, '
          f'from it {sum(bool(tm[(nat, d)]) for d in every - {nat})} of {N - 1}; '
          f'UDP from a new port to it {fn} of 50')

    pn = pairs_stats(a_, b_, dst={nat})
    check(f'UDP of neighbors to {nat} behind NAT (the port it itself sends to)',
          loss_of(pn)[0] < 0.005, f'loss {loss_of(pn)[0]:.2%}: they pass as replies by conntrack')
    sh('inbound', str(nat), 'strict')
    time.sleep(1)
    a_, b_ = window(4)
    pn = pairs_stats(a_, b_, dst={nat})
    pf = pairs_stats(a_, b_, src={nat})
    tm = tcp_matrix(b_)
    check(f'NAT strict at {nat}', sum(v[1] for v in pn.values()) == 0 and sent_of(pn) > 0
          and loss_of(pf)[0] < 0.005 and all(tm[(nat, d)] for d in every - {nat}),
          f'UDP to it received {sum(v[1] for v in pn.values())} of {sent_of(pn)}, '
          f'from it loss {loss_of(pf)[0]:.2%}; TCP from it '
          f'{sum(bool(tm[(nat, d)]) for d in every - {nat})} of {N - 1}')
    sh('inbound', str(nat), 'off')

    # 8. crash, stop, restart (5, 6, 7)
    nk, ns, nr = roles(nat, 5, 6, 7)
    snapf = lambda i: os.path.join(RUN, 'data', f'node-{i:0{W}d}', 'snapshot.json')  # noqa: E731
    t = time.monotonic()
    sh('kill', str(nk))
    time.sleep(0.3)
    st = {r['id']: r for r in json.loads(sh('status', '--json').stdout)['nodes']}
    check(f'kill {nk} (SIGKILL, crash)', st[nk]['state'] == 'down' and st[nk]['last_exit'] == -9
          and not os.path.exists(snapf(nk)),
          f'state {st[nk]["state"]}, code {st[nk]["last_exit"]}, snapshot '
          f'{"present" if os.path.exists(snapf(nk)) else "absent"}')
    t = time.monotonic()
    sh('stop', str(ns))
    stop_s = time.monotonic() - t
    st = {r['id']: r for r in json.loads(sh('status', '--json').stdout)['nodes']}
    check(f'stop {ns} (SIGTERM, snapshot)', st[ns]['last_exit'] == 0 and os.path.exists(snapf(ns)),
          f'stopped in {stop_s * 1000:.0f} ms, code {st[ns]["last_exit"]}, snapshot '
          f'{"present" if os.path.exists(snapf(ns)) else "absent"}')
    sh('start', f'{nk},{ns}')
    t = time.monotonic()
    sh('restart', str(nr))
    rs = time.monotonic() - t
    time.sleep(3)
    b_ = snap()
    st = {r['id']: r for r in json.loads(sh('status', '--json').stdout)['nodes']}
    log6 = open(os.path.join(RUN, 'logs', f'node-{ns:0{W}d}.log')).read()
    check(f'start {nk},{ns} and restart {nr}', all(st[i]['state'] == 'running' and st[i]['starts'] == 2
                                       for i in (nk, ns, nr))
          and b_[nk]['restored'] is None and b_[ns]['restored'] is not None
          and 'snapshot restored' in log6,
          f'{nk} without a snapshot: restored={b_[nk]["restored"]}, {ns} restored the snapshot: '
          f'{b_[ns]["restored"] is not None}; restart {nr} — {rs * 1000:.0f} ms; '
          f'starts: {[st[i]["starts"] for i in (nk, ns, nr)]}')
    a_, b_ = window(3)
    ps = pairs_stats(a_, b_)
    check('after the restart everyone sees everyone', all(v[1] > 0 for v in ps.values())
          and len(ps) == N * (N - 1), f'pairs with packets {sum(v[1] > 0 for v in ps.values())} '
                                      f'of {N * (N - 1)}')

    # 9. exec of a client in the node namespace
    ea, eb = roles(nat, 3, 4)
    code, out = exec_out(ea, 'ip', '-br', 'addr', 'show', 'eth0')
    cli = (f'import socket;s=socket.create_connection(("{ip_of(eb)}",7001),1);'
           's.send(b"hi\\n");print(s.recv(64).decode().strip())')
    code2, out2 = exec_out(ea, sys.executable, '-c', cli)
    code3, out3 = exec_out(nat, sys.executable, '-c', cli)
    t = time.monotonic()
    for _ in range(10):
        exec_out(1, 'true')
    ex_ms = (time.monotonic() - t) * 100
    code4, _ = exec_out(1, 'sh', '-c', 'exit 3')
    check('exec', f'{ip_of(ea)}/' in out and out2.strip() == f'ok {eb}'
          and out3.strip() == f'ok {eb}' and code4 == 3,
          f'address in node {ea}: {out.split()[-1]}; TCP client from {ea} to {eb}: {out2.strip()!r}, '
          f'from {nat} (NAT) to {eb}: {out3.strip()!r}; the exit code is passed on: {code4}; '
          f'exec true — {ex_ms:.0f} ms')

    # 10. stand shutdown
    st = json.loads(sh('status', '--json').stdout)
    hp = [r['hostpid'] for r in st['nodes'] if r['hostpid']] + [st['hostpid']]
    t = time.monotonic()
    sh('down')
    down_s = time.monotonic() - t
    alive = [x for x in hp if os.path.exists(f'/proc/{x}')]
    logs = sorted(os.listdir(os.path.join(RUN, 'logs')))
    datas = sorted(os.listdir(os.path.join(RUN, 'data')))
    snaps = sum(os.path.exists(snapf(i)) for i in range(1, N + 1))
    check('down', not alive and len(datas) == N,
          f'in {down_s:.2f} s, live processes {len(alive)}; logs {len(logs)}, '
          f'data directories {len(datas)}, snapshots (SIGTERM) {snaps}')

    bad = [r for r in results if not r[1]]
    print(f'\nresult: {len(results) - len(bad)} of {len(results)} checks passed')
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main())
