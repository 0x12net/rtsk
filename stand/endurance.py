#!/usr/bin/env python3
"""Two real brokers over loopback. Run in the foreground, with a fresh output directory."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import pty
import secrets
import select
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time


def ports(kind):
    sockets = [socket.socket(type=kind) for _ in range(2)]
    try:
        for s in sockets:
            s.bind(('127.0.0.1', 0))
        return [s.getsockname()[1] for s in sockets]
    finally:
        for s in sockets:
            s.close()


def terminal(binary, password, *args):
    pid, fd = pty.fork()
    if not pid:
        os.execl(binary, binary, *args)
    try:
        buf = b''
        while True:
            if not select.select([fd], [], [], 15)[0]:
                os.kill(pid, signal.SIGKILL)
                raise TimeoutError(args)
            try:
                chunk = os.read(fd, 4096)
            except OSError:
                break
            if not chunk:
                break
            buf += chunk
            if buf.endswith(b'Passphrase: '):
                os.write(fd, password + b'\n')
                buf = b''
    finally:
        os.close(fd)
        _, status = os.waitpid(pid, 0)
    if status:
        raise RuntimeError(args)


def field(data):
    return len(data).to_bytes(2, 'big') + data


def packet(s, kind, body):
    if len(body) >= 128:
        raise ValueError('test packet exceeds single-byte remaining length')
    s.sendall(bytes([kind, len(body)]) + body)


def exact(s, n):
    data = bytearray()
    while len(data) < n:
        part = s.recv(n - len(data))
        if not part:
            raise EOFError('broker disconnected')
        data.extend(part)
    return bytes(data)


def receive(s, expected):
    kind = exact(s, 1)[0]
    if kind != expected:
        raise ValueError(f'expected {expected}, got {kind}')
    n = 0
    for i in range(4):
        b = exact(s, 1)[0]
        n |= (b & 127) << (7 * i)
        if b < 128:
            return exact(s, n)
    raise ValueError('bad length')


def connect(port, password, client):
    end = time.monotonic() + 10
    while True:
        try:
            s = socket.create_connection(('127.0.0.1', port), timeout=10)
            break
        except ConnectionRefusedError:
            if time.monotonic() >= end:
                raise
            time.sleep(.1)
    packet(s, 16, field(b'MQTT') + bytes([5, 194, 0, 0, 0]) +
           field(client) + field(b'u') + field(password))
    if receive(s, 32)[1]:
        raise ValueError('connection refused')
    return s


def check_value(s, topic, value, retained=False):
    body = receive(s, 49 if retained else 48)
    pos = len(topic) + 2
    if body[:pos] != field(topic) or body[pos + 1 + body[pos]:] != value:
        raise ValueError('wrong topic or value')


def run(args, out, binary):
    def cli(*cmd, stdin=None):
        return subprocess.check_output([binary, *cmd], input=stdin, timeout=15).strip()

    password = secrets.token_hex(16).encode()
    udp = [f'127.0.0.1:{p}' for p in ports(socket.SOCK_DGRAM)]
    tcp = ports(socket.SOCK_STREAM)
    cli('admin', 'init', '--network', 'endurance')
    configs = ['a/rtsk.yaml', 'b/rtsk.yaml']
    for name, addr in zip('ab', udp):
        cli('admin', 'add-node', '--name', name, '--generate-key', '--addr', addr)
    cli('admin', 'sign')
    hashed = cli('passwd', stdin=password + b'\n').decode()
    for name, addr, port, cfg in zip('ab', udp, tcp, configs):
        terminal(binary, password, 'admin', 'invite', '--name', name,
                 '--bootstrap', udp[0], '--log2n', '12')
        terminal(binary, password, 'join', name + '.invite', '--config', cfg)
        with open(cfg, 'a') as f:
            f.write(f"\nplain_network: true\nlisten: ['{addr}']\nsnapshot_period: {args.snapshot}s\n"
                    f"mqtt:\n  listen: ['127.0.0.1:{port}']\n  ws: []\n"
                    f"  users: [{{name: u, hash: '{hashed}'}}]\n")
    nodes, clients = {}, {}
    samples = out / 'samples.jsonl'
    start = time.monotonic()
    stats = dict(pid=os.getpid(), started=time.time(), seconds=args.seconds,
                 binary_sha256=hashlib.sha256(binary.read_bytes()).hexdigest(),
                 deliveries=0, max_ms=0, restarts=0, retained_checks=0)

    def sample(event):
        stats.update(event=event, elapsed=time.monotonic()-start, timestamp=time.time())
        if event != 'failed':
            stats['nodes'] = [json.loads(cli('status', '--config', cfg)) for cfg in configs]
            stats['pids'] = [nodes[i].pid for i in range(2)]
            if any(n['snapshot']['failures'] for n in stats['nodes']):
                raise RuntimeError('snapshot failure')
        with samples.open('a') as f:
            f.write(json.dumps(stats) + '\n')
            f.flush()
            os.fsync(f.fileno())

    def launch(i):
        with (out / f'node-{i}.log').open('ab') as log:
            nodes[i] = subprocess.Popen([binary, 'run', '--config', configs[i]],
                                        stdout=log, stderr=log)
        pub = connect(tcp[i], password, b'pub')
        sub = connect(tcp[i], password, b'sub')
        clients[i] = pub, sub
        packet(sub, 130, b'\0\1\0' + field(('ab'[1-i]).encode() + b'/probe') + b'\0')
        if receive(sub, 144)[-1]:
            raise RuntimeError('subscribe failed')

    def stop(i):
        for client in clients.pop(i, []):
            client.close()
        proc = nodes.pop(i)
        proc.terminate()
        try:
            rc = proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            raise
        if rc or not Path('ab'[i], 'data/snapshot').stat().st_size:
            raise RuntimeError(f'node {i} shutdown failed')

    try:
        for i in range(2):
            launch(i)
        sample('started')
        topics = [(n['id'] + '/probe').encode() for n in stats['nodes']]
        restart, report, count = args.restart, 60, 0
        while time.monotonic()-start < args.seconds:
            elapsed = time.monotonic()-start
            if elapsed >= restart and count:
                sample('before_restart')
                i = stats['restarts'] % 2
                stop(i)
                launch(i)
                check_value(clients[i][1], topics[1-i], value, True)
                stats['restarts'] += 1
                stats['retained_checks'] += 1
                restart += args.restart
                sample('restarted')
            count += 1
            value = count.to_bytes(8, 'big') + secrets.token_bytes(32)
            for i in range(2):
                then = time.monotonic()
                packet(clients[i][0], 51, field(topics[i]) + b'\0\1\0' + value)
                if receive(clients[i][0], 64) != b'\0\1\0':
                    raise RuntimeError('publication failed')
                check_value(clients[1-i][1], topics[i], value)
                stats['deliveries'] += 1
                stats['max_ms'] = max(stats['max_ms'], (time.monotonic()-then)*1000)
            if elapsed >= report or count == 1:
                sample('running')
                if elapsed >= report:
                    report += 60
            time.sleep(max(0, start + min(count * args.interval, args.seconds) - time.monotonic()))
        sample('stopping')
        for i in range(2):
            stop(i)
        stats['event'] = 'passed'
    except BaseException:
        sample('failed')
        raise
    finally:
        for proc in nodes.values():
            proc.terminate()
        for proc in nodes.values():
            try:
                proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
    return stats


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path)
    parser.add_argument('--binary', type=Path, default=Path('target/release/rtsk'))
    for key, default in [('seconds', 86400), ('restart', 3600), ('interval', 10), ('snapshot', 60)]:
        parser.add_argument('--' + key, type=int, default=default)
    args = parser.parse_args()
    if min(args.seconds, args.restart, args.interval, args.snapshot) < 1 or args.interval > 30:
        parser.error('use positive durations and an interval of at most 30 s')
    os.umask(0o077)
    out = args.output.resolve()
    out.mkdir(parents=True)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))
    with tempfile.TemporaryDirectory(dir=out) as tmp:
        binary = Path(tmp, 'rtsk')
        shutil.copy2(args.binary, binary)
        os.chdir(tmp)
        try:
            summary = run(args, out, binary)
        finally:
            os.chdir(out)
    (out / 'result.json').write_text(json.dumps(summary, indent=2) + '\n')
