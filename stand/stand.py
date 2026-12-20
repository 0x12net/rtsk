#!/usr/bin/env python3
"""The rtsk integration stand (V2): N nodes in Linux network namespaces.

It works without root: the stand owner is started through `unshare -Urnp --fork`
(its own user, network and process namespaces) and holds all node network
namespaces open as descriptors. While the owner lives, the stand lives;
when it exits, the kernel kills all stand processes (it is the init of its
process namespace), and the namespaces disappear.

Network layout:
  - the owner namespace is a "hub": the bridge br0 with the veth ends `n<i>`
    of all nodes attached to it;
  - node i has its own namespace, an interface eth0 with the address <net>.(i>>8).(i&255)/16;
    with `--ipv6` also fd00:77::<i in hex>/64;
  - a node behind NAT (`--nat`) has two namespaces: a router (eth0 is the public
    address of the node on the bridge, lan0 is 192.168.1.1/24, nftables masquerading and
    dropping of incoming new connections) and the node itself (eth0 is 192.168.1.2/24);
    with `--ipv6` also NAT66: the router has the public fd00:77::<i hex>/64 and
    fd00:1::1/64 on lan0, the node has fd00:1::2/64, masquerading of both families;
  - losses and delays are netem: "in" on the bridge port to the node (packets to the node),
    "out" on the node eth0 (packets from the node);
  - blocks (a partition, a one-way link) are a set of address pairs
    "sender . receiver" in a nftables bridge family table on the bridge:
    a packet silently vanishes in the network, the sender sees no error (ARP and ICMPv6
    neighbor discovery pass);
  - "inbound off" (`inbound off`) is a firewall with connection tracking
    in the node namespace: only replies to what the node sent itself pass (for UDP from the
    address and port the node sent to during the last
    30-120 s); `inbound strict` additionally lets no incoming UDP through,
    only replies on TCP connections opened by the node. For a node behind NAT the router
    does the same: `off` (default) or `strict`.

Control is the unix socket `<run>/ctl.sock`, the commands are `stand.py <command>`.
Description: stand/README.md.
"""

import argparse
import datetime
import hashlib
import heapq
import json
import os
import re
import selectors
import shlex
import signal
import socket
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
RUNS = os.path.join(HERE, 'runs')
DEFAULT_NODE_CMD = ('python3 -u {here}/stub_node.py --id {i} --bind {ip} '
                    '--nodes {run}/nodes.json --data {data}')
NAT_LAN_NODE = '192.168.1.2'
NAT_LAN_ROUTER = '192.168.1.1'
NAT_LAN6_NODE = 'fd00:1::2'         # --ipv6 --nat: the network behind the router (NAT66)
NAT_LAN6_ROUTER = 'fd00:1::1'
NET6 = 'fd00:77::'                  # --ipv6: the address of node i is fd00:77::<i hex>/64
NETEM_LIMIT = 100000
CGROUP_ROOT = '/sys/fs/cgroup'
CPU_PERIOD = 100000  # us: the cpu.max period


def cgroup_base():
    """The cgroup v2 directory where the user has the cpu controller for children:
    STAND_CGROUP or the nearest ancestor of the own group that is writable
    and has cpu enabled in cgroup.subtree_control. A subtree
    delegated to the user. None if there is none."""
    env = os.environ.get('STAND_CGROUP')
    if env:
        return env
    try:
        with open('/proc/self/cgroup') as f:
            rel = next(ln.split(':', 2)[2].strip() for ln in f if ln.startswith('0::'))
    except (OSError, StopIteration):
        return None
    p = CGROUP_ROOT + rel
    while len(p) > len(CGROUP_ROOT):
        try:
            with open(os.path.join(p, 'cgroup.subtree_control')) as f:
                ok = 'cpu' in f.read().split()
        except OSError:
            ok = False
        if ok and os.access(p, os.W_OK):
            return p
        p = os.path.dirname(p)
    return None


def write_file(path, text):
    with open(path, 'w') as f:
        f.write(text)


class StandError(Exception):
    pass


# ---------------------------------------------------------------- common

def sock_path(run):
    p = os.path.join(run, 'ctl.sock')
    if len(p.encode()) > 100:  # the sun_path limit is 108 bytes
        h = hashlib.sha1(os.path.abspath(run).encode()).hexdigest()[:12]
        base = os.environ.get('XDG_RUNTIME_DIR') or '/tmp'
        p = os.path.join(base, f'rtsk-stand-{h}.sock')
    return p


def parse_duration(s):
    """'10m', '30s', '1h', '500ms', '2.5' (seconds) -> seconds."""
    m = re.fullmatch(r'(\d+(?:\.\d+)?)(ms|s|m|h)?', s.strip())
    if not m:
        raise StandError(f'cannot parse duration {s!r}')
    v = float(m.group(1))
    return v * {'ms': 0.001, 's': 1, None: 1, 'm': 60, 'h': 3600}[m.group(2)]


def netem_args(tokens):
    """netem arguments; 'delay 1-20ms' -> uniform from 1 to 20 ms."""
    out = []
    i = 0
    while i < len(tokens):
        t = tokens[i]
        out.append(t)
        if t == 'delay' and i + 1 < len(tokens):
            m = re.fullmatch(r'(\d+(?:\.\d+)?)-(\d+(?:\.\d+)?)(us|ms|s)?', tokens[i + 1])
            if m:
                lo, hi, unit = float(m.group(1)), float(m.group(2)), m.group(3) or 'ms'
                if hi < lo:
                    raise StandError('delay: the upper bound is below the lower')
                out += [f'{(lo + hi) / 2:g}{unit}', f'{(hi - lo) / 2:g}{unit}']
                i += 2
                continue
        i += 1
    return out


def now_ms():
    return int(time.time() * 1000)


# ---------------------------------------------------------------- owner

class Node:
    def __init__(self, i, net, width, run, nat, ipv6=False):
        self.id = i
        self.pub = f'{net}.{i >> 8}.{i & 255}'
        self.nat = nat
        self.ip = NAT_LAN_NODE if nat else self.pub
        self.pub6 = f'{NET6}{i:x}' if ipv6 else ''          # IPv6 address on the bridge
        self.ip6 = (NAT_LAN6_NODE if nat else self.pub6) if ipv6 else ''  # on the node interface
        self.port = f'n{i}'               # bridge port in the hub
        self.tag = f'{i:0{width}d}'
        self.data = os.path.join(run, 'data', f'node-{self.tag}')
        self.log = os.path.join(run, 'logs', f'node-{self.tag}.log')
        self.fd = None                    # the node network namespace
        self.rfd = None                   # the NAT router namespace
        self.pid = None
        self.state = 'down'               # down | running | stopping
        self.starts = 0
        self.last_exit = None
        self.prepared = False
        self.inbound = 'off' if nat else 'on'   # on | off | strict
        self.netem = {'in': None, 'out': None}
        self.cpu = 'max'                  # CPU limit: share of one core, % | max


class Conn:
    def __init__(self, sock):
        self.sock = sock
        self.buf = b''
        self.fds = []
        self.child = None  # pid of the foreground exec process


class Owner:
    def __init__(self, run):
        self.run = run
        with open(os.path.join(run, 'stand.json')) as f:
            self.cfg = json.load(f)
        n = self.cfg['n']
        width = max(2, len(str(n)))
        nat = set(self.cfg.get('nat') or [])
        self.ipv6 = bool(self.cfg.get('ipv6'))
        self.nodes = {i: Node(i, self.cfg['net'], width, run, i in nat, self.ipv6)
                      for i in range(1, n + 1)}
        self.hubfd = os.open('/proc/thread-self/ns/net', os.O_RDONLY)
        self.blocked = set()       # pairs (from, to) by node numbers
        self.jobs = {}             # pid -> description of a background exec
        self.procs = {}            # pid -> ('node', Node) | ('job', id) | ('fg', Conn)
        self.waiters = []          # deferred replies (stop, restart, down)
        self.timers = []           # (time, number, function)
        self.timer_seq = 0
        self.job_seq = 0
        self.sel = selectors.DefaultSelector()
        self.events = open(os.path.join(run, 'events.jsonl'), 'a', buffering=1)
        self.shutting_down = False
        self.hostpid = int(os.readlink('/proc/self'))
        self.cg = None             # the stand cgroup: the nodes are node-<i> in it

    # -- stand event log
    def event(self, ev, **kw):
        rec = {'t': now_ms(), 'ev': ev, **kw}
        self.events.write(json.dumps(rec, ensure_ascii=False) + '\n')
        print(datetime.datetime.now().strftime('%H:%M:%S.%f')[:-3], ev,
              ' '.join(f'{k}={v}' for k, v in kw.items()), flush=True)

    # -- running commands in a namespace
    def run_in(self, fd, argv, input=None, pass_fds=(), check=True):
        os.setns(fd, os.CLONE_NEWNET)
        try:
            r = subprocess.run(argv, input=input, capture_output=True, text=True,
                               pass_fds=pass_fds)
        finally:
            os.setns(self.hubfd, os.CLONE_NEWNET)
        if check and r.returncode != 0:
            raise StandError(f'{" ".join(argv)}: {r.stderr.strip() or r.stdout.strip()}\n'
                             f'input:\n{input or ""}')
        return r

    def sysctl(self, fd, key, value):
        os.setns(fd, os.CLONE_NEWNET)
        try:
            with open('/proc/sys/' + key.replace('.', '/'), 'w') as f:
                f.write(str(value))
        finally:
            os.setns(self.hubfd, os.CLONE_NEWNET)

    def new_ns(self):
        os.unshare(os.CLONE_NEWNET)
        fd = os.open('/proc/thread-self/ns/net', os.O_RDONLY)
        os.setns(self.hubfd, os.CLONE_NEWNET)
        self.sysctl(fd, 'net.ipv6.conf.default.disable_ipv6', int(not self.ipv6))
        self.sysctl(fd, 'net.ipv6.conf.all.disable_ipv6', int(not self.ipv6))
        return fd

    # -- building the network
    def build(self):
        os.makedirs(os.path.join(self.run, 'logs'), exist_ok=True)
        os.makedirs(os.path.join(self.run, 'data'), exist_ok=True)
        self.setup_cgroups()
        self.sysctl(self.hubfd, 'net.ipv6.conf.default.disable_ipv6', int(not self.ipv6))
        self.sysctl(self.hubfd, 'net.ipv6.conf.all.disable_ipv6', int(not self.ipv6))
        for nd in self.nodes.values():
            nd.fd = self.new_ns()
            if nd.nat:
                nd.rfd = self.new_ns()
            os.makedirs(nd.data, exist_ok=True)
        # hub: the bridge and ports
        lines = ['link add br0 type bridge stp_state 0 mcast_snooping 0', 'link set br0 up']
        fds = []
        for nd in self.nodes.values():
            target = nd.rfd if nd.nat else nd.fd
            fds.append(target)
            lines.append(f'link add {nd.port} type veth peer name eth0 netns /proc/self/fd/{target}')
            lines.append(f'link set {nd.port} master br0 up')
        self.run_in(self.hubfd, ['ip', '-batch', '-'], '\n'.join(lines) + '\n', pass_fds=fds)
        self.run_in(self.hubfd, ['nft', '-f', '-'], '''
table bridge stand {
  set blk { type ipv4_addr . ipv4_addr; counter; }
  set blk6 { type ipv6_addr . ipv6_addr; counter; }
  set links { type ifname . ifname; counter; }
  chain filt {
    type filter hook forward priority 0; policy accept;
    ip saddr . ip daddr @blk counter drop
    icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } accept
    ip6 saddr . ip6 daddr @blk6 counter drop
    iifname . oifname @links counter drop
  }
}
''')
        for nd in self.nodes.values():
            if nd.nat:
                v6 = (f'addr add {nd.pub6}/64 dev eth0 nodad\n'
                      f'addr add {NAT_LAN6_ROUTER}/64 dev lan0 nodad\n') if self.ipv6 else ''
                self.run_in(nd.rfd, ['ip', '-batch', '-'],
                            f'link add lan0 type veth peer name eth0 netns /proc/self/fd/{nd.fd}\n'
                            f'link set lo up\n'
                            f'addr add {nd.pub}/16 dev eth0\nlink set eth0 up\n'
                            f'addr add {NAT_LAN_ROUTER}/24 dev lan0\nlink set lan0 up\n' + v6,
                            pass_fds=[nd.fd])
                self.sysctl(nd.rfd, 'net.ipv4.ip_forward', 1)
                if self.ipv6:
                    self.sysctl(nd.rfd, 'net.ipv6.conf.all.forwarding', 1)
                # inet: masquerading of both IPv4 and IPv6 (NAT66) if the node has IPv6
                self.run_in(nd.rfd, ['nft', '-f', '-'], f'''
table {'inet' if self.ipv6 else 'ip'} stand_nat {{
  chain pre {{ type nat hook prerouting priority dstnat; policy accept; }}
  chain post {{
    type nat hook postrouting priority srcnat; policy accept;
    oifname "eth0" masquerade
  }}
}}
''' + self.fw_rules(nd))
                v6 = (f'addr add {nd.ip6}/64 dev eth0 nodad\n'
                      f'route add default via {NAT_LAN6_ROUTER}\n') if self.ipv6 else ''
                self.run_in(nd.fd, ['ip', '-batch', '-'],
                            f'link set lo up\naddr add {nd.ip}/24 dev eth0\nlink set eth0 up\n'
                            f'route add default via {NAT_LAN_ROUTER}\n' + v6)
            else:
                v6 = f'addr add {nd.ip6}/64 dev eth0 nodad\n' if nd.ip6 else ''
                self.run_in(nd.fd, ['ip', '-batch', '-'],
                            f'link set lo up\naddr add {nd.ip}/16 dev eth0\n{v6}link set eth0 up\n')
        # Large runs share the host neighbor table. Static neighbors keep
        # unrelated namespaces from evicting entries during the measurement.
        if not any(nd.nat for nd in self.nodes.values()):
            macs = {}
            for nd in self.nodes.values():
                link = self.run_in(nd.fd, ['ip', '-j', 'link', 'show', 'eth0'])
                macs[nd.pub] = json.loads(link.stdout)[0]['address']
            for nd in self.nodes.values():
                entries = ''.join(f'neigh replace {ip} lladdr {mac} nud permanent dev eth0\n'
                                  for ip, mac in macs.items() if ip != nd.pub)
                if entries:
                    self.run_in(nd.fd, ['ip', '-batch', '-'], entries)
        with open(os.path.join(self.run, 'nodes.json'), 'w') as f:
            json.dump({'n': len(self.nodes), 'net': self.cfg['net'],
                       'nodes': [{'id': nd.id, 'ip': nd.ip, 'pub': nd.pub, 'ip6': nd.ip6,
                                  'pub6': nd.pub6, 'nat': nd.nat,
                                  'data': nd.data, 'log': nd.log}
                                 for nd in self.nodes.values()]}, f, indent=1)
        self.event('build', n=len(self.nodes), nat=[nd.id for nd in self.nodes.values() if nd.nat])
        for i in self.cfg.get('inbound_off') or []:
            self.set_inbound([i], 'off')
        for i in self.cfg.get('inbound_strict') or []:
            self.set_inbound([i], 'strict')
        if self.cfg.get('netem'):
            self.set_netem(list(self.nodes), 'in', self.cfg['netem'])

    # -- substitutions in command templates
    def vars(self, nd=None):
        v = {'n': len(self.nodes), 'run': self.run, 'here': HERE, 'root': ROOT,
             'net': self.cfg['net'],
             'pubs': ','.join(x.pub for x in self.nodes.values()),
             'pubs6': ','.join(x.pub6 for x in self.nodes.values())}
        if nd:
            v.update(i=nd.id, ip=nd.ip, pub=nd.pub, ip6=nd.ip6, pub6=nd.pub6, data=nd.data,
                     log=nd.log,
                     tag=nd.tag, nat=int(nd.nat))
        return v

    def env(self, nd=None, base=None):
        e = dict(base if base is not None else os.environ)
        e['STAND_RUN'] = self.run
        e['STAND_N'] = str(len(self.nodes))
        if nd:
            e.update(STAND_ID=str(nd.id), STAND_IP=nd.ip, STAND_PUB=nd.pub, STAND_IP6=nd.ip6,
                     STAND_PUB6=nd.pub6, STAND_DATA=nd.data, STAND_NAT=str(int(nd.nat)))
        return e

    @staticmethod
    def expand(template, v):
        try:
            return [t.format_map(v) for t in shlex.split(template)]
        except (KeyError, ValueError, IndexError) as e:
            raise StandError(f'template {template!r}: {e}')

    # -- processes
    def spawn(self, fd, argv, env, cwd, fds, cgroup=None):
        """fork + setns + exec; fds are (stdin, stdout, stderr); cgroup is the cgroup directory
        the process enters before exec."""
        pid = os.fork()
        if pid == 0:
            try:
                if cgroup:
                    write_file(os.path.join(cgroup, 'cgroup.procs'), '0')
                os.setns(fd, os.CLONE_NEWNET)
                os.setsid()
                for k, src in enumerate(fds):
                    os.dup2(src, k)
                for s in (signal.SIGPIPE, signal.SIGXFSZ, signal.SIGINT, signal.SIGTERM,
                          signal.SIGCHLD, signal.SIGHUP):
                    signal.signal(s, signal.SIG_DFL)
                signal.pthread_sigmask(signal.SIG_SETMASK, [])
                os.chdir(cwd)
                os.execvpe(argv[0], argv, env)
            except BaseException as e:  # noqa: BLE001 — child process
                try:
                    os.write(2, f'stand: cannot start {argv[0]}: {e}\n'.encode())
                finally:
                    os._exit(127)
        return pid

    def host_pid(self, pid):
        """The process number outside the stand (for gdb/perf on the host)."""
        try:
            with open(f'/proc/{self.hostpid}/task/{self.hostpid}/children') as f:
                kids = f.read().split()
            for k in kids:
                with open(f'/proc/{k}/status') as f:
                    for line in f:
                        if line.startswith('NSpid:') and int(line.split()[-1]) == pid:
                            return int(k)
        except OSError:
            pass
        return None

    def prepare(self, nd):
        tmpl = self.cfg.get('prepare')
        if tmpl and not nd.prepared:
            argv = self.expand(tmpl, self.vars(nd))
            with open(nd.log, 'a') as log:
                log.write(f'=== stand: prepare {shlex.join(argv)}\n')
                log.flush()
                os.setns(nd.fd, os.CLONE_NEWNET)
                try:
                    r = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=log,
                                       stderr=subprocess.STDOUT, env=self.env(nd), cwd=ROOT)
                finally:
                    os.setns(self.hubfd, os.CLONE_NEWNET)
            if r.returncode != 0:
                raise StandError(f'prepare of node {nd.id}: code {r.returncode}, see {nd.log}')
        nd.prepared = True

    def start(self, ids):
        started = []
        for i in ids:
            nd = self.nodes[i]
            if nd.state != 'down':
                continue
            self.prepare(nd)
            argv = self.expand(self.cfg['node_cmd'], self.vars(nd))
            log = os.open(nd.log, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644)
            null = os.open('/dev/null', os.O_RDONLY)
            os.write(log, f'=== stand: start {datetime.datetime.now().isoformat()} '
                          f'{shlex.join(argv)}\n'.encode())
            try:
                pid = self.spawn(nd.fd, argv, self.env(nd), ROOT, (null, log, log),
                                 self.node_cg(nd))
            finally:
                os.close(log)
                os.close(null)
            nd.pid, nd.state = pid, 'running'
            nd.starts += 1
            self.procs[pid] = ('node', nd)
            self.event('start', node=i, pid=pid)
            started.append(i)
        return started

    def signal_nodes(self, ids, sig):
        hit = []
        for i in ids:
            nd = self.nodes[i]
            if nd.pid is not None:
                try:
                    os.killpg(nd.pid, sig)
                except ProcessLookupError:
                    pass
                if sig in (signal.SIGTERM, signal.SIGINT):
                    nd.state = 'stopping'
                hit.append(i)
        if hit:
            self.event('signal', nodes=hit, sig=signal.Signals(sig).name)
        return hit

    def reap(self):
        while True:
            try:
                pid, status = os.waitpid(-1, os.WNOHANG)
            except ChildProcessError:
                break
            if pid == 0:
                break
            code = os.waitstatus_to_exitcode(status)
            what = self.procs.pop(pid, None)
            if what is None:
                continue  # an orphaned descendant inherited by init
            kind, obj = what
            if kind == 'node':
                obj.pid, obj.state, obj.last_exit = None, 'down', code
                self.event('exit', node=obj.id, pid=pid, code=code)
            elif kind == 'job':
                j = self.jobs.pop(pid, None)
                self.event('job_exit', job=j and j['job'], pid=pid, code=code)
            elif kind == 'fg':
                obj.child = None
                self.reply(obj, {'exit': code}, close=True)
        self.check_waiters()

    # -- deferred replies
    def check_waiters(self):
        keep = []
        for w in self.waiters:
            if all(self.nodes[i].state == 'down' for i in w['ids']):
                for t in w.get('timers', []):
                    t[2] = None
                w['done']()
            else:
                keep.append(w)
        self.waiters = keep

    def wait_down(self, ids, timeout, done):
        """SIGTERM, SIGKILL after timeout; done() when all are stopped."""
        live = [i for i in ids if self.nodes[i].pid is not None]
        self.signal_nodes(live, signal.SIGTERM)
        w = {'ids': ids, 'done': done}
        if live:
            w['timers'] = [self.after(timeout, lambda: self.signal_nodes(
                [i for i in live if self.nodes[i].pid is not None], signal.SIGKILL))]
        self.waiters.append(w)
        self.check_waiters()

    def after(self, delay, fn):
        self.timer_seq += 1
        t = [time.monotonic() + delay, self.timer_seq, fn]
        heapq.heappush(self.timers, t)
        return t

    # -- network: netem, blocks, inbound
    # -- CPU limit
    def setup_cgroups(self):
        """The stand cgroup and one per node. Without an available cgroup v2 with cpu the stand works
        without a limit; if a limit is given at up, an error."""
        base = cgroup_base()
        want = self.cfg.get('cpu') is not None
        if not base:
            if want:
                raise StandError('no writable cgroup v2 with the cpu controller: '
                                 'set STAND_CGROUP')
            return
        cg = os.path.join(base, f'rtsk-stand-{self.hostpid}')
        try:
            os.mkdir(cg)
            write_file(os.path.join(cg, 'cgroup.subtree_control'), '+cpu +memory')
            for nd in self.nodes.values():
                os.mkdir(os.path.join(cg, f'node-{nd.tag}'))
                if str(nd.id) == os.getenv('WEAK_NODE'):
                    write_file(os.path.join(cg, f'node-{nd.tag}', 'memory.max'), os.getenv('MEMORY_MAX', '67108864'))
        except OSError as e:
            self.remove_cg(cg)
            if want:
                raise StandError(f'cgroup {cg}: {e}') from e
            self.event('cgroup', error=str(e))
            return
        self.cg = cg
        self.event('cgroup', path=cg)
        if want:
            self.set_cpu(list(self.nodes), self.cfg['cpu'])

    @staticmethod
    def remove_cg(cg):
        try:
            for name in os.listdir(cg):
                p = os.path.join(cg, name)
                if os.path.isdir(p):
                    os.rmdir(p)
            os.rmdir(cg)
        except OSError:
            pass

    def node_cg(self, nd):
        return os.path.join(self.cg, f'node-{nd.tag}') if self.cg else None

    def set_cpu(self, ids, value):
        """Node CPU limit: a share of one core in percent, or max."""
        if not self.cg:
            raise StandError('no CPU limit: cgroup v2 with cpu is unavailable')
        if str(value) == 'max':
            text, value = 'max', 'max'
        else:
            pct = float(value)
            if pct <= 0:
                raise StandError(f'CPU limit {value}: above 0 or max is required')
            text = f'{max(1000, round(pct * CPU_PERIOD / 100))} {CPU_PERIOD}'
        for i in ids:
            nd = self.nodes[i]
            write_file(os.path.join(self.node_cg(nd), 'cpu.max'), text)
            nd.cpu = value
        self.event('cpu', nodes=ids, value=value)

    def cpu_usec(self, nd):
        """Node CPU time over the run, us (cpu.stat of its cgroup)."""
        if not self.cg:
            return None
        try:
            with open(os.path.join(self.node_cg(nd), 'cpu.stat')) as f:
                for ln in f:
                    if ln.startswith('usage_usec '):
                        return int(ln.split()[1])
        except OSError:
            pass
        return None

    def memory_usage(self, nd):
        """Cgroup bytes. Peak files are optional on older kernels."""
        usage = {}
        if self.cg and str(nd.id) == os.getenv('WEAK_NODE'):
            for key in ('max', 'current', 'peak', 'swap.current', 'swap.peak'):
                try:
                    with open(os.path.join(self.node_cg(nd), 'memory.' + key)) as f:
                        value = f.read().strip()
                        usage[key] = int(value) if value.isdigit() else value
                except FileNotFoundError:
                    pass
        return usage

    def set_netem(self, ids, direction, tokens):
        off = tokens in (['off'], ['none'], [])
        args = None if off else netem_args(tokens)
        dirs = ['in', 'out'] if direction == 'both' else [direction]
        for d in dirs:
            if d == 'in':
                lines = []
                for i in ids:
                    nd = self.nodes[i]
                    if args:
                        lines.append(f'qdisc replace dev {nd.port} root netem limit {NETEM_LIMIT} '
                                     + ' '.join(args))
                    elif nd.netem['in']:
                        lines.append(f'qdisc del dev {nd.port} root')
                if lines:
                    self.run_in(self.hubfd, ['tc', '-batch', '-'], '\n'.join(lines) + '\n')
            else:
                for i in ids:
                    nd = self.nodes[i]
                    if args:
                        self.run_in(nd.fd, ['tc', 'qdisc', 'replace', 'dev', 'eth0', 'root',
                                            'netem', 'limit', str(NETEM_LIMIT), *args])
                    elif nd.netem['out']:
                        self.run_in(nd.fd, ['tc', 'qdisc', 'del', 'dev', 'eth0', 'root'])
            for i in ids:
                self.nodes[i].netem[d] = ' '.join(args) if args else None
        self.event('netem', nodes=ids, dir=direction, args=' '.join(args) if args else 'off')

    def nft_pairs(self, op, pairs):
        if not pairs:
            return
        els = ', '.join(f'{self.nodes[a].pub} . {self.nodes[b].pub}' for a, b in sorted(pairs))
        cmds = f'{op} element bridge stand blk {{ {els} }}\n'
        links = ', '.join(f'"{self.nodes[a].port}" . "{self.nodes[b].port}"' for a, b in sorted(pairs))
        cmds += f'{op} element bridge stand links {{ {links} }}\n'
        if self.ipv6:
            els = ', '.join(f'{self.nodes[a].pub6} . {self.nodes[b].pub6}' for a, b in sorted(pairs))
            cmds += f'{op} element bridge stand blk6 {{ {els} }}\n'
        self.run_in(self.hubfd, ['nft', '-f', '-'], cmds)

    def block(self, pairs, dur=None):
        new = {p for p in pairs if p[0] != p[1]} - self.blocked
        self.nft_pairs('add', new)
        self.blocked |= new
        self.event('block', pairs=len(new), total=len(self.blocked), dur=dur)
        if dur:
            self.after(dur, lambda: self.unblock(new, auto=True))
        return len(new)

    def unblock(self, pairs, auto=False):
        gone = set(pairs) & self.blocked
        self.nft_pairs('delete', gone)
        self.blocked -= gone
        self.event('unblock', pairs=len(gone), total=len(self.blocked), auto=auto)
        return len(gone)

    def heal(self):
        self.run_in(self.hubfd, ['nft', 'flush', 'set', 'bridge', 'stand', 'blk'])
        self.run_in(self.hubfd, ['nft', 'flush', 'set', 'bridge', 'stand', 'blk6'])
        self.run_in(self.hubfd, ['nft', 'flush', 'set', 'bridge', 'stand', 'links'])
        k = len(self.blocked)
        self.blocked.clear()
        self.event('heal', pairs=k)
        return k

    @staticmethod
    def fw_rules(nd, mode=None):
        """Firewall rules of a node (or its NAT router) for a mode."""
        mode = mode or nd.inbound
        strict = 'meta l4proto udp drop' if mode == 'strict' else ''
        if nd.nat:
            return f'''
table inet stand_fw {{
  chain forward_f {{
    type filter hook forward priority 0; policy drop;
    iifname "eth0" {strict}
    ct state established,related accept
    iifname "lan0" oifname "eth0" accept
  }}
  chain input {{
    type filter hook input priority 0; policy accept;
    meta l4proto ipv6-icmp accept
    iifname "eth0" ct state established,related accept
    iifname "eth0" drop
  }}
}}
'''.replace('iifname "eth0" \n', '')
        if mode == 'on':
            return ''
        return f'''
table inet stand_fw {{
  chain input {{
    type filter hook input priority 0; policy accept;
    iif "lo" accept
    meta l4proto ipv6-icmp accept
    {strict}
    ct state established,related accept
    drop
  }}
}}
'''

    def set_inbound(self, ids, mode):
        if mode not in ('on', 'off', 'strict'):
            raise StandError(f'inbound: on, off or strict, not {mode!r}')
        for i in ids:
            if self.nodes[i].nat and mode == 'on':
                raise StandError(f'node {i} is behind NAT: inbound cannot be turned on for it (off or strict)')
        for i in ids:
            nd = self.nodes[i]
            if mode == nd.inbound:
                continue
            fd = nd.rfd if nd.nat else nd.fd
            # "create empty, delete, create again" in one transaction
            self.run_in(fd, ['nft', '-f', '-'], 'table inet stand_fw {}\n'
                        'delete table inet stand_fw\n' + self.fw_rules(nd, mode))
            nd.inbound = mode
        self.event('inbound', nodes=ids, mode=mode)

    # -- selecting nodes
    def select(self, spec):
        return parse_sel(spec, len(self.nodes), {i for i, nd in self.nodes.items() if nd.nat})

    def target_fd(self, name):
        if name == 'hub':
            return self.hubfd, None
        m = re.fullmatch(r'(r?)(\d+)', name)
        if not m or int(m.group(2)) not in self.nodes:
            raise StandError(f'no node {name!r} (a number, r<number> is a NAT router, hub)')
        nd = self.nodes[int(m.group(2))]
        if m.group(1):
            if not nd.nat:
                raise StandError(f'node {nd.id} is not behind NAT')
            return nd.rfd, nd
        return nd.fd, nd

    # -- status
    def status(self):
        rows = []
        for nd in self.nodes.values():
            rows.append({'id': nd.id, 'ip': nd.ip, 'pub': nd.pub, 'ip6': nd.ip6, 'pub6': nd.pub6,
                         'nat': nd.nat,
                         'inbound': nd.inbound, 'state': nd.state, 'pid': nd.pid,
                         'hostpid': self.host_pid(nd.pid) if nd.pid else None,
                         'starts': nd.starts, 'last_exit': nd.last_exit,
                         'netem_in': nd.netem['in'], 'netem_out': nd.netem['out'],
                         'cpu': nd.cpu, 'cpu_usec': self.cpu_usec(nd),
                         'memory': self.memory_usage(nd),
                         'data': nd.data, 'log': nd.log})
        return {'run': self.run, 'n': len(self.nodes), 'nodes': rows,
                'blocked': sorted(self.blocked),
                'jobs': list(self.jobs.values()), 'hostpid': self.hostpid}

    # -- command handling
    def handle(self, c, req):
        cmd = req.get('cmd')
        a = req.get('args', {})
        if cmd == 'status':
            return self.reply(c, {'ok': True, 'status': self.status()}, close=True)
        if cmd == 'start':
            ids = self.select(a['sel'])
            return self.reply(c, {'ok': True, 'out': f'started: {self.start(ids)}'}, close=True)
        if cmd == 'kill':
            sig = signal.Signals['SIG' + a.get('signal', 'KILL').upper().removeprefix('SIG')]
            hit = self.signal_nodes(self.select(a['sel']), sig)
            return self.reply(c, {'ok': True, 'out': f'{sig.name}: {hit}'}, close=True)
        if cmd in ('stop', 'restart'):
            ids = self.select(a['sel'])
            to = float(a.get('timeout', 30))

            def done():
                out = f'stopped: {ids}'
                if cmd == 'restart':
                    try:
                        out += f'; started: {self.start(ids)}'
                    except StandError as e:
                        return self.reply(c, {'ok': False, 'error': str(e)}, close=True)
                self.reply(c, {'ok': True, 'out': out}, close=True)
            return self.wait_down(ids, to, done)
        if cmd == 'netem':
            ids = self.select(a['sel'])
            self.set_netem(ids, a.get('dir', 'in'), a['netem'])
            return self.reply(c, {'ok': True, 'out': f'netem {a.get("dir", "in")} {ids}'}, close=True)
        if cmd == 'cpu':
            ids = self.select(a['sel'])
            self.set_cpu(ids, a['value'])
            return self.reply(c, {'ok': True, 'out': f'cpu {a["value"]} {ids}'}, close=True)
        if cmd in ('block', 'unblock', 'split'):
            src, dst = self.select(a['a']), None
            if cmd == 'split':
                dst = self.select(a['b']) if a.get('b') else [i for i in self.nodes if i not in src]
                pairs = {(x, y) for x in src for y in dst} | {(y, x) for x in src for y in dst}
            else:
                dst = self.select(a['b'])
                pairs = {(x, y) for x in src for y in dst}
            dur = parse_duration(a['for']) if a.get('for') else None
            if cmd == 'unblock':
                k = self.unblock(pairs)
            else:
                k = self.block(pairs, dur)
            return self.reply(c, {'ok': True, 'out': f'{cmd}: pairs {k}, total blocked '
                                                      f'{len(self.blocked)}'}, close=True)
        if cmd == 'heal':
            return self.reply(c, {'ok': True, 'out': f'blocks removed: {self.heal()}'}, close=True)
        if cmd == 'inbound':
            ids = self.select(a['sel'])
            self.set_inbound(ids, a['mode'])
            return self.reply(c, {'ok': True, 'out': f'inbound {a["mode"]} {ids}'}, close=True)
        if cmd == 'exec':
            return self.exec(c, a)
        if cmd == 'jobs':
            return self.reply(c, {'ok': True, 'jobs': list(self.jobs.values())}, close=True)
        if cmd == 'jobkill':
            sig = signal.Signals['SIG' + a.get('signal', 'TERM').upper().removeprefix('SIG')]
            hit = []
            for pid, j in list(self.jobs.items()):
                if a['job'] == 'all' or str(j['job']) == str(a['job']):
                    try:
                        os.killpg(pid, sig)
                        hit.append(j['job'])
                    except ProcessLookupError:
                        pass
            return self.reply(c, {'ok': True, 'out': f'{sig.name}: jobs {hit}'}, close=True)
        if cmd == 'down':
            return self.down(c, float(a.get('timeout', 30)))
        raise StandError(f'unknown command {cmd!r}')

    def exec(self, c, a):
        fds = c.fds
        c.fds = []
        env = self.env(None, a.get('env'))
        cwd = a.get('cwd') or ROOT
        if not os.path.isdir(cwd):
            cwd = ROOT
        if a.get('bg'):
            names = (['hub'] if a['target'] == 'hub' else
                     [f'r{i}' for i in self.select(a['target'][1:])] if a['target'].startswith('r')
                     else [str(i) for i in self.select(a['target'])])
            out = []
            for name in names:
                fd, nd = self.target_fd(name)
                v = self.vars(nd)
                argv = [t.format_map(v) for t in a['argv']] if a.get('subst') else a['argv']
                self.job_seq += 1
                log_path = os.path.join(self.run, 'logs', f'job-{self.job_seq}-{name}.log')
                log = os.open(log_path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644)
                null = os.open('/dev/null', os.O_RDONLY)
                try:
                    pid = self.spawn(fd, argv, self.env(nd, env), cwd, (null, log, log), self.node_cg(nd) if a.get('charge') else None)
                finally:
                    os.close(log)
                    os.close(null)
                j = {'job': self.job_seq, 'target': name, 'pid': pid, 'argv': argv,
                     'log': log_path, 'hostpid': self.host_pid(pid)}
                self.jobs[pid] = j
                self.procs[pid] = ('job', j['job'])
                self.event('job', job=j['job'], target=name, pid=pid, argv=shlex.join(argv))
                out.append(j)
            for f in fds:
                os.close(f)
            return self.reply(c, {'ok': True, 'jobs': out}, close=True)
        if len(fds) != 3:
            raise StandError('foreground exec: descriptors 0, 1, 2 not passed')
        fd, nd = self.target_fd(a['target'])
        argv = a['argv']
        if a.get('subst'):
            argv = [t.format_map(self.vars(nd)) for t in argv]
        try:
            pid = self.spawn(fd, argv, self.env(nd, env), cwd, fds)
        finally:
            for f in fds:
                os.close(f)
        c.child = pid
        self.procs[pid] = ('fg', c)
        self.reply(c, {'pid': pid})

    def down(self, c, timeout):
        self.shutting_down = True
        self.event('down')

        def done():
            for pid in list(self.jobs):
                try:
                    os.killpg(pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            # Reap children before removing cgroups, including charged background jobs.
            for pid in list(self.jobs):
                try:
                    os.waitpid(pid, 0)
                except ChildProcessError:
                    pass
            if c:
                self.reply(c, {'ok': True, 'out': 'stand stopped'}, close=True)
            self.event('exit_owner')
            raise SystemExit(0)
        self.wait_down(list(self.nodes), timeout, done)

    # -- socket
    def reply(self, c, obj, close=False):
        try:
            c.sock.setblocking(True)
            c.sock.sendall((json.dumps(obj, ensure_ascii=False) + '\n').encode())
            c.sock.setblocking(False)
        except OSError:
            close = True
        if close:
            self.drop(c)

    def drop(self, c):
        try:
            self.sel.unregister(c.sock)
        except (KeyError, ValueError):
            pass
        if c.child is not None:
            try:
                os.killpg(c.child, signal.SIGTERM)
            except ProcessLookupError:
                pass
            self.procs[c.child] = ('job', None)
            c.child = None
        for f in c.fds:
            os.close(f)
        c.fds = []
        c.sock.close()

    def on_conn(self, c):
        try:
            data, fds, _flags, _addr = socket.recv_fds(c.sock, 1 << 20, 8)
        except BlockingIOError:
            return
        except OSError:
            data, fds = b'', []
        c.fds += fds
        if not data:
            return self.drop(c)
        c.buf += data
        while b'\n' in c.buf:
            line, c.buf = c.buf.split(b'\n', 1)
            msg = json.loads(line)
            if 'signal' in msg:  # a signal to the foreground exec process
                if c.child is not None:
                    try:
                        os.killpg(c.child, int(msg['signal']))
                    except ProcessLookupError:
                        pass
                continue
            try:
                self.handle(c, msg)
            except StandError as e:
                self.reply(c, {'ok': False, 'error': str(e)}, close=True)
            if c.sock.fileno() < 0:
                return

    def serve(self):
        path = sock_path(self.run)
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass
        lsock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        lsock.bind(path)
        lsock.listen(64)
        lsock.setblocking(False)
        self.sel.register(lsock, selectors.EVENT_READ, 'listen')
        rfd, wfd = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
        signal.set_wakeup_fd(wfd)
        for s in (signal.SIGCHLD, signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            signal.signal(s, lambda *_: None)
        self.sel.register(rfd, selectors.EVENT_READ, 'signal')
        with open(os.path.join(self.run, 'owner.json'), 'w') as f:
            json.dump({'hostpid': self.hostpid, 'sock': path}, f)
        try:
            self.start([i for i in self.nodes] if self.cfg.get('start', True) else [])
        except StandError as e:
            self.event('error', error=str(e))
        self.event('ready', sock=path)
        try:
            while True:
                timeout = None
                if self.timers:
                    timeout = max(0, self.timers[0][0] - time.monotonic())
                for key, _ in self.sel.select(timeout):
                    if key.data == 'listen':
                        try:
                            s, _ = lsock.accept()
                        except BlockingIOError:
                            continue
                        s.setblocking(False)
                        self.sel.register(s, selectors.EVENT_READ, Conn(s))
                    elif key.data == 'signal':
                        sigs = os.read(rfd, 4096)
                        self.reap()
                        if not self.shutting_down and any(
                                b in sigs for b in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP)):
                            self.down(None, 30)
                    else:
                        self.on_conn(key.data)
                while self.timers and self.timers[0][0] <= time.monotonic():
                    _, _, fn = heapq.heappop(self.timers)
                    if fn:
                        try:
                            fn()
                        except StandError as e:
                            self.event('error', error=str(e))
                self.reap()
        finally:
            try:
                os.unlink(path)
            except OSError:
                pass
            if self.cg:
                self.remove_cg(self.cg)


def parse_sel(spec, n, nat=()):
    spec = str(spec).strip()
    if spec in ('all', '*'):
        return list(range(1, n + 1))
    if spec == 'nat':
        return sorted(nat)
    out = set()
    for part in spec.split(','):
        m = re.fullmatch(r'(\d+)(?:-(\d+))?', part.strip())
        if not m:
            raise StandError(f'cannot parse node selection {spec!r} (example: all, 3, 1-10, 1,3,5-7, nat)')
        lo = int(m.group(1))
        hi = int(m.group(2) or lo)
        if lo < 1 or hi > n or hi < lo:
            raise StandError(f'nodes {part} outside 1..{n}')
        out.update(range(lo, hi + 1))
    return sorted(out)


def owner_main(run):
    o = Owner(run)
    try:
        o.build()
    except Exception as e:
        o.event('error', error=str(e))
        raise
    o.serve()


# ---------------------------------------------------------------- client

def find_run(arg):
    run = arg or os.environ.get('STAND_RUN') or os.path.join(RUNS, 'current')
    run = os.path.realpath(run)
    if not os.path.isfile(os.path.join(run, 'stand.json')):
        raise SystemExit(f'stand: no run {run} (give --run or STAND_RUN)')
    return run


def connect(run):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.connect(sock_path(run))
    except OSError as e:
        raise SystemExit(f'stand: the stand {run} does not answer ({e})')
    return s


def request(run, cmd, args=None, fds=None):
    s = connect(run)
    msg = (json.dumps({'cmd': cmd, 'args': args or {}}) + '\n').encode()
    if fds:
        socket.send_fds(s, [msg], fds)
    else:
        s.sendall(msg)
    return s


def read_msgs(s):
    buf = b''
    while True:
        try:
            d = s.recv(65536)
        except InterruptedError:
            continue
        if not d:
            return
        buf += d
        while b'\n' in buf:
            line, buf = buf.split(b'\n', 1)
            yield json.loads(line)


def call(run, cmd, args=None):
    s = request(run, cmd, args)
    for m in read_msgs(s):
        if not m.get('ok', True):
            raise SystemExit(f'stand: {m.get("error")}')
        return m
    raise SystemExit('stand: the stand closed the connection without an answer')


def print_status(st):
    print(f'run {st["run"]}, nodes {st["n"]}, owner pid {st["hostpid"]}')
    print(f'{"node":>4} {"address":<15} {"public":<15} {"link":<6} {"state":<8} '
          f'{"pid":>7} {"host":>7} {"starts":>5} {"code":>4}  netem')
    for r in st['nodes']:
        link = {'on': 'io', 'off': '-in', 'strict': '-in!'}[r['inbound']]
        if r['nat']:
            link = 'nat' + ('!' if r['inbound'] == 'strict' else '')
        ne = '; '.join(f'{d}: {r["netem_" + d]}' for d in ('in', 'out') if r['netem_' + d])
        if r.get('cpu_usec') is not None:
            lim = 'max' if r['cpu'] == 'max' else f'{r["cpu"]}%'
            ne = (ne + '; ' if ne else '') + f'cpu {lim}, {r["cpu_usec"] / 1e6:.1f} s'
        print(f'{r["id"]:>4} {r["ip"]:<15} {r["pub"]:<15} {link:<6} {r["state"]:<8} '
              f'{r["pid"] or "-":>7} {r["hostpid"] or "-":>7} {r["starts"]:>5} '
              f'{"-" if r["last_exit"] is None else r["last_exit"]:>4}  {ne}')
    print(f'blocked pairs: {len(st["blocked"])}; background jobs: {len(st["jobs"])}')


def cmd_up(a):
    if a.run:
        run = os.path.abspath(a.run)
    else:
        run = os.path.join(RUNS, datetime.datetime.now().strftime('%Y%m%d-%H%M%S'))
    if os.path.exists(sock_path(run)):
        try:
            connect(run).close()
            raise SystemExit(f'stand: a stand is already running in {run}')
        except SystemExit as e:
            if 'already running' in str(e):
                raise
    os.makedirs(run, exist_ok=True)
    nat = parse_sel(a.nat, a.n) if a.nat else []
    cfg = {'n': a.n, 'net': a.net, 'node_cmd': a.node_cmd, 'prepare': a.prepare,
           'nat': nat, 'ipv6': a.ipv6, 'inbound_off': parse_sel(a.inbound_off, a.n) if a.inbound_off else [],
           'inbound_strict': parse_sel(a.inbound_strict, a.n) if a.inbound_strict else [],
           'netem': shlex.split(a.netem) if a.netem else None, 'start': not a.no_start,
           'cpu': a.cpu}
    with open(os.path.join(run, 'stand.json'), 'w') as f:
        json.dump(cfg, f, indent=1, ensure_ascii=False)
    if not a.run:
        os.makedirs(RUNS, exist_ok=True)
        cur = os.path.join(RUNS, 'current')
        tmp = cur + '.tmp'
        if os.path.lexists(tmp):
            os.unlink(tmp)
        os.symlink(os.path.basename(run), tmp)
        os.replace(tmp, cur)
    if a.setup:
        argv = Owner.expand(a.setup, {'n': a.n, 'run': run, 'here': HERE, 'root': ROOT,
                                      'net': a.net,
                                      'pubs': ','.join(f'{a.net}.{i >> 8}.{i & 255}'
                                                       for i in range(1, a.n + 1)),
                                      'pubs6': ','.join(f'{NET6}{i:x}' if a.ipv6 else ''
                                                        for i in range(1, a.n + 1))})
        r = subprocess.run(argv, cwd=ROOT)
        if r.returncode:
            raise SystemExit(f'stand: setup finished with code {r.returncode}')
    argv = ['unshare', '-Urnp', '--fork', '--kill-child=SIGTERM',
            sys.executable, '-u', os.path.abspath(__file__), '_owner', run]
    if a.fg:
        print(f'run {run}', flush=True)
        os.execvp(argv[0], argv)
    log = open(os.path.join(run, 'stand.log'), 'a')
    p = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                         start_new_session=True)
    with open(os.path.join(run, 'owner.pid'), 'w') as f:
        f.write(str(p.pid))
    deadline = time.monotonic() + a.timeout
    while time.monotonic() < deadline:
        if p.poll() is not None:
            with open(os.path.join(run, 'stand.log')) as f:
                sys.stderr.write(f.read()[-4000:])
            raise SystemExit(f'stand: the owner finished with code {p.returncode}')
        if os.path.exists(os.path.join(run, 'owner.json')):
            try:
                st = call(run, 'status')['status']
                break
            except SystemExit:
                pass
        time.sleep(0.1)
    else:
        raise SystemExit('stand: the stand did not come up in time, see stand.log')
    if not a.quiet:
        print_status(st)
    print(run)


def cmd_down(a):
    run = find_run(a.run)
    pid = None
    try:
        with open(os.path.join(run, 'owner.pid')) as f:
            pid = int(f.read())
    except (OSError, ValueError):
        pass
    s = request(run, 'down', {'timeout': a.timeout})
    for m in read_msgs(s):
        print(m.get('out') or m.get('error'))
    if pid:
        for _ in range(200):
            if not os.path.exists(f'/proc/{pid}') or _zombie(pid):
                break
            time.sleep(0.05)
    print(run)


def _zombie(pid):
    try:
        with open(f'/proc/{pid}/stat') as f:
            return f.read().rsplit(')', 1)[1].split()[0] == 'Z'
    except OSError:
        return True


def cmd_exec(a):
    run = find_run(a.run)
    argv = a.argv
    if not argv:
        raise SystemExit('stand: exec: a command is required after --')
    args = {'target': a.target, 'argv': argv, 'bg': a.bg, 'subst': a.subst, 'charge': a.charge,
            'env': dict(os.environ), 'cwd': os.getcwd()}
    if a.bg:
        m = call(run, 'exec', args)
        for j in m['jobs']:
            print(f'job {j["job"]} node {j["target"]} pid {j["pid"]} log {j["log"]}')
        return 0
    s = request(run, 'exec', args, fds=[0, 1, 2])

    def fwd(sig, _frame):
        try:
            s.sendall((json.dumps({'signal': sig}) + '\n').encode())
        except OSError:
            pass
    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP, signal.SIGQUIT):
        signal.signal(sig, fwd)
    for m in read_msgs(s):
        if 'error' in m:
            raise SystemExit(f'stand: {m["error"]}')
        if 'exit' in m:
            code = m['exit']
            return code if code >= 0 else 128 - code
    return 255


def main():
    if len(sys.argv) >= 3 and sys.argv[1] == '_owner':
        return owner_main(sys.argv[2])
    argv = sys.argv[1:]
    if argv and argv[0] == 'ctl':
        argv = argv[1:]
    p = argparse.ArgumentParser(prog='stand.py', description='The rtsk stand in network '
                                'namespaces (V2). Details in stand/README.md.')
    p.add_argument('--run', help='run directory (default $STAND_RUN or stand/runs/current)')
    sub = p.add_subparsers(dest='cmd', required=True)

    u = sub.add_parser('up', help='bring the stand up')
    u.add_argument('n', nargs='?', type=int, default=20, help='number of nodes (20)')
    u.add_argument('--net', default='10.77', help='the first two octets of the /16 network (10.77)')
    u.add_argument('--ipv6', action='store_true',
                   help=f'and IPv6: the address of node i is {NET6}<i hex>/64 (behind NAT {NAT_LAN6_NODE} behind '
                        f'the NAT66 router), substitutions {{ip6}} {{pub6}}')
    u.add_argument('--node-cmd', default=DEFAULT_NODE_CMD,
                   help='node command; substitutions {i} {ip} {pub} {ip6} {pub6} {data} {log} {run} {n} '
                        '{tag} {here} {root} {pubs} {pubs6} (default: the stub_node.py stub)')
    u.add_argument('--prepare', help='node preparation command before the first start, '
                                     'run in the node namespace, the same substitutions')
    u.add_argument('--setup', help='run preparation command, once before start: '
                                   '{run} {n} {pubs} {pubs6} {root} {here}')
    u.add_argument('--nat', help='nodes behind NAT, for example 19-20')
    u.add_argument('--inbound-off', help='nodes with inbound disabled (without NAT)')
    u.add_argument('--inbound-strict', help='nodes (also behind NAT) that no incoming '
                                            'UDP reaches')
    u.add_argument('--netem', help='netem at the input of all nodes, for example "loss 5%% delay 1-20ms"')
    u.add_argument('--cpu', help='CPU limit of each node: a share of one core in %%, '
                                 'for example 5 (cgroup v2 cpu.max)')
    u.add_argument('--no-start', action='store_true', help='network only, do not start nodes')
    u.add_argument('--fg', action='store_true', help='owner in the foreground (Ctrl-C is down)')
    u.add_argument('--timeout', type=float, default=120, help='wait for readiness, s')
    u.add_argument('-q', '--quiet', action='store_true')

    d = sub.add_parser('down', help='stop the nodes (SIGTERM) and the stand')
    d.add_argument('--timeout', type=float, default=30)

    s = sub.add_parser('status', help='state of the nodes')
    s.add_argument('--json', action='store_true')

    for name, hlp in (('start', 'start nodes'), ('stop', 'SIGTERM, SIGKILL after --timeout'),
                      ('restart', 'stop and start'), ('kill', 'send a signal (KILL by default)')):
        x = sub.add_parser(name, help=hlp)
        x.add_argument('sel', help='nodes: all, 3, 1-10, 1,3,5-7, nat')
        if name in ('stop', 'restart'):
            x.add_argument('--timeout', type=float, default=30)
        if name == 'kill':
            x.add_argument('-s', '--signal', default='KILL')

    n = sub.add_parser('netem', help='losses and delays: netem SEL [--dir in|out|both] ARGS | off')
    n.add_argument('sel')
    n.add_argument('--dir', choices=('in', 'out', 'both'), default='in',
                   help='in — packets to the node (default), out — from the node')
    n.add_argument('netem', nargs='+', help='netem arguments or off')

    c = sub.add_parser('cpu', help='node CPU limit: cpu SEL PCT|max (a share of one core)')
    c.add_argument('sel')
    c.add_argument('value', help='percent of one core, for example 5, or max')

    for name, hlp in (('block', 'one-way block A -> B'),
                      ('unblock', 'remove the block A -> B'),
                      ('split', 'a partition between groups A and B (B is the rest by default)')):
        x = sub.add_parser(name, help=hlp)
        x.add_argument('a')
        x.add_argument('b', nargs='?' if name == 'split' else None)
        if name != 'unblock':
            x.add_argument('--for', help='remove after a time: 30s, 10m')
    sub.add_parser('heal', help='remove all blocks')

    i = sub.add_parser('inbound', help='node inbound: on | off | strict')
    i.add_argument('sel')
    i.add_argument('state', choices=('on', 'off', 'strict'))

    e = sub.add_parser('exec', help='a command in the node namespace: exec 3 -- cmd args')
    e.add_argument('target', help='node number, r<number> (NAT router), hub; with --bg a selection')
    e.add_argument('--bg', action='store_true', help='in the background, output to logs/job-*.log')
    e.add_argument('--charge', action='store_true', help='run a background job inside its node cgroup')
    e.add_argument('--subst', action='store_true', help='substitute {i} {ip} {pub} ... in the command')
    e.add_argument('argv', nargs='*', help='after --: the command and its arguments')

    sub.add_parser('jobs', help='background exec --bg jobs')
    k = sub.add_parser('jobkill', help='a signal to a background job: jobkill ID|all')
    k.add_argument('job')
    k.add_argument('-s', '--signal', default='TERM')
    sub.add_parser('path', help='print the run directory')

    tail = None
    if argv and argv[0] == 'exec' or (len(argv) > 2 and argv[0] == '--run' and argv[2] == 'exec'):
        if '--' not in argv:
            raise SystemExit('stand: exec: the command goes after --: exec 3 -- cmd args')
        k = argv.index('--')
        argv, tail = argv[:k], argv[k + 1:]
    a = p.parse_args(argv)
    if tail is not None:
        a.argv = tail
    if a.cmd == 'up':
        return cmd_up(a)
    if a.cmd == 'down':
        return cmd_down(a)
    if a.cmd == 'exec':
        return cmd_exec(a)
    run = find_run(a.run)
    if a.cmd == 'path':
        print(run)
    elif a.cmd == 'status':
        st = call(run, 'status')['status']
        if a.json:
            print(json.dumps(st, ensure_ascii=False, indent=1))
        else:
            print_status(st)
    elif a.cmd == 'jobs':
        for j in call(run, 'jobs')['jobs']:
            print(f'{j["job"]:>4} node {j["target"]:<4} pid {j["pid"]:<7} {shlex.join(j["argv"])}')
    else:
        args = {k: v for k, v in vars(a).items() if k not in ('cmd', 'run')}
        if a.cmd == 'inbound':
            args = {'sel': a.sel, 'mode': a.state}
        print(call(run, a.cmd, args).get('out', ''))
    return 0


if __name__ == '__main__':
    sys.exit(main())
