#!/usr/bin/env python3
"""Run real broker scenarios with unique retained probes and independent observers."""
import argparse
import json
import shutil
import os
from pathlib import Path
import pty
import secrets
import select
import subprocess
import tempfile
import time

from stand import RUNS, sock_path

HERE = Path(__file__).resolve().parent
STAND = HERE/"stand.py"
BIN = Path(os.environ.get("RTSK_BIN", HERE.parent/"target/release/rtsk")).absolute()
BENCH = BIN.with_name("rtsk-bench")


def ctl(*args):
    return subprocess.check_output([STAND, "--run", os.environ["STAND_RUN"], *map(str, args)], text=True)


def command(*args, password=None):
    argv = [str(BIN), *map(str, args)]
    if password is None:
        return subprocess.check_output(argv, text=True, cwd=run).strip()
    pid, fd = pty.fork()
    if not pid:
        os.chdir(run)
        os.execv(BIN, argv)
    data = b""
    try:
        while select.select([fd], [], [], 30)[0]:
            try:
                part = os.read(fd, 4096)
            except OSError:
                break
            if not part:
                break
            data += part
            if data.endswith(b": "):
                time.sleep(.05)
                os.write(fd, password + b"\n")
    finally:
        os.close(fd)
    if os.waitpid(pid, 0)[1]:
        raise RuntimeError(data.replace(password,b"[redacted]").decode(errors="replace"))


def admin(*args):
    return command("admin", *args)


def issue(i):
    folder = run/f"broker-{i}"
    folder.mkdir(exist_ok=True)
    invite = folder/"node.invite"
    invite.unlink(missing_ok=True)
    password = secrets.token_hex(16).encode()
    command("admin","invite","--name",f"n{i}","--bootstrap",endpoints[2 if i==1 else 1],
            "--log2n",12,"--out",invite,password=password)
    command("join",invite,"--config",conf(i),password=password)
    with conf(i).open("a") as out:
        out.write(f"""
listen: ['{endpoints[i]}']
snapshot_period: {'5m' if args.test in ('join','mixed') else '5s'}
mqtt:
  users:
    - name: bench
      hash: '{phc}'
log: {{level: info, format: json}}
""")


def conf(i):
    return run/f"broker-{i}"/"rtsk.yaml"


def launch(i):
    info = ctl("exec",i,"--bg","--charge","--",BIN,"run","--config",conf(i))
    jobs[i] = info.split()[1]


def too_long(runs):
    """Why nodes could not start with run directories in `runs`, or None:
    Linux takes at most 107 bytes for the path of a control socket."""
    path=Path(runs)/"tmp12345678"/"broker-30"/"data"/"control.sock"
    if len(os.fsencode(path))>107:
        return f"{runs} is too long for control sockets, set STAND_RUNS to a shorter directory"
    return None


def ready(i):
    for _ in range(150):
        if (conf(i).parent/"data/control.sock").is_socket():
            # SIGKILL leaves the previous socket path behind.
            try:
                status_of(i)
                return
            except subprocess.CalledProcessError:
                pass
        time.sleep(.1)
    raise RuntimeError(f"broker {i} did not start")


def start(i):
    launch(i)
    ready(i)


def stop(i, kill=False):
    ctl("jobkill",jobs[i],"-s","KILL" if kill else "TERM")
    time.sleep(.3)


def watch(i):
    ids[i] = status_of(i)["id"]
    result = ctl("exec",i,"--bg","--",BENCH,"sub")
    logs[i] = Path(result.split(" log ",1)[1].strip())


def publish(i, count, interval, size):
    ctl("exec",i,"--bg","--",BENCH,"pub",f"n{i}",count,interval,size)


def status_of(i):
    return json.loads(command("status","--config",conf(i)))


def bound(n):
    """The convergence bound of n members in seconds: 2D + 1 sync periods,
    D = ceil((n - 1) / 2) (PROTOCOL.md, Sync)."""
    return (2*(n//2)+1)*args.sync


def converged(nodes, deadline):
    """C3: the tree roots (`summary`) of all nodes agree and each has
    completed a sync of its own. Stand records live three days, so none is
    near expiry and the roots must be equal."""
    began=time.monotonic()
    while time.monotonic() < deadline:
        states = [status_of(i) for i in nodes]
        if (all(s["summary"] == states[0]["summary"] and s["synced"] for s in states)
                and time.monotonic() <= deadline):
            print(f"Tree roots agree after {time.monotonic()-began:.3f}s")
            return
        time.sleep(.2)
    raise RuntimeError("tree roots did not converge")


def synced(i, deadline):
    """C4: the node completes its first sync after a start."""
    while not status_of(i)["synced"]:
        if time.monotonic() > deadline:
            raise RuntimeError(f"node {i} did not complete a sync")
        time.sleep(.2)


def load_manifest(skip=()):
    serial=int(admin("sign").split()[-1])
    start=time.monotonic()
    command("manifest","load",run/"rtsk-admin/manifest.signed","--config",conf(1))
    waiting=set(jobs)-set(skip)
    while waiting and time.monotonic()-start<10:
        for i in list(waiting):
            status=status_of(i)
            if status["manifest"]==serial:
                waiting.remove(i)
        if waiting:
            time.sleep(.1)
    if waiting or time.monotonic()-start > 10:
        raise RuntimeError(f"manifest {serial} missing at {waiting}")
    print(f"manifest {serial} applied after {time.monotonic()-start:.3f}s")
    return start


def latencies(path,timestamps=None):
    values={}
    for line in path.read_text().split("\n")[:-1]:
        parts=line.split()
        if not parts or not parts[0].isdigit():
            continue
        recv,key,sent,topic,size=parts
        sender,_,seq=key.split("/")
        author=int(sender[1:])
        index=int(seq)
        bulk=args.test=="join" and author<=args.nodes
        if args.test=="mixed":
            bulk=author<=args.nodes//2
        expected_size=1048400 if bulk else 1300 if args.test=="mtu" else 512
        expected_topic=f"{ids[author]}/bench/{index}"
        if topic!=expected_topic or int(size)!=expected_size or int(recv)<int(sent):
            raise RuntimeError(f"invalid delivery for {key}: {line}")
        values.setdefault(key,(int(recv)-int(sent))/1000)
        if timestamps is not None:
            timestamps.setdefault(key,(int(sent),int(recv)))
    return values


def readiness(nodes):
    """Every node has a subscriber, no down peer, a completed sync and the
    status and `_sub` of every node: a publication is then pushed to every
    subscriber at once (a `_sub` is written SUB_START after the start)."""
    deadline=time.monotonic()+90
    waiting=set(nodes)
    while waiting and time.monotonic()<deadline:
        for i in list(waiting):
            status=status_of(i)
            if (status["records"]>=2*len(nodes) and not status["down"] and status["synced"]
                    and status["diag"].get("mqtt.subscriptions",0)>=1):
                waiting.remove(i)
        if waiting:
            time.sleep(1)
    if waiting:
        raise RuntimeError(f"subscription or initial statuses missing at {waiting}")
    print(f"all {len(nodes)} brokers discovered peers and have subscribers")


def check(count, nodes, timeout, threshold=None, fraction=1):
    if timeout < 0:
        raise RuntimeError("deadline already missed")
    expected={f"n{i}/bench/{j}" for i in nodes for j in range(count)}
    start=time.monotonic()
    while True:
        values=[latencies(path) for path in logs.values()]
        complete=expected.intersection(*values)
        if complete==expected:
            if timeout and time.monotonic()-start>timeout:
                raise RuntimeError("delivery deadline missed")
            break
        if timeout>0 and not Path(sock_path(run)).is_socket():
            raise RuntimeError("stand stopped")
        if time.monotonic()-start>timeout:
            raise RuntimeError(f"missing {len(expected-complete)} of {len(expected)} records")
        time.sleep(.1)
    print(f"{len(complete)} records present at {len(values)} subscribers after {time.monotonic()-start:.3f}s")
    if threshold:
        samples=([max(v[k] for v in values) for k in complete] if args.loss else
                 [v[k] for i,v in zip(logs,values) for k in complete if not k.startswith(f"n{i}/")])
        timely=sum(t<=threshold for t in samples)
        print(f"{timely}/{len(samples)} within {threshold} ms")
        if timely<len(samples)*fraction:
            raise RuntimeError("latency threshold missed")


def mixed(n):
    """Catch up one rate-limited replica while other members publish new values."""
    bulk=range(1,n//2+1)
    small=range(n//2+1,n)
    ctl("split",n)
    for i in bulk:
        publish(i,2,10000,1048400)
        time.sleep(.7)
    target=logs.pop(n)
    check(2,bulk,120)
    logs[n]=target
    if latencies(target):
        raise RuntimeError("bulk arrived before the partition healed")
    ctl("netem",n,"delay","1-20ms","loss",f"{args.loss}%","rate","10mbit")
    start=time.monotonic()
    ctl("heal")
    while not latencies(target):
        if time.monotonic()-start>90:
            raise RuntimeError("bulk sync did not start")
        time.sleep(.2)
    print(f"First bulk delivery {time.monotonic()-start:.3f}s after healing")
    for i in small:
        publish(i,args.samples,10000,512)
    deadline=start+max(180,10*args.samples+90)
    bulk_keys={f"n{i}/bench/{j}" for i in bulk for j in range(2)}
    small_keys={f"n{i}/bench/{j}" for i in small for j in range(args.samples)}
    while time.monotonic()<deadline:
        observed={i:latencies(path) for i,path in logs.items()}
        if all((bulk_keys|small_keys)<=r.keys() for r in observed.values()):
            break
        time.sleep(.5)
    receipts=observed[n]
    print("Mixed sync",json.dumps(mixed_stats(receipts,bulk_keys,small_keys)))
    print("Healthy peers",json.dumps(mixed_stats(
        {key:max(r[key] for i,r in observed.items() if i!=n)
         for key in small_keys if all(key in r for i,r in observed.items() if i!=n)},
        set(),small_keys)))
    if bulk_keys<=receipts.keys():
        stamps={}
        latencies(target,stamps)
        first=min(stamps[k][1] for k in bulk_keys)
        last=max(stamps[k][1] for k in bulk_keys)
        print(f"Bulk receipt window {(last-first)/1e6:.3f}s")
        # Include the send times of any updates still missing on the last node.
        for i in small:
            latencies(logs[i],stamps)
        overlap={k for k in small_keys if k in stamps and first<=stamps[k][0]<=last}
        print("Sent during bulk",json.dumps(mixed_stats(receipts,set(),overlap)))
        if not overlap:
            raise RuntimeError("bulk sync finished before small updates started")
    print("Retx",sum(status_of(i)["diag"].get("retx",0) for i in logs))
    if not all((bulk_keys|small_keys)<=r.keys() for r in observed.values()):
        raise RuntimeError("mixed workload incomplete")


def mixed_stats(receipts,bulk,small):
    from math import ceil
    times=sorted(receipts[key] for key in small & receipts.keys())
    return dict(bulk_received=len(bulk & receipts.keys()),bulk_expected=len(bulk),
                small_received=len(times),small_expected=len(small),
                within_100ms=sum(t<=100 for t in times),within_6s=sum(t<=6000 for t in times),
                p50_ms=times[ceil(len(times)*.5)-1] if times else None,
                p99_ms=times[ceil(len(times)*.99)-1] if times else None)


def drops(nodes):
    # No forgery reaches the sync layer, so `sync` must not rise.
    reasons=("mac","replay","member","format","version","session","sync")
    return {i:{r:status_of(i)["diag"].get(f"drop.{r}",0) for r in reasons} for i in nodes}


def accounted(before, expect, rounds=1):
    """Every forged and replayed datagram was dropped for its reason, and
    every RESP a member reflected to another member's address as `replay`;
    the control node got nothing else."""
    after=drops(before)
    for i in before:
        delta={r:after[i][r]-before[i][r] for r in after[i]}
        want={r:expect.get(i,{}).get(r,0)*rounds for r in delta}
        if delta!=want:
            raise RuntimeError(f"node {i} dropped {delta}, expected {want}")
    return {r:sum(after[i][r]-before[i][r] for i in before) for r in after[1]}


def retained(i, reference):
    """A new subscriber on node i gets exactly the published values."""
    path=Path(ctl("exec",i,"--bg","--",BENCH,"sub").split(" log ",1)[1].strip())
    deadline=time.monotonic()+30
    while time.monotonic()<deadline:
        stamps={}
        latencies(path,stamps)
        if len(stamps)>=len(reference):
            break
        time.sleep(.2)
    values={k:v[0] for k,v in stamps.items()}
    if values!=reference:
        raise RuntimeError(f"node {i} replays other values than published")


def spoof(n):
    """Attack every member but the control node 1 from an outsider on the bridge."""
    from spoof import plan
    nodes=range(1,n+1)
    evil=f"10.77.0.{n+1}"
    ip={i:endpoints[i].rsplit(":",1)[0] for i in nodes}
    member={i:bytes.fromhex(ids[i]) for i in nodes}
    seen=run/"attacker.jsonl"
    listener=ctl("exec",n+1,"--bg","--","python3",HERE/"spoof.py","listen",seen,evil).split()[1]

    reflected=0

    def attack(until, name, restarted=()):
        """Rounds three seconds apart until `until`, at least one."""
        nonlocal reflected
        packets,expect,replies=plan(captured,ip,member,range(2,n+1),evil,restarted=restarted)
        path=run/f"{name}.json"
        path.write_text(json.dumps(packets))
        before=drops(nodes)
        rounds=0
        while not rounds or time.monotonic()<until:
            ctl("exec",n+1,"--","python3",HERE/"spoof.py","send",path)
            rounds+=1
            reflected+=replies
            time.sleep(3)
        total=accounted(before,expect,rounds)
        print(f"{name}: {rounds} x {len(packets)} datagrams, drops {json.dumps(total)}",flush=True)

    # Capture the first two publications of every node from the bridge.
    ctl("exec","hub","--bg","--","python3",HERE/"spoof.py","capture",run/"capture.jsonl",14)
    time.sleep(1)
    began=time.monotonic()
    for i in nodes:
        publish(i,args.samples,10000,512)
    time.sleep(max(0,began+14-time.monotonic()))
    captured=[json.loads(line) for line in (run/"capture.jsonl").read_text().splitlines()]
    captured_at=max(p["t"] for p in captured)
    print(f"captured {len(captured)} datagrams between members",flush=True)
    # Attack until the last publication, then require the pilot delay.
    attack(began+10*(args.samples-1),"live")
    check(args.samples,nodes,max(0,began+10*(args.samples-1)+75-time.monotonic()),100,.99)
    converged(nodes,time.monotonic()+bound(n))
    reference={}
    for path in logs.values():
        stamps={}
        latencies(path,stamps)
        for k,v in stamps.items():
            if reference.setdefault(k,v[0])!=v[0]:
                raise RuntimeError(f"subscribers disagree on {k}")
    # Restart the last node from a snapshot taken after the capture.
    deadline=time.monotonic()+30
    while (status_of(n)["snapshot"]["last_success_ms"] or 0)<=captured_at*1000:
        if time.monotonic()>deadline:
            raise RuntimeError("no snapshot after the capture")
        time.sleep(.5)
    stop(n,True)
    start(n)
    watch(n)
    readiness(nodes)
    attack(0,"restarted",restarted={n})
    converged(nodes,time.monotonic()+bound(n))
    counts={status_of(i)["records"] for i in nodes}
    if len(counts)!=1:
        raise RuntimeError(f"record counts differ: {counts}")
    for i in nodes:
        retained(i,reference)
    print(f"{len(reference)} values replay unchanged at {n} subscribers")
    ctl("jobkill",listener)
    replies=[json.loads(line) for line in seen.read_text().splitlines()] if seen.exists() else []
    print(f"datagrams to the attacker: {len(replies)}, expected {reflected} RESPs")
    # Only the RESPs to INITs naming a member, no larger than the INIT.
    wrong=[r for r in replies if (r["proto"],r["size"],r["kind"])!=(17,78,9)]
    if wrong or len(replies)!=reflected:
        raise RuntimeError(f"members sent to the attacker: {(wrong or replies)[:5]}")


def scenario():
    test=args.test
    n=args.nodes+int(test=="join")
    all_nodes=range(1,n+1)
    initial=range(1,n if test=="join" else n+1)
    endpoints.update({i:f"10.77.0.{i}:7400" for i in all_nodes})
    admin("init","--network","bench")
    with (run/"rtsk-admin/manifest.yaml").open("a") as out:
        out.write(f"sync: {args.sync}\n")
    for i in initial:
        admin("add-node","--name",f"n{i}","--generate-key","--addr",endpoints[i])
    admin("sign")
    for i in initial:
        issue(i)
    for i in initial:
        launch(i)
    for i in initial:
        ready(i)
    time.sleep(1)
    for i in initial:
        watch(i)
    time.sleep(1)
    readiness(initial)
    if test=="mixed":
        return mixed(n)
    if test=="spoof":
        return spoof(n)
    if test=="partition":
        ctl("split",f"1-{n//2}")
    elif test=="lte":
        ctl("netem",n,"delay","100-500ms","loss","3%","rate","1mbit")
        ctl("split",n,"--for","60s")
    elif test=="join":
        ctl("netem",n,"rate","10mbit")
    elif test=="mtu":
        # A link with a smaller MTU on the last node: its interface and the
        # routes of the others to it carry at most 1000 bytes. Nodes learn
        # it from EMSGSIZE and the next route probe.
        ctl("exec",n,"--","ip","link","set","eth0","mtu","1000")
        for i in initial:
            if i!=n:
                ctl("exec",i,"--","ip","route","add",f"10.77.0.{n}/32","dev","eth0","mtu","1000")
    count,interval,size=args.samples,10000,512
    if test=="mtu":
        # Above the smaller link, within the others.
        size=1300
    if test=="join":
        count,interval,size=4,max(10000,len(initial)*1500),1048400
    prep=time.monotonic()
    for i in initial:
        publish(i,count,interval,size)
        if test=="join":
            time.sleep(1.5)
    if test=="partition":
        time.sleep(600)
        for i,path in logs.items():
            for key in latencies(path):
                sender=int(key.split('/')[0][1:])
                if (sender<=n//2)!=(i<=n//2):
                    raise RuntimeError(f"partition leaked {key} to {i}")
        # C3: down catch-ups bring the subscribers the other half's values,
        # and the trees agree within the convergence bound of the healing.
        deadline=time.monotonic()+bound(n)
        ctl("heal")
        check(count,initial,deadline-time.monotonic())
        return converged(initial,deadline)
    if test=="rotate":
        key=command("id","--key",run/"rtsk-admin/root-1.key")
        import re
        old=re.search("[a-f0-9]{64}",key).group()
        admin("add-root")
        load_manifest()
        admin("remove-root",old)
        load_manifest()
    if test=="delivery":
        return check(count,initial,interval*(count-1)/1000+75,
                     6000 if args.loss else 100, .999 if args.loss else .99)
    check(count,initial,max(240 if test in ("join","lte") else 60,interval*(count-1)/1000+60))
    if test=="join":
        print(f"base preparation {time.monotonic()-prep:.3f}s")
        for i in initial:
            status=status_of(i)
            if status["bytes"]<count*len(initial)*size:
                raise RuntimeError(f"base incomplete on {i}")
        admin("add-node","--name",f"n{n}","--generate-key","--addr",endpoints[n])
        load_manifest()
        issue(n)
        began=time.monotonic()
        start(n)
        watch(n)
        check(count,initial,240-(time.monotonic()-began))
        if status_of(n)["bytes"]<count*len(initial)*size:
            raise RuntimeError("new replica is incomplete")
        elapsed=time.monotonic()-began
        print(f"join {elapsed:.3f}s")
        if elapsed>240:
            raise RuntimeError("join exceeded four minutes")
        publish(n,1,0,512)
        check(1,all_nodes,60)
        converged(all_nodes,time.monotonic()+bound(n))
    if test=="revoke":
        admin("remove-node",f"n{n}")
        began=load_manifest(skip=[n])
        serial=status_of(1)["manifest"]
        publish(1,count+1,0,512)
        removed=logs.pop(n)
        check(count+1,[1],60)
        time.sleep(max(0,began+10-time.monotonic()))
        if f"n1/bench/{count}" in latencies(removed):
            raise RuntimeError("revoked member still received publication")
        if status_of(n)["manifest"]>=serial:
            raise RuntimeError("revoked member was sent its removal")
        # Loading its removal on the revoked node saves it and stops the node.
        command("manifest","load",run/"rtsk-admin/manifest.signed","--config",conf(n))
        deadline=time.monotonic()+10
        stopped=f"job_exit job={jobs[n]} "
        while not any(stopped in line for line in (run/"stand.log").read_text().splitlines()):
            if time.monotonic()>deadline:
                raise RuntimeError("revoked node did not stop")
            time.sleep(.1)
        exit_line=next(l for l in (run/"stand.log").read_text().splitlines() if stopped in l)
        if not exit_line.endswith(" code=3"):
            raise RuntimeError(f"revoked node stopped with {exit_line}")
        jobs.pop(n)
        # Readmission with the same key through a new invite and rtsk join.
        import re
        node_id=command("id","--key",conf(n).parent/"node.key")
        pubkey=re.search("pubkey ([a-f0-9]{64})",node_id).group(1)
        admin("add-node","--name",f"n{n}","--pubkey",pubkey,"--addr",endpoints[n])
        load_manifest(skip=[n])
        conf(n).unlink()
        (conf(n).parent/"data/trust.json").unlink()
        issue(n)
        start(n)
        watch(n)
        check(count+1,[1],60)
        print("readmitted member received the publications")
    if test in ("coldstart","restart","subs","addrchange"):
        targets=all_nodes if test=="coldstart" else [n]
        if test!="subs":
            time.sleep(6)
            if test=="restart":
                # Require snapshot replay without repair traffic from peers.
                ctl("split",n)
            for i in targets:
                stop(i,test=="restart")
            if test=="addrchange":
                ctl("exec",n,"--","ip","addr","add","10.77.1.1/16","dev","eth0")
                conf(n).write_text(conf(n).read_text().replace(endpoints[n],"10.77.1.1:7400"))
        began=time.monotonic()
        if test!="subs":
            for i in targets:
                launch(i)
            for i in targets:
                ready(i)
        for i in targets:
            watch(i)
        check(count,initial,10-(time.monotonic()-began))
        print(f"replay from launch {time.monotonic()-began:.3f}s")
        if test=="restart":
            ctl("heal")
            snapshot=conf(n).parent/"data/snapshot"
            old=run/"old.snapshot"
            shutil.copyfile(snapshot,old)
            publish(n,count+1,0,512)
            check(count+1,[n],60)
            stop(n,True)
            shutil.copyfile(old,snapshot)
            # C4: after its first complete sync the node holds its own
            # records the old snapshot lacks, and the trees agree.
            deadline=time.monotonic()+bound(n)
            began=time.monotonic()
            start(n)
            watch(n)
            synced(n,deadline)
            print(f"first sync complete {time.monotonic()-began:.3f}s from launch")
            check(count+1,[n],deadline-time.monotonic())
            converged(initial,deadline)
        if test=="addrchange":
            publish(n,count+1,0,512)
            check(count+1,[n],60)


if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("test",choices="delivery subs partition restart coldstart join revoke rotate addrchange mtu lte mixed spoof".split())
    p.add_argument("--nodes",type=int,choices=range(3,31),help="members (5 for spoof, else 30)")
    p.add_argument("--samples",type=int,help="publications per node (12 for spoof, else 3)")
    p.add_argument("--loss",type=int,default=0)
    p.add_argument("--sync",type=int,default=10,help="sync period of the manifest in seconds (10)")
    args=p.parse_args()
    spoofing=args.test=="spoof"
    args.nodes=args.nodes or (5 if spoofing else 30)
    args.samples=args.samples or (12 if spoofing else 3)
    if spoofing and args.loss:
        # A replayed datagram whose original was lost is a first delivery.
        p.error("spoof runs on the plain bridge without loss")
    if not 10<=args.sync<=3600:
        p.error("--sync must be 10..3600")
    if not 1<=args.samples<=255:
        p.error("--samples must be 1..255 to stay within topic quota")
    os.umask(0o077)
    if problem:=too_long(RUNS):
        p.error(problem)
    Path(RUNS).mkdir(parents=True,exist_ok=True)
    run=Path(tempfile.mkdtemp(dir=RUNS))
    print("run",run,flush=True)
    os.environ["STAND_RUN"]=str(run)
    jobs,logs,endpoints,ids={},{},{},{}
    phc=subprocess.check_output([BIN,"passwd"],input="stand-password\n",text=True).strip()
    opts=["--ipv6","--netem",f"delay 1-20ms loss {0 if args.test=='mixed' else args.loss}%","--no-start"]
    # join adds a member; spoof attacks from a namespace without a node.
    ctl("up",args.nodes+int(args.test in ("join","spoof")),*opts)
    try:
        if args.test=="mixed":
            ctl("cpu",args.nodes,20)
        scenario()
    finally:
        ctl("down")
