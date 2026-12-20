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

from measure import address, ctl
from stand import sock_path

HERE = Path(__file__).resolve().parent
BIN = Path(os.environ.get("RTSK_BIN", HERE.parent/"target/release/rtsk")).absolute()
BENCH = BIN.with_name("rtsk-bench")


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
    folder.mkdir()
    invite = folder/"node.invite"
    password = secrets.token_hex(16).encode()
    command("admin","invite","--name",f"n{i}","--bootstrap",endpoints[2 if i==1 else 1],
            "--log2n",12,"--out",invite,password=password)
    command("join",invite,"--config",conf(i),password=password)
    with conf(i).open("a") as out:
        out.write(f"""
listen: ['{endpoints[i]}']
plain_network: {str(not args.overlay).lower()}
snapshot_period: {'5m' if args.test in ('weak','join') else '5s'}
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


def ready(i):
    for _ in range(150):
        if (conf(i).parent/"data/control.sock").is_socket():
            time.sleep(.25)
            return
        time.sleep(.1)
    raise RuntimeError(f"broker {i} did not start")


def start(i):
    launch(i)
    ready(i)


def stop(i, kill=False):
    ctl("jobkill",jobs[i],"-s","KILL" if kill else "TERM")
    time.sleep(.3)


def watch(i):
    result = ctl("exec",i,"--bg","--",BENCH,"sub")
    logs[i] = Path(result.split(" log ",1)[1].strip())


def publish(i, count, interval, size):
    ctl("exec",i,"--bg","--",BENCH,"pub",f"n{i}",count,interval,size)


def load_manifest():
    serial=int(admin("sign").split()[-1])
    start=time.monotonic()
    command("manifest","load",run/"rtsk-admin/manifest.signed","--config",conf(1))
    waiting=set(jobs)
    while waiting and time.monotonic()-start<10:
        for i in list(waiting):
            status=json.loads(command("status","--config",conf(i)))
            if status["manifest"]==serial:
                waiting.remove(i)
        if waiting:
            time.sleep(.1)
    if waiting:
        raise RuntimeError(f"manifest {serial} missing at {waiting}")
    print(f"manifest {serial} applied after {time.monotonic()-start:.3f}s")


def latencies(path):
    values={}
    for line in path.read_text().splitlines():
        parts=line.split()
        if len(parts)==3 and parts[0].isdigit():
            recv,key,sent=parts
            values[key]=(int(recv)-int(sent))/1000
    return values


def readiness(nodes):
    deadline=time.monotonic()+90
    waiting=set(nodes)
    while waiting and time.monotonic()<deadline:
        for i in list(waiting):
            status=json.loads(command("status","--config",conf(i)))
            if (status["records"]>=len(nodes) and not status["down"]
                    and status["diag"].get("mqtt.subscriptions",0)>=1):
                waiting.remove(i)
        if waiting:
            time.sleep(1)
    if waiting:
        raise RuntimeError(f"subscription or initial statuses missing at {waiting}")
    print(f"all {len(nodes)} brokers discovered peers and have subscribers")


def check(count, nodes, timeout, threshold=None, fraction=1):
    expected={f"n{i}/bench/{j}" for i in nodes for j in range(count)}
    start=time.monotonic()
    while True:
        values=[latencies(path) for path in logs.values()]
        complete=expected.intersection(*values)
        if complete==expected:
            break
        if timeout>0 and args.test=="weak":
            resource_usage(args.nodes)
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


def resource_usage(i):
    state = json.loads(ctl("status", "--json"))
    job = next((j for j in state["jobs"] if str(j["job"]) == jobs[i]), None)
    if not job:
        raise RuntimeError(f"broker {i} stopped during load")
    proc = Path(f"/proc/{job['hostpid']}")
    rss = (proc/"status").read_text().split("VmRSS:")[1].split()[0]
    fields = (proc/"stat").read_text().split()
    seconds = sum(map(int,fields[13:15])) / os.sysconf("SC_CLK_TCK")
    return int(rss),seconds,state["nodes"][i-1]["cpu_usec"]


def scenario():
    test=args.test
    n=args.nodes+int(test=="join")
    all_nodes=range(1,n+1)
    initial=range(1,n if test=="join" else n+1)
    if args.overlay:
        endpoints.update({i:f"[{address(i)}]:7400" for i in all_nodes})
    else:
        endpoints.update({i:f"10.77.0.{i}:7400" for i in all_nodes})
    admin("init","--network","bench")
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
    if test=="partition":
        ctl("split",f"1-{n//2}")
    elif test=="lte":
        ctl("netem",n,"delay","100-500ms","loss","3%","rate","1mbit")
        ctl("split",n,"--for","60s")
    elif test=="join":
        ctl("netem",n,"rate","10mbit")
    count,interval,size=args.samples,10000,512
    if test in ("weak","join"):
        count,interval,size=4,max(10000,len(initial)*1500),1048400
    prep=time.monotonic()
    for i in initial:
        publish(i,count,interval,size)
        if test in ("weak","join"):
            time.sleep(1.5)
    if test=="partition":
        time.sleep(600)
        for i,path in logs.items():
            for key in latencies(path):
                sender=int(key.split('/')[0][1:])
                if (sender<=n//2)!=(i<=n//2):
                    raise RuntimeError(f"partition leaked {key} to {i}")
        ctl("heal")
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
    check(count,initial,240 if test in ("join","weak","lte") else 60)
    if test=="join":
        print(f"base preparation {time.monotonic()-prep:.3f}s")
        for i in initial:
            status=json.loads(command("status","--config",conf(i)))
            if status["bytes"]<count*len(initial)*size:
                raise RuntimeError(f"base incomplete on {i}")
        admin("add-node","--name",f"n{n}","--generate-key","--addr",endpoints[n])
        load_manifest()
        issue(n)
        began=time.monotonic()
        start(n)
        watch(n)
        check(count,initial,240-(time.monotonic()-began))
        elapsed=time.monotonic()-began
        print(f"join {elapsed:.3f}s")
        if elapsed>240:
            raise RuntimeError("join exceeded four minutes")
        publish(n,1,0,512)
        check(1,all_nodes,60)
    if test=="revoke":
        admin("remove-node",f"n{n}")
        load_manifest()
        time.sleep(10)
        publish(1,count+1,0,512)
        removed=logs.pop(n)
        check(count+1,[1],60)
        if f"n1/bench/{count}" in latencies(removed):
            raise RuntimeError("revoked member still received publication")
    if test in ("coldstart","restart","subs","addrchange"):
        targets=all_nodes if test=="coldstart" else [n]
        if test!="subs":
            time.sleep(6)
            for i in targets:
                stop(i,test=="restart")
            if test=="addrchange":
                if args.overlay:
                    raise RuntimeError("address change requires plain mode")
                ctl("exec",n,"--","ip","addr","add","10.77.1.1/16","dev","eth0")
                conf(n).write_text(conf(n).read_text().replace(endpoints[n],"10.77.1.1:7400"))
            for i in targets:
                start(i)
        for i in targets:
            watch(i)
        check(count,initial,10)
        if test=="restart":
            snapshot=conf(n).parent/"data/snapshot"
            old=run/"old.snapshot"
            shutil.copyfile(snapshot,old)
            publish(n,count+1,0,512)
            check(count+1,[n],60)
            stop(n,True)
            shutil.copyfile(old,snapshot)
            start(n)
            watch(n)
            check(count+1,[n],60)
        if test=="addrchange":
            publish(n,count+1,0,512)
            check(count+1,[n],60)
    if test=="weak":
        rss, cpu_start, first=resource_usage(n)
        print("broker full database RSS KiB",rss,flush=True)
        began=time.monotonic()
        for i in initial:
            # 4 * (1048400 + 114 + len("bench/0")) leaves 220 bytes.
            # Reuse a fifth topic for 99-byte samples, keeping all 4 MiB live.
            ctl("exec",i,"--bg","--",BENCH,"pilot",f"n{i}",3,10000,99)
        time.sleep(30)
        rss, cpu_end, end=resource_usage(n)
        elapsed=time.monotonic()-began
        cpu=(cpu_end-cpu_start)*100/elapsed
        print("weak group CPU %", (end-first)/elapsed/10000)
        print("broker CPU %",cpu,"RSS KiB",rss)
        check(7,initial,10)
        status=json.loads(command("status","--config",conf(n)))
        if status["bytes"]<len(initial)*4*1024*1024:
            raise RuntimeError("pilot displaced full-base data")
        if cpu>=10:
            raise RuntimeError("C7 broker CPU limit exceeded")


if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("test",choices="delivery subs partition restart coldstart join revoke rotate addrchange lte weak".split())
    p.add_argument("--nodes",type=int,default=30,choices=range(3,31))
    p.add_argument("--samples",type=int,default=3)
    p.add_argument("--loss",type=int,default=0)
    p.add_argument("--overlay",action="store_true")
    args=p.parse_args()
    os.umask(0o077)
    (HERE/"runs").mkdir(exist_ok=True)
    run=Path(tempfile.mkdtemp(dir=HERE/"runs"))
    print("run",run,flush=True)
    os.environ["STAND_RUN"]=str(run)
    if args.test=="weak":
        os.environ["WEAK_NODE"]=str(args.nodes)
    jobs,logs,endpoints={},{},{}
    phc=subprocess.check_output([BIN,"passwd"],input="stand-password\n",text=True).strip()
    opts=["--ipv6","--netem",f"delay 1-20ms loss {args.loss}%"]
    if args.overlay:
        opts.extend(["--setup","{here}/overlay.sh setup {run} {n}","--node-cmd","{here}/overlay.sh start"])
    else:
        opts.append("--no-start")
    ctl("up",args.nodes+int(args.test=="join"),*opts)
    try:
        if args.test=="weak":
            ctl("cpu",args.nodes,20)
        scenario()
    finally:
        ctl("down")
