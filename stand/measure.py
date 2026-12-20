"""Measure unidirectional UDP delay over the isolated two-node overlay."""
import json
import math
import os
from pathlib import Path
import re
import subprocess
import time

stand = Path(__file__).resolve().with_name("stand.py")


def ctl(*args):
    return subprocess.check_output([stand, "--run", os.environ["STAND_RUN"], *map(str, args)], text=True)


def address(i):
    for _ in range(60):
        ips = ctl("exec", i, "--", "ip", "-6", "addr")
        found = re.search(r"inet6 (fda1:b2c3:[a-f0-9:]+)/", ips)
        if found:
            return found.group(1)
        time.sleep(.5)
    raise RuntimeError("yggtail unavailable")


def stat():
    node = json.loads(ctl("status", "--json"))["nodes"][0]
    rss = Path(f"/proc/{node['hostpid']}/status").read_text().split("VmRSS:")[1].split()[0]
    return node["cpu_usec"], int(rss)


def measure(count, interval):
    dest = address(1)
    read = """import time,socket,sys
s=socket.socket(socket.AF_INET6,socket.SOCK_DGRAM)
s.bind((sys.argv[1],7400))
s.settimeout(2)
while True:
    try: msg,source=s.recvfrom(1200)
    except TimeoutError:break
    print((time.monotonic_ns()-int.from_bytes(msg[:8]))/1e6)
"""
    send = """import time,socket,sys
s=socket.socket(socket.AF_INET6,socket.SOCK_DGRAM)
for i in range(int(sys.argv[2])):
    s.sendto(time.monotonic_ns().to_bytes(8)+bytes(504),(sys.argv[1],7400))
    time.sleep(float(sys.argv[3]))
"""
    with subprocess.Popen([stand,"--run",os.environ["STAND_RUN"],"exec","1","--","python3","-c",read,dest],
                          stdout=subprocess.PIPE, text=True) as proc:
        time.sleep(.4)
        ctl("exec",2,"--","python3","-c",send,dest,count,interval)
        samples = sorted(map(float,proc.communicate()[0].split()))
        print(len(samples), "p50/p99/p99.9", [samples[math.ceil(p*len(samples))-1] for p in (.5,.99,.999)])


if __name__ == "__main__":
    os.environ["WEAK_NODE"] = "1"
    ctl("up",2,"--ipv6","--cpu",20,"--setup","{here}/overlay.sh setup {run} {n}",
        "--node-cmd","{here}/overlay.sh start")
    try:
        address(2)
        time.sleep(4)
        for mode in ["idle","3 Hz"]:
            cpu,_=stat()
            start=time.monotonic()
            if mode=="idle":
                time.sleep(12)
            else:
                measure(36,1/3)
            after,rss=stat()
            print(mode,rss,"KiB", (after-cpu)/(time.monotonic()-start)/10000,"%")
        for loss in (0,5):
            ctl("netem","1","loss",f"{loss}%")
            measure(2000,.005)
    finally:
        ctl("down")
