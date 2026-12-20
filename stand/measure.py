"""Measure unidirectional UDP delay between two isolated IPv6 nodes."""
import argparse
import json
import math
import os
from pathlib import Path
import subprocess
import time

stand = Path(__file__).resolve().with_name("stand.py")


def ctl(*args):
    return subprocess.check_output([stand, "--run", os.environ["STAND_RUN"], *map(str, args)], text=True)


def overlay_options():
    start = os.environ.get("RTSK_OVERLAY_START")
    if not start or not os.environ.get("RTSK_OVERLAY_INTERFACE"):
        raise SystemExit("--overlay requires RTSK_OVERLAY_START and RTSK_OVERLAY_INTERFACE")
    options = ["--node-cmd", start]
    setup = os.environ.get("RTSK_OVERLAY_SETUP")
    if setup:
        options.extend(["--setup", setup])
    return options


def address(i, interface=None):
    interface = interface or os.environ["RTSK_OVERLAY_INTERFACE"]
    for _ in range(60):
        devices = json.loads(ctl("exec", i, "--", "ip", "-j", "-6", "address", "show"))
        addresses = [entry["local"] for dev in devices if dev["ifname"] == interface
                     for entry in dev.get("addr_info", []) if entry["scope"] == "global"
                     and not entry.get("tentative") and not entry.get("dadfailed")]
        if len(addresses) == 1:
            return addresses[0]
        if len(addresses) > 1:
            raise RuntimeError(f"multiple global IPv6 addresses on {interface} at node {i}")
        time.sleep(.5)
    raise RuntimeError(f"no usable IPv6 address on {interface} at node {i}")


def stat():
    node = json.loads(ctl("status", "--json"))["nodes"][0]
    rss = Path(f"/proc/{node['hostpid']}/status").read_text().split("VmRSS:")[1].split()[0]
    return node["cpu_usec"], int(rss)


def measure(count, interval, interface):
    dest, sender = address(1, interface), address(2, interface)
    read = """import time,socket,sys
s=socket.socket(socket.AF_INET6,socket.SOCK_DGRAM)
s.bind((sys.argv[1],7400))
s.settimeout(2)
while True:
    try: msg,source=s.recvfrom(1200)
    except TimeoutError:break
    if source[0]!=sys.argv[2]:
        raise RuntimeError(f"wrong source {source[0]}, expected {sys.argv[2]}")
    print((time.monotonic_ns()-int.from_bytes(msg[:8]))/1e6)
"""
    send = """import time,socket,sys
s=socket.socket(socket.AF_INET6,socket.SOCK_DGRAM)
for i in range(int(sys.argv[2])):
    s.sendto(time.monotonic_ns().to_bytes(8)+bytes(504),(sys.argv[1],7400))
    time.sleep(float(sys.argv[3]))
"""
    with subprocess.Popen([stand,"--run",os.environ["STAND_RUN"],"exec","1","--","python3","-c",read,dest,sender],
                          stdout=subprocess.PIPE, text=True) as proc:
        time.sleep(.4)
        ctl("exec",2,"--","python3","-c",send,dest,count,interval)
        samples = sorted(map(float,proc.communicate()[0].split()))
        if proc.returncode or not samples:
            raise RuntimeError("overlay probe failed")
        print(f"{sender} -> {dest}", len(samples), "p50/p99/p99.9", [samples[math.ceil(p*len(samples))-1] for p in (.5,.99,.999)])


if __name__ == "__main__":
    os.environ["WEAK_NODE"] = "1"
    parser=argparse.ArgumentParser()
    parser.add_argument("--overlay", action="store_true", help="use the configured external overlay")
    args = parser.parse_args()
    options = overlay_options() if args.overlay else []
    interface = os.environ["RTSK_OVERLAY_INTERFACE"] if args.overlay else "eth0"
    ctl("up", 2, "--ipv6", "--cpu", 20, *options)
    try:
        address(2, interface)
        time.sleep(4)
        for mode in ["idle","3 Hz"]:
            cpu,_=stat()
            start=time.monotonic()
            if mode=="idle":
                time.sleep(12)
            else:
                measure(36,1/3,interface)
            after,rss=stat()
            print(mode,rss,"KiB", (after-cpu)/(time.monotonic()-start)/10000,"%")
        for loss in (0,5):
            ctl("netem","1","loss",f"{loss}%")
            measure(2000,.005,interface)
    finally:
        ctl("down")
