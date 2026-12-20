"""Sample local control sockets and join store and subscriber observations for a weak trial."""
import argparse
import json
from pathlib import Path
import os
import struct
import socket
import time


def status(path):
    with socket.socket(socket.AF_UNIX) as conn:
        conn.settimeout(2)
        conn.connect(str(path))
        conn.sendall(b"status\n")
        with conn.makefile() as stream:
            row = json.loads(stream.readline().removeprefix("ok "))
            pid, _, _ = struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            ticks = Path(f"/proc/{pid}/stat").read_text().split()
            row["cpu_seconds"] = sum(map(int,ticks[13:15])) / os.sysconf("SC_CLK_TCK")
            return row


def sample(run, output):
    with output.open("w") as stream:
        while (run / "ctl.sock").exists():
            for path in run.glob("broker-*/data/control.sock"):
                try:
                    row = status(path)
                except (OSError, ValueError):
                    continue
                node = int(path.parents[1].name.split("-")[1])
                print(json.dumps(dict(node=node, at_ms=time.time_ns()//1000000,
                                      id=row["id"], cpu_seconds=row["cpu_seconds"], resources=row["resources"], down=len(row["down"]),
                                      retx=row["diag"].get("retx",0), snapshot=row["snapshot"])), file=stream)
            stream.flush()
            time.sleep(5)


def report(run, samples):
    rows = [json.loads(line) for line in samples.read_text().splitlines()]
    names = {r["id"]:r["node"] for r in rows}
    for node in sorted(set(names.values())):
        stores, deliveries = {}, {}
        for path in (run/"logs").glob(f"job-*-{node}.log"):
            for line in path.read_text(errors="replace").splitlines():
                if line.startswith("{"):
                    r=json.loads(line)
                    topic=r.get("path","")
                    if r.get("event")=="store" and topic in {f"bench/{i}" for i in range(4)}:
                        stores.setdefault((names.get(r["author"]),topic),r["t"]*1000)
                else:
                    fields=line.split()
                    if len(fields)==5 and fields[0].isdigit() and fields[4]=="1048400":
                        author,topic=fields[3].split("/",1)
                        deliveries.setdefault((names.get(author),topic),(int(fields[2]),int(fields[0])))
        common=stores.keys() & deliveries.keys()
        times=sorted((deliveries[k][1]-stores[k])/1000 for k in common)
        replication=sorted((stores[k]-deliveries[k][0])/1000 for k in common)
        obs=[r for r in rows if r["node"]==node]
        print(json.dumps(dict(node=node, stored=len(stores), delivered=len(deliveries),matched=len(common),
            replication_p99_ms=replication[int(.99*(len(common)-1))] if common else None,
            mqtt_p99_ms=times[int(.99*(len(common)-1))] if common else None,
            retx=max(r["retx"] for r in obs), outgoing_peak=max(r["resources"]["outgoing"] for r in obs),
            rss_peak_kib=max(r["resources"].get("peak_rss_kib",0) for r in obs),
            swap_peak_kib=max(r["resources"].get("swap_kib",0) for r in obs),
            snapshot_ms=max(r["snapshot"]["duration_ms"] or 0 for r in obs))))


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action",choices=["sample","report"])
    parser.add_argument("run",type=Path)
    parser.add_argument("samples",type=Path)
    args=parser.parse_args()
    (sample if args.action=="sample" else report)(args.run,args.samples)
