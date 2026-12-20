"""Regression for shared neighbor pressure and yggtail link-local partitions."""
import json
import os
import subprocess
import tempfile
import time
from measure import ctl

with tempfile.TemporaryDirectory() as run:
    os.environ["STAND_RUN"] = run
    ctl("up", 3, "--ipv6", "--no-start")
    try:
        entries = json.loads(ctl("exec", 1, "--", "ip", "-j", "-4", "neigh"))
        assert len(entries) == 2 and all("PERMANENT" in e["state"] for e in entries)
        time.sleep(3)
        addr = json.loads(ctl("exec", 2, "--", "ip", "-j", "-6", "addr", "show", "eth0"))
        source = next(i["local"] for i in addr[0]["addr_info"] if i["scope"] == "link")

        def link():
            try:
                ctl("exec", 1, "--", "ping", "-6", "-c", 1, "-W", 1, source+"%eth0")
                return True
            except subprocess.CalledProcessError as e:
                if e.returncode != 1:
                    raise
                return False

        assert link()
        ctl("split", 1)
        assert not link()
        ctl("heal")
        assert link()
    finally:
        ctl("down")
