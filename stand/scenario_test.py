import tempfile
import unittest
from unittest.mock import patch
from types import SimpleNamespace
import stand
from pathlib import Path
import scenario
import spoof


class Delivery(unittest.TestCase):
    def test_delivery(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/"log"
            path.write_text("1500 n1/bench/0 1000 abc/bench/0 512\n"
                            "9000 n1/bench/0 1000 abc/bench/0 512\n")
            scenario.logs = {2:path}
            scenario.args = scenario.argparse.Namespace(loss=0, test="delivery")
            scenario.ids = {1:"abc"}
            stamps={}
            scenario.latencies(path,stamps)
            self.assertEqual(stamps,{"n1/bench/0":(1000,1500)})
            scenario.check(1,[1],0,1)
            with self.assertRaises(RuntimeError):
                scenario.check(1,[1],-.1,1)
            with self.assertRaises(RuntimeError):
                scenario.check(1,[1],0,.1)
            with self.assertRaises(RuntimeError):
                scenario.check(2,[1],0)

    def test_integrity(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/"log"
            scenario.args = scenario.argparse.Namespace(test="join", nodes=3)
            scenario.ids = {1:"abc"}
            for tail in ["abc/bench/0 100", "def/bench/0 1048400", "abc/bench/1 1048400"]:
                path.write_text(f"1500 n1/bench/0 1000 {tail}\n")
                with self.assertRaises(RuntimeError):
                    scenario.latencies(path)
            scenario.args.test="weak"
            path.write_text("1500 n1/bench/5 1000 abc/bench/4 99\n")
            self.assertEqual(scenario.latencies(path),{"n1/bench/5":.5})

    def test_mixed_metrics(self):
        r=scenario.mixed_stats({"b":9000,"s":5,"t":6001},{"b"},{"s","t","u"})
        self.assertEqual((r["bulk_received"],r["small_received"],r["small_expected"]),(1,2,3))
        self.assertEqual((r["p50_ms"],r["p99_ms"],r["within_6s"]),(5,6001,1))
        self.assertIsNone(scenario.mixed_stats({},set(),{"s"})["p99_ms"])

    def test_weak_memory_optional_peaks(self):
        with tempfile.TemporaryDirectory() as directory, patch.dict(stand.os.environ,{"WEAK_NODE":"2"}):
            owner=stand.Owner.__new__(stand.Owner)
            owner.cg=directory
            node=SimpleNamespace(id=2,tag="2")
            group=Path(owner.node_cg(node))
            group.mkdir()
            (group/"memory.max").write_text("67108864")
            (group/"memory.swap.peak").write_text("123")
            self.assertEqual(owner.memory_usage(node),{"max":67108864,"swap.peak":123})

    def test_convergence_needs_marks_and_digest(self):
        a={"summary":"h","marks":{"a":2}}
        for other in [dict(a,summary="g"),dict(a,marks={"a":1})]:
            with patch.object(scenario,"status_of",side_effect=[a,other]), \
                 patch.object(scenario.time,"monotonic",side_effect=[0,2]), \
                 patch.object(scenario.time,"sleep"), self.assertRaises(RuntimeError):
                scenario.converged([1,2],1)


class Spoof(unittest.TestCase):
    a, b, c = bytes([1])*16, bytes([2])*16, bytes([3])*16

    def rec(self, sender, records, counter=5):
        body = b"".join(len(r).to_bytes(4, "big")+r for r in records)
        return spoof.header(1, sender, 7, counter)+bytes(8)+body+bytes(16)

    def test_header_and_records(self):
        record = bytes(range(120))
        data = self.rec(self.a, [record, record[:114]])
        self.assertEqual(spoof.head(data), (1, 1, self.a, 7, 5))
        self.assertEqual(spoof.records(data), [record, record[:114]])
        self.assertEqual(spoof.records(spoof.header(4, self.a, 1, 1)+bytes(32)), [])
        self.assertIsNone(spoof.head(data[:29]))

    def test_expected_reason_follows_the_receiver(self):
        known = {self.a, self.b}
        body = spoof.bodies(bytes(120), [self.a])
        for kind in range(1, 8):
            self.assertEqual(spoof.expected(spoof.forged(kind, self.a, body[kind]), known), "mac")
            self.assertEqual(spoof.expected(spoof.forged(kind, self.c, body[kind]), known), "member")
        self.assertEqual(spoof.expected(spoof.forged(8, self.a, body[8]), known), "format")
        self.assertEqual(spoof.expected(spoof.forged(8, self.c, b""), known), "member")
        self.assertIsNone(spoof.expected(spoof.forged(8, self.a, b""), known))
        self.assertEqual(spoof.expected(spoof.forged(4, self.a, bytes(16), proto=2), known), "version")
        self.assertEqual(spoof.expected(spoof.header(4, self.a, 1, 1)[:20], known), "format")
        self.assertEqual(spoof.expected(spoof.header(9, self.a, 1, 1)+bytes(20), known), "format")
        self.assertEqual(spoof.expected(spoof.header(4, self.a, 1, 1)+bytes(4), known), "format")
        self.assertEqual(spoof.expected(b"", known), "format")
        self.assertEqual(spoof.expected(self.rec(self.a, [bytes(120)]), known, True), "replay")
        # A forgery is never valid HELLO-free: every type but HELLO carries a MAC.
        self.assertEqual(len(spoof.forged(4, self.a, bytes(16))), 30+16+16)

    def test_ip_udp_checksums(self):
        packet = spoof.ip_udp("10.77.0.2", 7400, "10.77.0.1", 7400, b"abc")
        self.assertEqual(spoof.checksum(packet[:20]), 0)
        pseudo = packet[12:20]+bytes([0, 17])+(11).to_bytes(2, "big")
        self.assertEqual(spoof.checksum(pseudo+packet[20:]), 0)
        frame = bytes(12)+b"\x08\x00"+packet
        self.assertEqual(spoof.ip_frame(frame), ("10.77.0.2", 17, 7400, "10.77.0.1", 7400, b"abc"))
        self.assertIsNone(spoof.ip_frame(bytes(12)+b"\x86\xdd"+packet))
        fragment = packet[:6]+b"\x20\x00"+packet[8:]
        self.assertIsNone(spoof.ip_frame(bytes(12)+b"\x08\x00"+fragment))

    def test_plan_spares_the_control_and_counts_every_datagram(self):
        ip = {1: "10.0.0.1", 2: "10.0.0.2", 3: "10.0.0.3"}
        member = {1: self.a, 2: self.b, 3: self.c}
        captured = [spoof.packet(ip[s], ip[t], self.rec(member[s], [bytes([s])*120]))
                    for s, t in [(1, 2), (2, 3), (3, 1)]]
        captured.append(spoof.packet(ip[1], ip[3], spoof.forged(8, self.a, b"")))
        packets, expect = spoof.plan(captured, ip, member, [2, 3], "10.0.0.9")
        self.assertNotIn(ip[1], {p["dst"] for p in packets})
        self.assertEqual(sum(sum(e.values()) for e in expect.values()), len(packets))
        # Two sources x 7 types; HELLO with a body and a short header from
        # each, HELLO with a body from the attacker; one replay twice.
        self.assertEqual(expect[2], {"mac": 14, "format": 5, "version": 2, "member": 8, "replay": 2})
        replays = [p for p in packets if p["data"] == captured[0]["data"]]
        self.assertEqual({p["src"] for p in replays}, {ip[1], "10.0.0.9"})
        # The REC forgery carries a record of a member other than the spoofed one.
        for p in packets:
            data = bytes.fromhex(p["data"])
            head = spoof.head(data)
            if p["src"] != "10.0.0.9" and head and head[1] == 1 and head[3] == 2**32-1:
                self.assertNotEqual(spoof.records(data)[0][0], {v: k for k, v in member.items()}[head[2]])
        with self.assertRaises(RuntimeError):
            spoof.plan(captured[3:], ip, member, [2], "10.0.0.9")


if __name__ == "__main__":
    unittest.main()
