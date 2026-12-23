import tempfile
import unittest
from unittest.mock import patch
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
            path.write_text("1500 n1/bench/1 1000 abc/bench/1 1048400\n")
            self.assertEqual(scenario.latencies(path),{"n1/bench/1":.5})

    def test_mixed_metrics(self):
        r=scenario.mixed_stats({"b":9000,"s":5,"t":6001},{"b"},{"s","t","u"})
        self.assertEqual((r["bulk_received"],r["small_received"],r["small_expected"]),(1,2,3))
        self.assertEqual((r["p50_ms"],r["p99_ms"],r["within_6s"]),(5,6001,1))
        self.assertIsNone(scenario.mixed_stats({},set(),{"s"})["p99_ms"])

    def test_convergence_bound(self):
        scenario.args = scenario.argparse.Namespace(sync=10)
        # 2D + 1 sync periods, D = ceil((N - 1) / 2).
        self.assertEqual([scenario.bound(n) for n in (2, 3, 5, 30, 31)], [30, 30, 50, 310, 310])

    def test_convergence_needs_equal_roots(self):
        a={"summary":"h","synced":True}
        for other in [dict(a,summary="g"),dict(a,synced=False)]:
            with patch.object(scenario,"status_of",side_effect=[a,other]), \
                 patch.object(scenario.time,"monotonic",side_effect=[0,2]), \
                 patch.object(scenario.time,"sleep"), self.assertRaises(RuntimeError):
                scenario.converged([1,2],1)


class Runs(unittest.TestCase):
    def test_a_runs_directory_too_long_for_sockets(self):
        # 107 bytes with the NUL that ends it fill sun_path.
        rest = len("/tmp12345678/broker-30/data/control.sock")
        self.assertIsNone(scenario.too_long("/"+"r"*(106-rest)))
        self.assertIn("STAND_RUNS", scenario.too_long("/"+"r"*(107-rest)))


class Spoof(unittest.TestCase):
    a, b, c = bytes([1])*16, bytes([2])*16, bytes([3])*16

    tag = bytes([7])*4

    def rec(self, sender, records, counter=5, tag=None):
        body = b"".join(len(r).to_bytes(4, "big")+r for r in records)
        return spoof.header(1, sender, tag or self.tag, counter)+bytes(4)+body+bytes(16)

    def test_header_and_records(self):
        record = bytes(range(120))
        data = self.rec(self.a, [record, record[:114]])
        self.assertEqual(spoof.head(data), (1, 1, self.a, self.tag, 5))
        self.assertEqual(spoof.records(data), [record, record[:114]])
        self.assertEqual(spoof.records(spoof.header(4, self.a, self.tag, 1)+bytes(32)), [])
        self.assertIsNone(spoof.head(data[:29]))

    def test_expected_reason_follows_the_receiver(self):
        known = {self.a, self.b}
        forgeries = spoof.bodies(bytes(120), [self.a])
        body = dict(forgeries)
        # Every SYNC op is forged; a wrong MAC is checked before the body.
        ops = [b[8] for k, b in forgeries if k == spoof.SYNC]
        self.assertEqual(ops, list(range(1, 8)))
        for kind, b in forgeries:
            if kind > spoof.SYNC:
                continue
            forged = spoof.forged(kind, self.a, b)
            stranger = spoof.forged(kind, self.c, b)
            if kind == spoof.UNUSED:
                # Types 5 to 7 are unused: `format` whoever the sender.
                for x in (forged, stranger):
                    self.assertEqual(spoof.expected(x, known, current=True), "format")
                continue
            self.assertEqual(spoof.expected(forged, known), "session")
            self.assertEqual(spoof.expected(forged, known, current=True), "mac")
            self.assertEqual(spoof.expected(stranger, known), "member")
        # INIT, RESP and CONF: fixed size and fields; an INIT is answered.
        self.assertEqual(spoof.expected(spoof.forged(8, self.a, body[8]), known), "format")
        self.assertIsNone(spoof.expected(spoof.init(self.a), known))
        self.assertEqual(spoof.expected(spoof.init(self.c), known), "member")
        self.assertEqual(len(spoof.init(self.a)), spoof.HANDSHAKE)
        for kind in (9, 10):
            forged = spoof.forged(kind, self.a, body[kind])
            self.assertEqual(len(forged), spoof.HANDSHAKE)
            self.assertEqual(spoof.expected(forged, known), "replay")
            self.assertEqual(spoof.expected(forged+bytes(1), known), "format")
        self.assertEqual(spoof.expected(spoof.header(9, self.a, self.tag, 0)+bytes(48), known), "format")
        self.assertEqual(spoof.expected(spoof.header(10, self.a, self.tag, 0)+bytes(48), known), "format")
        self.assertEqual(spoof.expected(spoof.forged(4, self.a, bytes(16), proto=2), known), "version")
        self.assertEqual(spoof.expected(spoof.header(4, self.a, self.tag, 1)[:20], known), "format")
        self.assertEqual(spoof.expected(spoof.header(11, self.a, self.tag, 1)+bytes(20), known), "format")
        self.assertEqual(spoof.expected(spoof.header(4, self.a, self.tag, 1)+bytes(4), known), "format")
        self.assertEqual(spoof.expected(spoof.header(4, self.a, self.tag, 0)+bytes(32), known), "format")
        self.assertEqual(spoof.expected(b"", known), "format")
        rec = self.rec(self.a, [bytes(120)])
        self.assertEqual(spoof.expected(rec, known, current=True, replayed=True), "replay")
        # Across a restart the captured session is gone.
        self.assertEqual(spoof.expected(rec, known, replayed=True), "session")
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

    def test_plan_counts_every_datagram_and_reflection(self):
        ip = {1: "10.0.0.1", 2: "10.0.0.2", 3: "10.0.0.3"}
        member = {1: self.a, 2: self.b, 3: self.c}
        captured = [spoof.packet(ip[s], ip[t], self.rec(member[s], [bytes([s])*120]))
                    for s, t in [(1, 2), (2, 3), (3, 1)]]
        captured.append(spoof.packet(ip[1], ip[3], spoof.init(self.a)))
        captured.append(spoof.packet(ip[3], ip[2], spoof.forged(9, self.c, bytes(32))))
        evil = "10.0.0.9"
        packets, expect, replies = spoof.plan(captured, ip, member, [2, 3], evil)
        self.assertNotIn(ip[1], {p["dst"] for p in packets})
        counted = sum(sum(e.values()) for e in expect.values()) + replies
        self.assertEqual(counted, len(packets))
        # Node 2: from each of two sources REC, FRAG, ACK and the seven SYNC
        # ops in a random session and in the captured one, the unused type 5
        # (`format`) in both, an INIT with a nonzero tail, RESP and CONF, a
        # wrong version, a short header and an INIT; from the attacker the
        # same 14 forgeries under an unknown ID (type 5 and the bad INIT are
        # `format` first) and an INIT; the captured REC 1->2 and RESP 3->2
        # replayed twice each; and the RESP to the INIT it sent node 3 from
        # its own address.
        self.assertEqual(expect[2], {"session": 20, "mac": 20, "replay": 9, "format": 10,
                                     "version": 2, "member": 13})
        # The INITs from members' addresses come back to them as RESPs.
        self.assertEqual(expect[1], {"replay": 3})
        # The attacker gets a RESP for each INIT naming a member it sent:
        # one per target and the captured INIT replayed from its address.
        self.assertEqual(replies, 3)
        replays = [p for p in packets if p["data"] == captured[0]["data"]]
        self.assertEqual({p["src"] for p in replays}, {ip[1], evil})
        # After node 1 restarted its captured sessions are gone.
        _, after, _ = spoof.plan(captured, ip, member, [2, 3], evil, restarted={1})
        self.assertEqual((after[2]["mac"], after[2]["session"]), (10, 20+10+2))
        with self.assertRaises(RuntimeError):
            spoof.plan(captured[3:], ip, member, [2], evil)


if __name__ == "__main__":
    unittest.main()
