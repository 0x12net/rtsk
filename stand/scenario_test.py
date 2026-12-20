import tempfile
import unittest
from unittest.mock import patch
from types import SimpleNamespace
import stand
from pathlib import Path
import scenario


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


if __name__ == "__main__":
    unittest.main()
