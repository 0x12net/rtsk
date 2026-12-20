import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from c7_metrics import report


class MetricsTest(unittest.TestCase):
    def test_matches_receiver_and_author_with_unobserved_delivery(self):
        with tempfile.TemporaryDirectory() as directory:
            run = Path(directory)
            (run/"logs").mkdir()
            row = dict(node=1,id="a",retx=3,resources=dict(outgoing=2),snapshot=dict(duration_ms=None))
            (run/"samples").write_text(json.dumps(row)+"\n")
            (run/"logs/job-1-1.log").write_text("".join(
                json.dumps(dict(event="store",author="a",path=f"bench/{i}",t=10))+"\n" for i in range(2)))
            (run/"logs/job-2-1.log").write_text("14000 n1/bench/0 8000 a/bench/0 1048400\n")
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                report(run,run/"samples")
            result = json.loads(output.getvalue())
            self.assertEqual((result["stored"],result["delivered"],result["matched"]),(2,1,1))
            self.assertEqual((result["replication_p99_ms"],result["mqtt_p99_ms"]),(2,4))


if __name__=="__main__":
    unittest.main()
