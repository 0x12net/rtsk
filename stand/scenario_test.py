import tempfile
import unittest
from pathlib import Path
import scenario


class Delivery(unittest.TestCase):
    def test_delivery(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/"log"
            path.write_text("1500 n1/bench/0 1000\n")
            scenario.logs = {2:path}
            scenario.args = scenario.argparse.Namespace(loss=0)
            scenario.check(1,[1],0,1)
            with self.assertRaises(RuntimeError):
                scenario.check(1,[1],0,.1)
            with self.assertRaises(RuntimeError):
                scenario.check(2,[1],0)


if __name__ == "__main__":
    unittest.main()
