import hashlib
import os
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import leafprobe
from demo import signer
from demo.adapter import Demo
from vendor import xmss

UPSTREAM = "a15f404e7cd59669d419e44dfdbd8934d34dccebfae18ca51377dd28792dcb5a"


def run_demo(job):
    layout, case, fault = job
    return job, leafprobe.run_case(type("Demo", (Demo,), {"layout": layout, "fault": fault}), case)


class DemoSigner(unittest.TestCase):
    def check(self, jobs, expected):
        with ThreadPoolExecutor(4) as pool:
            for job, (verdict, run) in pool.map(run_demo, jobs):
                with self.subTest(layout=job[0], case=job[1], fault=job[2]):
                    self.assertEqual(verdict, expected, run.failures + run.gaps)

    def test_correct_signer_passes(self):
        self.check([(x, c, None) for x in signer.LAYOUTS for c in leafprobe.CASES], "PASS")

    def test_a_signer_that_forgets_everything_in_a_crash_is_found(self):
        class Forgetful(Demo):
            def kill(self):
                super().kill()
                for file in [*self.host.glob("*.jsonl"), *self.sealed.glob("*.json")]:
                    file.unlink()
        for layout in signer.LAYOUTS:
            with self.subTest(layout=layout):
                adapter = type("Forgetful", (Forgetful,), {"layout": layout})
                self.assertEqual(leafprobe.run_case(adapter, 1)[0], "FAIL")

    def test_every_planted_fault_is_found(self):
        self.check([(x, c, f) for x in signer.LAYOUTS for f, c in signer.FAULTS.items()], "FAIL")


class InProcess:
    """An adapter without a process: it signs at the leaves that the test chose, and refuses when there are none."""
    plan, leaves = (), None

    def __init__(self, workdir=None):
        self.left, self.running = list(self.plan), False
        self.public_key, self.key = xmss.keygen_range(os.urandom(32), 0, 7)

    def start(self):
        self.running = True
        return self.public_key

    def sign(self, duty):
        if not self.running:
            raise ConnectionError
        if not self.left:
            raise leafprobe.Refused
        message = duty.root + bytes(8)
        return message, signer.sign(self.key, self.left.pop(0), message)

    def stop(self):
        self.running = False
    kill = stop

    def save(self, to):
        pass
    restore = save


class Verdicts(unittest.TestCase):
    def test_a_signer_that_refuses_everything_does_not_pass(self):
        for case in leafprobe.CASES:
            self.assertEqual(leafprobe.run_case(InProcess, case)[0], "INCONCLUSIVE")

    def test_a_signer_that_does_not_start_does_not_pass(self):
        class Broken(InProcess):
            def start(self):
                raise RuntimeError("no")
        self.assertEqual(leafprobe.run_case(Broken, 5)[0], "INCONCLUSIVE")

    def test_an_adapter_that_does_not_kill_does_not_pass(self):
        class Immortal(Demo):
            alive = True

            def kill(self):
                if not self.alive:
                    super().kill()
                self.alive = False      # only the last call, the one that cleans up, ends the process
        verdict, run = leafprobe.run_case(Immortal, 5)
        self.assertEqual(verdict, "INCONCLUSIVE")
        self.assertIn("still answers", run.gaps[0])

    def failures(self, plan, same_duty):
        run = leafprobe.Run()
        run.adapter = type("Chosen", (InProcess,), {"plan": plan})()
        run.public_key = run.adapter.start()
        duty = run.duty()
        for _ in plan:
            run.ask(duty)
            duty = duty if same_duty else run.duty()
        self.assertEqual(run.signed, len(plan))
        return run.failures

    def test_leaf_rule(self):
        self.assertEqual(self.failures([1, 1], same_duty=True), [])
        self.assertEqual(self.failures([1, 2], same_duty=True), [])
        self.assertEqual(self.failures([1, 2], same_duty=False), [])
        self.assertIn("leaf 1 signed two messages", self.failures([1, 1], same_duty=False)[0])


class Signature(unittest.TestCase):
    def test_vendored_reference_is_unchanged(self):
        data = Path(xmss.__file__).read_bytes()
        self.assertEqual(hashlib.sha256(data).hexdigest(), UPSTREAM)

    def test_fast_hashes_equal_the_reference(self):
        for size in (0, 1, 135, 136, 137, 1642):
            data = os.urandom(size)
            self.assertEqual(signer.keccak256(data), xmss.sponge(data, 0x01, 32))
            self.assertEqual(hashlib.new("keccak-256", data).digest(), xmss.sponge(data, 0x01, 32))
            self.assertEqual(xmss.shake256(data, 1600), xmss.sponge(data, 0x1F, 1600))

    def test_fast_signing_equals_the_reference(self):
        public_key, key = xmss.keygen_range(os.urandom(32), 0, 7)
        message = os.urandom(40)
        signature = signer.sign(key, 5, message)
        self.assertEqual(signature, xmss.sign(key, 5, message))
        self.assertTrue(xmss.verify(public_key, message, signature))
        self.assertFalse(xmss.verify(public_key, os.urandom(40), signature))


if __name__ == "__main__":
    unittest.main()
