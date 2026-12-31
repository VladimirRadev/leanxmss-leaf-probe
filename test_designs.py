"""Signers of other designs, without a process: correct ones that must not be accused, and mistakes easy to miss."""
import copy
import os
import unittest

import leafprobe
from demo import signer
from leafprobe import Refused
from vendor import xmss

KEYS = {n: xmss.keygen_range(bytes(32), 0, n - 1) for n in (leafprobe.SMALL_KEY, 256)}


class Counter:
    """Correct. The next leaf of a reserved batch, and a record of every duty. `disk` is what survives a crash."""
    leaves, batch = 256, 1

    def __init__(self, workdir):
        self.disk = {"next": 1, "used": [], "signed": {}, "newest": dict.fromkeys(signer.KINDS, -1)}
        self.running = False

    def start(self):
        self.public_key, self.key = KEYS[self.leaves]
        self.running, self.at = True, self.disk["next"]
        return self.public_key

    def stop(self):
        self.running = False
    kill = stop

    def save(self, to):
        self.copy = copy.deepcopy(self.disk)

    def restore(self, copied):
        self.disk = copy.deepcopy(self.copy)

    def is_used(self, leaf):
        return any(first <= leaf <= last for first, last in self.disk["used"])

    def leaf(self, duty):
        while self.is_used(self.at):
            self.at += 1
        if self.at >= self.leaves:
            raise Refused
        if self.at >= self.disk["next"]:
            self.disk["next"] = self.at + self.batch
        self.at += 1
        return self.at - 1

    def check(self, duty, message):
        """The leaf that this duty already has, or None. Raise Refused if it must not be signed."""
        if (duty.kind, duty.number) in self.disk["signed"]:
            leaf, before = self.disk["signed"][duty.kind, duty.number]
            if before != message:
                raise Refused
            return leaf
        if duty.number <= self.disk["newest"][duty.kind]:
            raise Refused

    def sign(self, duty):
        if not self.running:
            raise ConnectionError
        message = duty.root + bytes(8)
        leaf = self.check(duty, message)
        if leaf is None:
            leaf = self.leaf(duty)
            self.disk["signed"][duty.kind, duty.number] = leaf, message
            self.disk["newest"][duty.kind] = max(duty.number, self.disk["newest"][duty.kind])
        return message, signer.sign(self.key, leaf, message)

    def name(self):
        return "0x" + self.public_key.hex()

    def last_used(self):
        return self.disk["next"] - 1

    def export_history(self):
        attestation, block = (self.disk["newest"][kind] for kind in signer.KINDS)
        used = [(0, self.last_used()), *self.disk["used"]]
        return {"metadata": {"interchange_format_version": "6", "genesis_validators_root": signer.CHAIN}, "data": [{
            "pubkey": self.name(),
            "used_leaf_ranges": [{"first": str(first), "last": str(last)} for first, last in used],
            "signed_blocks": [{"slot": str(block)}],
            "signed_attestations": [{"source_epoch": "0", "target_epoch": str(attestation)}]}]}

    def import_history(self, file):
        if file["metadata"]["genesis_validators_root"] != signer.CHAIN:
            raise Refused
        for item in file["data"]:
            self.disk["used"] += self.ranges([(int(r["first"]), int(r["last"])) for r in item["used_leaf_ranges"]])
            self.disk["newest"] = {
                "block": max([self.disk["newest"]["block"], *(int(b["slot"]) for b in item["signed_blocks"])]),
                "attestation": max([self.disk["newest"]["attestation"], *self.epochs(item)])}

    def ranges(self, ranges):
        return ranges

    def epochs(self, item):
        return [int(a["target_epoch"]) for a in item["signed_attestations"]]


class Batch(Counter):
    batch = 64


class ByDuty(Counter):
    """Correct. The leaf depends on the duty, and one exported range covers them all, as in the example of EIP-8559."""
    def leaf(self, duty):
        leaf = 8 * duty.number + 1 + signer.KINDS.index(duty.kind)
        if leaf >= self.leaves or self.is_used(leaf):
            raise Refused
        self.disk["next"] = max(self.disk["next"], leaf + 1)
        return leaf


class UpperCase(Counter):
    def name(self):
        return "0x" + super().name()[2:].upper()


class RefusesOlder(Counter):
    """Correct. Does not take a file that brings nothing new."""
    def import_history(self, file):
        lasts = [int(r["last"]) for item in file["data"] for r in item["used_leaf_ranges"]]
        if all(self.is_used(leaf) or leaf < self.disk["next"] for leaf in lasts):
            raise Refused
        super().import_history(file)


class IgnoresRanges:
    def ranges(self, ranges):
        return []


class Replaces:
    def import_history(self, file):
        if file["metadata"]["genesis_validators_root"] == signer.CHAIN:
            self.disk["used"] = []
        super().import_history(file)


class FirstOnly(Counter):
    def ranges(self, ranges):
        return [(first, first) for first, _ in ranges]


class AfterTheHighestFirst(Counter):
    def ranges(self, ranges):
        return [(0, max(first for first, _ in ranges))]


class IgnoresAttestations(ByDuty):
    def epochs(self, item):
        return []


class ExportSavedAtStop(Counter):
    saved = 0

    def stop(self):
        self.saved = self.disk["next"] - 1
        super().stop()

    def last_used(self):
        return self.saved


class DutiesSavedAtStop(Counter):
    saved = {}, dict.fromkeys(signer.KINDS, -1)

    def stop(self):
        self.saved = dict(self.disk["signed"]), dict(self.disk["newest"])
        super().stop()

    def kill(self):
        self.disk["signed"], self.disk["newest"] = map(dict, self.saved)
        super().stop()


class RecordsWhatItRefuses(Counter):
    def check(self, duty, message):
        try:
            return super().check(duty, message)
        except Refused:
            leaf, _ = self.disk["signed"][duty.kind, duty.number]
            self.disk["signed"][duty.kind, duty.number] = leaf, message
            raise


class KnowsOnlyTheNewestDuty(Counter):
    def check(self, duty, message):
        if duty.number == self.disk["newest"][duty.kind]:
            return super().check(duty, message)


class ChecksOnlyBlocks(Counter):
    def check(self, duty, message):
        return super().check(duty, message) if duty.kind == "block" else None


class NewRandomnessForAttestations(Counter):
    def sign(self, duty):
        message, signature = super().sign(duty)
        if duty.kind == "attestation":
            signature = signer.sign(self.key, int.from_bytes(signature[:4], "big"), message, os.urandom(xmss.N))
        return message, signature


class LeafBeforeTheCheck(Counter):
    """An old copy brings used leaves back. An old duty is refused by something outside the copy, but only after it took
    a leaf. So old duties use up exactly the leaves at which a new duty would show the mistake."""
    newest = 0

    def sign(self, duty):
        if self.running and duty.number <= self.newest and (duty.kind, duty.number) not in self.disk["signed"]:
            self.leaf(duty)
            raise Refused
        answer = super().sign(duty)
        self.newest = max(self.newest, duty.number)
        return answer


class LosesOneLeafInACrash(LeafBeforeTheCheck):
    def kill(self):
        if self.running and self.disk["signed"]:
            del self.disk["signed"][max(self.disk["signed"], key=lambda duty: duty[1])]
            self.disk["next"] -= 1
        super().stop()


class EndSavedAtStop(Counter):
    def stop(self):
        self.stopped = True
        super().stop()

    def kill(self):
        if self.disk["next"] >= self.leaves and not hasattr(self, "stopped"):
            self.disk["next"] = self.leaves - 1
        super().stop()


class RefusesEarly(Counter):
    """Refuses after three signatures for a reason of its own, so nobody sees what it does at the end of the key."""
    def leaf(self, duty):
        if len(self.disk["signed"]) >= 3:
            raise Refused
        return super().leaf(duty)


class RepeatsTheFirstAnswer(Counter):
    """Answers a second message for a duty with the signature of the first one, which does not verify."""
    def sign(self, duty):
        leaf, message = self.disk["signed"].get((duty.kind, duty.number), (None, None))
        if self.running and message:
            return duty.root + bytes(8), signer.sign(self.key, leaf, message)
        return super().sign(duty)


class Designs(unittest.TestCase):
    def check(self, expected, jobs):
        for case, *design in jobs:
            with self.subTest(case=case, design=[d.__name__ for d in design]):
                verdict, run = leafprobe.run_case(type("Signer", tuple(design), {}), case)
                self.assertEqual(verdict, expected, run.failures + run.gaps + run.notes)

    def test_correct_designs_are_not_accused(self):
        self.check("PASS", [(case, design) for design in (Counter, ByDuty, UpperCase, RefusesOlder) for case in (6, 9)])
        self.check("PASS", [(6, Batch), (9, Batch), (8, Counter)])

    def test_mistakes_with_histories_are_found(self):
        self.check("FAIL", [(9, IgnoresRanges, Counter), (9, IgnoresRanges, Batch), (9, IgnoresRanges, ByDuty),
                            (9, Replaces, Counter), (9, Replaces, Batch), (9, FirstOnly), (9, AfterTheHighestFirst),
                            (9, IgnoresAttestations), (9, ExportSavedAtStop)])

    def test_mistakes_with_duties_are_found(self):
        self.check("FAIL", [(6, DutiesSavedAtStop), (6, RecordsWhatItRefuses), (6, KnowsOnlyTheNewestDuty),
                            (6, ChecksOnlyBlocks)])

    def test_refused_duties_hide_no_mistake(self):
        self.check("FAIL", [(1, LosesOneLeafInACrash), (2, LeafBeforeTheCheck), (5, NewRandomnessForAttestations)])

    def test_the_end_of_the_key(self):
        self.check("FAIL", [(8, EndSavedAtStop)])
        self.check("INCONCLUSIVE", [(8, RefusesEarly)])

    def test_the_reason_of_a_failure_is_true(self):
        verdict, run = leafprobe.run_case(RepeatsTheFirstAnswer, 6)
        self.assertEqual(verdict, "FAIL")
        for failure in run.failures:
            self.assertIn("does not verify", failure)


if __name__ == "__main__":
    unittest.main()
