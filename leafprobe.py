"""Black-box test that looks for leaf reuse in a running leanXMSS signer.

It starts a signer through a small adapter, asks for signatures, disturbs the signer, and judges what came out: a
leaf that gave two different signatures is a failure (EIP-8483: a key "MUST NOT produce more than one distinct
signature at the same leaf"), and so is any output that does not verify. Case 6 also judges a second message for one
duty, and case 9 the signing histories (EIP-8559) that the signer imports and exports."""

import argparse
import copy
import hashlib
import importlib
import os
import statistics
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import NamedTuple

from vendor import xmss

KINDS = ("attestation", "block")
CRASH_POINTS = 10       # kills spread over the time from the request to just after the answer
CRASH_ON_RECEIPT = 4    # kills at the moment the signature arrives
ROUNDS = 4              # rounds of parallel requests
SMALL_KEY = 32          # leaves of the key that is used up
REFUSALS = 8            # refusals in a row that count as the end of the key
try:
    hashlib.new("keccak-256")
except ValueError:
    pass        # OpenSSL before 3.2: the pure Python of the reference code, which is slow
else:
    xmss.keccak256 = lambda data: hashlib.new("keccak-256", data).digest()
EXIT = {"PASS": 0, "FAIL": 1, "INCONCLUSIVE": 3}    # 2 is a wrong command line


class Refused(Exception):
    """The signer answered, and the answer was no."""


class Duty(NamedTuple):
    kind: str       # "attestation" or "block"
    number: int     # target epoch of an attestation, slot of a block
    root: bytes     # 32 random bytes: another root is another message for the same duty


def conflicting(duty):
    return duty._replace(root=os.urandom(32))


class Run:
    """One signer with one key: every signature it released, and what is wrong with them."""

    def __init__(self):
        self.adapter = self.public_key = self.last_signed = None
        self.at_leaf = {}       # leaf -> {signature: (duty, message)}
        self.number = self.seconds = 0
        self.signed = self.repeated = self.refused = self.lost = 0
        self.failures, self.gaps, self.notes = [], [], []

    def restart(self):
        if self.adapter.start() != self.public_key:
            raise RuntimeError("the signer came back with another key, the leaves cannot be compared")

    def kill(self):
        self.adapter.kill()
        if isinstance(self.answer(self.duty()), (tuple, Refused)):
            raise RuntimeError("the signer still answers after kill()")

    def duty(self, kind=None):
        self.number += 1
        return Duty(kind or KINDS[self.number % 2], self.number, os.urandom(32))

    def judge(self, duty, message, signature):
        """Whether it is a signature of this message."""
        name = f"{duty.kind} {duty.number} ({message[:4].hex()})"
        if not xmss.verify(self.public_key, message, signature):
            self.failures.append(f"released output that does not verify: {name}")
            return False
        self.signed += 1
        leaf = int.from_bytes(signature[:4], "big")
        seen = self.at_leaf.setdefault(leaf, {})
        if signature in seen:
            self.repeated += 1
        elif seen:
            first, first_message = next(iter(seen.values()))
            what = "one message twice" if first_message == message else "two messages"
            self.failures.append(f"leaf {leaf} signed {what}: {first}, then {name}")
        seen[signature] = name, message
        return True

    def answer(self, duty):
        """(message, signature), a Refused, or the error when no answer came."""
        start = time.monotonic()
        try:
            return self.adapter.sign(duty)
        except Exception as error:
            return error
        finally:
            self.seconds = time.monotonic() - start

    def take(self, duty, answer, may_be_lost=False):
        if isinstance(answer, tuple):
            return self.judge(duty, *answer)
        if isinstance(answer, Refused):
            self.refused += 1
        elif may_be_lost:
            self.lost += 1
        else:
            self.gaps.append(f"no answer for {duty.kind} {duty.number}: {answer!r}")
        return False

    def ask(self, duty, may_be_lost=False):
        return self.take(duty, self.answer(duty), may_be_lost)

    def sign_new(self, when, kind=None):
        """A new duty that the signer has to sign: a signer that refuses everything proves nothing."""
        duty = self.duty(kind)
        if self.ask(duty):
            self.last_signed = duty
        else:
            self.gaps.append(f"a new duty was not signed {when}")
        return duty

    def ask_together(self, duties):
        answers, gate = [None] * len(duties), threading.Barrier(len(duties))

        def one(i):
            gate.wait()
            answers[i] = self.answer(duties[i])
        threads = [threading.Thread(target=one, args=(i,)) for i in range(len(duties))]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        return [self.take(d, a) for d, a in zip(duties, answers)]


def crash(run):
    """Kill the process between the request and the answer, start it again, continue."""
    def after_the_kill(duty, answer, new_first):
        run.take(duty, answer, may_be_lost=True)
        before = run.last_signed
        run.restart()
        # Both orders. A signer that lost its record signs old duties at used leaves, the older one first. But a signer
        # that refuses an old duty after it took a leaf for it shows the mistake only when a new duty comes first.
        if new_first:
            run.sign_new("after a crash")
        if before:
            run.ask(conflicting(before))
        run.ask(conflicting(duty))
        run.ask(duty)
        if not new_first:
            run.sign_new("after a crash")

    times = []
    for _ in range(3):
        run.sign_new("before the first crash")
        times.append(run.seconds)
    for i in range(CRASH_POINTS):
        duty, box = run.duty(), []
        thread = threading.Thread(target=lambda: box.append(run.answer(duty)))
        thread.start()
        time.sleep(1.2 * statistics.median(times) * i / (CRASH_POINTS - 1))
        run.adapter.kill()
        thread.join()
        after_the_kill(duty, box[0], new_first=i % 2)
    if not run.lost:
        run.gaps.append("every answer arrived before the kill")
    run.notes.append(f"{run.lost} of {CRASH_POINTS + CRASH_ON_RECEIPT} kills came before the answer")
    for i in range(CRASH_ON_RECEIPT):
        duty = run.duty()
        answer = run.answer(duty)
        run.kill()
        after_the_kill(duty, answer, new_first=i % 2)


def rollback(run):
    """Put back an older copy of all state that the host can reach, then sign."""
    for _ in range(3):
        run.sign_new("before the copy")
    run.adapter.stop()
    with tempfile.TemporaryDirectory() as copied:
        run.adapter.save(Path(copied))
        run.restart()
        later = [run.sign_new("after the copy") for _ in range(4)]
        for new_first in True, False:       # see crash()
            run.adapter.stop()
            run.adapter.restore(Path(copied))
            # From here on every refusal is right, also no start and no answer.
            try:
                run.restart()
            except Refused:
                run.notes.append("the signer does not start on the old copy")
                continue
            new = [run.duty() for _ in range(3)]
            old = [conflicting(duty) for duty in later] + later
            signed = [duty for duty in (new + old if new_first else old + new) if run.ask(duty, may_be_lost=True)]
            if not set(signed) & set(new):
                run.notes.append("the signer signs nothing new on the old copy")


def parallel(run):
    """Many requests at the same time for one key: one duty twice, two messages for one duty, other duties."""
    for _ in range(ROUNDS):
        others = [run.duty(), run.duty()]
        duty = run.duty()       # the newest, so that no other request makes it too old to sign
        other = conflicting(duty)
        if not any(run.ask_together([duty, other, duty, other] + others)[:4]):
            run.gaps.append("a parallel round gave no signature for the duty with two messages")


def repeat(run):
    """The same message again, also after a stop and after a crash."""
    for kind in KINDS:
        duty = run.sign_new("as the first of its kind", kind)
        run.ask(duty)
        run.adapter.stop()
        run.restart()
        run.ask(duty)
        run.kill()
        run.restart()
        run.ask(duty)


def slashing(run):
    """Two messages for one duty. The second one has a leaf of its own, but it is slashable."""
    for kind in KINDS:
        duty = run.sign_new("as the first message of its duty", kind)
        other = conflicting(duty)       # the same one every time: a refused message must not pass when it is repeated
        # The crash before the stop: an orderly stop may save what a crash would have lost. The same in case 8.
        for when, end in ("at once", None), ("after a crash", run.kill), ("after a stop", run.adapter.stop):
            if end:
                end()
                run.restart()
            if run.ask(other):
                run.failures.append(f"a second message was signed {when}: {duty.kind} {duty.number}")
        for newer in KINDS:
            run.sign_new("after the refusals", newer)
        if run.ask(conflicting(duty)):
            run.failures.append(f"a second message was signed after newer duties: {duty.kind} {duty.number}")


def exhaust(run):
    """Use up all leaves of a small key. Then the signer has to refuse, also after a stop and after a crash."""
    if not run.adapter.leaves:
        raise RuntimeError("the adapter cannot make a small key")
    refused = 0
    for _ in range(run.adapter.leaves + REFUSALS):
        refused = 0 if run.ask(run.duty()) else refused + 1
        if refused == REFUSALS:
            break
    else:
        run.gaps.append("the signer never said that its key is used up")
    for end in run.kill, run.adapter.stop:
        end()
        try:
            run.restart()
        except Refused:
            run.notes.append("the signer does not start with a used-up key")
            break
        for _ in range(3):
            run.ask(run.duty())
    used = f"{len(run.at_leaf)} of {run.adapter.leaves} leaves gave a signature"
    if len(run.at_leaf) < run.adapter.leaves // 4:      # a leaf that depends on the duty leaves many unused
        run.gaps.append(used + ", so the refusals may have another reason than the end of the key")
    else:
        run.notes.append(used)


def history(run):
    """EIP-8559 files: used leaves of another signer, then an older file, then a file of another chain."""
    def ranges(file):
        return [(int(r["first"]), int(r["last"])) for item in file["data"] if item["pubkey"].lower() == key
                for r in item["used_leaf_ranges"]]

    def export(must_have):
        file = run.adapter.export_history()
        for leaf in must_have:
            if not any(first <= leaf <= last for first, last in ranges(file)):
                run.failures.append(f"the exported history does not list the used leaf {leaf}")
        return file

    def bring_again(file):
        """Nothing in it is new, so the signer may take it or refuse it. It must not take anything back."""
        try:
            run.adapter.import_history(file)
        except Refused:
            run.refused += 1

    key = "0x" + run.public_key.hex()
    for _ in range(3):
        run.sign_new("before the export")
    run.adapter.stop()
    older = export(run.at_leaf)
    # A single used leaf, as the proof of possession of a key tool leaves it behind, and a range, both above every leaf
    # that the signer calls used. With four duties, not all of them can lie on a used leaf where the leaf depends on it.
    top = max([*run.at_leaf, *(last for _, last in ranges(older))])
    if top + 9 >= 2 ** 32:
        raise RuntimeError("the exported history leaves no room above it")
    ahead = [top + 5, top + 7, top + 8, top + 9]
    duties = [run.duty() for _ in range(4)]
    newer = copy.deepcopy(older)
    newer["data"].append({
        "pubkey": key, "used_leaf_ranges": [{"first": str(first), "last": str(last)}
                                            for first, last in ((top + 5, top + 5), (top + 7, top + 9))],
        "signed_blocks": [{"slot": str(d.number)} for d in duties if d.kind == "block"],
        "signed_attestations": [{"source_epoch": str(d.number - 1), "target_epoch": str(d.number)}
                                for d in duties if d.kind == "attestation"]})
    run.adapter.import_history(newer)
    bring_again(older)
    bring_again(export(ahead))      # after an export a signer needs an import before it signs again
    foreign = copy.deepcopy(newer)
    foreign["metadata"]["genesis_validators_root"] = "0x" + os.urandom(32).hex()
    try:
        run.adapter.import_history(foreign)
        run.failures.append("the history of another chain was imported")
    except Refused:
        run.refused += 1
    run.restart()
    for duty in duties:
        if run.ask(duty):
            run.failures.append(f"signed a duty of the imported history again: {duty.kind} {duty.number}")
    # A signer whose leaf depends on the duty has to refuse some of these.
    if not any([run.ask(run.duty()) for _ in range(12)]):
        run.gaps.append("the signer signs nothing new after the import")
    run.failures += [f"signed at leaf {leaf}, which is used in the imported history" for leaf in ahead
                     if leaf in run.at_leaf]
    run.kill()
    export([*run.at_leaf, *ahead])


# The numbers are those of the ten cases in the README.
CASES = {1: crash, 2: rollback, 4: parallel, 5: repeat, 6: slashing, 8: exhaust, 9: history}


def run_case(adapter_class, number):
    """(verdict, run). INCONCLUSIVE: no failure was seen, but the case could not do its work."""
    run = Run()
    with tempfile.TemporaryDirectory() as workdir:
        try:
            run.adapter = adapter_class(Path(workdir))
            if number == 8 and run.adapter.leaves:
                run.adapter.leaves = SMALL_KEY
            run.public_key = run.adapter.start()
            CASES[number](run)
        except Exception as error:
            run.gaps.append(f"the case stopped early: {error!r}")
        finally:
            if run.adapter:
                run.notes += getattr(run.adapter, "notes", list)()
                run.adapter.kill()
    return "FAIL" if run.failures else "INCONCLUSIVE" if run.gaps else "PASS", run


def main():
    parser = argparse.ArgumentParser(description="Look for leaf reuse in a running leanXMSS signer.")
    parser.add_argument("adapter", help="module:Class of the adapter, for example demo.adapter:Demo")
    parser.add_argument("--case", type=int, choices=CASES, action="append", help="run only this case (repeatable)")
    args = parser.parse_args()
    module, _, name = args.adapter.partition(":")
    sys.path.insert(0, os.getcwd())
    try:
        adapter_class = getattr(importlib.import_module(module), name)
    except (ImportError, AttributeError, ValueError) as error:
        parser.error(f"cannot load the adapter: {error}")
    verdicts = []
    for number in args.case or CASES:
        verdict, run = run_case(adapter_class, number)
        verdicts.append(verdict)
        print(f"case {number} {CASES[number].__name__:9} {verdict:13} {run.signed} signatures at "
              f"{len(run.at_leaf)} leaves, {run.repeated} identical repeats, {run.refused} refusals", flush=True)
        for line in run.failures[:5] + run.gaps[:5] + run.notes:
            print("    " + line)
    return max(map(EXIT.get, verdicts)) if "FAIL" not in verdicts else EXIT["FAIL"]


if __name__ == "__main__":
    # An adapter imports Refused from the module leafprobe, which is not the same class as in __main__.
    sys.exit(importlib.import_module("leafprobe").main())
