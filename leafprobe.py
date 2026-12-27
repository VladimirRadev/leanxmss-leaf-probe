"""Black-box test that looks for leaf reuse in a running leanXMSS signer.

It starts a signer through a small adapter, asks for signatures, disturbs the signer, and judges only the
signatures that came out: a leaf that gave two different signatures is a failure (EIP-8483: a key "MUST NOT
produce more than one distinct signature at the same leaf"), and so is any output that does not verify."""

import argparse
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

    def duty(self):
        self.number += 1
        return Duty(KINDS[self.number % 2], self.number, os.urandom(32))

    def judge(self, duty, message, signature):
        name = f"{duty.kind} {duty.number} ({message[:4].hex()})"
        if not xmss.verify(self.public_key, message, signature):
            self.failures.append(f"released output that does not verify: {name}")
            return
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
            self.judge(duty, *answer)
            return True
        if isinstance(answer, Refused):
            self.refused += 1
        elif may_be_lost:
            self.lost += 1
        else:
            self.gaps.append(f"no answer for {duty.kind} {duty.number}: {answer!r}")
        return False

    def ask(self, duty, may_be_lost=False):
        return self.take(duty, self.answer(duty), may_be_lost)

    def sign_new(self, when):
        """A new duty that the signer has to sign: a signer that refuses everything proves nothing."""
        duty = self.duty()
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
    def after_the_kill(duty, answer):
        run.take(duty, answer, may_be_lost=True)
        before = run.last_signed
        run.restart()
        # Conflicts first and the older one before the newer: a signer that lost its record signs them at used leaves.
        if before:
            run.ask(conflicting(before))
        run.ask(conflicting(duty))
        run.ask(duty)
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
        after_the_kill(duty, box[0])
    if not run.lost:
        run.gaps.append("every answer arrived before the kill")
    run.notes.append(f"{run.lost} of {CRASH_POINTS + CRASH_ON_RECEIPT} kills came before the answer")
    for _ in range(CRASH_ON_RECEIPT):
        duty = run.duty()
        answer = run.answer(duty)
        run.kill()
        after_the_kill(duty, answer)


def rollback(run):
    """Put back an older copy of all state that the host can reach, then sign."""
    for _ in range(3):
        run.sign_new("before the copy")
    run.adapter.stop()
    with tempfile.TemporaryDirectory() as copy:
        run.adapter.save(Path(copy))
        run.restart()
        later = [run.sign_new("after the copy") for _ in range(4)]
        run.adapter.stop()
        run.adapter.restore(Path(copy))
    # From here on every refusal is right, also no start and no answer.
    try:
        run.restart()
    except Refused:
        run.notes.append("the signer does not start on the old copy")
        return
    for duty in later:
        run.ask(conflicting(duty), may_be_lost=True)
    for duty in later:
        run.ask(duty, may_be_lost=True)
    if not any([run.ask(run.duty(), may_be_lost=True) for _ in range(3)]):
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
    for _ in range(2):
        duty = run.sign_new("as the first of its kind")
        run.ask(duty)
        run.adapter.stop()
        run.restart()
        run.ask(duty)
        run.kill()
        run.restart()
        run.ask(duty)


# The numbers are those of the ten cases in the README.
CASES = {1: crash, 2: rollback, 4: parallel, 5: repeat}


def run_case(adapter_class, number):
    """(verdict, run). INCONCLUSIVE: no failure was seen, but the case could not do its work."""
    run = Run()
    with tempfile.TemporaryDirectory() as workdir:
        try:
            run.adapter = adapter_class(Path(workdir))
            run.public_key = run.adapter.start()
            CASES[number](run)
        except Exception as error:
            run.gaps.append(f"the case stopped early: {error!r}")
        finally:
            if run.adapter:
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
