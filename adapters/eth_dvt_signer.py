"""The adapter between leafprobe and eth-dvt-signer (https://github.com/ratik/eth-dvt-signer), built with
`--features pq`: four local processes that hold one threshold leanXMSS key, any three of them sign.

ETH_DVT_SIGNER_BIN names the directory with the binaries eth-dvt-signer and mpc-admin.

The signer needs an anchor, an append-only store outside the reach of the hosts. Here it is a directory, and save() and
restore() leave it alone, because root on a host cannot rewrite the real one. They copy the data of all four nodes."""

import collections
import hashlib
import itertools
import json
import os
import random
import shutil
import socket
import subprocess
import threading
import time
import urllib.error
import urllib.request

from leafprobe import Refused

LOCAL = urllib.request.build_opener(urllib.request.ProxyHandler({}))    # never through a proxy
NODES = range(4)
SLOTS_PER_EPOCH = 32        # the signer supports no other number
FLOOR = 4                   # after a start the signer signs nothing for slots that began in its first 4 seconds
ROLLED_BACK = 77            # exit code: the anchor shows that the state is an old copy
BEFORE_SKIP = 4             # new duties that all have to be refused after a crash before the approvers help
CEREMONY = "approved.leafprobe"
CHAIN = hashlib.sha256(b"leafprobe").digest()       # genesis validators root of the test chain
FORKS = "phase0 altair bellatrix capella deneb electra fulu gloas heze izar".split()    # all from epoch 0
VERSIONS = [bytes([i, 0, 0, 0x99]) for i in range(len(FORKS))]


def hex0x(data):
    return "0x" + data.hex()


def merkle(*leaves):
    """SSZ hash tree root of a container with these fields: 32-byte roots, integers or booleans."""
    layer = [leaf if isinstance(leaf, bytes) else leaf.to_bytes(32, "little") for leaf in leaves]
    while len(layer) & (len(layer) - 1):
        layer.append(bytes(32))
    while len(layer) > 1:
        layer = [hashlib.sha256(a + b).digest() for a, b in zip(layer[::2], layer[1::2])]
    return layer[0]


def signing_root(object_root, domain, version, chain):
    fork_data_root = merkle(version.ljust(32, b"\0"), chain)
    return merkle(object_root, bytes([domain, 0, 0, 0]) + fork_data_root[:28])


def free_ports():
    """The first of eight free ports in a row, below the range that outgoing connections use."""
    while True:
        base = random.randrange(10240, 32000, 8)
        try:
            for port in range(base, base + 8):
                with socket.socket() as s:
                    s.bind(("127.0.0.1", port))
            return base
        except OSError:
            pass


class EthDvtSigner:
    leaves = 2048           # each crash of all nodes costs up to 65 leaves
    host = ("data",)        # what root on the hosts can roll back

    def __init__(self, workdir):
        self.dir, self.bin = workdir.resolve(), os.environ["ETH_DVT_SIGNER_BIN"]
        self.processes, self.key = [], None
        self.p2p = free_ports()
        self.http = self.p2p + len(NODES)
        self.genesis = int(time.time()) - 24    # slots of one second, and the second epoch begins during start()
        self.floor, self.last_target = 0, 0
        self.last_slot = {"block": 0, "attestation": 0}
        self.requests = {}      # duty number -> (kind of request, slot)
        self.crashed = False
        self.signed, self.skips = collections.Counter(), 0
        self.lock, self.turn = threading.Lock(), itertools.count()
        approver = self.admin("approver-key", "--output", self.dir / "approver.key").strip()
        (self.dir / "approvers.json").write_text(json.dumps({"threshold": 1, "approvers": [approver]}))

    def start(self):
        for i in NODES:
            command = [
                f"{self.bin}/eth-dvt-signer", "--id", i, "--participants", len(NODES), "--data-dir", self.dir / "data",
                "--p2p-port", self.p2p, "--http-port", self.http, "--approvers", self.dir / "approvers.json",
                "--anchor", f"file://{self.dir}/anchor", "--eth-genesis-time", self.genesis,
                "--eth-seconds-per-slot", 1, "--eth-genesis-validators-root", hex0x(CHAIN),
                "--eth-fork-schedule", ",".join(f"{f}={hex0x(v)}@0" for f, v in zip(FORKS, VERSIONS))]
            with open(self.dir / f"node-{i}.log", "ab") as log:
                self.processes.append(subprocess.Popen(list(map(str, command)), stdin=subprocess.DEVNULL, stdout=log,
                                                       stderr=log))
        # anchor_behind means that the anchor knows a newer state. The nodes answer for some seconds before they exit,
        # and that is the time in which an old state could sign, so this counts as started.
        self.wait(lambda i: set(self.get(i, "/status")["readiness"]["reasons"]) <= {"anchor_behind"})
        self.floor = self.slot() + FLOOR
        if not self.key:
            self.make_key()
        self.wait(lambda i: self.slot() > self.floor + 3)     # a few slots in stock, so that sign() does not wait
        return self.key

    def make_key(self):
        nodes = [self.get(i, "/identity")["identity"] for i in NODES]
        self.approved("pq-start", ceremony_id=CEREMONY, participants=nodes, dealer=nodes[0], vrf_depth=10,
                      log_leaves=self.leaves.bit_length() - 1, withdrawal_credentials=hex0x(b"\1" * 32))
        self.wait(lambda i: self.status(i)["installed"])
        self.key = bytes.fromhex(self.status(0)["public_key"][2:])
        self.name = hex0x(bytes(8) + self.key)      # a validator key has 48 bytes
        self.approved("activate", public_key=self.name, genesis_validators_root=hex0x(CHAIN))
        self.wait(lambda i: self.name in self.get(i, "/api/v1/eth2/publicKeys"))

    def stop(self):
        self.end(subprocess.Popen.terminate)

    def kill(self):
        self.crashed = True
        self.end(subprocess.Popen.kill)

    def end(self, how):
        for process in self.processes:
            how(process)
        for process in self.processes:
            process.wait(60)
        self.processes = []

    def save(self, to):
        for name in self.host:
            shutil.copytree(self.dir / name, to / name)

    def restore(self, copy):
        for name in self.host:
            shutil.rmtree(self.dir / name)
            shutil.copytree(copy / name, self.dir / name)

    def sign(self, duty):
        """A block is a block proposal. An attestation is a real one if the epoch has none yet, otherwise a vote of the
        payload timeliness committee, which is not slashable: slashing protection allows one attestation per epoch, and
        an epoch has 32 seconds here."""
        with self.lock:
            new = duty.number not in self.requests
            if new:
                self.assign(duty)
        if not (new and self.crashed):
            return self.request(duty)
        # Each node reserves 64 leaves ahead and never opens the reserved ones after a crash. If all four crashed, the
        # key signs again when its approvers skip these leaves. This is done only after several new duties were refused:
        # each takes the next leaf, so the signer had its chance to sign at leaves that were used before the crash.
        for _ in range(BEFORE_SKIP):
            try:
                return self.request(duty)
            except Refused:
                with self.lock:
                    self.assign(duty)
        self.skip_reserved()
        return self.request(duty)

    def assign(self, duty):
        """Give the duty a slot that has begun, is above the floor and has no duty of this kind yet. The first
        attestation waits for a new epoch, so that every run has a real one."""
        kind, slot = duty.kind, self.slot()
        last = max(self.last_target, self.floor // SLOTS_PER_EPOCH)
        if kind == "attestation" and not self.last_target:
            slot = max(slot, (last + 1) * SLOTS_PER_EPOCH)
        epoch = slot // SLOTS_PER_EPOCH
        if kind == "attestation" and epoch > last:
            self.last_target = epoch
        else:
            slot = self.last_slot[kind] = max(self.last_slot[kind], self.floor) + 1
            kind = "payload vote" if kind == "attestation" else kind
        while self.slot() < slot:
            time.sleep(0.01)
        self.requests[duty.number] = kind, slot

    def notes(self):
        """Lines for the report."""
        lines = ["signed: " + ", ".join(f"{n} x {kind}" for kind, n in sorted(self.signed.items()))]
        if self.skips:
            lines.append(f"{self.skips} times the approvers passed over reserved leaves after a crash")
        return lines

    def request(self, duty):
        kind, slot = self.requests[duty.number]
        epoch, root, zero = slot // SLOTS_PER_EPOCH, hex0x(duty.root), hex0x(bytes(32))
        if kind == "block":
            domain, object_root = 0x00, merkle(slot, 0, bytes(32), bytes(32), duty.root)
            body = {"type": "BLOCK_V2", "beacon_block": {"version": "IZAR", "block_header": {
                "slot": str(slot), "proposer_index": "0", "parent_root": zero, "state_root": zero, "body_root": root}}}
        elif kind == "attestation":
            domain = 0x01
            object_root = merkle(slot, 0, duty.root, merkle(epoch - 1, bytes(32)), merkle(epoch, duty.root))
            body = {"type": "ATTESTATION", "attestation": {
                "slot": str(slot), "index": "0", "beacon_block_root": root,
                "source": {"epoch": str(epoch - 1), "root": zero}, "target": {"epoch": str(epoch), "root": root}}}
        else:
            domain, object_root = 0x0C, merkle(duty.root, slot, True, True)
            body = {"type": "PAYLOAD_ATTESTATION_MESSAGE", "payload_attestation_message": {"version": "IZAR", "data": {
                "beacon_block_root": root, "slot": str(slot), "payload_present": True, "blob_data_available": True}}}
        fork = {"previous_version": hex0x(VERSIONS[-2]), "current_version": hex0x(VERSIONS[-1]), "epoch": "0"}
        message = signing_root(object_root, domain, VERSIONS[-1], CHAIN)
        # With the root in the request, the signer answers 400 if this adapter computed it wrongly.
        body |= {"signingRoot": hex0x(message), "fork_info": {"fork": fork, "genesis_validators_root": hex0x(CHAIN)}}
        deadline = time.monotonic() + 60
        while True:
            node = next(self.turn) % len(NODES)     # another node each time: the hardest situation for a cluster
            try:
                answer = self.get(node, f"/api/v1/eth2/sign/{self.name}", json.dumps(body).encode())
                break
            except urllib.error.HTTPError as error:
                with error:
                    text = f"{error.code} {error.read().decode()}"
                # 412: a protection rule. 503: too few nodes agreed to sign, or overloaded, or not ready. A node that is
                # not ready may sign a moment later, so ask until it does or exits.
                if error.code not in (412, 503):
                    raise RuntimeError(text) from None
                if "not ready" not in text or time.monotonic() > deadline:
                    raise Refused(text) from None
            except OSError:
                if any(process.poll() == ROLLED_BACK for process in self.processes):
                    raise Refused("the nodes ended, because the anchor shows an old copy") from None
                raise
            time.sleep(0.2)
        with self.lock:
            self.signed[kind] += 1
        return message + bytes(8), bytes.fromhex(answer["signature"][2:])

    def skip_reserved(self):
        number = str(self.status(0)["number"])
        leaf = 1 + max(self.get(i, "/status")["anchor"]["leaves_at_start"].get(number, 0) for i in NODES)
        leaf = min(leaf, self.leaves)       # a small key can end inside the reserved ones
        self.crashed = False
        if self.status(0)["next_leaf"] < leaf:
            self.approved("pq-skip", ceremony_id=CEREMONY, leaf=leaf)
            self.wait(lambda i: self.status(i)["next_leaf"] >= leaf)
            self.skips += 1

    def slot(self):
        return int(time.time()) - self.genesis

    def get(self, node, path, body=None):
        request = urllib.request.Request(f"http://127.0.0.1:{self.http + node}{path}", body,
                                         {"Accept": "application/json"})
        with LOCAL.open(request, timeout=90) as answer:
            return json.load(answer)

    def status(self, node):
        return self.get(node, f"/pq/status/{CEREMONY}")

    def wait(self, condition):
        """Until the condition holds on every node."""
        for i in NODES:
            deadline = time.monotonic() + 120
            while True:
                for process in self.processes:
                    if process.poll() is not None:
                        what = f"a node exited with code {process.returncode}"
                        raise Refused(what) if process.returncode == ROLLED_BACK else RuntimeError(what)
                try:
                    if condition(i):
                        break
                except OSError:     # not up yet, or an HTTP status that says not yet
                    pass
                if time.monotonic() > deadline:
                    raise TimeoutError(f"node {i} was not ready in time")
                time.sleep(0.05)

    def admin(self, *arguments):
        done = subprocess.run([f"{self.bin}/mpc-admin", *map(str, arguments)], capture_output=True, text=True)
        if done.returncode:
            raise RuntimeError(f"mpc-admin {arguments[0]}: {done.stderr}")
        return done.stdout

    def approved(self, operation, **request):
        """An operation that needs the signature of the approvers."""
        file = self.dir / f"command-{time.monotonic_ns()}.json"
        nodes = ("--nodes", ",".join(f"127.0.0.1:{self.http + i}" for i in NODES))
        self.admin(*nodes, "draft", operation, "--request", json.dumps(request), "--output", file)
        self.admin("sign", "--command", file, "--key", self.dir / "approver.key", "--yes")
        self.admin(*nodes, "submit", "--command", file)


class AnchorRolledBackToo(EthDvtSigner):
    """A deliberate mistake, and not one of the signer: its anchor is where root on a host can roll it back. Nothing
    shows that the state is old, and used leaves go to new duties."""
    host = ("data", "anchor")
