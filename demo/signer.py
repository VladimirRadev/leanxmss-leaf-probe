"""A small leanXMSS signer to try leafprobe on. For demonstration only: never give it a real key.

It keeps two directories. `host` is what root on the machine can copy and put back: the record of what was
signed. `sealed` stands for a secure element with a counter that only goes up: the seed, and the highest duty
and leaf ever used. Here it is only another directory, so nothing in this file protects a key. The order of
its writes covers a killed process, not a power cut and not two processes on the same directories.

`--fault` plants one known mistake."""

import argparse
import contextlib
import hashlib
import json
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from vendor import xmss  # noqa: E402

# Each planted mistake and the case of leafprobe that has to find it.
FAULTS = {
    "record-after-release": 1,  # record and counter reach the disk 50 ms after the signature left
    "record-in-memory": 1,      # record and counter never reach the disk
    "no-rollback-check": 2,     # the counter lies next to the record, so an old copy brings back both
    "no-lock": 4,               # two requests can pass the check before either is recorded
    "fresh-randomness": 5,      # a repeated message is signed again with a new randomizer
    "damaged-output": 5,        # a wrong signature is released without a check
    "no-duty-check": 6,         # a second message for a duty is signed
    "wrap-around": 8,           # after the last leaf the signer uses leaves from the beginning again
    "import-replaces": 9,       # the used leaves of an older history replace those of a newer one
    "import-leaves-only": 9,    # the blocks and attestations of a history are not read
    "import-any-chain": 9,      # the chain of a history is not compared
}
KINDS = ("attestation", "block")
LAYOUTS = ("counter", "by-duty")    # the next unused leaf, or a leaf that depends on the duty
CHAIN = "0x" + "11" * 32        # the genesis validators root of the only chain this signer knows

try:
    KECCAK = hashlib.new("keccak-256")
except ValueError:
    sys.exit("the demo signer needs a Python built with OpenSSL 3.2 or newer (hashlib.new('keccak-256'))")


def keccak256(data):
    h = KECCAK.copy()
    h.update(data)
    return h.digest()


# The reference code hashes in pure Python. Same functions, about 100 times faster.
xmss.keccak256 = keccak256
xmss.shake256 = lambda data, length: hashlib.shake_256(data).digest(length)
DIGIT_SUM = bytes(sum(b >> s & 3 for s in (0, 2, 4, 6)) for b in range(256))


def sign(sk, leaf, message, randomizer=None):
    """xmss.sign with a faster search for the randomizer, and optionally another first randomizer."""
    S, P, prf, root, first, last, levels, surrogate = sk
    end = P + root + xmss.FRAME + message + xmss.be32(leaf)
    r = int.from_bytes(randomizer or keccak256(prf + P + xmss.FRAME + message + xmss.be32(leaf))[:xmss.N], "big")
    while sum(keccak256(r.to_bytes(xmss.N, "big") + end)[:xmss.N].translate(DIGIT_SUM)) != xmss.T:
        r = (r + 1) % 2 ** (8 * xmss.N)
    R = r.to_bytes(xmss.N, "big")
    starts, x = xmss.wots_secrets(P, S, leaf), xmss.digits(P, root, leaf, message, R)
    values = [xmss.chain(P, leaf, i, starts[i], 0, x[i]) for i in range(xmss.V)]
    path = [levels[z][leaf >> z ^ 1] if leaf >> z ^ 1 < len(levels[z]) else surrogate(z, leaf >> z ^ 1)
            for z in range(xmss.H)]
    return xmss.be32(leaf) + R + b"".join(values) + b"".join(path)


def write(path, data, flags):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | flags, 0o600)
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)


class Signer:
    def __init__(self, host, sealed, layout, leaves, fault=None):
        self.layout, self.leaves, self.fault = layout, leaves, fault
        self.lock = contextlib.nullcontext() if fault == "no-lock" else threading.Lock()
        host.mkdir(parents=True, exist_ok=True)
        sealed.mkdir(parents=True, exist_ok=True)
        self.record_file = host / "record.jsonl"
        self.mark_file = (host if fault == "no-rollback-check" else sealed) / "mark.json"
        seed_file = sealed / "seed"
        if not seed_file.exists():
            write(seed_file, os.urandom(32), os.O_EXCL)
        self.public_key, self.sk = xmss.keygen_range(seed_file.read_bytes(), 0, leaves - 1)

        self.record = {}        # (kind, number) -> (leaf, message)
        if self.record_file.exists():
            lines = self.record_file.read_bytes().splitlines(keepends=True)
            if lines and not lines[-1].endswith(b"\n"):     # cut off by a crash, so its signature never left
                os.truncate(self.record_file, sum(map(len, lines[:-1])))
                lines.pop()
            for kind, number, leaf, message in map(json.loads, lines):
                self.record[kind, number] = leaf, bytes.fromhex(message)
        # The highest number of each kind and the highest leaf. Leaf 0 is taken by the proof of possession.
        # `used` are the ranges of leaves of imported histories.
        self.mark = dict.fromkeys(KINDS, -1) | {"leaf": 0, "used": []}
        if self.mark_file.exists():
            self.mark = json.loads(self.mark_file.read_bytes())

    def save(self, mark, line=None):
        """The mark first: a kill in between costs one leaf and one duty, and does not free a used leaf."""
        new = self.mark_file.with_suffix(f".{threading.get_ident()}")
        try:
            write(new, json.dumps(mark).encode(), os.O_TRUNC)
            os.replace(new, self.mark_file)
            if line:
                write(self.record_file, json.dumps(line).encode() + b"\n", os.O_APPEND)
        except OSError as error:        # what is on the disk is unknown now, so do not go on from memory
            print("cannot save, stopping:", error, file=sys.stderr, flush=True)
            os._exit(1)

    def is_used(self, leaf):
        return any(first <= leaf <= last for first, last in self.mark["used"])

    def export(self):
        """EIP-8559. All leaves up to the highest one count as used, and only the newest duties are named. The source
        epoch is made up, because a duty of this demo has none."""
        used = [[0, self.mark["leaf"]], *self.mark["used"]]
        attestation, block = (self.mark[kind] for kind in KINDS)
        return {"metadata": {"interchange_format_version": "6", "genesis_validators_root": CHAIN}, "data": [{
            "pubkey": "0x" + self.public_key.hex(),
            "used_leaf_ranges": [{"first": str(first), "last": str(last)} for first, last in used],
            "signed_blocks": [{"slot": str(block)}] if block >= 0 else [],
            "signed_attestations": [{"source_epoch": str(max(attestation - 1, 0)), "target_epoch": str(attestation)}]
            if attestation >= 0 else []}]}

    def import_(self, file):
        if file["metadata"]["interchange_format_version"] != "6":
            raise PermissionError("not a history of leanXMSS keys")
        if file["metadata"]["genesis_validators_root"] != CHAIN and self.fault != "import-any-chain":
            raise PermissionError("the history of another chain")
        mark = self.mark | {"used": [] if self.fault == "import-replaces" else [*self.mark["used"]]}
        for item in file["data"]:
            if item["pubkey"].lower() != "0x" + self.public_key.hex():
                continue
            mark["used"] += [[int(r["first"]), int(r["last"])] for r in item["used_leaf_ranges"]]
            if any(first > last for first, last in mark["used"]):
                raise PermissionError("a range that ends before it begins")
            if self.fault != "import-leaves-only":
                mark["block"] = max([mark["block"], *(int(b["slot"]) for b in item["signed_blocks"])])
                mark["attestation"] = max([mark["attestation"],
                                           *(int(a["target_epoch"]) for a in item["signed_attestations"])])
        self.save(mark)

    def reserve(self, kind, number, message):
        """(leaf, what is left to save). Raises PermissionError for a duty that must not be signed."""
        with self.lock:
            if (kind, number) in self.record:
                leaf, before = self.record[kind, number]
                if before == message:
                    return leaf, None
                if self.fault != "no-duty-check":
                    raise PermissionError("another message was signed for this duty")
            elif number <= self.mark[kind]:
                raise PermissionError("not newer than the last duty of this kind")
            leaf = self.mark["leaf"] + 1
            while self.layout == "counter" and leaf < self.leaves and self.is_used(leaf):
                leaf += 1
            if self.layout == "by-duty":
                leaf = 1 + 2 * number + KINDS.index(kind)
                if self.is_used(leaf):
                    raise PermissionError("the leaf of this duty is used in an imported history")
            if leaf >= self.leaves:
                if self.fault != "wrap-around":
                    raise PermissionError("no leaf left")
                leaf %= self.leaves
            mark = self.mark | {kind: number, "leaf": max(leaf, self.mark["leaf"])}
            job = mark, (kind, number, leaf, message.hex())
            if self.fault not in ("record-after-release", "record-in-memory"):
                self.save(*job)
                job = None
            self.mark = mark
            self.record[kind, number] = leaf, message
            return leaf, job

    def sign(self, kind, number, message):
        leaf, job = self.reserve(kind, number, message)
        signature = sign(self.sk, leaf, message, os.urandom(xmss.N) if self.fault == "fresh-randomness" else None)
        if self.fault == "damaged-output":
            signature = signature[:-1] + bytes([signature[-1] ^ 1])
        return signature, job


class Server(ThreadingHTTPServer):
    request_queue_size = 64     # the default of 5 drops connections of case 4 on a busy machine


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        signer, job = self.server.signer, None
        try:
            ask = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            kind, number, message = ask["kind"], ask["number"], bytes.fromhex(ask["message"])
            if kind not in KINDS or type(number) is not int or number < 0 or len(message) != xmss.MSG_LEN:
                raise ValueError("bad duty")
            signature, job = signer.sign(kind, number, message)
            status, body = 200, signature.hex().encode()
        except PermissionError as error:
            status, body = 412, str(error).encode()     # the status of the remote-signing API for a refused duty
        except (KeyError, TypeError, ValueError) as error:
            status, body = 400, str(error).encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        if job and signer.fault == "record-after-release":
            time.sleep(0.05)
            signer.save(*job)

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("host", type=Path)
    parser.add_argument("sealed", type=Path)
    parser.add_argument("--layout", choices=LAYOUTS, required=True)
    parser.add_argument("--leaves", type=int, required=True, help="of the key; a real one has 2^32")
    parser.add_argument("--fault", choices=FAULTS)
    parser.add_argument("--export", action="store_true", help="print the signing history (EIP-8559) and end")
    parser.add_argument("--import", action="store_true", dest="import_", help="read such a history from stdin and end")
    args = parser.parse_args()
    signer = Signer(args.host, args.sealed, args.layout, args.leaves, args.fault)
    if args.export:
        sys.exit(print(json.dumps(signer.export())))
    if args.import_:
        try:
            sys.exit(signer.import_(json.load(sys.stdin)))
        except PermissionError as error:
            print(error, file=sys.stderr)
            sys.exit(3)
    server = Server(("127.0.0.1", 0), Handler)
    server.signer = signer
    print(server.server_port, server.signer.public_key.hex(), flush=True)
    server.serve_forever()
