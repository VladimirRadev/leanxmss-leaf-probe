"""The adapter between leafprobe and the demonstration signer. An adapter for another signer has the same methods."""

import json
import os
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

from leafprobe import Refused


LOCAL = urllib.request.build_opener(urllib.request.ProxyHandler({}))    # never through a proxy


class Demo:
    layout = os.environ.get("DEMO_LAYOUT", "counter")
    fault = os.environ.get("DEMO_FAULT")

    def __init__(self, workdir):
        """workdir: an empty directory for this run. The signer must use a new key."""
        self.host, self.sealed = workdir / "host", workdir / "sealed"
        self.process = None

    def start(self):
        """Start on the state that is there and return the 40-byte public key. Raise Refused if it will not start."""
        command = [sys.executable, str(Path(__file__).with_name("signer.py")), str(self.host), str(self.sealed),
                   "--layout", self.layout] + (["--fault", self.fault] if self.fault else [])
        self.process = subprocess.Popen(command, stdout=subprocess.PIPE, text=True)
        line = self.process.stdout.readline()
        if not line:
            raise RuntimeError("the demo signer did not start")
        port, public_key = line.split()
        self.url = f"http://127.0.0.1:{port}/sign"
        return bytes.fromhex(public_key)

    def stop(self):
        """An orderly stop."""
        self.end(subprocess.Popen.terminate)

    def kill(self):
        """An immediate end, without a chance to save. Also called at the end of every run."""
        self.end(subprocess.Popen.kill)

    def end(self, how):
        if self.process:
            how(self.process)
            self.process.wait()
            self.process.stdout.close()
            self.process = None

    def save(self, to):
        """Copy all state that root on the host can reach. The signer is stopped."""
        shutil.copytree(self.host, to, dirs_exist_ok=True)

    def restore(self, copy):
        """Put such a copy back. The signer is stopped."""
        shutil.rmtree(self.host)
        shutil.copytree(copy, self.host)

    def sign(self, duty):
        """(the 40-byte message, the 2,264 signature bytes). Raise Refused if the signer says no, anything else if no
        answer came. An adapter for a signer that builds the message itself puts duty.root into the request, for
        example as the block root, and computes the message that has to be signed."""
        message = duty.root + bytes(8)
        body = json.dumps({"kind": duty.kind, "number": duty.number, "message": message.hex()}).encode()
        try:
            with LOCAL.open(self.url, body, timeout=60) as answer:
                return message, bytes.fromhex(answer.read().decode())
        except urllib.error.HTTPError as error:
            with error:
                if error.code == 412:
                    raise Refused(error.read().decode()) from None
                raise
