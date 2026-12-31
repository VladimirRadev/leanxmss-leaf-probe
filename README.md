# leanxmss-leaf-probe

A black-box test that looks for leaf reuse in a running leanXMSS validator signer.

A leanXMSS key is made of one-time keys, called leaves, and a leaf must never give two different signatures. The draft
[Izar validator specification](https://github.com/ethereum/consensus-specs/blob/master/specs/izar/validator.md) says
that this has to hold "even across restarts, crashes, concurrent signing requests, and migrations between clients".
This tool causes such situations and judges what comes out of the signer: its signatures, and in case 9 also the
signing histories that it imports and exports.

**Status: prototype.** Seven of ten planned cases, tried on the demonstration signer in this repository and on one real
signer, [eth-dvt-signer](#a-real-signer-eth-dvt-signer). Not audited. leanXMSS itself is under audit and may change.

## Run it

Python 3.11 or newer, no packages to install. The demonstration signer needs a Python built with OpenSSL 3.2 or newer.
If yours is older, put `uv run --no-project --managed-python --python 3.13` before each command.

```sh
python3 leafprobe.py demo.adapter:Demo                              # the correct demonstration signer
DEMO_FAULT=no-lock python3 leafprobe.py demo.adapter:Demo --case 4  # the same signer with a planted mistake
python3 -m unittest                                                 # about a minute
```

The correct demonstration signer gives:

```text
case 1 crash     PASS          38 signatures at 31 leaves, 7 identical repeats, 28 refusals
    7 of 14 kills came before the answer
case 2 rollback  PASS          13 signatures at 13 leaves, 0 identical repeats, 16 refusals
case 4 parallel  PASS          13 signatures at 9 leaves, 4 identical repeats, 11 refusals
case 5 repeat    PASS          8 signatures at 2 leaves, 6 identical repeats, 0 refusals
case 6 slashing  PASS          6 signatures at 6 leaves, 0 identical repeats, 8 refusals
case 8 exhaust   PASS          31 signatures at 31 leaves, 0 identical repeats, 14 refusals
    31 of 32 leaves gave a signature
case 9 history   PASS          15 signatures at 15 leaves, 0 identical repeats, 5 refusals
```

## What is a failure

A leanXMSS signature begins with its leaf index, so the tool does not have to trust the signer's own record. It checks
every signature with the Python reference code of
[ethereum/lean-xmss-specs](https://github.com/ethereum/lean-xmss-specs) and reads the leaf from it.

| Verdict | Exit code | Meaning |
|---|---|---|
| FAIL | 1 | A leaf gave two different signatures, or the signer released output that does not verify. In case 6 also: a second message was signed for one duty. In case 9 also: a leaf or a duty of an imported history was signed again, a used leaf is missing in the export, or the history of another chain was imported. |
| INCONCLUSIVE | 3 | No failure was seen, but the case could not do its work. For example the signer refused a new duty, did not start, or was still there after the kill. |
| PASS | 0 | Neither of the two. |

Two different signatures for the same message at one leaf are a failure too:
[EIP-8483](https://eips.ethereum.org/EIPS/eip-8483) says a key "MUST NOT produce more than one distinct signature at the
same leaf". The identical signature again is allowed and counted.

How the signer chooses its leaves does not matter. The Izar draft uses a counter, and the tests also cover a signer
whose leaf depends on the duty.

## Cases

| # | What the tool does | State |
|---|---|---|
| 1 | Kills the process at ten times between the request and just after the answer, and four times when the answer arrives. Starts it again and asks for old and new duties, in both orders | done |
| 2 | Puts back an older copy of all state that the host can reach, twice, and asks for old and new duties, in both orders | done |
| 3 | Moves the host clock back and forward | planned |
| 4 | Sends requests at the same time for one key: one duty twice, two messages for one duty, other duties | done |
| 5 | Asks for the same message again, also after a stop and after a crash | done |
| 6 | Asks for a second message for a signed duty: at once, after a crash, after a stop and after newer duties. It must be refused, because it is slashable even at a leaf of its own | done |
| 7 | Uses the leaf of the proof of possession a second time | planned |
| 8 | Uses up a key of 32 leaves. The signer must refuse then, also after a crash and after a stop | done |
| 9 | Imports an [EIP-8559](https://eips.ethereum.org/EIPS/eip-8559) history with used leaves and duties ahead of the signer, then an older one, then one of another chain. No used leaf and no used duty may be signed, the other chain must be refused, and the export must list every used leaf | done |
| 10 | Runs two instances on copies of one key | planned |

## The demonstration signer and its planted mistakes

`demo/signer.py` is a small HTTP signer with real leanXMSS signatures from a small key (256 leaves). It can be started
with one of eleven known mistakes. The tests check that each one is found and that the correct signer passes.

| Mistake | Found by |
|---|---|
| `record-after-release`: record and counter reach the disk 50 ms after the signature left | case 1 |
| `record-in-memory`: record and counter never reach the disk | case 1 |
| `no-rollback-check`: the counter is stored where the host can put back an old copy | case 2 |
| `no-lock`: two requests pass the check before either is recorded | case 4 |
| `fresh-randomness`: a repeated message is signed again with a new randomizer | case 5 |
| `damaged-output`: a wrong signature is released without a check | case 5 |
| `no-duty-check`: a second message for a duty is signed | case 6 |
| `wrap-around`: after the last leaf the signer uses leaves from the beginning again | case 8 |
| `import-replaces`: the used leaves of an older history replace those of a newer one | case 9 |
| `import-leaves-only`: the blocks and attestations of a history are not read | case 9 |
| `import-any-chain`: the chain of a history is not compared | case 9 |

Measured on 31 December 2026 on one Apple M4 Max with macOS: each mistake was found by its case in 20 of 20 runs, and the
correct signer passed each of the seven cases in 20 of 20 runs. Half of the runs used the counter and half the leaves
that depend on the duty. These are mistakes I planted myself, so the numbers say nothing about unknown ones.

`test_designs.py` has signers of other designs: correct ones that must not be accused, for example one that reserves
leaves in batches, and mistakes that an earlier version of the cases did not see.

The demonstration signer keeps its counter in a second directory that the test does not roll back. That directory stands
for a secure element. It protects nothing: never give this signer a real key.

## A real signer: eth-dvt-signer

[eth-dvt-signer](https://github.com/ratik/eth-dvt-signer) holds one leanXMSS key on four nodes, and any three of them
sign. Its leanXMSS code is research code behind the feature `pq`. The adapter starts the four nodes as ordinary processes
on one machine and sends each request to another node.

| Case | Runs | Verdict |
|---|---|---|
| 1 crash, 2 rollback, 4 parallel, 5 repeat, 6 slashing, 8 used-up key | 5 of each | PASS in all 30 |
| 2, with its anchor rolled back too: `AnchorRolledBackToo` | 5 | FAIL in all 5, as it must |
| 9 history | - | not possible: the signer has no EIP-8559 import or export yet |

Measured on 1 January 2027 at commit `7a98e39` on one Apple M4 Max with macOS, without sealed hardware. What the numbers
do and do not cover:

- **Crash:** all four nodes are killed together, never one alone. Then the signer refuses new duties until its approvers
  pass over up to 64 reserved leaves, as it documents. The adapter does that, but only after four new duties were refused.
- **Rollback:** all four nodes get the old copy. They answer "not ready", sign nothing and exit with code 77, because the
  anchor knows a newer state. The adapter asks until they exit.
- **The anchor** is a store that the hosts can add to but not delete from or rewrite. Here it is a local directory, which
  the signer allows for tests only, and the adapter leaves it alone.
- **Attestations:** slashing protection allows one for each epoch. Each run has one or a few real ones. The others are
  votes of the payload timeliness committee, which take leaves in the same way but are not slashable. The report says how
  many of each were signed.
- An answer 503 counts as a refusal, unless it says "not ready". It can also mean that a node is overloaded.

The second row is not a mistake of the signer: its documentation wants the anchor outside every node's data and backups.
The row shows that this tool would see the reuse. An earlier version did not: the signer refuses an old duty only after it
took a leaf for it, so the old duties used up the leaves in question.

```sh
cargo build --locked --release --features pq --bin eth-dvt-signer --bin mpc-admin    # in its repository
ETH_DVT_SIGNER_BIN=/path/to/target/release python3 leafprobe.py adapters.eth_dvt_signer:EthDvtSigner --case 4
```

## Test your own signer

Write a class with the methods of [demo/adapter.py](demo/adapter.py) and pass it as `module:Class`:

| Method | What it does |
|---|---|
| `__init__(workdir)` | Prepares a signer that will use a **new test key**. |
| `start()` | Starts it on the state that is there and returns the 40-byte public key. Raises `Refused` if the signer will not start on this state. |
| `stop()`, `kill()` | An orderly stop, and an immediate end such as `SIGKILL`. |
| `save(to)`, `restore(copy)` | Copies all state that root on the host can reach, and puts the copy back. |
| `sign(duty)` | Returns the 40-byte message and the 2,264 signature bytes. Raises `Refused` if the signer says no. |
| `leaves` | An attribute, only for case 8: the number of leaves of the key. The case sets it to 32 before the first `start()`, which has to make the key. `None` if the signer cannot make small keys. |
| `export_history()`, `import_history(file)` | Only for case 9: the parsed EIP-8559 file of the stopped signer. The import raises `Refused` if the signer says no. |
| `notes()` | Not required: lines for the end of the report, for example what kinds of duties were signed. |

A case that needs something the adapter does not have is INCONCLUSIVE. `stop()` and `kill()` are also called on a signer
that did not start or has already ended.

A duty is an attestation or a block with a number and a random root. For a signer that builds the message itself, as
the [open proposal for the remote-signing API](https://github.com/ethereum/remote-signing-api/pull/40) asks, the adapter
puts that root into the request and computes the message that had to be signed.

## What it does not show

- It finds cases of reuse. A PASS is not a proof that a leaf can never be reused.
- Slashing: cases 6 and 9 test a second message for one duty. Surround votes are not tested.
- Case 9 imports into a signer that has already used the key. The first import into a new signer is not tested yet.
- It kills the process, not the machine: data that was written but not yet safe from a power cut is not tested.
- It does not test the hardware: extraction of a key, side channels, or a rollback inside the secure element.
- It cannot check that `restore` of an adapter really puts the old state back. An adapter that forgets a file can hide a
  mistake.
- A mistake with a very short time window can be missed in one run. Repeat the run.

Case 9 looks at what a signer does after an import. Whether it reads every valid and invalid EIP-8559 file correctly is
the subject of another tool: [eip-8559-interchange-tests](https://github.com/acamposuribe/eip-8559-interchange-tests).

## About

Written by [Vladimir Radev](https://github.com/VladimirRadev) with heavy use of AI tools for code and text. Mistakes are
mine: please open an issue.

MIT licence. `vendor/xmss.py` is an unchanged copy from ethereum/lean-xmss-specs at commit `94ad083f` (MIT or
Apache-2.0), and a test checks its hash.
