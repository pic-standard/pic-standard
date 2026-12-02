# Signed approval for a simulated light controller

An owner signs a request to flash a light. PIC verifies the signature
and checks that the command matches the approval. The simulated
controller checks the device ID, enforces a two-second limit, and
records which approvals it has used.

## Run

From the repository root, with a fresh virtual environment active:

```bash
python -m pip install -e ".[crypto]"
python -m pip check
python examples/light-controller/demo.py
```

The demo runs seven scenarios across nine deliveries. It exits with
code 0 when the results match the [expected outcomes](fixtures/expected-outcomes.json).

## Expected results

The flash log records the requested duration in seconds each time the
controller calls `flash()`.

| Request | PIC | Controller | Flash log |
|---|---|---|---|
| Owner approves 2 seconds on A | Verified | Execute | `[2]` |
| Owner approves 10 seconds on A | Verified | Refuse: exceeds limit | `[]` |
| Signed duration changed from 2 seconds to 1 | `PIC_EVIDENCE_FAILED` | No dispatch | `[]` |
| Approval for B delivered to A | Verified | Refuse: wrong device | `[]` |
| A different key signs using the owner's key ID | `PIC_EVIDENCE_FAILED` | No dispatch | `[]` |
| First reply lost; sender retries the same signed request | Both verified | Execute first request, recognize retry | `[2]` |
| Owner approves the same flash twice with distinct approval IDs | Both verified | Execute both | `[2, 2]` |

## Controller configuration

The controller configures its device ID, maximum duration, and trusted
owner public key locally. It requires evidence for `write` actions and
accepts one canonical `PIC-ATT/1.0` Ed25519 attestation from the
configured owner.

| Setting | Purpose |
|---|---|
| `strict_trust=True` | Treats incoming provenance labels as untrusted until supported by verified evidence. |
| `StaticKeyRingResolver` | Supplies the controller's trusted public key for the owner's key ID. |
| `verify_evidence=True` | Enables signature and attestation-binding checks. |

The demo processes requests sequentially. It keeps executed approval
IDs in memory, so retry protection lasts for one controller run.
Testing physical pulse duration and whether the host OS can drive the
output pin requires a board.

## Cross-language verification

Python and Node.js agree on the two bundled requests. Both signatures
verify. Changing the delivered duration breaks the argument binding.
The [interop bundle](interop-bundle/README.md) includes the vectors,
public key, and runnable Node.js checker.

Test keys only. The demo generates a fresh key per run. The bundle
uses a published RFC 8032 test seed, so anyone can sign with that key.

[Regression tests](../../tests/test_light_controller_example.py)
