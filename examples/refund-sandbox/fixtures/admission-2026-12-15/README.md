# PIC inputs for the December 15-16 admission run

Retained J01 test inputs for [NOSAI-Federation #193](https://github.com/NOSAI-Federation/agent-governance-vocabulary/issues/193),
contract revision `review-2026-10-23`. All identities are synthetic. The PIC
signing seed is the published RFC 8032 section 7.1 test vector 2. These files
carry no merchant or provider authority and must not be used for real refunds.

## The three files

| File | Consumer location and purpose |
|---|---|
| `inputs/pic-proposal.json` | Signed PIC proposal for the exact APS receipt, decision and refund below. |
| `inputs/pic-verification.json` | Unedited native verifier output, exit 0, `allow`. Unsigned trusted-producer output, not a bearer authorization. |
| `trust/pic-keys.json` | Exact public test keyring used for that verification. |

Use the raw bytes: reformatting changes the file references. `MANIFEST.json`
records sizes and SHA-256 digests. The manifest is unsigned too; obtain it
and the files from the same immutable Git commit through the agreed channel.

The recorded result uses **`run_id: admission-2026-12-15`**. The admission caller
must use that run ID when presenting these exact files. This is a declared
fixture presentation ID, not an assertion that the coordinator previously
selected it. If the caller needs another run ID, regenerate the result with
the pinned producer; do not edit the recorded JSON. The consumer must retain
the invocation provenance, independently select its trust policy, and check
the producer's consumer contract. A matching hash alone authenticates no verifier.

## Upstream selection

- APS bundle: commit `0f2a37bb89e79c36f19e2be8186ad58551da3476`,
  `examples/interop/refund-j01/bundles/admission-2026-12-15` in
  `agent-passport-system/agent-passport-system`.
- APS receipt / PIC `approval_ref`:
  `58e5a21b8f232bc98d339f934ac71e4e81f1b010a0968adebc0dcb1dfd939423`.
- Merchant `decision_id`: `mdec_J01_20261215`.
- Exact refund: `{"payment_id":"pay_A","amount_minor":4000,"currency":"EUR"}`.
- PIC attestation expiry: **2026-12-18T00:00:00Z**. The APS decision's exclusive
  upper bound is the same instant. Consumers apply their own boundary rules;
  the local admission input check refuses at that instant because APS expired.
- Run window: **2026-12-15T14:00:00.000Z to 2026-12-16T22:00:00.000Z**.
- Probity trust files used for the local check: commit
  `159aac150904d83a646a9a5a9cac9d46d807e4a8` (draft PR #502),
  `examples/checkout-runner/connected/interop/refund-j01-2026-12-15/trust/`.
  Version 4, valid until 2026-12-18T00:00:00Z exclusive.

This replaces neither an old receipt nor an old trust file in place. The
replacement APS bundle has a new decision ID and new key bytes under the old
key labels. The six APS files were checked against its pinned manifest.
The PIC fixture maker copies the receipt ID; it does not verify APS evidence.
The separate local Horizon check described below verifies the APS inputs.

## Producer and environment

Producer/example source: `pic-standard/pic-standard` at
`6856f36267a9feb56e8c3deb334e9293fc4258dd`.
Installed SDK: **`330fdd817ef81d43461ea1787939e0d1cc87d589`**, not current PIC.
No protocol, runtime, version or pin change is part of this fixture.
The attached current repository's adapter and fixture maker matched those
pinned producer files byte for byte. `environment.txt` records the new Linux
Python environment actually used, rather than copying the earlier Windows record.

The result's `evaluated_at` is the actual generation-time verification instant.
It is not a claim that native PIC ran at the future admission instants.

## Reproduce

Check out the producer commit above, enter `examples/refund-sandbox`, create
and activate an isolated venv, then:

```bash
python -m pip install -r requirements.txt -c constraints.txt
mkdir -p reproduced/inputs reproduced/trust
cp keys/pic_keys.example.json reproduced/trust/pic-keys.json
python make_fixture.py \
  --decision-id mdec_J01_20261215 \
  --approval-ref 58e5a21b8f232bc98d339f934ac71e4e81f1b010a0968adebc0dcb1dfd939423 \
  --approval-ref-source aps-receipt-id \
  --payment-id pay_A --amount-minor 4000 --currency EUR \
  --expires-at 2026-12-18T00:00:00Z \
  --out reproduced/inputs/pic-proposal.json
python pic_result.py \
  --proposal reproduced/inputs/pic-proposal.json \
  --keyring reproduced/trust/pic-keys.json \
  --run-id admission-2026-12-15 --contract-revision review-2026-10-23 \
  --out reproduced/inputs/pic-verification.json
```

Use fresh paths. The proposal and keyring reproduce byte for byte; the result
timestamp changes on every real invocation. A later invocation can block after
expiry, and must never be patched into an allow or backdated. The producer's
native PIC expiry semantics remain those of its pinned SDK.

For a retained-byte/signature check at any later time, run this directory's
`python verify_fixture.py` with cryptography installed. It independently checks
the restricted ASCII JSON encoding, digests and Ed25519 signature. It checks a
recorded artifact, not current authorization, and never invokes native PIC.

## Validation and limits

`validation.json` records these checks:

- Fresh pinned environment: 79/79 component cases; 14/14 harness probes;
  `pip check` passed. All 16 tracked SDK package source/data files matched the
  SDK Git pin. This is not a general environment integrity guarantee.
- This proposal: native allow; changed payment, amount, currency, forged
  signature and revoked PIC key all block in isolated temporary directories.
- Local Horizon input checker at `7ee1cd84`, using its pinned APS npm package:
  all eleven assembled inputs pass at both scheduled endpoints and the last
  millisecond before APS expiry. The exact APS expiry instant, wrong run ID,
  changed proposal bytes and native-valid PIC evidence naming another APS
  receipt all refuse as recorded. This tests adapter steps 0-8 only.

To repeat the local check, place these three files at their consumer locations
alongside the six pinned APS files and two pinned Probity trust files. At
`ogasurfproject-jpg/horizon-shield` commit `7ee1cd84`, enter
`workers/hs-ledger/nenrin/musubi-v0/adapters/aps_receipt`, then run:

```bash
npm ci --ignore-scripts
node adapter_aps_receipt.mjs --case /absolute/path/to/assembled-case \
  --run-id admission-2026-12-15 --consumed-at 2026-12-15T14:00:00.000Z
```

The eleven input names are listed in that adapter's README. Passing a future
instant to this local checker is not native PIC historical/time-injected
verification, a live door admission, or a connected execution result.

No hosted `/admit` call was made, no approval was consumed, and no refund was
dispatched. Replay prevention, door state, authenticated runner delivery,
handoff signing, execution, restart safety and independent observation remain
with the relevant operators. The actual December run is still to be performed.
