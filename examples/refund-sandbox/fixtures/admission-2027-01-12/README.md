# PIC inputs for the January 12-13 admission run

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
It lists every other file in this directory; it does not hash itself.

Use **`run_id: admission-2027-01-12`** when presenting these exact files.
This matches the APS bundle's run label. If the caller needs another run ID,
regenerate the result with the pinned producer; do not edit the recorded JSON.
The consumer must retain invocation provenance, independently select its
trust policy, and apply the producer's consumer contract. A matching hash
alone authenticates no verifier.

## Upstream selection

All eight upstream files are selected from one APS repository commit:
**`0ba996329f3cc4233ce77ed8724b05008385d2cc`** in
`agent-passport-system/agent-passport-system`.

- Six APS files: `examples/interop/refund-j01/bundles/admission-2027-01-12/`.
- Two handoff trust files:
  `examples/interop/refund-j01/bundles/admission-2027-01-12-handoff/trust/`.
- Upstream description:
  `examples/interop/refund-j01/bundles/admission-2027-01-12-README.md`.
- APS receipt / PIC `approval_ref`:
  `eb572c68330eacb963f80a413299839d13005496bfa793642eac25851692e104`.
- Merchant `decision_id`: `mdec_J01_20270112`.
- Exact refund: `{"payment_id":"pay_A","amount_minor":4000,"currency":"EUR"}`.
- PIC attestation expiry: **2027-01-16T00:00:00Z**. The APS decision's exclusive
  upper bound is the same instant. Consumers apply their own boundary rules;
  the local admission input check refuses at that instant because APS expired.
- Run window: **2027-01-12T14:00:00.000Z to 2027-01-13T22:00:00.000Z**.
- APS and handoff test keys: valid until **2027-01-19T00:00:00Z**. The handoff
  files identify `aps-admission-standin` and `aps-handoff-test-1`, with a new
  key derived from the upstream public seed.

APS produced the two handoff trust files. They replace the Probity-produced
December files for this run; they are not Probity artifacts. The manifest
records both paths, hashes and sizes. The local Horizon adapter strictly
parses and hashes them but does not evaluate their trust policy. This run
covers admission only: **no handoff is signed and no refund is executed**.

The December bundle is preserved unchanged. Its window is separately recorded
as not run in #193; January results cannot retroactively establish a December
admission. This directory creates new inputs, not replacements in place.
The six APS files matched their pinned manifest, and their actual receipt ID
and merchant decision ID matched the values above. The PIC fixture maker
copies the receipt ID; it does not verify APS evidence. The separate local
Horizon check described below verifies the APS inputs.

## Producer and environment

Producer/example source: `pic-standard/pic-standard` at
`6856f36267a9feb56e8c3deb334e9293fc4258dd`.
Installed SDK: **`330fdd817ef81d43461ea1787939e0d1cc87d589`**, not current PIC.
No protocol, runtime, version or pin change is part of this fixture.
The adapter, fixture maker, harnesses, requirements, constraints and keys
in the preparation checkout matched that producer commit byte for byte.
`environment.txt` records the fresh isolated environment actually used.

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
  --decision-id mdec_J01_20270112 \
  --approval-ref eb572c68330eacb963f80a413299839d13005496bfa793642eac25851692e104 \
  --approval-ref-source aps-receipt-id \
  --payment-id pay_A --amount-minor 4000 --currency EUR \
  --expires-at 2027-01-16T00:00:00Z \
  --out reproduced/inputs/pic-proposal.json
python pic_result.py \
  --proposal reproduced/inputs/pic-proposal.json \
  --keyring reproduced/trust/pic-keys.json \
  --run-id admission-2027-01-12 --contract-revision review-2026-10-23 \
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
The manifest is not authenticated by this self-check; the immutable Git source
and the consumer's independently configured trust remain necessary.

## Validation and limits

`validation.json` records these checks:

- Fresh pinned environment: 79/79 component cases; 14/14 harness probes;
  `pip check` passed. All 16 tracked SDK package source/data files matched the
  SDK Git pin. This is not a general environment integrity guarantee.
- This proposal: native allow; changed payment, amount, currency, forged
  signature and revoked PIC key all block in isolated temporary directories.
- The proposal was regenerated by the fixture CLI and matched byte for byte.
- Local Horizon input checker at
  `7ee1cd8409b183709c01170c26b674157829dc9b`, with the pinned APS 8.0.1 npm
  package tree `4926ca17ecc588e1aad98866530a946ae000f589ec14937103f45994bacd1da5`:
  all eleven assembled inputs pass at both scheduled endpoints and the last
  millisecond before APS expiry. The exact APS expiry instant, wrong run ID,
  changed proposal bytes and native-valid PIC evidence naming another APS
  receipt all refuse as recorded. This tests adapter steps 0-8 only.

To repeat the local check, place these three files at their consumer locations
alongside the six pinned APS files and two APS-produced handoff trust files.
At the Horizon commit above, enter
`workers/hs-ledger/nenrin/musubi-v0/adapters/aps_receipt`, then run:

```bash
npm ci --ignore-scripts
node adapter_aps_receipt.mjs --pins
node adapter_aps_receipt.mjs --case /absolute/path/to/assembled-case \
  --run-id admission-2027-01-12 --consumed-at 2027-01-12T14:00:00.000Z
```

The eleven input names are listed in that adapter's README. Passing a future
instant to this local checker is not native PIC historical/time-injected
verification, a live door admission, or a connected execution result.

No hosted `/admit` call was made, no approval was consumed, and no refund was
dispatched during this preparation. Door state, single-use consumption,
authenticated runner delivery and independent observation remain with the
relevant operators. The January hosted admission run is still to be performed.
