# Light-Controller Interop Bundle

Ed25519-signed vectors for cross-language verification of the PIC
light-controller profile. A second implementation reads these files and
reaches the same accept/reject decisions the Python verifier reaches.

> **PUBLIC TEST MATERIAL.** The owner key for this bundle is derived from
> RFC 8032 §7.1 test vector 3. The seed is published in that RFC, so
> anyone who has it can sign new proposals as this "owner." These vectors
> are for interoperability testing only. DO NOT use this key in
> production or on any real device.

## Files

| File | Purpose |
|---|---|
| `owner_public_key.hex` | Raw 32-byte Ed25519 public key (hex); derived from RFC 8032 §7.1 vector 3 seed. |
| `signed_flash_2s.json` | A proposal for a 2-second flash on `device-a` whose `evidence[0].payload` is a canonically-signed `PIC-ATT/1.0` attestation. The outer JSON is pretty-printed (indent 2) for readability. The accepted vector. |
| `signed_flash_2s_mutated.json` | Byte-identical attestation (same canonical payload, same signature); outer `action.args.duration_s` altered from `2` to `1` after signing. |
| `expected_decisions.json` | The decisions a correct independent verifier is expected to reach for each vector at `reference_evaluation_instant`. |

## What a correct verifier checks

For each vector, in order:

1. **Ed25519 signature over the CANONICALIZED attestation.** Parse
   `evidence[0].payload` as JSON, canonicalize it (RFC 8785 JCS), and
   verify the base64-decoded signature against those canonical bytes
   with the owner public key.
2. **`args_digest`.** Canonicalize `action.args`, sha256, compare with
   the attestation's signed `args_digest`.
3. **`claims_digest`.** Canonicalize the `claims` array, sha256, compare
   with the attestation's signed `claims_digest`.
4. **`intent_digest`.** sha256 over raw UTF-8 bytes of `proposal.intent`,
   compare with the signed `intent_digest`.
5. **`provenance_ids`.** The delivered `[p.id for p in provenance]`
   equals the signed `provenance_ids` in order.
6. **`tool` and `impact`.** Signed `tool` equals outer `action.tool` AND
   equals `"light.flash"`. Signed `impact` equals outer `impact` AND
   equals `"write"`.
7. **Evidence count, attestation version, evidence form, owner `key_id`.**
   `evidence` is an array with exactly one entry (prerequisite for any
   of the other evidence-related checks);
   `attestation_version == "PIC-ATT/1.0"`; `evidence[0].type == "sig"`
   and `evidence[0].alg == "ed25519"`; `evidence[0].key_id` equals the
   bundle's `owner_key_id`.
8. **`expires_at`.** Not passed at the `reference_evaluation_instant`.
   Accept at equality, reject after - the same rule the Python SDK
   applies.

A vector is `accept` iff all eight pass; otherwise `reject`.

## Expected decisions

| Vector | Ed25519 signature | Args-digest matches | Final result |
|---|---|---|---|
| `signed_flash_2s.json` | Valid | Yes | Accept |
| `signed_flash_2s_mutated.json` | Valid (identical attestation bytes) | **No** | Reject |

Both files carry the same attestation and signature, so signature
verification should succeed for both. If it fails, check the public
key, signature decoding, and canonical attestation bytes. If both
files are accepted, check how the verifier recomputes and compares
`action.args` with the signed `args_digest`.

## Reference verifier (Node.js, no external dependencies)

Save the code block below as `verify_bundle.js` and run from the bundle
directory:

```
node verify_bundle.js
```

Scope: this script is a checker for the two committed bundle vectors
against `expected_decisions.json`. It does not reproduce every PIC
behavior - in particular, Node's stdlib `JSON.parse` silently drops
duplicate keys, while the PIC-side demo refuses them at the parsing
boundary. For hand-crafted adversarial inputs beyond this bundle, run
the proposals through the PIC Python SDK.

```javascript
#!/usr/bin/env node
// Independent Ed25519 + binding verifier for the PIC light-controller
// interop bundle. No external dependencies: Node.js >= 18 stdlib only.
//
// Usage:  node verify_bundle.js [bundle-dir]
// Default bundle-dir is this script's directory.

'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const BUNDLE_DIR = process.argv[2] || __dirname;

const ATTESTATION_VERSION = 'PIC-ATT/1.0';
const TOOL = 'light.flash';
const IMPACT = 'write';

// Minimal RFC 8785 JCS canonicalizer sufficient for the shapes in this
// bundle. For general PIC-CJSON/1.0 payloads, follow the authoritative
// implementation in pic_standard/canonical.py.
function canonicalize(value) {
  if (value === null) return 'null';
  if (typeof value === 'boolean') return value.toString();
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new Error('non-finite number');
    return JSON.stringify(value);
  }
  if (typeof value === 'string') return JSON.stringify(value);
  if (Array.isArray(value)) {
    return '[' + value.map(canonicalize).join(',') + ']';
  }
  if (typeof value === 'object') {
    const keys = Object.keys(value).sort();
    return (
      '{' +
      keys.map(k => JSON.stringify(k) + ':' + canonicalize(value[k])).join(',') +
      '}'
    );
  }
  throw new Error(`unsupported type: ${typeof value}`);
}

function sha256Hex(bytes) {
  return crypto.createHash('sha256').update(bytes).digest('hex');
}

function loadOwnerPublicKey(hexPath) {
  const pubHex = fs.readFileSync(hexPath, 'utf8').trim();
  if (pubHex.length !== 64) throw new Error('owner_public_key.hex not 32 bytes');
  const rawPubBytes = Buffer.from(pubHex, 'hex');
  const spkiHeader = Buffer.from('302a300506032b6570032100', 'hex');
  const spki = Buffer.concat([spkiHeader, rawPubBytes]);
  return crypto.createPublicKey({ key: spki, format: 'der', type: 'spki' });
}

function arraysEqual(a, b) {
  if (!Array.isArray(a) || !Array.isArray(b)) return false;
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

function reportVector(name, observed, expected) {
  const checks = ['signature_valid', 'args_digest_matches', 'final_result'];
  let agree = true;
  console.log(`${name}:`);
  for (const k of checks) {
    const ok = observed[k] === expected[k];
    if (!ok) agree = false;
    console.log(
      `  ${k.padEnd(20)}  observed=${String(observed[k]).padEnd(8)}  ` +
        `expected=${String(expected[k]).padEnd(8)}  ${ok ? 'OK' : 'MISMATCH'}`,
    );
  }
  return agree;
}

function verifyVector(name, ownerPublicKey, ownerKeyId, decisions, referenceInstant) {
  const bytes = fs.readFileSync(path.join(BUNDLE_DIR, name));
  const proposal = JSON.parse(bytes);

  // Prerequisite for check 7: the light-controller profile requires
  // exactly one evidence entry. Fail fast if not - we cannot safely
  // dereference proposal.evidence[0] otherwise. signature_valid and
  // args_digest_matches are reported as null because neither check ran.
  const evidenceCountOk =
    Array.isArray(proposal.evidence) && proposal.evidence.length === 1;
  if (!evidenceCountOk) {
    return reportVector(
      name,
      { signature_valid: null, args_digest_matches: null, final_result: 'reject' },
      decisions.vectors[name],
    );
  }
  const ev = proposal.evidence[0];

  // 1. Signature over the CANONICALIZED attestation (not the raw payload
  //    string bytes). Parse the payload, canonicalize, then verify.
  const signedAttestation = JSON.parse(ev.payload);
  const canonicalAttBytes = Buffer.from(canonicalize(signedAttestation), 'utf8');
  const signature = Buffer.from(ev.signature, 'base64');
  const signatureValid = crypto.verify(null, canonicalAttBytes, ownerPublicKey, signature);

  // 2. args_digest: canonical digest of delivered action.args.
  const canonicalArgs = Buffer.from(canonicalize(proposal.action.args), 'utf8');
  const argsDigestMatches = sha256Hex(canonicalArgs) === signedAttestation.args_digest;

  // 3. claims_digest: canonical digest of delivered claims array.
  const canonicalClaims = Buffer.from(canonicalize(proposal.claims), 'utf8');
  const claimsDigestMatches = sha256Hex(canonicalClaims) === signedAttestation.claims_digest;

  // 4. intent_digest: sha256 over raw UTF-8 bytes of proposal.intent.
  const intentBytes = Buffer.from(proposal.intent, 'utf8');
  const intentDigestMatches = sha256Hex(intentBytes) === signedAttestation.intent_digest;

  // 5. provenance_ids: ordered equality of delivered IDs vs signed list.
  const deliveredProvIds = proposal.provenance.map(p => p.id);
  const provenanceIdsBind = arraysEqual(deliveredProvIds, signedAttestation.provenance_ids);

  // 6. tool and impact: signed == delivered == expected profile constant.
  const toolBinds =
    signedAttestation.tool === proposal.action.tool && proposal.action.tool === TOOL;
  const impactBinds =
    signedAttestation.impact === proposal.impact && proposal.impact === IMPACT;

  // 7. attestation version, evidence form, owner key_id.
  const versionOk = signedAttestation.attestation_version === ATTESTATION_VERSION;
  const formOk = ev.type === 'sig' && ev.alg === 'ed25519';
  const keyIdOk = ev.key_id === ownerKeyId;

  // 8. Expiry: accept at equality, reject after. Matches the Python SDK,
  //    which treats `expires_at < now` as expired.
  const expiresAt = new Date(signedAttestation.expires_at);
  if (Number.isNaN(expiresAt.getTime())) throw new Error(`bad expires_at in ${name}`);
  const notExpired = referenceInstant.getTime() <= expiresAt.getTime();

  const allOk =
    signatureValid &&
    argsDigestMatches &&
    claimsDigestMatches &&
    intentDigestMatches &&
    provenanceIdsBind &&
    toolBinds &&
    impactBinds &&
    versionOk &&
    formOk &&
    keyIdOk &&
    notExpired;
  const finalResult = allOk ? 'accept' : 'reject';

  const observed = {
    signature_valid: signatureValid,
    args_digest_matches: argsDigestMatches,
    final_result: finalResult,
  };
  return reportVector(name, observed, decisions.vectors[name]);
}

function main() {
  const decisions = JSON.parse(
    fs.readFileSync(path.join(BUNDLE_DIR, 'expected_decisions.json'), 'utf8'),
  );
  const refOverride = process.env.PIC_BUNDLE_REFERENCE_INSTANT;
  const refTs = new Date(refOverride || decisions.reference_evaluation_instant);
  if (Number.isNaN(refTs.getTime())) throw new Error('bad reference_evaluation_instant');
  const ownerPublicKey = loadOwnerPublicKey(path.join(BUNDLE_DIR, 'owner_public_key.hex'));
  const ownerKeyId = decisions.owner_key_id;

  let ok = true;
  for (const name of ['signed_flash_2s.json', 'signed_flash_2s_mutated.json']) {
    if (!verifyVector(name, ownerPublicKey, ownerKeyId, decisions, refTs)) ok = false;
  }
  console.log();
  if (!ok) {
    console.error('FAIL: independent verifier disagreed with expected_decisions.json');
    process.exit(1);
  }
  console.log(
    'OK: both signatures verified; only the altered request failed argument binding; ' +
      'two implementations in different languages agreed on these outcomes.',
  );
}

main();
```

Expected output, reproduced on Node.js v24:

```
signed_flash_2s.json:
  signature_valid       observed=true      expected=true      OK
  args_digest_matches   observed=true      expected=true      OK
  final_result          observed=accept    expected=accept    OK
signed_flash_2s_mutated.json:
  signature_valid       observed=true      expected=true      OK
  args_digest_matches   observed=false     expected=false     OK
  final_result          observed=reject    expected=reject    OK

OK: both signatures verified; only the altered request failed argument binding; two implementations in different languages agreed on these outcomes.
```

The verifier exits non-zero if any observed value disagrees with
`expected_decisions.json`.

## Expiry semantics

Each bundled attestation carries an absolute `expires_at` of
`2030-01-01T00:00:00+00:00`. `expected_decisions.json` publishes a
`reference_evaluation_instant` of `2027-01-01T00:00:00+00:00` - the
point in time at which the decisions above are expected. A verifier
feeds this instant into its own clock for the test run (the Node
verifier reads `PIC_BUNDLE_REFERENCE_INSTANT` from the environment as a
scratch override; the committed vectors ship with the published value).

The Python-side regression test in
`tests/test_light_controller_example.py` monkeypatches the SDK clock to
the reference instant for the same reason: to keep the regression green
indefinitely while preserving the same `expires_at` rule a real device
would apply using its own trusted clock.

## How this bundle was generated

The two signed proposal files (`signed_flash_2s.json` and
`signed_flash_2s_mutated.json`) are regenerated by the command below,
run from the repo root. The `owner_public_key.hex` and
`expected_decisions.json` files are hand-maintained alongside them; the
`expected_decisions.json` field names must match the shape consumed by
`tests/test_light_controller_example.py`.

The RFC 8032 §7.1 vector 3 private seed is public, so any maintainer
can reproduce the bytes without a secret. No generator script ships in
the repo; the bundle itself is the authoritative artifact.

```bash
PYTHONPATH=sdk-python python - <<'PY'
import base64, copy, json
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import ed25519
from pic_standard.canonical import canonicalize, intent_digest_hex, sha256_hex

# RFC 8032 Section 7.1 test vector 3. PUBLIC test material.
SEED_HEX = "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7"
OWNER_KEY_ID = "interop-bundle-owner-v1"
DEVICE = "device-a"
APPROVAL_ID = "appr-bundle-flash-2s-v1"
EXPIRES_AT = "2030-01-01T00:00:00+00:00"
ATT_VER = "PIC-ATT/1.0"


def build_proposal(duration_s):
    intent = f"Flash {DEVICE} for {duration_s} seconds per owner approval {APPROVAL_ID}."
    return {
        "protocol": "PIC/1.0",
        "intent": intent,
        "impact": "write",
        "provenance": [{"id": "owner-approval", "trust": "trusted",
                        "source": f"owner-signer:{OWNER_KEY_ID}"}],
        "claims": [{"text": canonicalize({"approval_id": APPROVAL_ID}).decode("utf-8"),
                    "evidence": ["owner-approval"]}],
        "action": {"tool": "light.flash",
                   "args": {"device_id": DEVICE, "duration_s": duration_s,
                            "approval_id": APPROVAL_ID}},
    }


def sign(proposal, sk):
    att = {
        "attestation_version": ATT_VER,
        "tool": proposal["action"]["tool"],
        "impact": proposal["impact"],
        "provenance_ids": [p["id"] for p in proposal["provenance"]],
        "args_digest": sha256_hex(proposal["action"]["args"]),
        "claims_digest": sha256_hex(proposal["claims"]),
        "intent_digest": intent_digest_hex(proposal["intent"]),
        "expires_at": EXPIRES_AT,
    }
    cb = canonicalize(att)
    sig = sk.sign(cb)
    return {**proposal, "evidence": [{
        "id": "owner-approval", "type": "sig",
        "ref": "inline:owner_approval_canonical_attestation",
        "payload": cb.decode("utf-8"),
        "signer": OWNER_KEY_ID, "alg": "ed25519",
        "signature": base64.b64encode(sig).decode("ascii"),
        "key_id": OWNER_KEY_ID,
    }]}


sk = ed25519.Ed25519PrivateKey.from_private_bytes(bytes.fromhex(SEED_HEX))
signed = sign(build_proposal(2), sk)
mutated = copy.deepcopy(signed)
mutated["action"]["args"]["duration_s"] = 1

out = Path("examples/light-controller/interop-bundle")
out.mkdir(parents=True, exist_ok=True)
(out / "signed_flash_2s.json").write_bytes(
    (json.dumps(signed, indent=2, ensure_ascii=False) + "\n").encode("utf-8"))
(out / "signed_flash_2s_mutated.json").write_bytes(
    (json.dumps(mutated, indent=2, ensure_ascii=False) + "\n").encode("utf-8"))
print("regenerated signed_flash_2s.json and signed_flash_2s_mutated.json")
PY
```
