# Evidence Verification Guide

PIC supports deterministic evidence verification. In v0.8.3, signature evidence can upgrade provenance trust **in-memory** (fail‑closed); hash evidence establishes content-integrity of the referenced file bytes but does not, by itself, upgrade trust.

- Evidence verification runs **before** the verifier (when enabled in your integration/CLI).
- Verified **signature**-evidence IDs upgrade `provenance[].trust → trusted` for matching provenance IDs. Verified **hash**-evidence IDs establish content-integrity but do not, by themselves, upgrade trust (see [`spec-evidence.md §8`](spec-evidence.md#8-trust-upgrade-rules)).
- Evidence lists may contain **mixed evidence types** (hash + signature) in the same proposal.

---

## Evidence v0.3 — Resolvable SHA‑256 artifacts (`type="hash"`)

PIC v0.3 adds **deterministic evidence verification**: evidence IDs can point to a real artifact and be validated via **SHA‑256**.

What this gives you:

- `evidence[].id` is no longer just a label — it can be **resolved** to a file (`file://...`) and **verified**.
- Verification is **fail‑closed**: if evidence can't be resolved or verified, high‑impact actions are blocked.
- "Trusted" becomes an **output** of verification (in‑memory). For hash evidence specifically, verification produces `hash_verified` (content-integrity of the referenced file bytes) and does not upgrade `provenance[].trust`. In v0.8.3, only signature-evidence verification upgrades trust before the verifier runs; see [`spec-evidence.md §8`](spec-evidence.md#8-trust-upgrade-rules).

### Verify hash evidence

```bash
pic-cli evidence-verify examples/financial_hash_ok.json
```

Expected output:

```text
✅ Schema valid
✅ Evidence invoice_123: sha256 verified
✅ Evidence verification passed
```

### Fail (expected)

```bash
pic-cli evidence-verify examples/failing/financial_hash_bad.json
```

Expected output:

```text
✅ Schema valid
❌ Evidence invoice_123: sha256 mismatch (expected ..., got ...)
❌ Evidence verification failed
```

### Gate the verifier on evidence

Full pipeline: schema → evidence verify → provenance upgrade → verifier:

```bash
pic-cli verify examples/financial_hash_ok.json --verify-evidence
```

Fail‑closed:

```bash
pic-cli verify examples/failing/financial_hash_bad.json --verify-evidence
```

### Hash evidence references (`file://`)

`file://artifacts/invoice_123.txt` is resolved relative to the JSON proposal directory:

- `examples/financial_hash_ok.json` → `examples/artifacts/invoice_123.txt`

Evidence is sandboxed: the resolved path must stay under the configured `evidence_root_dir` (default: the proposal directory / server-configured root).

**On Windows, recompute SHA‑256 with:**

```powershell
Get-FileHash .\examples\artifacts\invoice_123.txt -Algorithm SHA256
```

---

## Signature evidence (Ed25519) (`type="sig"`)

Signature evidence lets a trusted signer (a CFO, an internal service, a billing system) approve an action. It is the only evidence type that can upgrade trust.

Evidence is checked only when evidence verification is enabled: `verify_evidence=True`, or `--verify-evidence` on the CLI and the bridge.

### Canonical attestations are the default

The signer signs a **`PIC-ATT/1.0` attestation object**: a small JSON object that names the tool and impact and carries digests of the action arguments, the claims and optionally the intent. The verifier:

1. resolves `key_id` against a **trusted keyring** (never inside the proposal);
2. re-canonicalizes the attestation and checks the Ed25519 signature over those bytes;
3. checks that the attestation matches the proposal it accompanies: tool, impact, arguments, claims, provenance IDs, and expiry when present.

Changing any field covered by the attestation's enforced bindings causes verification to fail. For example, changing the amount after signing fails with `args_digest mismatch` even though the signature itself is genuine.

See the [attestation object](attestation-object-draft.md) for the fields and the [evidence specification](spec-evidence.md) for the rules.

### What a canonical signature does not do

A verified attestation shows that a trusted key signed this exact action. It does not:

- consume the approval: the same unexpired proposal verifies again;
- prevent replay: duplicate detection belongs to your workflow and the downstream service;
- establish that the signing key's holder was entitled to approve every operation: which keys you trust, and for what, is your decision;
- show that the tool ran or that its effect occurred.

### Install

```bash
pip install "pic-standard[crypto]"
```

### Verify signature evidence

Signed example:

```bash
pic-cli evidence-verify examples/financial_sig_ok.json
```

Expected output:

```text
✅ Schema valid
✅ Evidence approval_123: signature verified (key_id='demo_signer_v2')
✅ Evidence verification passed
```

Tampered example (expected fail). The signature is genuine, but the action was
changed from $500 to $600 after it was signed, so the attestation no longer
matches the proposal:

```bash
pic-cli evidence-verify examples/failing/financial_sig_bad.json
```

Expected output:

```text
✅ Schema valid
❌ Evidence approval_123: args_digest mismatch (key_id='demo_signer_v2')
❌ Evidence verification failed
```

### Legacy signatures (compatibility only)

Before v0.10.0, a signature over any payload string was accepted. That form is called a legacy signature. It covers the payload bytes and nothing else, so a valid signature over a legacy-mode payload can be reused with a different proposal.

Legacy signatures are **rejected by default** with `PIC_EVIDENCE_FAILED`. If you must accept them while you migrate signers, enable them explicitly:

| Where | Setting |
|---|---|
| `verify_proposal` | `PipelineOptions(allow_legacy_signatures=True)` |
| MCP guards | `guard_mcp_tool(..., allow_legacy_signatures=True)` |
| HTTP bridge | `pic-cli serve --allow-legacy-signatures` |
| LangGraph node | `PICToolNode(..., allow_legacy_signatures=True)` |
| CLI | `pic-cli verify ... --allow-legacy-signatures` |

The setting must be a real boolean, and it is operator configuration that no proposal or request can change. Constructing an evidence system with legacy verification enabled emits `PICLegacySignatureWarning`, subject to Python warning filters. It does not relax anything else: a malformed canonical attestation still fails.

### `allow_legacy_signatures` is not `strict_trust`

They are separate settings for separate questions.

| Setting | Question it answers | Secure default |
|---|---|---|
| `strict_trust` | Is a proposal's self-declared `trust: "trusted"` believed? | `True`: it is not believed |
| `allow_legacy_signatures` | May a signature that is not bound to the proposal count as evidence? | `False`: it may not |

Turning one off does not turn the other off. See the [0.10 migration guide](migration-0.10.md).

---

## Mixed Evidence

Evidence lists may contain **mixed evidence types** (hash + signature) in the same proposal. Each evidence entry is verified independently according to its type.

---

## Enterprise Notes

### Evidence sandboxing

For server deployments (MCP, HTTP bridge), evidence file resolution is sandboxed:

- `evidence_root_dir` — configurable root directory for `file://` resolution
- `max_file_bytes` — maximum file size (default 5MB)

This prevents path traversal attacks and memory exhaustion.

### Fail-closed design

All evidence verification is fail-closed:

- Missing evidence file → blocked
- Hash mismatch → blocked
- Invalid signature → blocked
- Unknown key_id → blocked
- Expired/revoked key → blocked

---

## See Also

- [Keyring Guide](keyring.md) — managing trusted signers for signature evidence
- [OpenClaw Integration](openclaw-integration.md) — evidence verification in the HTTP bridge
