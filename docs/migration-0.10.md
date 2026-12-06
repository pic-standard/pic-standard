# Migrating to PIC Standard 0.10

> **Applies to:** upgrades from 0.9.x to 0.10.0.
>
> 0.10.0 tightens tool admission, signature verification and configuration
> parsing. Tool passthrough and legacy signatures have explicit compatibility
> options. Strict parsing does not.

---

## 1. What changed

| Area | 0.9.x | 0.10.0 |
|---|---|---|
| Tools not listed in policy | passed through | denied with `PIC_POLICY_VIOLATION` |
| Legacy signature evidence | accepted | rejected with `PIC_EVIDENCE_FAILED` |
| Policy files | unknown keys ignored, values coerced | unknown keys, invalid field types and invalid impact values raise `ValueError` |
| HTTP bridge tool names | surrounding whitespace trimmed | used exactly as received |
| `ActionProposal.HIGH_IMPACT` (direct SDK use) | a model field | a class constant |

Nothing changes in the proposal wire format, the JSON schema, or the bytes of a canonical attestation.

---

## 2. Tool mappings

### Secure configuration

List every tool your agent may call in `impact_by_tool`, with its real impact class, including read-only tools:

```json
{
  "impact_by_tool": {
    "payments_send": "money",
    "customer_export": "privacy",
    "docs_search": "read"
  },
  "require_pic_for_impacts": ["money", "privacy", "irreversible"],
  "require_evidence_for_impacts": ["money", "privacy", "irreversible"],
  "unmapped_tool_behavior": "deny"
}
```

Points to check:

- A guard, bridge or LangGraph node with **no policy** denies every tool. Pass a policy.
- Tool names are matched exactly. No trimming, case folding or prefix matching.
- Being listed admits a tool. It does not authorize a call: impact, evidence, argument binding and the causal contract still apply.
- A valid signature does not admit an unlisted tool.
- A proposal for a listed tool must declare exactly the impact you assigned (since 0.9.2).

### Compatibility alternative

If you cannot list your tools yet:

```json
{ "unmapped_tool_behavior": "passthrough" }
```

Unlisted tools may then proceed without a proposal. If a proposal is supplied, all applicable verification checks still run. Listed tools are unaffected. Use this only while you complete the mapping.

---

## 3. Signature evidence

### Secure configuration

Sign canonical `PIC-ATT/1.0` attestations. The signature is then bound to the tool, arguments, claims, impact and provenance IDs of one proposal.

Canonical attestations are the default accepted signature format when evidence verification runs. Enable evidence verification explicitly with `verify_evidence=True`, or the corresponding CLI/server option. Leave `allow_legacy_signatures=False`.

```python
PipelineOptions(verify_evidence=True)
```

```bash
pic-cli serve --verify-evidence
```

`examples/_gen_sig_example.py` and `examples/refund-approval/` show how an attestation is built and signed. The [attestation object](attestation-object-draft.md) lists the fields.

### Compatibility alternative

If signers you depend on still produce legacy signatures (a signature over a payload string that is not an attestation), enable them explicitly and only where needed:

```python
PipelineOptions(verify_evidence=True, allow_legacy_signatures=True)
```

```bash
pic-cli serve --verify-evidence --allow-legacy-signatures
```

Know what you are accepting:

- A valid signature over a legacy-mode payload can be reused with a different proposal. It is not bound to the tool, the arguments or the impact.
- The setting must be a real boolean. `"true"` or `1` is rejected.
- It is operator configuration. A proposal, an evidence entry or an HTTP request body cannot turn it on.
- Constructing an evidence system with legacy verification enabled emits `PICLegacySignatureWarning`, subject to Python warning filters.
- It changes nothing else. A malformed canonical attestation still fails.

Scope it narrowly: enable it on the one guard or bridge that needs it, not globally, and remove it when the signer has migrated.

### `allow_legacy_signatures` and `strict_trust` are different settings

| Setting | Controls | Secure default |
|---|---|---|
| `strict_trust` | whether a proposal's self-declared `trust: "trusted"` is believed | `True` |
| `allow_legacy_signatures` | whether a signature that is not bound to the proposal counts as evidence | `False` |

You do not need `strict_trust=False` to use legacy signatures, and enabling legacy signatures does not weaken trust sanitization. See [trust sanitization](migration-trust-sanitization.md) for `strict_trust`.

---

## 4. Policy files

A policy file is now rejected when it contains:

- an unknown top-level key, for example `impact_by_tools`;
- a field of the wrong type;
- an impact value outside `read`, `write`, `external`, `compute`, `money`, `privacy`, `irreversible`.

Values are not coerced. Fix the file; there is no compatibility option, because such a file was not doing what it appeared to do. `pic-cli policy --write-example` prints a valid starting point.

---

## 5. HTTP bridge

The bridge uses `tool_name` exactly as it receives it. A whitespace-padded name is a different tool. Under deny-by-default it is rejected unless that exact name is mapped; under passthrough, applicable proposal-binding checks still run. Send the exact name the tool is registered under.

---

## 6. Direct SDK use

`ActionProposal.HIGH_IMPACT` is no longer a model field. It is a class-level constant (a `frozenset`), it cannot be supplied when constructing an `ActionProposal`, and it no longer appears in `model_dump()` output. Code that read it from a dumped model, or passed it in, needs updating. The shared pipeline was never affected, because the proposal schema rejects unknown root fields.

---

## 7. What these changes do not provide

- A canonical signature shows that a trusted key signed one exact action. It does not consume the approval: the same unexpired proposal verifies again.
- It does not establish that the signing key's holder was entitled to approve every operation. Which keys you trust, and for what, is your decision.
- PIC does not prevent replay. Duplicate detection and idempotency belong to your workflow and the downstream service.
- An allow decision records successful verification. It does not show that the tool ran or that its effect occurred.

---

## 8. Checklist

1. List every tool in `impact_by_tool`, with its real impact.
2. Pass a policy to every guard, bridge and tool node.
3. Enable evidence verification where approvals are required, and confirm your signers produce canonical attestations.
4. Load your policy file once and fix anything it rejects.
5. Send exact tool names to the HTTP bridge.
6. Remove `unmapped_tool_behavior: "passthrough"` and `allow_legacy_signatures=True` once they are no longer needed.
