# PIC Specification Status

## RFC-0001 (Defensive Publication)

[RFC-0001](RFC-0001-pic-standard.md) is the original defensive publication for the PIC/1.0 protocol baseline. It is intentionally preserved with its original [SHA-256 fingerprint manifest](RFC-0001.SHA256) to maintain provenance integrity.

**Versions covered by the anchored artifact:** v0.1.0 through v0.5.5

### Changes since the RFC anchor

| Version | What changed | Wire format impact |
|---------|-------------|--------------------|
| v0.6.0–v0.6.1 | Shared verification pipeline, Dependabot, smoke tests, `/v1/version` endpoint | None — internal refactoring + HTTP surface |
| v0.7.0 | Injectable `KeyResolver` protocol, lazy trust resolution, evidence hot path fix | None — SDK runtime behavior only |
| v0.7.1 | Deferred integration imports, CLI import isolation, specification status note | None — packaging/docs hygiene only |
| v0.7.5 | Trust sanitization (`strict_trust`), deprecation warning for self-asserted trust, attestation object draft, migration guide | None — behavioral option only; wire format unchanged |
| v0.8.0 | PIC Canonical JSON v1 spec (`docs/canonicalization.md`) + reference implementation (`pic_standard.canonical`), initial canonicalization + core conformance suite, conformance runner (`python -m conformance.run`), `PIC Conformance` CI job, refined attestation object draft with byte-level worked example | None — new capability added; existing proposals and signature verification paths unchanged. Canonicalization is not yet wired into evidence signing in v0.8.0. |
| v0.8.1 | `PICSemiTrustedDeprecationWarning` for `provenance[].trust = "semi_trusted"`; canonical normalization at the model-validation boundary (pydantic field validator on `Provenance.trust`) with a bridge helper in `verify_proposal()` triggering it after JSON Schema validation; both deprecation-warning classes re-exported at package root; example files migrated off `semi_trusted`; verdict-regression matrix added as a permanent CI guard for the dict-vs-model boundary | None — schema enum unchanged in v0.8.1 (still accepts `"semi_trusted"`); runtime normalizes to `"untrusted"` at parse time. Wire format unchanged. Schema-level removal lands in v0.9.0a1 (see row below). |
| v0.8.2 | Evidence-mode conformance vectors (35 vectors under `conformance/evidence/`: 14 hash/legacy-sig + 21 canonical/legacy-signing-mode added in V8.2-5); trust-sanitization-mode conformance vectors (24 vectors under `conformance/trust_sanitization/` covering the `strict_trust × verify_evidence` matrix lifted from `tests/test_trust_deprecation_warning.py::VERDICT_REGRESSION_MATRIX`); conformance runner hardening (`--json` output, `--filter-mode`/`--filter-id` filters, 8-token diagnostic taxonomy, manifest-error envelope, subprocess-based CLI test suite in `tests/test_conformance_runner.py`); initial DRAFT specs `docs/spec-core.md` and `docs/spec-evidence.md` defining `PIC-Core` and `PIC-Evidence` conformance profiles in BCP 14 normative language; opt-in canonical attestation-object signing wired into the SDK evidence-verification path (`pic_standard.evidence`) — legacy mode (raw UTF-8 bytes of payload string) remains the default; canonical mode triggers when payload parses as a JSON object containing a supported string-valued `attestation_version` (current allowlist: `{"PIC-ATT/1.0"}`), with three-way fail-closed discriminator for non-string, unknown-version, and duplicate-key canonical-looking payloads; post-signature binding (args/claims/intent digests, tool/impact equality, provenance_ids ordering, expires_at freshness with strict RFC 3339) enforced in canonical mode. DRAFTs not final-normative until v1.0; published for community feedback per ROADMAP §1.3/§1.4. | None — additive only. New conformance vectors, machine-readable runner output, DRAFT specs, and canonical-mode signing verification do not change the proposal wire format. Existing legacy-mode signature verification behavior remains compatible with the pre-V8.2-5 evidence vectors and tests. Canonical-mode signing is opt-in: it is selected only when a sig-evidence payload parses as a JSON object containing a supported string-valued `attestation_version` (current allowlist: `{"PIC-ATT/1.0"}`). Payloads without `attestation_version` remain legacy mode through v0.8.x/v0.9.x. During runner-hardening, the default-invocation conformance runner human output format was preserved byte-identically relative to the post-vector baseline; vector counts changed only because new conformance vectors were added. |
| v0.8.3 | Tightened hash-evidence semantics. Hash verification establishes content integrity only and MUST NOT upgrade `provenance[].trust` by itself. Signature evidence remains authority-bearing through the configured keyring. Added conformance coverage for the hash-no-trust-upgrade falsifier from issue #133. | Wire format unchanged. Semantics tightened for verifiers that previously treated hash-only evidence as authority-bearing. |
| v0.9.0a1 | Alpha preparation for the v0.9.0 cross-implementation milestone. Removes the conformant `"semi_trusted"` trust value and its v0.8.1 warning/normalization compatibility path. Removes the deprecated `apply_verified_ids_to_provenance` wrapper. Adds the `docs/ERRORS.md` error reference and enum/documentation parity test. Resolves `OQ-CORE-001` with explicit error-code precedence, clarifies the `PIC_SCHEMA_INVALID` / `PIC_VERIFIER_FAILED` boundary, and pins lone-surrogate rejection through `canonical_reject`, `canon-010-lone-surrogate-rejection`, and a pipeline-level `PIC_SCHEMA_INVALID` guard. Adds the OpenAPI 3.0.3 bridge contract, Spectral CI, `/v1/version` machine-readable metadata, centralized invalid `X-Request-ID` rejection, and a hardened reference Docker Compose profile with deployment docs. | Protocol-level breaking change for producers still emitting `provenance[].trust = "semi_trusted"`: such proposals fail JSON Schema validation with `PIC_SCHEMA_INVALID`. Existing positive canonicalization vectors remain byte-identical; v0.9.0a1 adds the first negative canonicalization vector and `canonical_reject` verdict. HTTP/deployment surfaces also change: invalid `X-Request-ID` now returns HTTP 400 / `PIC_INVALID_REQUEST`, and the reference Compose profile binds to `127.0.0.1:7580` by default. See [`CHANGELOG.md`](../CHANGELOG.md) and [`migration-trust-sanitization.md`](migration-trust-sanitization.md). |
| v0.9.0a2 | Alpha 2 — Independent Review Hardening. Adds `PIC_DUPLICATE_ID` error code and pipeline step 2c uniqueness check (after JSON Schema validation and lone-surrogate rejection, before impact resolution, tool binding, evidence verification, and causal-taint evaluation). Tightens SHA-256 wire representation to lowercase hex only (`^[a-f0-9]{64}$`). Tightens Base64 signature representation (URL-safe, unpadded, overpadded, whitespace-containing, and wrong-decoded-length signatures rejected fail-closed). Removes `.strip()` whitespace normalization from exact tool binding. Flips `PipelineOptions.strict_trust` default from `False` to `True` (secure default) with `PICLegacyTrustModeWarning` at explicit `False` opt-in; adapters (LangGraph, MCP guard, HTTP bridge `handle_verify`) and CLI (`pic-cli verify --legacy-trust`) mirror the new default. Adds 11 new conformance vectors (73 → 84) covering spec-fix regressions and adapted-vector provenance for PIC-authored independent-review documentation. | Wire format unchanged. Under the new secure default, previously-passing proposals with self-asserted `trust="trusted"` will block for high-impact actions unless authority-bearing signature evidence is attached, or unless the caller explicitly opts into `strict_trust=False`. |
| v0.9.0 | Stable cross-implementation milestone. First TypeScript verifier pass at [`pic-standard/pic-standard-ts`](https://github.com/pic-standard/pic-standard-ts) covering `canonicalization`, `core`, and `trust_sanitization` modes on the shared `conformance/manifest.json`. Advisory cross-implementation differential CI in this repository via `scripts/diff_conformance.py` and `.github/workflows/differential.yml`. Adds `docs/canonicalization.md` §7.14 (host-language input validation, Normative) and `docs/spec-core.md` §12.1 (cross-implementation semantic subset, Normative). Refines `docs/spec-core.md` §7.1 tool-binding wording for absent-or-empty `expected_tool` precision. Evidence-mode TypeScript parity remains a v0.9.x completion item. | None. Additive: TypeScript parity, differential-CI harness, and normative additions codifying already-shipped runtime behavior. No proposal wire-format change. |
| v0.9.1 | Structured JSON output for `pic-cli verify` (`--json`). Optional, additive MCP guard pre-execution hook (`on_allow`) exporting `MCPAllowDecision`, `MCPPreExecuteHook`, and `MCPToolCall` from `pic_standard.integrations`. Live-argument binding in the MCP guard and HTTP bridge: sanitized live tool arguments must equal the verified `action.args` under RFC 8785/JCS `sha256_hex` digest equality, on by default and fail-closed with the new `PIC_ARG_BINDING_MISMATCH` error code, completing tool binding (tool name and arguments) at that boundary. Conformance corpus expands additively from 84 to 91 (missing-required-field, IEEE-754 `012`-`015`, privacy and irreversible allow vectors). Also MCP demo corrections and smoke coverage, new examples and integration docs, `windows-latest` CI, and restoration of `PIC_DUPLICATE_ID` in the OpenClaw runtime error-code list. | PIC/1.0, PIC-CJSON/1.0, and the proposal and evidence JSON schemas are unchanged from v0.9.0. The HTTP bridge error-code enum expands additively with `PIC_ARG_BINDING_MISMATCH`. Behavioral tightening at the MCP guard and HTTP bridge boundary: a proposal-backed call whose live arguments diverge from the verified `action.args` now blocks where it previously ran (`PIC_ARG_BINDING_MISMATCH`). Only `__pic` and `__pic_request_id` are excluded, so a plain `request_id` participates in binding (use `__pic_request_id` for correlation only). Conformance expands additively from 84 to 91 with no existing vector modified; `spec-core.md` unchanged. |
| v0.9.2 | Security fix. Impact binding: a proposal's declared `impact` must equal the operator's explicit mapping for the dispatched tool, or the pipeline rejects it with `PIC_VERIFIER_FAILED` (`spec-core.md` §5.3). Tool binding is checked before evidence and causal validation, matching §9.2. Policy impact classes and tool context are validated. MCP guards distinguish post-allow tool failures from PIC blocks. | None. No wire-format, schema or conformance-vector change. Behavior tightening: a proposal whose declared `impact` differs from the operator's mapping for the dispatched tool now blocks (`PIC_VERIFIER_FAILED`). |
| v0.10.0 | Secure defaults. A tool absent from `impact_by_tool` is denied at dispatch boundaries with `PIC_POLICY_VIOLATION` unless the operator sets `unmapped_tool_behavior` to `passthrough` (`spec-core.md` §9.1, §9.2, §11.1). Legacy-mode signature evidence is rejected with `PIC_EVIDENCE_FAILED` unless the operator sets `allow_legacy_signatures` (`spec-evidence.md` §6.2); the option never admits a malformed canonical payload or an unknown `attestation_version`. Policy documents are parsed strictly. Minimal-format keyrings honour `revoked_keys`. `ActionProposal.HIGH_IMPACT` is a class-level constant. | Two breaking defaults: unmapped tools are denied, and legacy-mode signature evidence is rejected. No proposal-field, schema or attestation byte-format change; the protocol identifier remains `PIC/1.0`. Conformance corpus grows from 91 to 93 vectors: sixteen legacy-mode vectors opt in explicitly, two new vectors pin the default rejection. |

The PIC/1.0 proposal structure and wire-level schema have remained stable since the RFC anchor. Post-RFC changes in v0.6.x–v0.8.x primarily affected shared pipeline behavior, trust resolution, integration surface, runtime efficiency, and canonicalization/conformance tooling rather than introducing a wire-format break.

**Current Python reference implementation:** v0.10.0

---

## PIC/1.0 Specifications

This repository hosts PIC/1.0 specification-track documents in
addition to RFC-0001. Specifications cite RFC-0001 and the frozen
canonicalization spec as authoritative; they restate v0.7.5+ semantics
in BCP 14 normative language for implementer-facing reference.

| Specification | Status | Profile coverage | Source |
|---------------|--------|------------------|--------|
| [PIC Canonical JSON v1](canonicalization.md) | Stable (frozen as of v0.8.0) | Required by `PIC-Evidence` for canonical-signing mode and attestation-object digest binding | `docs/canonicalization.md` |
| [PIC Attestation Object v1 — Draft](attestation-object-draft.md) | DRAFT | Required by `PIC-Evidence` for canonical-signing mode (opt-in during v0.8.x; intended default before PIC v1.0 unless superseded by DRAFT resolution) | `docs/attestation-object-draft.md` |
| [PIC Core Verifier Semantics](spec-core.md) | DRAFT (v0.8.2) | Defines `PIC-Core` profile | `docs/spec-core.md` |
| [PIC Evidence Verification Semantics](spec-evidence.md) | DRAFT (v0.8.2) | Defines `PIC-Evidence` profile | `docs/spec-evidence.md` |

### Conformance profiles

Defined normatively in [`spec-core.md §2`](spec-core.md#2-scope--conformance-profiles)
and [`spec-evidence.md §2`](spec-evidence.md#2-scope--conformance-profiles).
Summary:

- **`PIC-Core`** — Action Proposal parsing, impact taxonomy, trust
  sanitization, tool binding, verifier outcomes. Passes
  `conformance/core/` and `conformance/trust_sanitization/`.
- **`PIC-Evidence`** — Evidence object parsing, hash verification,
  signature verification, key lifecycle, trust upgrade. Passes
  `conformance/evidence/`.
- **`PIC-Full`** — Both `PIC-Core` and `PIC-Evidence`. An
  implementation MUST NOT claim `PIC-Full` unless it satisfies both
  underlying profiles.

A conforming implementation MUST state which profile(s) it implements.

### DRAFT status discipline

DRAFT specifications are not final-normative until PIC v1.0 (per
ROADMAP §1.3/§1.4). Open questions are tracked in each spec's
Appendix C ("Open Questions Registry") with stable IDs (e.g.
`OQ-CORE-001`, `OQ-EVIDENCE-001`) so they can be cross-referenced
from issues, PRs, and future revisions. DRAFTs cite higher-precedence
artifacts (RFC-0001, `canonicalization.md`) without restating their
normative content; conflicts are resolved as Open Questions, not by
silent re-interpretation (see each spec's "Normative Precedence and
Conflict Resolution" section).

---

## Canonical PIC Vocabulary

Authoritative term definitions are maintained in [`docs/vocabulary.md`](vocabulary.md). External crosswalks and registries (e.g. `aeoess/agent-governance-vocabulary`) should reference that file rather than recoining PIC terminology. When upstream PIC docs evolve a term, `vocabulary.md` is updated in the same PR; treat divergence between the two as a bug.
