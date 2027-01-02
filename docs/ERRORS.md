# PIC Error Reference

Authoritative reference for `PICErrorCode` values, their meaning,
retryability, HTTP mapping, and example wire shape.

Source of truth for the codes themselves is
[`sdk-python/pic_standard/errors.py`](../sdk-python/pic_standard/errors.py).
The shared PIC protocol error codes are mirrored in
[`integrations/openclaw/lib/types.ts`](../integrations/openclaw/lib/types.ts).
That client-side file may also define adapter-local errors that are
not emitted by the Python guard.

A regression test asserts that the level-3 headings under "Error
codes" match the current `PICErrorCode` enum members, so new codes
cannot land without documentation here.

This document records the current reference bridge behavior. More
granular HTTP status mapping, if desired later, requires an
implementation change and a corresponding OpenAPI update.

---

## Wire shape

Errors come back inside a `PICError` JSON object with two required
fields and one optional field:

```json
{
  "code": "PIC_INVALID_REQUEST",
  "message": "Content-Length header required",
  "details": { "actual_bytes": 2048576 }
}
```

- `code` is one of the values documented below.
- `message` is a short, operator-oriented string. It is not a stable
  parseable identifier; do NOT match on message text. Match on
  `code`.
- `details` is optional. In HTTP bridge responses, `details` is
  included only when `PIC_DEBUG=1` is set in the guard's environment.
  Direct Python callers may receive structured details from
  `PICError` before HTTP serialization.

For the HTTP bridge (`pic-cli serve`), a full response looks like:

```json
{
  "allowed": false,
  "error": {
    "code": "PIC_SCHEMA_INVALID",
    "message": "PIC schema validation failed: 'impact' is a required property"
  },
  "eval_ms": 3,
  "request_id": "abc123..."
}
```

## HTTP mapping in the current reference bridge

The HTTP bridge splits errors into two categories:

- **Pre-pipeline validation errors** (malformed body, non-JSON
  payload, missing / invalid `Content-Length`, over-limit body size,
  invalid `X-Request-ID`): returned as **HTTP 400** with
  `code: "PIC_INVALID_REQUEST"`.
- **Pipeline decisions** (everything else, including internal errors
  that surface through the pipeline): returned as **HTTP 200** with
  `allowed: false` and the appropriate `code`. The HTTP status is a
  transport signal, not the verdict. Read `allowed` for the verdict
  and `error.code` for why.

Non-decision transport concerns:

- Unknown path: HTTP 404.
- Wrong method (e.g. `PUT /verify`): HTTP 405.

Rationale: keeping the pipeline decision surface at HTTP 200 lets
clients treat every non-2xx response as a transport/connectivity
problem and every 2xx response as a real PIC decision. It also means
downstream logging or metrics can count decisions cleanly.

## Retryability

"Retryable" here means: retrying the identical request against the
same guard, same policy, and same evidence artifacts is expected to
succeed. It does NOT mean the caller should always retry; that is an
application-level decision.

| Code | Retryable |
|------|-----------|
| `PIC_INVALID_REQUEST` | No. Fix the request first. |
| `PIC_LIMIT_EXCEEDED` | Sometimes; depends on which limit (see per-code notes). |
| `PIC_SCHEMA_INVALID` | No. Fix the proposal. |
| `PIC_DUPLICATE_ID` | No. Make each `provenance[].id` distinct. |
| `PIC_VERIFIER_FAILED` | No. Fix the causal contract, provenance, or claims. |
| `PIC_TOOL_BINDING_MISMATCH` | No. Fix the `action.tool` value or the guard's expected tool. |
| `PIC_ARG_BINDING_MISMATCH` | No. Make the live arguments match `action.args` (or move a correlation id to `__pic_request_id`). |
| `PIC_EVIDENCE_REQUIRED` | No. Attach evidence appropriate to the impact. |
| `PIC_EVIDENCE_FAILED` | No. Fix the failing evidence artifact. |
| `PIC_POLICY_VIOLATION` | No. Map the tool in operator policy, or change the action. |
| `PIC_INTERNAL_ERROR` | Depends on the cause. A transient internal failure may succeed on retry; invalid verifier configuration will not (see per-code notes). |

---

## Error codes

### `PIC_INVALID_REQUEST`

**Value:** `"PIC_INVALID_REQUEST"`.

**Meaning:** the request the guard received was not well-formed
enough to enter the PIC pipeline. This is a transport / envelope
failure, not a PIC verification failure.

**Where raised:**

- HTTP bridge: malformed body, non-JSON payload, missing / invalid
  `Content-Length`, body exceeding `MAX_REQUEST_BYTES`, invalid
  `X-Request-ID` header, read-timeout on the request body.
- Direct pipeline callers: not typically raised; requests are already
  in structured form.

**HTTP status:** 400 (Bad Request).

**Retryable:** no. The caller must fix the request before retrying.

**Example:**

```json
{
  "code": "PIC_INVALID_REQUEST",
  "message": "Content-Length header required"
}
```

### `PIC_LIMIT_EXCEEDED`

**Value:** `"PIC_LIMIT_EXCEEDED"`.

**Meaning:** the proposal exceeded a configured hard limit
(`PICEvaluateLimits`): proposal byte size, provenance count, claim
count, evidence count, or per-request evaluation time budget.

**Where raised:** `pipeline._enforce_limits`, and `verify_proposal`'s
time-budget check.

**HTTP status:** returned as HTTP 200 with the pipeline decision
envelope. (`Content-Length` header limits and body-size are enforced
earlier as `PIC_INVALID_REQUEST` / HTTP 400.)

**Retryable:** situational.

- Body-size / count limits: no, unless the caller can trim the
  payload and try again.
- Time budget: yes, if the overrun was caused by external latency
  (for example a slow keyring lookup or filesystem stat). The retry
  can also raise the budget explicitly via
  `PipelineOptions(time_budget_ms=...)`.

**Example:**

```json
{
  "code": "PIC_LIMIT_EXCEEDED",
  "message": "PIC evaluation exceeded time budget",
  "details": { "max_eval_ms": 500, "eval_ms": 612 }
}
```

### `PIC_SCHEMA_INVALID`

**Value:** `"PIC_SCHEMA_INVALID"`.

**Meaning:** the proposal did not pass JSON Schema validation against
`proposal_schema.json`. Missing required field, wrong type, unknown
`impact`, unknown `provenance[].trust` enum value, etc.

**Where raised:** `pipeline.verify_proposal` step 2 (JSON Schema
validation).

**HTTP status:** HTTP 200 with pipeline decision envelope.

**Retryable:** no. The proposal itself must be corrected.

**Example:**

```json
{
  "code": "PIC_SCHEMA_INVALID",
  "message": "PIC schema validation failed: 'impact' is a required property"
}
```

### `PIC_DUPLICATE_ID`

**Value:** `"PIC_DUPLICATE_ID"`.

**Meaning:** the proposal contained duplicate `provenance[].id`
values. Every entry in `provenance[]` must have a unique `id`;
the causal graph and evidence lineage attach to provenance entries
by `id`, so collisions leave the proposal's evidence attribution
undefined.

**Where raised:** `pipeline.verify_proposal` after JSON Schema
validation and lone-surrogate rejection, and before tool binding,
evidence verification, and causal-taint evaluation.

**HTTP status:** HTTP 200 with pipeline decision envelope. This is
a proposal-level defect (a valid HTTP request carrying an invalid
PIC proposal), not a transport / envelope failure, so it is NOT
returned as HTTP 400 / `PIC_INVALID_REQUEST`.

**Retryable:** no. Make each `provenance[].id` in the proposal
distinct before retrying. Per
[`spec-core.md §7.2`](spec-core.md), IDs are compared exactly as
represented on the wire, so a caller MUST NOT distinguish colliding
IDs by trimming, case-folding, or Unicode-normalizing them; the
fix is to issue genuinely different identifiers.

**Example:**

```json
{
  "code": "PIC_DUPLICATE_ID",
  "message": "Duplicate provenance id: 'invoice_123'"
}
```

### `PIC_VERIFIER_FAILED`

**Value:** `"PIC_VERIFIER_FAILED"`.

**Meaning:** semantic post-schema validation failed. The proposal
parsed successfully but violated a PIC contract rule: the
`ActionProposal` model rejected it (pydantic validation),
`verify_causal_contract` found a high-impact action without trusted
provenance evidence, the declared `impact` differs from the
operator's mapping for the dispatched tool, or a similar structural
rule violation.

**Where raised:** `pipeline._verify_impact_binding`,
`pipeline._instantiate_action_proposal`, and implicitly by any
`verify_causal_contract` violation.

**HTTP status:** HTTP 200 with pipeline decision envelope.

**Retryable:** no. The causal contract must be fixed (attach the
right evidence, mark provenance appropriately, or remove the
offending action).

**Example:**

```json
{
  "code": "PIC_VERIFIER_FAILED",
  "message": "PIC contract violation"
}
```

### `PIC_TOOL_BINDING_MISMATCH`

**Value:** `"PIC_TOOL_BINDING_MISMATCH"`.

**Meaning:** the proposal's `action.tool` did not match the tool the
guard was configured to accept. Signals either a misdirected proposal
(proposal was written for a different tool) or an adapter bug (guard
was constructed with the wrong `expected_tool`).

**Where raised:** `pipeline._verify_tool_binding` (calls
`ActionProposal.verify_with_context`).

**HTTP status:** HTTP 200 with pipeline decision envelope.

**Retryable:** no. Fix the proposal's `action.tool`, or reconfigure
the guard with the correct expected tool.

**Example:**

```json
{
  "code": "PIC_TOOL_BINDING_MISMATCH",
  "message": "Tool binding mismatch"
}
```

### `PIC_ARG_BINDING_MISMATCH`

**Value:** `"PIC_ARG_BINDING_MISMATCH"`.

**Meaning:** the sanitized live tool arguments did not match the verified
proposal's `action.args`, or those live arguments could not be
canonicalized. Equality is digest equality of the RFC 8785 / JCS canonical
form via `canonical.sha256_hex`, so it is independent of JSON member order
and source serialization. At this MCP evaluator and HTTP bridge boundary,
binding covers both the tool name and its arguments. A mismatch signals that
the live call presented for dispatch diverges from the proposal-declared call
that was successfully verified, indicating a misdirected or tampered call, or
an adapter bug. When the live arguments cannot be canonicalized, the same code
is returned with a distinct message that still contains no argument values.

Only the reserved keys `__pic` and `__pic_request_id` are excluded from the
comparison. A plain `request_id` is an ordinary business argument: if supplied
it must appear in `action.args`. Callers that need correlation only should
pass `__pic_request_id`, which never participates in binding.

**Where raised:** the shared MCP evaluator
(`_evaluate_pic_for_tool_call_with_decision`), used by `guard_mcp_tool`,
`guard_mcp_tool_async`, and the HTTP bridge; and the LangGraph
`PICToolNode` adapter (which strips only `__pic` and raises
`ValueError("PIC blocked (PIC_ARG_BINDING_MISMATCH): ...")`). The check runs
after the proposal verifies successfully and before tool dispatch, so a
mismatch blocks execution with zero tool calls.

**HTTP status:** HTTP 200 with pipeline decision envelope.

**Retryable:** no, unless the caller corrects the live arguments so they match
`action.args` (or moves a correlation id to `__pic_request_id`).

**Privacy:** the message, `details`, response envelope, and audit event never
contain argument values or digests.

**Example:**

```json
{
  "code": "PIC_ARG_BINDING_MISMATCH",
  "message": "Tool argument binding mismatch"
}
```

### `PIC_EVIDENCE_REQUIRED`

**Value:** `"PIC_EVIDENCE_REQUIRED"`.

**Meaning:** the resolved impact requires evidence per policy
(`require_evidence_for_impacts`), evidence verification is enabled
(`verify_evidence=True`), but the proposal carries no evidence
entries.

**Where raised:** `pipeline._run_evidence_verification` when the
policy demands evidence and none is present.

**HTTP status:** HTTP 200 with pipeline decision envelope.

**Retryable:** no. Attach evidence appropriate to the action's impact
before retrying.

**Example:**

```json
{
  "code": "PIC_EVIDENCE_REQUIRED",
  "message": "Evidence required for this impact but no evidence entries were provided",
  "details": { "tool": "payments_send", "impact": "money" }
}
```

### `PIC_EVIDENCE_FAILED`

**Value:** `"PIC_EVIDENCE_FAILED"`.

**Meaning:** at least one evidence entry failed verification. Hash
mismatch, unresolvable file, signature verification failure,
key-resolver failure, expired key, revoked key, malformed canonical
payload, canonical binding mismatch, and similar per-entry evidence
faults all surface here.

**Where raised:** `pipeline._run_evidence_verification` when
`EvidenceSystem.verify_all` returns a report with `ok=False`.

**HTTP status:** HTTP 200 with pipeline decision envelope.

**Retryable:** no. The failing evidence artifact must be corrected,
re-signed, or replaced. `details.failed` (when `PIC_DEBUG=1`)
enumerates the failing IDs.

**Example:**

```json
{
  "code": "PIC_EVIDENCE_FAILED",
  "message": "Evidence verification failed",
  "details": {
    "failed": [
      { "id": "invoice_hash", "message": "SHA-256 mismatch: expected a1b2..." }
    ]
  }
}
```

### `PIC_POLICY_VIOLATION`

**Value:** `"PIC_POLICY_VIOLATION"`.

**Meaning:** operator policy denied the dispatch of a tool. In the
reference implementation this means the tool being dispatched is not
a key of `impact_by_tool` and `unmapped_tool_behavior` is `deny`
(the default). It is a decision about the tool, not about the
proposal: it is returned with or without a proposal, and whatever
evidence a proposal carries.

Being mapped admits a tool. It does not authorize a call: a mapped
tool is still subject to its impact class, proposal and evidence
requirements, tool and argument binding, and the causal contract.

**Where raised:** `policy.unmapped_tool_error`, called by
`pipeline.verify_proposal` before any proposal content is examined,
and by the MCP evaluator before a call without a proposal can be
allowed. The HTTP bridge and the LangGraph node inherit it.

**HTTP status:** HTTP 200 with pipeline decision envelope.

**Retryable:** no. The operator must add the tool to
`impact_by_tool`, or explicitly set
`"unmapped_tool_behavior": "passthrough"`.

**Example:**

```json
{
  "code": "PIC_POLICY_VIOLATION",
  "message": "Tool is not mapped in operator policy"
}
```

### `PIC_INTERNAL_ERROR`

**Value:** `"PIC_INTERNAL_ERROR"`.

**Meaning:** an internal verifier or integration condition, not a
fault in the proposal or its evidence. Several causes share this
code:

- an unexpected exception in the guard (bug in a helper,
  misconfigured dependency, filesystem transient);
- an invalid verifier configuration detected at call time, currently
  `PipelineOptions` whose `tool_name` and `expected_tool` are both
  set and differ. The message is "Invalid PIC verifier
  configuration". The configuration recheck rejects the verification
  before evidence processing, hooks, or tool dispatch;
- an integration-level failure reported under this code, such as a
  failed MCP pre-execution hook (see
  [`mcp-integration.md`](mcp-integration.md)).

**Where raised:** `pipeline.verify_proposal` (the configuration
recheck at the start of the call and the outer `except Exception`
catch), the HTTP bridge's outer exception handler, and the MCP
guards' pre-execution hook failure path.

**HTTP status:** HTTP 200 with pipeline decision envelope.

**Retryable:** depends on the cause. Invalid verifier configuration
persists until corrected; retrying with unchanged configuration
cannot succeed. A transient internal failure may succeed on retry,
but this code alone does not establish that repeating the
surrounding operation is safe. Clients should bound retries and use
the integration's dispatch state and idempotency guarantees when
deciding whether to repeat an operation. They MUST NOT infer
authorization from an error.

**Example:**

```json
{
  "code": "PIC_INTERNAL_ERROR",
  "message": "Internal error in PIC verification pipeline"
}
```

---

## Cross-language parity

TypeScript consumers get the shared PIC error codes via
[`integrations/openclaw/lib/types.ts`](../integrations/openclaw/lib/types.ts).
That client-side file additionally exports a client-side-only
`PIC_BRIDGE_UNREACHABLE` value that is NOT emitted by the Python
guard; it is set by the openclaw client when the HTTP bridge is not
reachable at all (network / socket layer). Do not treat it as a PIC
protocol error.

## Adding a new error code

1. Add the enum member to
   [`sdk-python/pic_standard/errors.py`](../sdk-python/pic_standard/errors.py)
   with a docstring.
2. Add a mirroring string literal to the TS union in
   [`integrations/openclaw/lib/types.ts`](../integrations/openclaw/lib/types.ts).
3. Add a level-3 heading under the "Error codes" section here with
   the same six fields as the sections above: Value, Meaning, Where
   raised, HTTP status, Retryable, Example.
4. If OpenAPI has landed, add the code to the `PICError.code` enum in
   [`openapi/pic-bridge.v1.yaml`](../openapi/pic-bridge.v1.yaml).
5. Append a bullet to the current `[UNRELEASED]` entry in
   [`CHANGELOG.md`](../CHANGELOG.md).

A regression test in `tests/` verifies that the count of level-3
headings under `## Error codes` matches the number of `PICErrorCode`
enum members, so this checklist is enforced mechanically.
