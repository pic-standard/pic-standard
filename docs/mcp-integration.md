# MCP Integration Guide

PIC Standard guard for [Model Context Protocol](https://modelcontextprotocol.io/) tool servers: enforces PIC on wrapped MCP tool calls, verifying proposals before execution when a PIC contract is provided or policy requires one.

> **Requires:** Python ≥ 3.10 · `pip install "pic-standard[mcp]"`

---

## Architecture

```
┌─────────────────────────────────────────────┐
│  MCP Tool Server (Python)                   │
│                                             │
│  ┌──────────────┐     ┌──────────────────┐  │
│  │ Tool function│     │ guard_mcp_tool() │  │
│  │ (business    │ ←── │ or               │  │
│  │  logic)      │     │ guard_mcp_tool_  │  │
│  └──────────────┘     │   async()        │  │
│                       └────────┬─────────┘  │
│                                │             │
│                       PIC verification       │
│                       (in-process, no HTTP)   │
│                                │             │
│                       ┌────────▼─────────┐  │
│                       │ PIC Pipeline     │  │
│                       │ (schema →        │  │
│                       │  verifier →      │  │
│                       │  evidence)       │  │
│                       └──────────────────┘  │
└─────────────────────────────────────────────┘
```

### How It Differs from the HTTP Bridge

The MCP guard wraps tool functions **in-process** (no bridge, no HTTP). The agent passes a PIC proposal inside tool arguments, and the guard verifies it before calling the real tool function. Use this when you control the tool server code directly.

For agent-level interception where you don't control the tool server (e.g., OpenClaw), use the [HTTP Bridge](../README.md#http-bridge-any-language) instead.

### Fail-Closed Principle

Every failure before dispatch prevents the business tool from running and returns an error envelope. PIC evaluation failures produce a `block` decision. A pre-execution hook failure occurs after PIC has allowed the call, so it produces a distinct integration error while the PIC decision remains `allow`. The system never silently fails open.

---

## Quick Start

### 1. Install

```bash
pip install "pic-standard[mcp]"
```

### 2. Load Policy

```python
from pathlib import Path
from pic_standard.config import load_policy

policy = load_policy(repo_root=Path("."))
# or: policy = load_policy(explicit_path=Path("pic_policy.json"))
```

### 3. Wrap a Tool

```python
from pic_standard.integrations.mcp_pic_guard import guard_mcp_tool


def _payments_send(amount: int) -> str:
    return f"sent ${amount}"


guarded_send = guard_mcp_tool(
    "payments_send",
    _payments_send,
    policy=policy,
    verify_evidence=True,
    proposal_base_dir=Path("."),
)
```

### 4. Expose via MCP

The low-level guard expects `__pic` and `__pic_request_id` in `tool_args`. In a real MCP server, you will usually expose normal arguments like `pic` and `request_id`, then map them to those reserved keys before calling the guard:

```python
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("my-server")


@mcp.tool()
def payments_send_tool(
    amount: int,
    pic: dict | None = None,
    request_id: str | None = None,
) -> dict:
    envelope = guarded_send(
        amount=amount,
        __pic=pic,
        __pic_request_id=request_id,
    )
    return {"result": envelope}
```

The guard wrapper (`guarded_send`) returns an envelope:
- Allow: `{"isError": false, "result": "sent $500"}`
- Block: `{"isError": true, "error": {"code": "PIC_VERIFIER_FAILED", "message": "..."}}`

The MCP tool then wraps that in `{"result": envelope}` for the MCP protocol layer.

### 5. Run the Demo

```bash
python -u examples/mcp_pic_client_demo.py
```

---

## API Reference

### `guard_mcp_tool()` (Sync Tools)

```python
guarded = guard_mcp_tool(
    tool_name,  # str: must match action.tool in proposal
    tool_fn,  # Callable: your sync tool function
    policy=None,  # PICPolicy (default: empty policy)
    limits=None,  # PICEvaluateLimits (default: standard limits)
    verify_evidence=False,  # bool: enable evidence verification
    proposal_base_dir=None,  # Path: base dir for file evidence
    evidence_root_dir=None,  # Path: sandbox root for evidence files
    strict_trust=True,  # bool: enforce verifier-derived trust (default True)
    key_resolver=None,  # optional KeyResolver for signature (PIC-ATT) evidence
    on_allow=None,  # optional MCPPreExecuteHook (see Pre-Execution Hook)
)
```

The wrapper:
1. Extracts `__pic` from `tool_args`
2. Checks if PIC is required by policy
3. Runs the full verification pipeline
4. For a proposal-backed call, binds the sanitized live arguments to the verified `action.args`; any mismatch or live-argument canonicalization failure returns `PIC_ARG_BINDING_MISMATCH`
5. Uses the bound sanitized snapshot, excluding only `__pic` and `__pic_request_id`, for the hook and business tool
6. Returns `{"isError": false, "result": ...}` or `{"isError": true, "error": ...}`

A plain `request_id` is a business argument and participates in argument binding. Use the reserved `__pic_request_id` key when the value is for correlation only.

### `guard_mcp_tool_async()` (Async Tools)

```python
guarded = guard_mcp_tool_async(
    tool_name,
    async_tool_fn,
    policy=None,
    limits=None,
    verify_evidence=False,
    proposal_base_dir=None,
    evidence_root_dir=None,
    max_tool_ms=None,  # optional tool execution timeout (async only)
    strict_trust=True,
    key_resolver=None,
    on_allow=None,  # optional MCPPreExecuteHook (see Pre-Execution Hook)
)
```

Same behavior as sync, plus optional `max_tool_ms` timeout. If the guard execution deadline expires, the integration returns `PIC_MCP_TOOL_TIMEOUT` with the unchanged message `Tool execution timed out`. A `TimeoutError` raised by the tool itself is instead `PIC_MCP_TOOL_ERROR`. Neither outcome proves that external side effects did not occur.

### `evaluate_pic_for_tool_call()` (Low-Level)

For custom integration patterns where you need direct access to the verification result:

```python
from pic_standard.integrations.mcp_pic_guard import evaluate_pic_for_tool_call

action_proposal, tool_args = evaluate_pic_for_tool_call(
    tool_name="payments_send",
    tool_args=kwargs,
    policy=policy,
    verify_evidence=True,
    request_id="req-abc-123",
)
# Raises PICError on block
# Returns (ActionProposal | None, tool_args)
# Note: tool_args is the original dict, not sanitized. __pic / __pic_request_id
# stripping happens in the guard wrappers.
```

---

## Request Correlation

Pass a correlation ID for audit trail linking:

```python
envelope = guarded_send(
    amount=500,
    __pic={...},
    __pic_request_id="req-abc-123",  # appears in audit logs
)
```

The guard also checks `request_id` in tool args as a fallback source.

---

## Audit Logging

Every decision (allow or block) emits a structured JSON log line via Python's `logging` module under the `pic_standard.mcp` logger:

```json
{
  "event": "pic_mcp_decision",
  "decision": "allow",
  "tool": "payments_send",
  "impact": "money",
  "request_id": "req-abc-123",
  "eval_ms": 3
}
```

Configure the logger in your application:

```python
import logging

logging.getLogger("pic_standard.mcp").setLevel(logging.INFO)
```

### Tool-execution failures after PIC allows

A PIC `allow` is the **only PIC decision** for an invocation that reaches the business tool. If that tool subsequently raises (including a tool-raised `PICError` or `TimeoutError`), the Python MCP integration logs a second, distinct `pic_mcp_tool_execution_error` event, **not** a `pic_mcp_decision: block`. For example:

```json
{
  "event": "pic_mcp_tool_execution_error",
  "tool": "payments_send",
  "impact": "money",
  "request_id": "req-abc-123",
  "proposal_id": "proposal-123",
  "reason_code": "PIC_MCP_TOOL_ERROR"
}
```

The error event occurs **after** the original allow. It deliberately omits `decision`. `request_id` and `proposal_id` are included only when supplied in the allow, and are correlation metadata, **not** guaranteed unique identifiers or replay protection. `tool`, `impact`, and `reason_code` are included. When `PIC_DEBUG=1`, `detail` may additionally contain only the exception type; no exception message, raw tool details, arguments, or traceback is recorded.

The public envelope still uses `{"isError": true, "error": {"code": "...", "message": "..."}}`. Ordinary tool exceptions, including a tool-raised `PICError` or `TimeoutError`, return the MCP-integration-specific `PIC_MCP_TOOL_ERROR` with the fixed message `Tool execution failed`. An **async guard execution deadline** returns `PIC_MCP_TOOL_TIMEOUT` with the existing `Tool execution timed out` message. These two codes are **not** core `PICErrorCode` members. `max_tool_ms` may appear as the only public debug detail for a guard deadline.

**Compatibility:** prior Python MCP guards could emit a misleading second PIC `block` after an `allow`; consumers counting such blocks must now use `pic_mcp_tool_execution_error` for execution failures. The corresponding public codes change from generic enforcement/PIC timeout codes to the MCP-specific codes above. Pre-dispatch PIC rejection stays a single `block`; hook abort stays `allow` followed by `pic_mcp_hook_error`, with no tool dispatch. A raised exception or deadline does not establish rollback or absence of external side effects; clients must not automatically retry on that assumption.

---

## Pre-Execution Hook (`on_allow`)

Both guards accept an optional `on_allow` hook, a structured alternative to parsing the `pic_standard.mcp` JSON audit log. It fires **once per allow**, after PIC allows and audits and after `__pic` and `__pic_request_id` are stripped, **before** the business tool runs. It fires on both a proposal-backed allow and a `no_pic_required` allow, and **never** on a block.

```python
from queue import SimpleQueue

from pic_standard.integrations import MCPAllowDecision, MCPToolCall
from pic_standard.integrations.mcp_pic_guard import guard_mcp_tool

local_records: SimpleQueue = SimpleQueue()


def on_allow(decision: MCPAllowDecision, tool_call: MCPToolCall) -> None:
    # Integration gate: returning normally permits dispatch to continue.
    # Runs inline, before tool dispatch. Keep it fast and local.
    local_records.put(
        {
            "request_id": decision.request_id,
            "tool": decision.tool,
            "impact": decision.impact,
            "proposal_present": decision.proposal_present,
            "declared_args_digest": decision.args_digest,  # over the proposal's action.args
            "live_args_digest": tool_call.arguments_digest,  # over the sanitized live call
            "tool_call_digest": tool_call.tool_call_digest,
        }
    )


guarded_send = guard_mcp_tool("payments_send", _payments_send, policy=policy, on_allow=on_allow)
```

### Contract

- **Signature:** `(decision: MCPAllowDecision, tool_call: MCPToolCall) -> None`. The hook must be **synchronous, fast, and local**: no network or blocking I/O. It runs inline in the caller's context; PIC applies no timeout, isolation, or cancellation to the hook, and in the async guard a blocking hook blocks the event loop (`max_tool_ms` begins only when the tool is awaited).
- **It is a capture/integration point, not a second authorization decision.** PIC's allow/block remains authoritative only for PIC evaluation. An allow means PIC did not block the proposed action; it does not prove dispatch or execution. The hook may prevent dispatch by raising, but that does not change PIC's allow decision into a block.
- **Fail-closed integration gate.** The hook must return `None`. If it raises, or returns anything other than `None` (returning a coroutine, including by being defined with `async def`, is rejected the same way), the call fails closed: the tool does **not** run, the envelope is `PIC_INTERNAL_ERROR` with message `"PIC pre-execution hook failed"`, and a distinct `pic_mcp_hook_error` audit event is emitted, never a `decision: "block"`. The gate validates the returned value rather than introspecting the callable.
- **Hook is a guard-wrapper feature.** The low-level `evaluate_pic_for_tool_call()` has no hook and keeps its 2-tuple return.
- **Concurrency.** Ordering is guaranteed only within one guarded call (allow audit, then hook, then tool dispatch). Hook invocations across different calls are not serialized, so stateful hooks must be concurrency-safe for the hosting application and should correlate state using `request_id`.

### `MCPAllowDecision`

PIC's structured allow decision. `decision` is always `"allow"`. Carries `tool`, `impact`, `request_id`, `proposal_present`, `proposal_id`, `verified_evidence_count`, `eval_ms`, `intent_digest`, `args_digest`, and `reason`. `intent_digest` and `args_digest` are over the **proposal's** declared `intent` and `action.args`; they are hook-only context and are **absent on a `no_pic_required` allow**.

`decision.to_audit_bytes()` returns the UTF-8 encoding of the exact `LogRecord.getMessage()` text emitted for the allow decision, without a logging formatter prefix or trailing newline, so you can hash it for a content-addressed identifier. The hook-only digests are **not** in that audit text; they are available only on the object.

### `MCPToolCall`

The sanitized live tool call the guard is about to dispatch. `arguments` are the live kwargs with `__pic` and `__pic_request_id` removed. It is immutable and detached: `canonical_bytes` is the RFC 8785/JCS preimage of the whole `{"name", "arguments"}` object and `to_dict()` returns a fresh parsed copy, so a hook cannot alter what the tool receives. It exposes `arguments_digest` (comparable to `decision.args_digest`) and `tool_call_digest`.

> `MCPToolCall` carries the actual sanitized business arguments, which may be sensitive. Do not log or export them indiscriminately; prefer the digests for audit and correlation.

> Digests are lowercase, unprefixed, 64-character SHA-256 hex (`pic_standard.canonical`). A consumer that needs an algorithm-prefixed form (for example `sha256:...`) adds that prefix at its own boundary. For a proposal-backed allow the guard enforces argument binding before the hook fires, so `decision.args_digest` and `tool_call.arguments_digest` are equal whenever the hook runs; a divergent live call is blocked with `PIC_ARG_BINDING_MISMATCH` and never reaches the hook.

---

## Debug Mode

Set `PIC_DEBUG=1` to enable the existing PIC-enforcement diagnostic details (when available), subject to the safety restrictions below:

```bash
PIC_DEBUG=1 python your_server.py
```

For **tool execution exceptions**, the public error contains only the fixed `code` and `message` even with `PIC_DEBUG=1`; tool-supplied details, raw exception messages and tracebacks are never returned or audited. For **guard deadline expiry**, debug mode may add only `details.max_tool_ms` to the public response. In the execution-error audit event, debug mode may add only the exception **type** (`detail`). Unexpected pre-dispatch exceptions also use a fixed safe message and audit reason, regardless of debug mode. Existing pre-dispatch PIC enforcement error semantics remain unchanged. Hook-failure envelopes remain limited to `code` and `message`; under `PIC_DEBUG`, the separate `pic_mcp_hook_error` audit event may additionally include only the exception type name.

---

## Policy Setup

Policy is loaded from `pic_policy.json` (see `pic_policy.example.json` in the repo root for the full schema).

```json
{
  "impact_by_tool": {
    "payments_send": "money",
    "customer_export": "privacy"
  },
  "require_pic_for_impacts": ["money", "privacy", "irreversible"],
  "require_evidence_for_impacts": ["money"],
  "unmapped_tool_behavior": "deny"
}
```

`require_evidence_for_impacts` controls the evidence requirement when evidence verification is enabled. It does not enable evidence verification itself.

**Valid impacts.** Every impact value must be one of `read`, `write`, `external`, `compute`, `money`, `privacy` or `irreversible`, in lowercase. Any other value in `impact_by_tool`, `require_pic_for_impacts` or `require_evidence_for_impacts` raises `ValueError` when the policy is constructed or loaded, so a misspelled impact stops the guard at startup.

**Strict parsing.** Only `impact_by_tool`, `require_pic_for_impacts`, `require_evidence_for_impacts` and `unmapped_tool_behavior` are accepted. Unknown keys, invalid field types and invalid impact values raise `ValueError`; values are not coerced. An absent, null or empty `require_*` list falls back to `money`, `privacy` and `irreversible`.

**Unmapped tools.** A tool that is not listed in `impact_by_tool` is denied with `PIC_POLICY_VIOLATION`, with or without a proposal and even if the proposal is validly signed. A guard created without a policy therefore denies every tool: list each tool you expose, including read-only ones (for example `"docs_search": "read"`). Tool names are matched exactly. Being listed admits a tool; it does not authorize a call. To restore the behaviour before 0.10, set `"unmapped_tool_behavior": "passthrough"`. Unlisted tools may then proceed without a proposal. If a proposal is supplied, all applicable verification checks still run.

**Impact binding.** When a tool is listed in `impact_by_tool`, a proposal for that tool must declare exactly that impact. A proposal declaring any other class is blocked with `PIC_VERIFIER_FAILED`, even if it carries a valid signature. Impact classes are categories, not a severity order.

**Execution context.** The guards pass the wrapped tool's name to the verifier for you, as both `tool_name` and `expected_tool`. If you call `verify_proposal` directly from a dispatching integration, supply both with the name of the tool actually being dispatched. `tool_name` alone enables the policy lookup, and therefore impact binding, but does not enable the separate tool-binding check; that check runs only when `expected_tool` is set. Without either, the policy mapping cannot be applied. When both are set they must be equal: conflicting values raise `ValueError` at construction and produce a `PIC_INTERNAL_ERROR` result at call time, before evidence processing, hooks, or tool dispatch. Do not modify a `PipelineOptions` or `PICPolicy` object while a verification that uses it is in progress.

For a listed tool: if no PIC proposal is provided and the tool's impact is not in `require_pic_for_impacts`, the call proceeds. If a PIC proposal is present, it is always verified.

**Legacy signature evidence.** Signature evidence must be a canonical `PIC-ATT/1.0` attestation. A legacy signature (over a payload that is not an attestation) is not bound to the proposal and is rejected with `PIC_EVIDENCE_FAILED`. To accept legacy signatures while signers migrate, pass `allow_legacy_signatures=True` to `guard_mcp_tool` or `guard_mcp_tool_async`. It defaults to `False`, must be a real boolean, and is set where the guard is created: a proposal cannot enable it. Constructing an evidence system with legacy verification enabled emits `PICLegacySignatureWarning`, subject to Python warning filters. See the [0.10 migration guide](migration-0.10.md).

---

## Limitations

1. **In-process only:** the guard runs inside your Python process. For cross-language or agent-level interception, use the [HTTP Bridge](../README.md#http-bridge-any-language) or [OpenClaw plugin](openclaw-integration.md).
2. **Sync verification:** `guard_mcp_tool_async` wraps an async tool, but PIC verification itself is synchronous. This is by design (verification is CPU-bound, typically <10ms).
3. **Tool timeout:** `max_tool_ms` is only available for async tools. For sync tools, use a subprocess/worker model if you need killable timeouts.
4. **No built-in auth:** the guard trusts whatever `__pic` proposal it receives. Authentication and authorization of the caller is your responsibility.
