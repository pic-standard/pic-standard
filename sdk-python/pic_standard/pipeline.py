"""
PIC Shared Verification Pipeline — single source of truth.

Every consumer (MCP guard, LangGraph, CLI, HTTP bridge) delegates to
``verify_proposal()`` instead of reimplementing the verification chain.

This module is the ONE function that conformance tests will target.
"""

from __future__ import annotations

import json
import logging
import time
import warnings
from dataclasses import dataclass
from functools import lru_cache
from importlib import resources
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from jsonschema import ValidationError as JSValidationError
from jsonschema import validate as js_validate

from pic_standard.errors import PICError, PICErrorCode, _debug_enabled, require_bool
from pic_standard.policy import PICPolicy, unmapped_tool_error
from pic_standard.verifier import ActionProposal

# v0.3+ evidence (optional — graceful degradation when crypto not installed)
try:
    from pic_standard.evidence import (
        EvidenceSystem,
        apply_trust_upgrade_ids_to_provenance,
    )
except ImportError:  # pragma: no cover
    EvidenceSystem = None  # type: ignore[assignment,misc]
    apply_trust_upgrade_ids_to_provenance = None  # type: ignore[assignment]

log = logging.getLogger("pic_standard.pipeline")


# ------------------------------------------------------------------
# Trust warnings
# ------------------------------------------------------------------


class PICTrustFutureWarning(FutureWarning):
    """Emitted when a proposal contains self-asserted trusted provenance and
    effective evidence verification will not run for that proposal.

    ``strict_trust=True`` is the secure default; non-sanitizing mode
    (``strict_trust=False``) is an explicit compatibility opt-in that
    additionally fires ``PICLegacyTrustModeWarning`` on construction. This
    warning signals that the specific proposal in question would be silently
    accepted under legacy trust. Migrate by attaching authority-bearing
    evidence, or by dropping the explicit ``strict_trust=False`` opt-in.
    """

    pass


class PICLegacyTrustModeWarning(FutureWarning):
    """Emitted when a caller explicitly opts into legacy trust behavior via
    ``strict_trust=False``.

    ``strict_trust=False`` enables legacy trust behavior. The secure default
    is ``strict_trust=True``, which sanitizes inbound provenance trust to
    ``untrusted`` and only permits authority-bearing evidence verification
    to upgrade it. Legacy mode remains callable as a compatibility surface;
    this warning marks each explicit opt-in.
    """

    pass


# ------------------------------------------------------------------
# Shared helpers (moved from mcp_pic_guard.py — single copy)
# ------------------------------------------------------------------


@dataclass
class PICEvaluateLimits:
    """Hard limits to avoid abuse / resource exhaustion."""

    max_proposal_bytes: int = 64_000  # 64KB JSON
    max_provenance_items: int = 64
    max_claims: int = 64
    max_evidence_items: int = 64
    max_eval_ms: int = 500  # post-evaluation budget check (fail-closed), not a preemptive timeout


@lru_cache(maxsize=1)
def _load_packaged_schema() -> Dict[str, Any]:
    schema_text = (
        resources.files("pic_standard")
        .joinpath("schemas/proposal_schema.json")
        .read_text(encoding="utf-8")
    )
    return json.loads(schema_text)


def _proposal_size_bytes(proposal: Dict[str, Any]) -> int:
    return len(json.dumps(proposal, ensure_ascii=False).encode("utf-8"))


def _enforce_limits(proposal: Dict[str, Any], limits: PICEvaluateLimits) -> None:
    size = _proposal_size_bytes(proposal)
    if size > limits.max_proposal_bytes:
        raise PICError(
            code=PICErrorCode.LIMIT_EXCEEDED,
            message="PIC proposal exceeds max size",
            details={"max_bytes": limits.max_proposal_bytes, "actual_bytes": size},
        )

    prov = proposal.get("provenance") or []
    claims = proposal.get("claims") or []
    ev = proposal.get("evidence") or []

    if len(prov) > limits.max_provenance_items:
        raise PICError(
            PICErrorCode.LIMIT_EXCEEDED,
            "Too many provenance items",
            {"max": limits.max_provenance_items, "actual": len(prov)},
        )
    if len(claims) > limits.max_claims:
        raise PICError(
            PICErrorCode.LIMIT_EXCEEDED,
            "Too many claims",
            {"max": limits.max_claims, "actual": len(claims)},
        )
    if len(ev) > limits.max_evidence_items:
        raise PICError(
            PICErrorCode.LIMIT_EXCEEDED,
            "Too many evidence items",
            {"max": limits.max_evidence_items, "actual": len(ev)},
        )


def _reject_lone_surrogates_in_proposal(proposal: Dict[str, Any]) -> None:
    """Reject strings containing lone UTF-16 surrogates.

    Checks both object keys and scalar string values recursively.

    Per docs/canonicalization.md §7.13, lone surrogate code points
    (U+D800..U+DFFF) cannot be represented as well-formed UTF-8
    (RFC 3629). JSON Schema draft-07 cannot cleanly express the
    "well-formed UTF-8 string" constraint, so this enforcement lives
    at the pipeline layer as an extension of the schema-layer
    boundary defined by docs/spec-core.md §9.1. Raises
    PICError(SCHEMA_INVALID) on the first offending string
    encountered.
    """

    def _validate(s: str) -> None:
        try:
            s.encode("utf-8", errors="strict")
        except UnicodeEncodeError:
            raise PICError(
                code=PICErrorCode.SCHEMA_INVALID,
                message=(
                    "proposal contains a string with a lone UTF-16 surrogate "
                    "code point (non-conformant input; see "
                    "docs/canonicalization.md §7.13)"
                ),
            ) from None

    def _walk(node: Any) -> None:
        if isinstance(node, str):
            _validate(node)
        elif isinstance(node, dict):
            for k, v in node.items():
                if isinstance(k, str):
                    _validate(k)
                _walk(v)
        elif isinstance(node, list):
            for item in node:
                _walk(item)

    _walk(proposal)


def _reject_duplicate_provenance_ids(proposal: Dict[str, Any]) -> None:
    """Reject proposals containing duplicate ``provenance[].id`` values.

    Per docs/spec-core.md §6.1, ``provenance[].id`` values MUST be
    unique within a single proposal — duplicate IDs poison the causal-
    taint interpretation and the evidence lineage. This check runs
    after JSON Schema validation and lone-surrogate rejection (so
    ``id`` values are already well-formed strings) but before impact
    resolution, tool binding, evidence verification, and causal-taint
    evaluation. Comparison is exact per docs/spec-core.md §7.2:
    implementations MUST NOT trim, case-fold, Unicode-normalize, or
    otherwise transform IDs before comparing them. Detection is
    deterministic in array order — the first duplicate encountered is
    reported. Raises PICError(DUPLICATE_ID) on the first duplicate.
    """
    prov = proposal.get("provenance")
    if not isinstance(prov, list):
        return
    seen: set[str] = set()
    for entry in prov:
        if not isinstance(entry, dict):
            continue
        id_ = entry.get("id")
        if not isinstance(id_, str):
            continue
        if id_ in seen:
            raise PICError(
                code=PICErrorCode.DUPLICATE_ID,
                message=f"Duplicate provenance id: {id_!r}",
            )
        seen.add(id_)


# ------------------------------------------------------------------
# Operator configuration checks (shared by construction and runtime)
# ------------------------------------------------------------------

_CONFIG_ERROR_MESSAGE = "Invalid PIC verifier configuration"


def _tool_context_error(tool_name: Optional[str], expected_tool: Optional[str]) -> Optional[str]:
    """Describe a contradictory tool context, or return None when it is consistent.

    ``tool_name`` and ``expected_tool`` both name the tool the caller is
    about to dispatch. If both are non-empty they must be equal; otherwise
    policy impact would be resolved for one tool while binding is enforced
    against another. Single source of truth for
    ``PipelineOptions.__post_init__`` (raises ``ValueError``) and for
    ``verify_proposal`` (returns a failed ``PipelineResult``).
    """
    if tool_name and expected_tool and tool_name != expected_tool:
        return (
            "PipelineOptions.tool_name and expected_tool must be equal when both are set "
            f"(got tool_name={tool_name!r}, expected_tool={expected_tool!r})"
        )
    return None


# ------------------------------------------------------------------
# Pipeline input / output types
# ------------------------------------------------------------------


@dataclass
class PipelineOptions:
    """Configuration for a single ``verify_proposal()`` call.

    ``tool_name`` and ``expected_tool`` must agree when both are set. This is
    checked at construction (``ValueError``) and again at the start of every
    ``verify_proposal()`` call (failed result), so a mutation between
    construction and the call is caught. Callers MUST NOT modify an options
    object or its ``policy`` while a ``verify_proposal()`` call that uses
    them is in progress; that case is not detected.
    """

    tool_name: Optional[str] = None  # tool being invoked (used for binding + impact resolution)
    expected_tool: Optional[str] = None  # tool binding enforcement (usually == tool_name)
    policy: Optional[PICPolicy] = None
    limits: Optional[PICEvaluateLimits] = None  # None = skip limits
    verify_evidence: bool = False
    proposal_base_dir: Optional[Path] = None
    evidence_root_dir: Optional[Path] = None
    time_budget_ms: Optional[int] = None  # None = no budget; falls back to limits.max_eval_ms
    key_resolver: Any = (
        None  # Optional[KeyResolver] — Any to avoid import issues when crypto missing
    )
    strict_trust: bool = True  # secure default (v0.9.0a2+); sanitize inbound trust to "untrusted"
    # Compatibility opt-in (default off since v0.10.0): accept legacy signature
    # evidence, which is not bound to the proposal. Emits PICLegacySignatureWarning
    # when evidence verification runs with it enabled.
    allow_legacy_signatures: bool = False

    def __post_init__(self) -> None:
        # tool_name and expected_tool both describe the tool the caller is
        # about to dispatch. If both are set they must agree; otherwise the
        # policy impact would be resolved for one tool while binding is
        # enforced against another.
        context_problem = _tool_context_error(self.tool_name, self.expected_tool)
        if context_problem is not None:
            raise ValueError(context_problem)

        # The legacy-signature opt-in must be a real bool. It is operator
        # configuration: nothing in a proposal or a request can set it.
        require_bool("allow_legacy_signatures", self.allow_legacy_signatures)

        # Fire PICLegacyTrustModeWarning on every explicit legacy opt-in.
        # Since the default is True, any strict_trust=False here is by
        # definition an explicit legacy opt-in by the caller.
        if not self.strict_trust:
            warnings.warn(
                "strict_trust=False enables legacy trust behavior. "
                "The secure default is strict_trust=True.",
                PICLegacyTrustModeWarning,
                stacklevel=2,
            )


@dataclass
class PipelineResult:
    """Outcome of ``verify_proposal()``.  Never raises — all errors captured here."""

    ok: bool
    action_proposal: Optional[ActionProposal] = None
    error: Optional[PICError] = None
    evidence_report: Any = None  # Optional[EvidenceReport] — typed as Any to avoid import issues
    impact: Optional[str] = (
        None  # resolved impact (from policy + proposal), always normalized to str
    )
    eval_ms: int = 0


# ------------------------------------------------------------------
# Private helpers
# ------------------------------------------------------------------


def _instantiate_action_proposal(
    proposal: Dict[str, Any],
) -> Tuple[Optional[ActionProposal], Optional[PICError]]:
    """Parse proposal via pydantic + verifier rules. Returns (ap, None) or (None, err)."""
    try:
        return ActionProposal(**proposal), None
    except Exception as e:
        msg = str(e) or "PIC contract violation"
        details = {"verifier_error": msg} if _debug_enabled() else None
        return None, PICError(
            code=PICErrorCode.VERIFIER_FAILED,
            message="PIC contract violation",
            details=details,
        )


def _verify_tool_binding(
    proposal: Dict[str, Any],
    expected_tool: Optional[str],
) -> Optional[PICError]:
    """Enforce tool binding. Returns None on success, PICError on mismatch.

    Exact string equality between ``proposal.action.tool`` and
    ``expected_tool`` per docs/spec-core.md §7.1: no trimming,
    case-folding or normalization. Runs on the schema-validated proposal
    dict, before evidence verification and ``ActionProposal``
    construction, so that ``PIC_TOOL_BINDING_MISMATCH`` takes the
    precedence position docs/spec-core.md §9.2 assigns it. An absent or
    empty ``expected_tool`` skips the check (caller's responsibility).
    """
    if not expected_tool:
        return None

    action = proposal.get("action")
    tool = action.get("tool") if isinstance(action, dict) else None
    if not isinstance(tool, str) or not tool:
        msg = "Contract Violation: proposal.action.tool must be a non-empty string"
    elif tool != expected_tool:
        msg = (
            f"Contract Violation: Tool binding mismatch (proposal.action.tool={tool!r} "
            f"but actual tool={expected_tool!r})."
        )
    else:
        return None

    details = {"expected": expected_tool, "error": msg} if _debug_enabled() else None
    return PICError(
        code=PICErrorCode.TOOL_BINDING_MISMATCH,
        message="Tool binding mismatch",
        details=details,
    )


def _verify_impact_binding(
    proposal: Dict[str, Any],
    opts: PipelineOptions,
) -> Optional[PICError]:
    """Enforce impact binding. Returns None on success, PICError on mismatch.

    When operator policy maps the tool being invoked to an impact class,
    the proposal's self-declared ``impact`` MUST equal that class. Without
    this check a proposal could declare a low impact (for example
    ``read``) for a tool the operator classified as ``money`` and skip
    the causal contract, which is evaluated on the proposal's own
    ``impact`` field.

    Comparison is exact string equality; impact classes are categories,
    not a severity order. "Mapped" means the tool is a key of
    ``policy.impact_by_tool``: a mapped tool whose configured value is
    empty or otherwise invalid can match no proposal and therefore
    blocks. The check needs execution context from the caller
    (``tool_name`` or ``expected_tool``); without it, or for a tool the
    policy does not map, the proposal-declared impact is kept.
    """
    tool_for_policy = opts.tool_name or opts.expected_tool
    if not opts.policy or not tool_for_policy:
        return None
    if tool_for_policy not in opts.policy.impact_by_tool:
        return None

    policy_impact: Any = opts.policy.impact_by_tool[tool_for_policy]
    if hasattr(policy_impact, "value"):
        policy_impact = policy_impact.value

    proposal_impact = proposal.get("impact")
    if isinstance(policy_impact, str) and policy_impact and proposal_impact == policy_impact:
        return None

    details = (
        {
            "tool": tool_for_policy,
            "policy_impact": policy_impact,
            "proposal_impact": proposal_impact,
        }
        if _debug_enabled()
        else None
    )
    return PICError(
        code=PICErrorCode.VERIFIER_FAILED,
        message="Proposal impact does not match operator policy for this tool",
        details=details,
    )


# ------------------------------------------------------------------
# v0.8: Trust resolution helpers
# ------------------------------------------------------------------


def _resolve_impact(
    proposal: Dict[str, Any],
    opts: PipelineOptions,
) -> Optional[str]:
    """Resolve effective impact using policy if available, else proposal impact."""
    tool_for_policy = opts.tool_name or opts.expected_tool
    proposal_impact = proposal.get("impact")

    if opts.policy and tool_for_policy:
        impact: Optional[str] = opts.policy.get_tool_impact(
            tool_for_policy,
            proposal_impact=proposal_impact,
        )
    else:
        impact = proposal_impact

    # Normalize enum-like impacts to strings for comparisons / serialization
    if hasattr(impact, "value"):
        impact = impact.value

    return impact


def _required_evidence_impacts(policy: Optional[PICPolicy]) -> set[str]:
    """Return normalized set of impacts for which policy requires evidence."""
    if not policy:
        return set()
    return {
        i.value if hasattr(i, "value") else str(i)
        for i in (policy.require_evidence_for_impacts or [])
    }


def _has_self_asserted_trusted_provenance(proposal: Dict[str, Any]) -> bool:
    """True if any inbound provenance entry claims trust='trusted'."""
    prov = proposal.get("provenance") or []
    return any(isinstance(p, dict) and p.get("trust") == "trusted" for p in prov)


def _sanitize_provenance_trust(proposal: Dict[str, Any]) -> Dict[str, Any]:
    """Return a copy of proposal with all provenance trust rewritten to 'untrusted'.

    Does not mutate caller input.
    """
    prov = proposal.get("provenance") or []
    if not any(isinstance(p, dict) and p.get("trust") != "untrusted" for p in prov):
        return proposal

    out = dict(proposal)
    out["provenance"] = [{**p, "trust": "untrusted"} if isinstance(p, dict) else p for p in prov]
    return out


def _should_verify_evidence(
    proposal: Dict[str, Any],
    *,
    impact: Optional[str],
    opts: PipelineOptions,
) -> Tuple[bool, bool]:
    """Return (should_verify, evidence_required_by_policy).

    Evidence verification actually runs only when:
      - ``verify_evidence=True``, AND
      - evidence entries are present OR policy requires evidence for resolved impact
    """
    evidence_entries = proposal.get("evidence") or []
    require_for = _required_evidence_impacts(opts.policy)
    evidence_required_by_policy = bool(impact and impact in require_for)

    should_verify = bool(
        opts.verify_evidence and (evidence_required_by_policy or bool(evidence_entries))
    )
    return should_verify, evidence_required_by_policy


def _should_warn_on_self_asserted_trust(
    proposal: Dict[str, Any],
    *,
    opts: PipelineOptions,
    should_verify_evidence: bool,
) -> bool:
    """Warn when self-asserted trusted provenance is present and effective
    evidence verification will not run for this proposal.
    """
    if opts.strict_trust:
        return False
    if not _has_self_asserted_trusted_provenance(proposal):
        return False
    return not should_verify_evidence


def _make_evidence_system(opts: PipelineOptions) -> Any:
    """Construct EvidenceSystem or raise PICError if unavailable."""
    if EvidenceSystem is None or apply_trust_upgrade_ids_to_provenance is None:
        raise PICError(
            code=PICErrorCode.EVIDENCE_FAILED,
            message="Evidence verification requested but evidence module is unavailable",
        )

    es_kwargs: Dict[str, Any] = {}
    if opts.key_resolver is not None:
        es_kwargs["key_resolver"] = opts.key_resolver
    # Re-validated here because the options object is mutable.
    if require_bool("allow_legacy_signatures", opts.allow_legacy_signatures):
        es_kwargs["allow_legacy_signatures"] = True
    return EvidenceSystem(**es_kwargs)  # type: ignore[misc]


def _run_evidence_verification(
    proposal: Dict[str, Any],
    *,
    opts: PipelineOptions,
    impact: Optional[str],
    tool_for_policy: Optional[str],
) -> Tuple[Optional[Any], Optional[Dict[str, Any]], Optional[PICError]]:
    """Verify evidence and return (evidence_report, upgraded_proposal, error).

    ``upgraded_proposal`` is the trust-upgraded copy when verification succeeds.
    On error, ``upgraded_proposal`` is ``None``.
    """
    should_verify, evidence_required_by_policy = _should_verify_evidence(
        proposal,
        impact=impact,
        opts=opts,
    )

    if not should_verify:
        return None, proposal, None

    try:
        es = _make_evidence_system(opts)
    except PICError as e:
        return None, None, e

    base_dir = opts.proposal_base_dir or Path(".").resolve()
    root_dir = opts.evidence_root_dir or base_dir

    evidence_report = es.verify_all(  # type: ignore[union-attr]
        proposal,
        base_dir=base_dir,
        evidence_root_dir=root_dir,
    )

    if evidence_required_by_policy and not evidence_report.results:
        return (
            evidence_report,
            None,
            PICError(
                code=PICErrorCode.EVIDENCE_REQUIRED,
                message="Evidence required for this impact but no evidence entries were provided",
                details={"tool": tool_for_policy, "impact": impact},
            ),
        )

    if not evidence_report.ok:
        failed: List[Dict[str, Any]] = [
            {"id": r.id, "message": r.message} for r in evidence_report.results if not r.ok
        ]
        return (
            evidence_report,
            None,
            PICError(
                code=PICErrorCode.EVIDENCE_FAILED,
                message="Evidence verification failed",
                details={"failed": failed},
            ),
        )

    # Trust upgrade — returns new dict, does not mutate caller input
    upgraded = apply_trust_upgrade_ids_to_provenance(  # type: ignore[misc]
        proposal,
        evidence_report.trust_upgrade_ids,
    )
    return evidence_report, upgraded, None


# ------------------------------------------------------------------
# Core pipeline: the ONE function conformance tests target
# ------------------------------------------------------------------


def verify_proposal(
    proposal: Dict[str, Any],
    *,
    options: Optional[PipelineOptions] = None,
) -> PipelineResult:
    """
    Run the full PIC verification pipeline.

    Pipeline steps (in order):
      0.  Operator configuration recheck (tool context consistency)
      0b. Operator policy on the dispatched tool (unmapped tools denied by default)
      1.  Limits check (skip if ``options.limits`` is None)
      2.  JSON Schema validation
      3.  Resolve impact (policy + proposal, falls back to expected_tool)
      3b. Tool binding (exact equality; skip if ``expected_tool`` is None or empty)
      4.  Determine whether evidence verification will actually run
      5.  Emit migration warning if legacy self-asserted trust would be accepted
      6.  Build working proposal (sanitize trust when ``strict_trust=True``)
      7.  Optional evidence verification + trust upgrade
      7b. Impact binding (proposal impact must equal policy impact for a mapped tool)
      8.  Final ``ActionProposal`` instantiation (pydantic + PIC rules)
      9.  Time budget check

    Returns ``PipelineResult`` — **never raises**.
    """
    opts = options or PipelineOptions()
    t0 = time.perf_counter()

    def _elapsed_ms() -> int:
        return int((time.perf_counter() - t0) * 1000)

    def _fail(err: PICError, *, impact: Optional[str] = None) -> PipelineResult:
        return PipelineResult(ok=False, error=err, impact=impact, eval_ms=_elapsed_ms())

    try:
        # 0. Operator configuration recheck. PipelineOptions validates this at
        # construction; it is repeated here because the options object is
        # mutable. This is an operator configuration error, not a proposal
        # failure: it is reported as PIC_INTERNAL_ERROR, outside the
        # docs/spec-core.md §9.2 proposal-failure ordering, and before any
        # proposal content is examined.
        context_problem = _tool_context_error(opts.tool_name, opts.expected_tool)
        if context_problem is not None:
            log.error("PIC verifier configuration error: %s", context_problem)
            return _fail(
                PICError(
                    code=PICErrorCode.INTERNAL_ERROR,
                    message=_CONFIG_ERROR_MESSAGE,
                    details=(
                        {"configuration_error": context_problem} if _debug_enabled() else None
                    ),
                )
            )

        # 0b. Operator policy on the dispatched tool. A tool the policy does
        # not map is denied unless the operator chose passthrough. Like the
        # configuration recheck, this does not depend on proposal content and
        # is reported outside the docs/spec-core.md §9.2 proposal-failure
        # ordering, as PIC_POLICY_VIOLATION.
        policy_err = unmapped_tool_error(opts.policy, opts.tool_name or opts.expected_tool)
        if policy_err is not None:
            return _fail(policy_err)

        # 1. Limits check
        if opts.limits is not None:
            _enforce_limits(proposal, opts.limits)

        # 2. JSON Schema validation
        schema = _load_packaged_schema()
        try:
            js_validate(instance=proposal, schema=schema)
        except JSValidationError as e:
            return _fail(
                PICError(
                    code=PICErrorCode.SCHEMA_INVALID,
                    message=f"PIC schema validation failed: {e.message}",
                )
            )

        # 2b. Lone-surrogate rejection (schema-layer semantic guard).
        # Per docs/canonicalization.md §7.13 and docs/spec-core.md §9.1,
        # strings containing lone UTF-16 surrogates are non-conformant
        # input and MUST be rejected as PIC_SCHEMA_INVALID before
        # ActionProposal construction. JSON Schema draft-07 cannot
        # cleanly express the "well-formed UTF-8 string" constraint,
        # so this is enforced here as an extension of step 2.
        try:
            _reject_lone_surrogates_in_proposal(proposal)
        except PICError as e:
            return _fail(e)

        # 2c. Duplicate provenance-ID rejection.
        # Per docs/spec-core.md §6.1, provenance[].id values MUST be
        # unique within a proposal. Duplicate IDs poison the causal-
        # taint interpretation and the evidence lineage, so this check
        # runs after JSON Schema validation and lone-surrogate
        # rejection but BEFORE impact resolution, tool binding,
        # evidence verification, and causal-taint evaluation. Exact
        # comparison per docs/spec-core.md §7.2: implementations MUST
        # NOT trim, case-fold, or Unicode-normalize IDs before
        # comparing them.
        try:
            _reject_duplicate_provenance_ids(proposal)
        except PICError as e:
            return _fail(e)

        # 3. Resolve impact
        impact = _resolve_impact(proposal, opts)
        tool_for_policy = opts.tool_name or opts.expected_tool

        # 3b. Tool binding. Checked here, before evidence verification and
        # the causal contract, per the docs/spec-core.md §9.2 precedence
        # order (schema, duplicate IDs, tool binding, evidence, verifier).
        bind_err = _verify_tool_binding(proposal, opts.expected_tool)
        if bind_err is not None:
            return _fail(bind_err, impact=impact)

        # 4. Determine whether evidence verification will actually run
        should_verify, _ = _should_verify_evidence(
            proposal,
            impact=impact,
            opts=opts,
        )

        # 5. Migration warning for legacy trust behavior (v0.8+)
        if _should_warn_on_self_asserted_trust(
            proposal,
            opts=opts,
            should_verify_evidence=should_verify,
        ):
            warnings.warn(
                "PIC deprecation: proposal contains provenance with trust='trusted' "
                "but effective evidence verification will not run for this proposal. "
                "Under the secure default (strict_trust=True), self-asserted trust "
                "is sanitized to 'untrusted' and only authority-bearing evidence "
                "can upgrade it. To fix: provide authority-bearing signature evidence "
                "and enable verify_evidence=True where evidence will actually be "
                "enforced, or drop the explicit strict_trust=False opt-in to inherit "
                "the secure default. Hash evidence establishes content integrity only "
                "and does not upgrade trust by itself. "
                "See docs/migration-trust-sanitization.md for details.",
                PICTrustFutureWarning,
                stacklevel=2,
            )

        # 6. Build working proposal for this run
        working_proposal = _sanitize_provenance_trust(proposal) if opts.strict_trust else proposal

        # 7. Optional evidence verification + trust upgrade
        evidence_report = None
        final_proposal = working_proposal

        if opts.verify_evidence:
            evidence_report, upgraded, ev_err = _run_evidence_verification(
                working_proposal,
                opts=opts,
                impact=impact,
                tool_for_policy=tool_for_policy,
            )
            if ev_err is not None:
                return _fail(ev_err, impact=impact)
            if upgraded is not None:
                final_proposal = upgraded

        # 7b. Impact binding: the proposal's declared impact must equal the
        # operator policy's impact for this tool, when policy maps the tool.
        # Reported as PIC_VERIFIER_FAILED, the same precedence position as
        # the causal contract in docs/spec-core.md §9.2.
        impact_err = _verify_impact_binding(final_proposal, opts)
        if impact_err is not None:
            return _fail(impact_err, impact=impact)

        # 8. Final semantic validation from finalized trust state
        ap, err = _instantiate_action_proposal(final_proposal)
        if err is not None:
            return _fail(err, impact=impact)

        # 9. Time budget check (effective budget: explicit > limits.max_eval_ms)
        eval_ms = _elapsed_ms()
        effective_budget_ms = opts.time_budget_ms
        if effective_budget_ms is None and opts.limits is not None:
            effective_budget_ms = opts.limits.max_eval_ms
        if effective_budget_ms is not None and eval_ms > effective_budget_ms:
            return _fail(
                PICError(
                    code=PICErrorCode.LIMIT_EXCEEDED,
                    message="PIC evaluation exceeded time budget",
                    details={"max_eval_ms": effective_budget_ms, "eval_ms": eval_ms},
                ),
                impact=impact,
            )

        return PipelineResult(
            ok=True,
            action_proposal=ap,
            evidence_report=evidence_report,
            impact=impact,
            eval_ms=eval_ms,
        )

    except PICError as e:
        # Limits check raises PICError — catch and wrap
        return _fail(e, impact=proposal.get("impact"))

    except Exception as e:
        # Unexpected error → fail closed
        log.exception("Unexpected error in PIC pipeline")
        details = (
            {"exception_type": type(e).__name__, "exception": str(e)} if _debug_enabled() else None
        )
        return _fail(
            PICError(
                code=PICErrorCode.INTERNAL_ERROR,
                message="Internal error in PIC verification pipeline",
                details=details,
            ),
            impact=proposal.get("impact"),
        )
