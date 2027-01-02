from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Optional

from langchain_core.messages import AIMessage, ToolMessage
from langchain_core.tools import BaseTool

from pic_standard.canonical import CanonicalizationError, sha256_hex
from pic_standard.errors import PICError, PICErrorCode, require_bool
from pic_standard.pipeline import PipelineOptions, verify_proposal
from pic_standard.policy import PICPolicy

PIC_ARG_KEY = "__pic"  # tool_calls[i]["args"]["__pic"] = {... PIC proposal ...}


def _enforce_arg_binding(action_proposal: Any, sanitized_args: Dict[str, Any]) -> None:
    """Fail closed unless the sanitized live call matches verified ``action.args``.

    Uses RFC 8785 / JCS canonical digest equality via ``sha256_hex``.
    A caller mismatch or noncanonicalizable live arguments raise
    ``PIC_ARG_BINDING_MISMATCH``. A missing or noncanonicalizable verified
    ``action.args`` invariant raises ``PIC_INTERNAL_ERROR``. No raised error
    carries argument values or digests.
    """
    try:
        declared_args = action_proposal.action["args"]
    except (AttributeError, KeyError, TypeError) as e:
        raise PICError(
            code=PICErrorCode.INTERNAL_ERROR,
            message="Verified action proposal is missing canonical arguments",
        ) from e
    try:
        declared_digest = sha256_hex(declared_args)
    except CanonicalizationError as e:
        raise PICError(
            code=PICErrorCode.INTERNAL_ERROR,
            message="Verified action arguments could not be canonicalized",
        ) from e
    try:
        live_digest = sha256_hex(sanitized_args)
    except CanonicalizationError as e:
        raise PICError(
            code=PICErrorCode.ARG_BINDING_MISMATCH,
            message="Live tool arguments could not be canonicalized for binding",
        ) from e
    if live_digest != declared_digest:
        raise PICError(
            code=PICErrorCode.ARG_BINDING_MISMATCH,
            message="Tool argument binding mismatch",
        )


@dataclass
class PICToolNode:
    """
    PIC-enforced tool execution node compatible with LangGraph-style "messages state".

    Requires each tool call to include:
        args["__pic"] = {...proposal...}

    Enforces:
      - schema validation
      - verifier rules
      - tool binding via ActionProposal.verify_with_context(expected_tool=...)
      - live argument binding against verified action.args (stripping only __pic)

    Then executes the tool with the bound sanitized arguments and returns ToolMessages.
    """

    tools: list[BaseTool]
    policy: Any = None
    verify_evidence: bool = False
    strict_trust: bool = True
    allow_legacy_signatures: bool = False
    key_resolver: Any = None
    proposal_base_dir: Optional[Path] = None
    evidence_root_dir: Optional[Path] = None

    _tools_by_name: Dict[str, BaseTool] = field(init=False, repr=False)

    def __post_init__(self) -> None:
        self._tools_by_name = {t.name: t for t in self.tools}
        # A tool node is a dispatch boundary, so it always has a policy.
        # With none supplied, the default policy applies: no tool is mapped
        # and unmapped tools are denied.
        if self.policy is None:
            self.policy = PICPolicy()
        require_bool("allow_legacy_signatures", self.allow_legacy_signatures)

    def invoke(self, state: Dict[str, Any]) -> Dict[str, Any]:
        messages = state.get("messages", [])
        if not messages:
            raise ValueError(
                "PICToolNode expects state['messages'] to contain at least one message."
            )

        last = messages[-1]
        if not isinstance(last, AIMessage):
            raise ValueError(
                "PICToolNode expects the last message to be an AIMessage with tool_calls."
            )

        tool_calls = getattr(last, "tool_calls", None) or []
        if not tool_calls:
            return {"messages": []}

        results: list[ToolMessage] = []

        for tc in tool_calls:
            name = tc.get("name")
            if not name:
                raise ValueError("Tool call missing 'name'.")

            tool = self._tools_by_name.get(name)
            if tool is None:
                raise ValueError(
                    f"Unknown tool '{name}'. Available: {list(self._tools_by_name.keys())}"
                )

            raw_args = tc.get("args") or {}

            if PIC_ARG_KEY not in raw_args:
                raise ValueError(
                    f"PIC missing: tool call '{name}' must include "
                    f"args['{PIC_ARG_KEY}'] with the PIC proposal."
                )

            proposal = raw_args[PIC_ARG_KEY]

            if not isinstance(proposal, dict):
                raise ValueError(
                    f"PIC invalid: args['{PIC_ARG_KEY}'] must be a dict "
                    f"(parsed JSON), got {type(proposal)}."
                )

            # Strip only the reserved __pic key; ordinary business keys
            # (including request_id) remain bound and are dispatched as-is.
            sanitized_args = {k: v for k, v in raw_args.items() if k != PIC_ARG_KEY}

            # Enforce PIC BEFORE calling the tool (delegates to shared pipeline)
            result = verify_proposal(
                proposal,
                options=PipelineOptions(
                    tool_name=name,
                    expected_tool=name,
                    policy=self.policy,
                    verify_evidence=self.verify_evidence,
                    strict_trust=self.strict_trust,
                    allow_legacy_signatures=self.allow_legacy_signatures,
                    key_resolver=self.key_resolver,
                    proposal_base_dir=self.proposal_base_dir,
                    evidence_root_dir=self.evidence_root_dir,
                ),
            )
            if not result.ok:
                msg = result.error.message if result.error else "PIC verification failed"
                code = result.error.code.value if result.error else "PIC_INTERNAL_ERROR"
                raise ValueError(f"PIC blocked ({code}): {msg}")

            try:
                _enforce_arg_binding(result.action_proposal, sanitized_args)
            except PICError as e:
                raise ValueError(f"PIC blocked ({e.code.value}): {e.message}") from e

            # Execute tool with the exact sanitized argument snapshot that was bound
            observation = tool.invoke(sanitized_args)

            tool_call_id = tc.get("id") or "tool_call"
            results.append(ToolMessage(content=str(observation), tool_call_id=tool_call_id))

        return {"messages": results}
