from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, Optional, Set

from pic_standard.errors import PICError, PICErrorCode, _debug_enabled
from pic_standard.verifier import ImpactClass

_VALID_IMPACTS = frozenset(i.value for i in ImpactClass)

#: What happens when a tool is dispatched that the policy does not list in
#: ``impact_by_tool``. ``deny`` (default) blocks it. ``passthrough`` is the
#: explicit compatibility mode that restores the pre-0.10 behaviour.
UNMAPPED_TOOL_DENY = "deny"
UNMAPPED_TOOL_PASSTHROUGH = "passthrough"
UNMAPPED_TOOL_BEHAVIORS = frozenset({UNMAPPED_TOOL_DENY, UNMAPPED_TOOL_PASSTHROUGH})


def _check_impact(value: Any, *, where: str) -> None:
    """Raise ValueError unless ``value`` names a PIC/1.0 impact class."""
    impact = value.value if isinstance(value, ImpactClass) else value
    if not isinstance(impact, str) or impact not in _VALID_IMPACTS:
        raise ValueError(
            f"Invalid impact {value!r} in {where}; expected one of {sorted(_VALID_IMPACTS)}"
        )


@dataclass
class PICPolicy:
    """Policy configuration for enforcing PIC at tool boundaries.

    - impact_by_tool: map tool name -> impact class (money/privacy/compute/etc)
    - require_evidence_for_impacts: impact classes that must pass evidence verification (if enabled)
    - require_pic_for_impacts: impact classes that must include a __pic proposal (recommended)
    - unmapped_tool_behavior: ``"deny"`` (default) blocks any dispatched tool that is
      not a key of ``impact_by_tool``, with or without a proposal. ``"passthrough"``
      is the explicit compatibility mode: an unlisted tool is not blocked by policy,
      runs without a proposal, and a proposal supplied for it is verified using its
      self-declared impact. Passthrough lifts only this denial; every other check
      still applies.

    Being mapped means a tool passes the admission check. It does not mean a call
    to it is authorized.
    """

    impact_by_tool: Dict[str, str] = field(default_factory=dict)

    # If a tool's impact is in this set, a __pic proposal must be provided
    require_pic_for_impacts: Set[str] = field(
        default_factory=lambda: {"money", "privacy", "irreversible"}
    )

    # If a tool's impact is in this set, evidence verification must pass (when verify_evidence=True)
    require_evidence_for_impacts: Set[str] = field(
        default_factory=lambda: {"money", "privacy", "irreversible"}
    )

    # Whether a dispatched tool missing from impact_by_tool is blocked ("deny")
    # or allowed through as before 0.10 ("passthrough").
    unmapped_tool_behavior: str = UNMAPPED_TOOL_DENY

    def __post_init__(self) -> None:
        if (
            not isinstance(self.unmapped_tool_behavior, str)
            or self.unmapped_tool_behavior not in UNMAPPED_TOOL_BEHAVIORS
        ):
            raise ValueError(
                f"Invalid unmapped_tool_behavior {self.unmapped_tool_behavior!r}; "
                f"expected one of {sorted(UNMAPPED_TOOL_BEHAVIORS)}"
            )

        # Fail at configuration time: a misspelled impact (for example
        # "mony") would otherwise never match and silently disable the
        # rule it was meant to configure.
        for tool, impact in self.impact_by_tool.items():
            if not isinstance(tool, str) or not tool:
                raise ValueError(
                    f"impact_by_tool keys must be non-empty tool name strings: {tool!r}"
                )
            _check_impact(impact, where=f"impact_by_tool[{tool!r}]")
        for impact in self.require_pic_for_impacts:
            _check_impact(impact, where="require_pic_for_impacts")
        for impact in self.require_evidence_for_impacts:
            _check_impact(impact, where="require_evidence_for_impacts")

    def get_tool_impact(
        self, tool_name: str, proposal_impact: Optional[str] = None
    ) -> Optional[str]:
        # Prefer explicit policy mapping if present; fallback to proposal impact.
        return self.impact_by_tool.get(tool_name) or proposal_impact


def unmapped_tool_error(
    policy: Optional[PICPolicy],
    tool_name: Optional[str],
) -> Optional[PICError]:
    """The single policy decision on whether a dispatched tool is permitted.

    Returns ``None`` when policy does not object, or a ``PIC_POLICY_VIOLATION``
    error when the tool must not be dispatched. Used by the shared pipeline for
    proposal-backed calls and by integrations before any path that would allow
    a call without a proposal, so the two cannot drift.

    The rule applies only at a dispatch boundary: it needs a policy and the
    name of the tool being dispatched. Offline verification with no policy or
    no tool context is not affected.

    A tool is permitted by this rule when it is a key of
    ``policy.impact_by_tool``, or when ``unmapped_tool_behavior`` is exactly
    ``"passthrough"``. Any other value, including one set after construction,
    denies. Tool names are compared exactly: no trimming, case folding,
    prefix matching or alias expansion.

    Passing this check admits the tool; it does not authorize the call. A
    mapped tool is still governed by its impact class, the evidence and
    proposal requirements, tool and argument binding, and the causal
    contract. A valid signature never substitutes for this check: an
    unmapped tool stays denied whatever evidence the proposal carries.
    """
    if policy is None or not tool_name:
        return None
    if tool_name in policy.impact_by_tool:
        return None
    if policy.unmapped_tool_behavior == UNMAPPED_TOOL_PASSTHROUGH:
        return None

    details = {"tool": tool_name} if _debug_enabled() else None
    return PICError(
        code=PICErrorCode.POLICY_VIOLATION,
        message="Tool is not mapped in operator policy",
        details=details,
    )
