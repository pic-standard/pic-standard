from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, Optional, Set

from pic_standard.verifier import ImpactClass

_VALID_IMPACTS = frozenset(i.value for i in ImpactClass)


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

    def __post_init__(self) -> None:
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
