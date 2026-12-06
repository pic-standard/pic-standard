from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Dict, Optional

from pic_standard.policy import UNMAPPED_TOOL_DENY, PICPolicy

DEFAULT_FILENAMES = ("pic_policy.json", "pic_policy.local.json")


#: Top-level keys accepted in a policy document. Anything else is rejected,
#: so a misspelled key (for example ``impact_by_tools``) fails at load time
#: and cannot silently leave the policy empty.
POLICY_KEYS = frozenset(
    {
        "impact_by_tool",
        "require_pic_for_impacts",
        "require_evidence_for_impacts",
        "unmapped_tool_behavior",
    }
)


def _string_set(value: Any, *, field: str) -> set[str]:
    """Parse a set-like policy field. Values are validated, never coerced.

    In a policy file the value is a JSON array. Programmatic callers may
    also pass a Python list, tuple or set. In every case each item must be
    a string.
    """
    if value is None:
        return set()
    if not isinstance(value, (list, tuple, set)):
        raise ValueError(
            f"{field} must be a JSON array (or a Python list, tuple or set) of impact class strings"
        )
    for item in value:
        if not isinstance(item, str):
            raise ValueError(
                f"{field} must contain only strings, got {type(item).__name__}: {item!r}"
            )
    return set(value)


def policy_from_dict(data: Dict[str, Any]) -> PICPolicy:
    """Build a ``PICPolicy`` from a parsed policy document.

    Parsing is strict: unknown top-level keys, wrong types and invalid
    impact classes raise ``ValueError``. Values are never coerced to
    strings.

    ``require_*`` fields are JSON arrays in a policy file; a Python list,
    tuple or set is also accepted from programmatic callers. One deliberate
    leniency is kept: a ``require_*`` field that is absent, null or empty
    falls back to the default set (``money``, ``privacy``,
    ``irreversible``), which fails safe.
    """
    if not isinstance(data, dict):
        raise ValueError("Policy must be a JSON object")

    unknown = sorted(str(k) for k in data if k not in POLICY_KEYS)
    if unknown:
        raise ValueError(f"Unknown policy key(s): {unknown}. Allowed keys: {sorted(POLICY_KEYS)}")

    impact_by_tool = data.get("impact_by_tool")
    if impact_by_tool is None:
        impact_by_tool = {}
    if not isinstance(impact_by_tool, dict):
        raise ValueError("impact_by_tool must be a JSON object mapping tool->impact")
    for tool, impact in impact_by_tool.items():
        if not isinstance(tool, str) or not tool:
            raise ValueError(f"impact_by_tool keys must be non-empty tool name strings: {tool!r}")
        if not isinstance(impact, str):
            raise ValueError(
                f"impact_by_tool[{tool!r}] must be an impact class string, "
                f"got {type(impact).__name__}"
            )

    require_pic_for_impacts = _string_set(
        data.get("require_pic_for_impacts"), field="require_pic_for_impacts"
    ) or {"money", "privacy", "irreversible"}
    require_evidence_for_impacts = _string_set(
        data.get("require_evidence_for_impacts"), field="require_evidence_for_impacts"
    ) or {"money", "privacy", "irreversible"}

    # A missing key means the default (deny). This field is new, so there is
    # no legacy leniency to preserve: an explicit null is rejected like any
    # other non-string value.
    unmapped_tool_behavior = data.get("unmapped_tool_behavior", UNMAPPED_TOOL_DENY)
    if not isinstance(unmapped_tool_behavior, str):
        raise ValueError(
            f"unmapped_tool_behavior must be a string, got {type(unmapped_tool_behavior).__name__}"
        )

    # PICPolicy validates every impact value and the unmapped-tool behaviour.
    return PICPolicy(
        impact_by_tool=dict(impact_by_tool),
        require_pic_for_impacts=require_pic_for_impacts,
        require_evidence_for_impacts=require_evidence_for_impacts,
        unmapped_tool_behavior=unmapped_tool_behavior,
    )


def load_policy(
    *,
    repo_root: Optional[Path] = None,
    explicit_path: Optional[Path] = None,
) -> PICPolicy:
    """Load PICPolicy from JSON.

    Priority:
      1) explicit_path (if provided)
      2) env var PIC_POLICY_PATH (if set)
      3) first existing file in DEFAULT_FILENAMES (repo root)
      4) default PICPolicy() (sane defaults, empty impact_by_tool)
    """
    repo_root = repo_root or Path(".").resolve()

    env_path = os.getenv("PIC_POLICY_PATH")
    if explicit_path is not None:
        path = explicit_path
    elif env_path:
        path = Path(env_path)
    else:
        path = None
        for name in DEFAULT_FILENAMES:
            candidate = repo_root / name
            if candidate.exists():
                path = candidate
                break

    if path is None:
        return PICPolicy()

    raw = path.read_text(encoding="utf-8")
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError("Policy JSON must be an object")

    return policy_from_dict(data)


def example_policy() -> Dict[str, Any]:
    """The example policy document.

    Single source for ``pic-cli policy --write-example`` and for
    ``pic_policy.example.json`` in the repository; a test keeps the file
    equal to this value. It shows every accepted key, including the
    default ``unmapped_tool_behavior``.
    """
    return {
        "impact_by_tool": {
            "payments_send": "money",
            "customer_export": "privacy",
            "aws_batch_run": "compute",
        },
        "require_pic_for_impacts": ["money", "privacy", "irreversible"],
        "require_evidence_for_impacts": ["money", "privacy", "irreversible"],
        "unmapped_tool_behavior": UNMAPPED_TOOL_DENY,
    }


def dump_policy(policy: PICPolicy) -> Dict[str, Any]:
    """Useful for debugging / CLI output."""
    # sets aren't JSON-serializable; convert to sorted lists
    return {
        "impact_by_tool": dict(policy.impact_by_tool),
        "require_pic_for_impacts": sorted(list(policy.require_pic_for_impacts)),
        "require_evidence_for_impacts": sorted(list(policy.require_evidence_for_impacts)),
        "unmapped_tool_behavior": policy.unmapped_tool_behavior,
    }
