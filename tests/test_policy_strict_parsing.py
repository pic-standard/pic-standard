"""Strict policy parsing: configuration mistakes fail at load time."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from pic_standard.config import POLICY_KEYS, load_policy, policy_from_dict
from pic_standard.policy import PICPolicy

DEFAULT_REQUIRED = {"money", "privacy", "irreversible"}


def test_documented_policy_shape_loads() -> None:
    policy = policy_from_dict(
        {
            "impact_by_tool": {"payments_send": "money", "docs_search": "read"},
            "require_pic_for_impacts": ["money"],
            "require_evidence_for_impacts": ["money", "privacy"],
        }
    )
    assert policy.impact_by_tool == {"payments_send": "money", "docs_search": "read"}
    assert policy.require_pic_for_impacts == {"money"}
    assert policy.require_evidence_for_impacts == {"money", "privacy"}


def test_repo_example_policy_loads() -> None:
    example = Path(__file__).resolve().parents[1] / "pic_policy.example.json"
    policy = load_policy(explicit_path=example)
    assert policy.impact_by_tool


@pytest.mark.parametrize(
    "key",
    ["impact_by_tools", "impactByTool", "require_pic_for_impact", "require_evidence", "comment"],
)
def test_unknown_top_level_key_is_rejected(key: str) -> None:
    with pytest.raises(ValueError, match="Unknown policy key"):
        policy_from_dict({"impact_by_tool": {"payments_send": "money"}, key: {}})


def test_unknown_key_error_names_the_key_and_the_allowed_set() -> None:
    with pytest.raises(ValueError) as excinfo:
        policy_from_dict({"impact_by_tools": {"payments_send": "money"}})
    message = str(excinfo.value)
    assert "impact_by_tools" in message
    for allowed in POLICY_KEYS:
        assert allowed in message


@pytest.mark.parametrize("bad", [[], "payments_send", 5, True])
def test_impact_by_tool_must_be_an_object(bad: Any) -> None:
    with pytest.raises(ValueError, match="impact_by_tool"):
        policy_from_dict({"impact_by_tool": bad})


@pytest.mark.parametrize("bad", [5, True, None, ["money"], {"class": "money"}])
def test_impact_values_are_not_coerced(bad: Any) -> None:
    with pytest.raises(ValueError, match="impact_by_tool"):
        policy_from_dict({"impact_by_tool": {"payments_send": bad}})


def test_invalid_impact_class_is_rejected() -> None:
    with pytest.raises(ValueError, match="impact_by_tool"):
        policy_from_dict({"impact_by_tool": {"payments_send": "mony"}})


def test_empty_tool_name_is_rejected() -> None:
    with pytest.raises(ValueError, match="tool name"):
        policy_from_dict({"impact_by_tool": {"": "money"}})
    with pytest.raises(ValueError, match="tool name"):
        PICPolicy(impact_by_tool={"": "money"})


@pytest.mark.parametrize("field", ["require_pic_for_impacts", "require_evidence_for_impacts"])
@pytest.mark.parametrize("bad", ["money", {"money": True}, 5, True])
def test_required_impacts_must_be_a_list(field: str, bad: Any) -> None:
    with pytest.raises(ValueError, match=field):
        policy_from_dict({field: bad})


@pytest.mark.parametrize("field", ["require_pic_for_impacts", "require_evidence_for_impacts"])
@pytest.mark.parametrize("bad_item", [5, None, True, ["money"]])
def test_required_impact_items_are_not_coerced(field: str, bad_item: Any) -> None:
    with pytest.raises(ValueError, match=field):
        policy_from_dict({field: ["money", bad_item]})


@pytest.mark.parametrize("field", ["require_pic_for_impacts", "require_evidence_for_impacts"])
def test_required_impacts_reject_invalid_class(field: str) -> None:
    with pytest.raises(ValueError, match=field):
        policy_from_dict({field: ["money", "mony"]})


@pytest.mark.parametrize("field", ["require_pic_for_impacts", "require_evidence_for_impacts"])
@pytest.mark.parametrize("value", [None, []])
def test_absent_null_or_empty_required_impacts_fall_back_to_default(field: str, value: Any) -> None:
    # Documented, deliberately unchanged: an empty list does not disable the
    # requirement, it restores the default set.
    assert getattr(policy_from_dict({field: value}), field) == DEFAULT_REQUIRED
    assert getattr(policy_from_dict({}), field) == DEFAULT_REQUIRED


@pytest.mark.parametrize("field", ["require_pic_for_impacts", "require_evidence_for_impacts"])
@pytest.mark.parametrize(
    "value",
    [["money", "privacy"], ("money", "privacy"), {"money", "privacy"}],
)
def test_programmatic_list_tuple_and_set_are_accepted(field: str, value: Any) -> None:
    assert getattr(policy_from_dict({field: value}), field) == {"money", "privacy"}


@pytest.mark.parametrize("field", ["require_pic_for_impacts", "require_evidence_for_impacts"])
@pytest.mark.parametrize("value", [("money", 5), {"money", None}])
def test_programmatic_tuple_and_set_items_are_still_validated(field: str, value: Any) -> None:
    with pytest.raises(ValueError, match=field):
        policy_from_dict({field: value})


@pytest.mark.parametrize("bad_name", [5, None, True, ("payments_send",), 1.5])
def test_non_string_tool_name_is_rejected_by_policy_from_dict(bad_name: Any) -> None:
    with pytest.raises(ValueError, match="tool name"):
        policy_from_dict({"impact_by_tool": {bad_name: "money"}})


@pytest.mark.parametrize("bad_name", [5, None, True, ("payments_send",), 1.5])
def test_non_string_tool_name_is_rejected_by_picpolicy(bad_name: Any) -> None:
    with pytest.raises(ValueError, match="tool name"):
        PICPolicy(impact_by_tool={bad_name: "money"})


def test_null_impact_by_tool_means_no_mappings() -> None:
    assert policy_from_dict({"impact_by_tool": None}).impact_by_tool == {}


@pytest.mark.parametrize("bad", [[], "x", 5, None])
def test_policy_document_must_be_an_object(bad: Any) -> None:
    with pytest.raises(ValueError):
        policy_from_dict(bad)


def test_policy_file_with_typo_fails_at_load(tmp_path: Path) -> None:
    path = tmp_path / "pic_policy.json"
    path.write_text(json.dumps({"impact_by_tools": {"payments_send": "money"}}), encoding="utf-8")
    with pytest.raises(ValueError, match="Unknown policy key"):
        load_policy(explicit_path=path)
