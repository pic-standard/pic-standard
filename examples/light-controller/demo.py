"""Signed approval for a simulated light controller.

An owner signs an action proposal; the PIC pipeline verifies the signature and
binding; a controller then enforces its own device-side rules (two-second max,
correct device, approval-id history with digest-keyed retry). Shows what PIC
does, what the controller does, and where the boundary is - before any
hardware is on the table.

Run:  python demo.py

Exits 0 iff every observed scenario matches fixtures/expected-outcomes.json.
"""

from __future__ import annotations

import base64
import copy
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from pic_standard.canonical import canonicalize, intent_digest_hex, sha256_hex
from pic_standard.keyring import StaticKeyRingResolver, TrustedKeyRing
from pic_standard.pipeline import PipelineOptions, verify_proposal
from pic_standard.policy import PICPolicy

ATTESTATION_VERSION = "PIC-ATT/1.0"
OWNER_KEY_ID = "owner-test-v1"
DEVICE_A = "device-a"
DEVICE_B = "device-b"
MAX_DURATION = 2
TOOL = "light.flash"
IMPACT = "write"

PACK_ROOT = Path(__file__).resolve().parent
FIXTURE_PATH = PACK_ROOT / "fixtures" / "expected-outcomes.json"


# ---------------------------------------------------------------------------
# Strict JSON parsing: reject duplicate keys at every object depth.
#
# Python's default json.loads silently keeps the last value when a key
# appears twice. A second-language parser could keep the first. The example
# refuses ambiguous bytes at the parsing boundary so that behavior cannot
# differ between implementations of the same wire.
# ---------------------------------------------------------------------------


def _strict_dict_hook(pairs: List[tuple[str, Any]]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate key {k!r}")
        out[k] = v
    return out


def parse_strict_json(text: str) -> Any:
    return json.loads(text, object_pairs_hook=_strict_dict_hook)


# ---------------------------------------------------------------------------
# Simulated light
# ---------------------------------------------------------------------------


class Light:
    def __init__(self) -> None:
        self.log: List[int] = []

    def reset(self) -> None:
        self.log = []

    def flash(self, seconds: int) -> None:
        self.log.append(seconds)


# ---------------------------------------------------------------------------
# Owner
# ---------------------------------------------------------------------------


@dataclass
class Owner:
    key_id: str
    private_key: ed25519.Ed25519PrivateKey

    @classmethod
    def ephemeral(cls, key_id: str = OWNER_KEY_ID) -> "Owner":
        return cls(key_id=key_id, private_key=ed25519.Ed25519PrivateKey.generate())

    def public_key_hex(self) -> str:
        return (
            self.private_key.public_key()
            .public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            )
            .hex()
        )

    def build_proposal(
        self,
        *,
        device_id: str,
        duration_s: int,
        approval_id: str,
        tool: str = TOOL,
        impact: str = IMPACT,
    ) -> Dict[str, Any]:
        intent = f"Flash {device_id} for {duration_s} seconds per owner approval {approval_id}."
        return {
            "protocol": "PIC/1.0",
            "intent": intent,
            "impact": impact,
            "provenance": [
                {
                    "id": "owner-approval",
                    "trust": "trusted",
                    "source": f"owner-signer:{self.key_id}",
                }
            ],
            "claims": [
                {
                    "text": canonicalize({"approval_id": approval_id}).decode("utf-8"),
                    "evidence": ["owner-approval"],
                }
            ],
            "action": {
                "tool": tool,
                "args": {
                    "device_id": device_id,
                    "duration_s": duration_s,
                    "approval_id": approval_id,
                },
            },
        }

    def _build_attestation(self, proposal: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "attestation_version": ATTESTATION_VERSION,
            "tool": proposal["action"]["tool"],
            "impact": proposal["impact"],
            "provenance_ids": [p["id"] for p in proposal["provenance"]],
            "args_digest": sha256_hex(proposal["action"]["args"]),
            "claims_digest": sha256_hex(proposal["claims"]),
            "intent_digest": intent_digest_hex(proposal["intent"]),
        }

    def sign_proposal(
        self,
        proposal: Dict[str, Any],
        *,
        signing_key: Optional[ed25519.Ed25519PrivateKey] = None,
        advertised_key_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Return a signed copy of ``proposal`` with evidence attached.

        ``signing_key`` and ``advertised_key_id`` default to this owner's
        values. They exist so scenarios can simulate forgery (attacker key
        signs but evidence advertises the owner's key_id).
        """
        signing_key = signing_key or self.private_key
        advertised_key_id = advertised_key_id or self.key_id
        attestation = self._build_attestation(proposal)
        canonical_bytes = canonicalize(attestation)
        signature = signing_key.sign(canonical_bytes)
        payload_string = canonical_bytes.decode("utf-8")
        signature_b64 = base64.b64encode(signature).decode("ascii")
        signed = {**proposal}
        signed["evidence"] = [
            {
                "id": "owner-approval",
                "type": "sig",
                "ref": "inline:owner_approval_canonical_attestation",
                "payload": payload_string,
                "signer": advertised_key_id,
                "alg": "ed25519",
                "signature": signature_b64,
                "key_id": advertised_key_id,
            }
        ]
        return signed


# ---------------------------------------------------------------------------
# Controller result
# ---------------------------------------------------------------------------


@dataclass
class ControllerResult:
    pic: Optional[Dict[str, Any]]
    decision: str
    reason: str
    reason_code: str


# ---------------------------------------------------------------------------
# Controller
# ---------------------------------------------------------------------------


class Controller:
    """Device-side policy enforcer.

    Trusted-key material is held HERE, not in the proposal. The controller
    declares which key_id is the owner; that is what makes a signature "the
    owner's" regardless of what the proposal claims.
    """

    def __init__(
        self,
        *,
        device_id: str,
        max_duration: int,
        owner_key_id: str,
        owner_public_hex: str,
        light: Light,
        proposal_base_dir: Optional[Path] = None,
    ) -> None:
        self.device_id = device_id
        self.max_duration = max_duration
        self.owner_key_id = owner_key_id
        self.light = light
        self.proposal_base_dir = proposal_base_dir
        # approval_id -> hex of verified-command canonical digest
        self.executed_approvals: Dict[str, str] = {}
        keyring = TrustedKeyRing.from_dict(
            {
                "trusted_keys": {owner_key_id: owner_public_hex},
                "revoked_keys": [],
            }
        )
        self._key_resolver = StaticKeyRingResolver(keyring)
        self._policy = PICPolicy(
            impact_by_tool={TOOL: IMPACT},
            require_pic_for_impacts={"money", "privacy", "irreversible", "write"},
            require_evidence_for_impacts={"money", "privacy", "irreversible", "write"},
        )

    def reset(self) -> None:
        self.executed_approvals = {}

    def _options(self) -> PipelineOptions:
        kwargs: Dict[str, Any] = {
            "expected_tool": TOOL,
            "policy": self._policy,
            "verify_evidence": True,
            "key_resolver": self._key_resolver,
        }
        if self.proposal_base_dir is not None:
            kwargs["proposal_base_dir"] = self.proposal_base_dir
        return PipelineOptions(**kwargs)

    def _refuse(self, pic_obs: Dict[str, Any], reason: str, reason_code: str) -> ControllerResult:
        return ControllerResult(
            pic=pic_obs, decision="refuse", reason=reason, reason_code=reason_code
        )

    def deliver(self, wire_bytes: bytes) -> ControllerResult:
        # Step 1: parse outer JSON, strict duplicate-key rejection.
        try:
            wire_dict = parse_strict_json(wire_bytes.decode("utf-8"))
            if not isinstance(wire_dict, dict):
                raise ValueError("outer is not a JSON object")
        except (UnicodeDecodeError, ValueError):
            return ControllerResult(
                pic=None,
                decision="no_dispatch",
                reason="malformed input",
                reason_code="malformed_input",
            )

        # Step 2: PIC verification against the FULL wire dict.
        result = verify_proposal(wire_dict, options=self._options())
        pic_obs: Dict[str, Any] = {
            "ok": bool(result.ok),
            "error_code": result.error.code.value if result.error else None,
        }
        if not result.ok:
            return ControllerResult(
                pic=pic_obs,
                decision="no_dispatch",
                reason=pic_obs["error_code"] or "verifier rejected",
                reason_code="pic_rejected",
            )

        # Step 3: light-profile checks against the FULL wire dict.
        # (result.action_proposal omits the evidence array, so the profile
        # must inspect the original input.)
        outer_action = wire_dict.get("action") or {}
        if outer_action.get("tool") != TOOL:
            return self._refuse(pic_obs, "outer tool not light.flash", "profile_outer_tool")
        if wire_dict.get("impact") != IMPACT:
            return self._refuse(pic_obs, "outer impact not write", "profile_outer_impact")
        evidence_list = wire_dict.get("evidence") or []
        if len(evidence_list) != 1:
            return self._refuse(
                pic_obs,
                f"evidence count {len(evidence_list)} != 1",
                "profile_evidence_count",
            )
        ev = evidence_list[0]
        if ev.get("type") != "sig" or ev.get("alg") != "ed25519":
            return self._refuse(
                pic_obs,
                "evidence not canonical ed25519 sig",
                "profile_evidence_form",
            )
        if ev.get("key_id") != self.owner_key_id:
            return self._refuse(pic_obs, "evidence key_id not owner", "profile_evidence_key")
        try:
            payload = parse_strict_json(ev.get("payload") or "")
        except (TypeError, ValueError):
            return self._refuse(pic_obs, "attestation payload unreadable", "profile_payload")
        if not isinstance(payload, dict):
            return self._refuse(
                pic_obs,
                "attestation payload not an object",
                "profile_payload",
            )
        if payload.get("attestation_version") != ATTESTATION_VERSION:
            return self._refuse(
                pic_obs,
                "attestation version not PIC-ATT/1.0",
                "profile_attestation_version",
            )
        if payload.get("tool") != outer_action.get("tool"):
            return self._refuse(pic_obs, "signed tool != outer tool", "profile_bind_tool")
        if payload.get("impact") != wire_dict.get("impact"):
            return self._refuse(pic_obs, "signed impact != outer impact", "profile_bind_impact")

        # Step 4: argument-schema check on the verifier's returned args.
        verified_action = result.action_proposal.action
        verified_args = verified_action.get("args")
        if not isinstance(verified_args, dict):
            return self._refuse(pic_obs, "args not a dict", "bad_arg_schema")
        expected_keys = {"device_id", "duration_s", "approval_id"}
        if set(verified_args.keys()) != expected_keys:
            return self._refuse(pic_obs, "arg keys mismatch", "bad_arg_schema")
        if not isinstance(verified_args["device_id"], str) or not verified_args["device_id"]:
            return self._refuse(pic_obs, "device_id not nonempty string", "bad_arg_schema")
        if type(verified_args["duration_s"]) is not int:
            return self._refuse(pic_obs, "duration_s not int", "bad_arg_schema")
        if not isinstance(verified_args["approval_id"], str) or not verified_args["approval_id"]:
            return self._refuse(pic_obs, "approval_id not nonempty string", "bad_arg_schema")

        # Step 5: recipient check.
        if verified_args["device_id"] != self.device_id:
            return self._refuse(
                pic_obs,
                f"wrong device: {verified_args['device_id']!r} != {self.device_id!r}",
                "wrong_device",
            )

        # Step 6: duration check.
        duration = verified_args["duration_s"]
        if duration < 1:
            return self._refuse(pic_obs, f"duration {duration}s not positive", "bad_duration")
        if duration > self.max_duration:
            return self._refuse(
                pic_obs,
                f"duration {duration}s exceeds limit {self.max_duration}s",
                "duration_exceeds_limit",
            )

        # Step 7: approval history (digest-keyed).
        cmd_digest = sha256_hex(verified_action)
        prev_digest = self.executed_approvals.get(verified_args["approval_id"])
        if prev_digest is not None:
            if prev_digest == cmd_digest:
                return ControllerResult(
                    pic=pic_obs,
                    decision="recognize_retry",
                    reason="retry of same approval",
                    reason_code="retry",
                )
            return ControllerResult(
                pic=pic_obs,
                decision="conflict",
                reason="approval_id reused with different content",
                reason_code="conflict",
            )

        # Step 8: execute.
        self.light.flash(duration)
        self.executed_approvals[verified_args["approval_id"]] = cmd_digest
        return ControllerResult(
            pic=pic_obs,
            decision="execute",
            reason=f"flashed {duration}s",
            reason_code="flashed",
        )


# ---------------------------------------------------------------------------
# Dispatcher (sender side) - real transport, derived boolean.
# ---------------------------------------------------------------------------


Transport = Callable[[ControllerResult], Optional[ControllerResult]]


def _pass_through(result: ControllerResult) -> Optional[ControllerResult]:
    return result


def make_drop_once_transport() -> Transport:
    """Return a transport that drops the next reply, then passes through.

    Used by scenario 06 to simulate a lost reply. Any subsequent send through
    this same transport instance delivers its reply normally.
    """
    state = {"dropped": False}

    def transport(result: ControllerResult) -> Optional[ControllerResult]:
        if not state["dropped"]:
            state["dropped"] = True
            return None
        return result

    return transport


class Dispatcher:
    """Simulates the sender side of the wire.

    ``send(wire, transport=...)`` returns ``(reply_or_None, observation)``.
    The controller always runs. The transport decides whether the sender
    receives the reply. ``reply_received_by_sender`` in the observation is
    derived from what the sender actually got, NOT from what the scenario
    requested - so a transport that accidentally forwards a reply will show
    up as ``reply_received_by_sender=True`` and either break a fixture
    boolean assertion (row 6) or short-circuit the retry gate.
    """

    def __init__(self, controller: Controller) -> None:
        self.controller = controller

    def send(
        self,
        wire_bytes: bytes,
        *,
        transport: Optional[Transport] = None,
    ) -> tuple[Optional[ControllerResult], Dict[str, Any]]:
        if transport is None:
            transport = _pass_through
        result = self.controller.deliver(wire_bytes)
        sender_reply = transport(result)
        observation = {
            "pic": result.pic,
            "controller_decision": result.decision,
            "controller_reason_code": result.reason_code,
            "controller_reason": result.reason,
            "light_log_after": copy.deepcopy(self.controller.light.log),
            "reply_received_by_sender": sender_reply is not None,
        }
        return sender_reply, observation


# ---------------------------------------------------------------------------
# Scenarios
# ---------------------------------------------------------------------------


@dataclass
class ExtraKeys:
    attacker: ed25519.Ed25519PrivateKey


ScenarioFn = Callable[[Owner, Controller, Light, Dispatcher, ExtraKeys], List[Dict[str, Any]]]


def _wire_bytes(proposal: Dict[str, Any]) -> bytes:
    return json.dumps(proposal).encode("utf-8")


def _reset_all(light: Light, controller: Controller) -> None:
    light.reset()
    controller.reset()


def scenario_01(owner, controller, light, dispatcher, _extra):
    _reset_all(light, controller)
    signed = owner.sign_proposal(
        owner.build_proposal(device_id=DEVICE_A, duration_s=2, approval_id="appr-01-1")
    )
    _, obs = dispatcher.send(_wire_bytes(signed))
    return [{"delivery": 1, **obs}]


def scenario_02(owner, controller, light, dispatcher, _extra):
    _reset_all(light, controller)
    signed = owner.sign_proposal(
        owner.build_proposal(device_id=DEVICE_A, duration_s=10, approval_id="appr-02-1")
    )
    _, obs = dispatcher.send(_wire_bytes(signed))
    return [{"delivery": 1, **obs}]


def scenario_03(owner, controller, light, dispatcher, _extra):
    _reset_all(light, controller)
    signed = owner.sign_proposal(
        owner.build_proposal(device_id=DEVICE_A, duration_s=2, approval_id="appr-03-1")
    )
    tampered = copy.deepcopy(signed)
    tampered["action"]["args"]["duration_s"] = 1  # post-sign outer tamper
    _, obs = dispatcher.send(_wire_bytes(tampered))
    return [{"delivery": 1, **obs}]


def scenario_04(owner, controller, light, dispatcher, _extra):
    _reset_all(light, controller)
    signed = owner.sign_proposal(
        owner.build_proposal(device_id=DEVICE_B, duration_s=2, approval_id="appr-04-1")
    )
    _, obs = dispatcher.send(_wire_bytes(signed))
    return [{"delivery": 1, **obs}]


def scenario_05(owner, controller, light, dispatcher, extra):
    _reset_all(light, controller)
    proposal = owner.build_proposal(device_id=DEVICE_A, duration_s=2, approval_id="appr-05-1")
    signed = owner.sign_proposal(
        proposal, signing_key=extra.attacker, advertised_key_id=owner.key_id
    )
    _, obs = dispatcher.send(_wire_bytes(signed))
    return [{"delivery": 1, **obs}]


def scenario_06(owner, controller, light, dispatcher, _extra):
    _reset_all(light, controller)
    signed = owner.sign_proposal(
        owner.build_proposal(device_id=DEVICE_A, duration_s=2, approval_id="appr-06-1")
    )
    wire = _wire_bytes(signed)
    transport = make_drop_once_transport()
    reply1, obs1 = dispatcher.send(wire, transport=transport)
    deliveries = [{"delivery": 1, **obs1}]
    # Scenario rule: retry the same bytes BECAUSE the sender received no reply.
    # A transport that accidentally forwards reply1 skips the retry; delivery
    # count then falls to 1 and the integrity check catches it.
    if reply1 is None:
        _, obs2 = dispatcher.send(wire, transport=transport)
        deliveries.append({"delivery": 2, **obs2})
    return deliveries


def scenario_07(owner, controller, light, dispatcher, _extra):
    _reset_all(light, controller)
    signed_a = owner.sign_proposal(
        owner.build_proposal(device_id=DEVICE_A, duration_s=2, approval_id="appr-07-a")
    )
    signed_b = owner.sign_proposal(
        owner.build_proposal(device_id=DEVICE_A, duration_s=2, approval_id="appr-07-b")
    )
    _, obs1 = dispatcher.send(_wire_bytes(signed_a))
    _, obs2 = dispatcher.send(_wire_bytes(signed_b))
    return [{"delivery": 1, **obs1}, {"delivery": 2, **obs2}]


SCENARIOS: List[tuple[str, ScenarioFn]] = [
    ("01-owner-approves-2s-on-a", scenario_01),
    ("02-owner-approves-10s-on-a", scenario_02),
    ("03-tampered-duration-post-sign", scenario_03),
    ("04-approval-for-b-delivered-to-a", scenario_04),
    ("05-wrong-key-signs-as-owner", scenario_05),
    ("06-lost-reply-retry", scenario_06),
    ("07-same-content-fresh-ids", scenario_07),
]


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------


def build_actors(
    *, proposal_base_dir: Optional[Path] = None
) -> tuple[Owner, Controller, Light, Dispatcher, ExtraKeys]:
    owner = Owner.ephemeral(key_id=OWNER_KEY_ID)
    light = Light()
    controller = Controller(
        device_id=DEVICE_A,
        max_duration=MAX_DURATION,
        owner_key_id=owner.key_id,
        owner_public_hex=owner.public_key_hex(),
        light=light,
        proposal_base_dir=proposal_base_dir,
    )
    dispatcher = Dispatcher(controller)
    extra = ExtraKeys(attacker=ed25519.Ed25519PrivateKey.generate())
    return owner, controller, light, dispatcher, extra


def run_all() -> List[Dict[str, Any]]:
    owner, controller, light, dispatcher, extra = build_actors()
    out: List[Dict[str, Any]] = []
    for scenario_id, fn in SCENARIOS:
        deliveries = fn(owner, controller, light, dispatcher, extra)
        out.append({"id": scenario_id, "deliveries": deliveries})
    return out


# ---------------------------------------------------------------------------
# Table output (includes the local refusal reason)
# ---------------------------------------------------------------------------


def _fmt_pic(pic: Optional[Dict[str, Any]]) -> str:
    if pic is None:
        return "parse-fail"
    if pic["ok"]:
        return "ok"
    return pic["error_code"] or "err"


def _fmt_reply(flag: bool) -> str:
    return "yes" if flag else "no"


def _print_delivery_line(prefix: str, d: Dict[str, Any]) -> None:
    print(
        f"{prefix:44}  "
        f"{_fmt_pic(d['pic']):<22}  "
        f"{d['controller_decision']:<16}  "
        f"{d['controller_reason_code']:<24}  "
        f"{d['light_log_after']!s:<12}  "
        f"{_fmt_reply(d['reply_received_by_sender'])}"
    )


def print_table(observed: List[Dict[str, Any]]) -> None:
    header = (
        f"{'#':>2}  {'scenario':40}  {'pic':<22}  "
        f"{'ctrl':<16}  {'reason':<24}  {'light_log':<12}  reply"
    )
    print(header)
    print("-" * len(header))
    for scenario in observed:
        s_id = scenario["id"]
        deliveries = scenario["deliveries"]
        if len(deliveries) == 1:
            prefix = f"{s_id[:2]:>2}  {s_id[3:]:40}"
            _print_delivery_line(prefix, deliveries[0])
        else:
            print(f"{s_id[:2]:>2}  {s_id[3:]:40}")
            for d in deliveries:
                prefix = f"     delivery {d['delivery']}"
                _print_delivery_line(prefix, d)


# ---------------------------------------------------------------------------
# Fixture comparison - mandatory + optional fields, delivery indices.
# ---------------------------------------------------------------------------


_MANDATORY_FIELDS = ("pic", "controller_decision", "light_log_after")
_OPTIONAL_FIELDS = ("controller_reason_code", "reply_received_by_sender")


def _check_integrity(observed: List[Dict[str, Any]], fixture: Dict[str, Any]) -> List[str]:
    errors: List[str] = []
    observed_ids = [s["id"] for s in observed]
    expected_ids = [s["id"] for s in fixture["scenarios"]]
    if observed_ids != expected_ids:
        errors.append(
            f"scenario id sequence mismatch: observed={observed_ids!r} expected={expected_ids!r}"
        )
        return errors
    for obs_scen, exp_scen in zip(observed, fixture["scenarios"], strict=True):
        obs_n = len(obs_scen["deliveries"])
        exp_n = len(exp_scen["deliveries"])
        if obs_n != exp_n:
            errors.append(
                f"{obs_scen['id']}: delivery count mismatch (observed={obs_n} expected={exp_n})"
            )
    return errors


def _compare_delivery(
    scenario_id: str, observed: Dict[str, Any], expected: Dict[str, Any]
) -> List[str]:
    errors: List[str] = []
    obs_idx = observed.get("delivery")
    exp_idx = expected.get("delivery")
    if obs_idx != exp_idx:
        errors.append(
            f"{scenario_id}: delivery index mismatch (observed={obs_idx!r} expected={exp_idx!r})"
        )
    exp_expected = expected.get("expected") or {}
    for field_name in _MANDATORY_FIELDS:
        if field_name not in exp_expected:
            errors.append(
                f"{scenario_id} delivery {exp_idx}: fixture missing mandatory field {field_name!r}"
            )
            continue
        exp_val = exp_expected[field_name]
        obs_val = observed.get(field_name)
        if obs_val != exp_val:
            errors.append(
                f"{scenario_id} delivery {exp_idx}: {field_name} "
                f"observed={obs_val!r} expected={exp_val!r}"
            )
    for field_name in _OPTIONAL_FIELDS:
        if field_name not in exp_expected:
            continue
        exp_val = exp_expected[field_name]
        obs_val = observed.get(field_name)
        if obs_val != exp_val:
            errors.append(
                f"{scenario_id} delivery {exp_idx}: {field_name} "
                f"observed={obs_val!r} expected={exp_val!r}"
            )
    return errors


def compare_with_fixture(observed: List[Dict[str, Any]], fixture: Dict[str, Any]) -> List[str]:
    errors = _check_integrity(observed, fixture)
    if errors:
        return errors
    for obs_scen, exp_scen in zip(observed, fixture["scenarios"], strict=True):
        for obs_d, exp_d in zip(obs_scen["deliveries"], exp_scen["deliveries"], strict=True):
            errors.extend(_compare_delivery(obs_scen["id"], obs_d, exp_d))
    return errors


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def main() -> int:
    observed = run_all()
    print_table(observed)
    fixture = json.loads(FIXTURE_PATH.read_text("utf-8"))
    errors = compare_with_fixture(observed, fixture)
    if errors:
        print("\nFAIL:")
        for e in errors:
            print(f"  - {e}")
        return 1
    print("\nOK: observed matches expected-outcomes.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
