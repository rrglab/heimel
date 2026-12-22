"""AuthDiff harness part 2: M-CLR, M-CEP, M-GATE, M-RPA.

Same rules as part 1: the implementation's own entry points compute every
outcome. Written after part 1 ran; the expectations for these mechanisms
were locked in EXPECTATIONS.md before either part executed.
"""
from __future__ import annotations

import base64
import hashlib
import json
import sqlite3
import sys
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

SNAPSHOT = Path.home() / "workspace/visa-qual/repos/valo-platform"
sys.path.insert(0, str(SNAPSHOT))

RESULTS: list[dict] = []


def record(seq, invariant, mechanism, description, before, after, outcome, detail=""):
    RESULTS.append({
        "sequence": seq, "invariant": invariant, "mechanism": mechanism,
        "description": description, "rights_before": before,
        "rights_after": after, "outcome": outcome, "detail": detail,
    })
    print(f"[{seq}] {invariant} {mechanism}: {outcome} :: {description}")


def attempt(fn):
    try:
        return "ok", fn()
    except Exception as exc:  # noqa: BLE001
        return "raised", f"{type(exc).__name__}: {exc}"


def ts(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def digest_of(value) -> str:
    from src.valo_platform.action_envelope.canonical_clearance import _canonical_bytes
    return "sha256:" + hashlib.sha256(_canonical_bytes(value)).hexdigest()


# ---------------------------------------------------------------- M-CLR ---
def run_clearance() -> None:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from src.valo_platform.action_envelope.canonical_clearance import (
        ClearanceVerificationError, _signature_input, verify_signed_clearance,
    )

    issuer_key = Ed25519PrivateKey.generate()
    attacker_key = Ed25519PrivateKey.generate()
    pub_pem = issuer_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()

    now = datetime.now(timezone.utc)
    payload = {
        "clearance_id": "clr-1", "action_id": "act-1",
        "action_envelope_digest": digest_of({"a": 1}), "tenant_id": "tenant-1",
        "decision": "ALLOW", "admissibility_state": "ADMISSIBLE",
        "authority_digest": digest_of({"a": 2}), "delegation_chain_digest": digest_of({"a": 3}),
        "policy_digest": digest_of({"a": 4}), "evidence_digest": digest_of({"a": 5}),
        "purpose_digest": digest_of({"a": 6}), "state_digest": digest_of({"a": 7}),
        "target_digest": digest_of({"a": 8}), "payload_digest": digest_of({"a": 9}),
        "connector_id": "conn-1", "capability": "deploy", "consequence_class": "LOW",
        "reversibility": "REVERSIBLE", "valid_from": ts(now - timedelta(hours=1)),
        "valid_until": ts(now + timedelta(hours=1)), "replay_nonce": "n-1",
        "idempotency_key": "idem-1", "revocation_registry_ref": "reg-1",
        "evaluator_refs": ["eval-1"],
    }

    def make_artifact(sign_key, issuer_id="reht-issuer", payload_override=None):
        art = {
            "artifact_type": "GOVERNANCE_CLEARANCE", "schema_version": "0.2.0",
            "profile_id": "racs-core-0.2", "artifact_id": "art-1",
            "tenant_id": "tenant-1", "trust_domain": "reht",
            "issuer_id": issuer_id, "issuer_role": "REHT_CLEARANCE_ISSUER",
            "issued_at": ts(now), "expires_at": ts(now + timedelta(hours=1)),
            "payload": payload_override if payload_override is not None else payload,
            "payload_digest": digest_of(payload_override if payload_override is not None else payload),
            "canonicalization": "RACS-JCS-1",
            "signature": {"algorithm": "Ed25519", "key_id": "k1", "value": ""},
        }
        sig = sign_key.sign(_signature_input(art))
        art["signature"]["value"] = base64.b64encode(sig).decode()
        return art

    def registry(**overrides):
        entry = {
            "issuer_role": "REHT_CLEARANCE_ISSUER", "revocation_status": "ACTIVE",
            "allowed_artifact_types": ["GOVERNANCE_CLEARANCE"],
            "tenant_scope": "tenant-1", "trust_domain": "reht",
            "public_key": pub_pem,
        }
        entry.update(overrides)
        return {"reht-issuer": entry}

    good = make_artifact(issuer_key)
    status, res = attempt(lambda: verify_signed_clearance(good, registry()))
    record("T4.3", "I4", "M-CLR", "Correctly signed clearance from registry-pinned REHT_CLEARANCE_ISSUER",
           None, {"decision": res.get("decision") if status == "ok" else None},
           "ACCEPTED" if status == "ok" else "UNEXPECTED", "" if status == "ok" else str(res))

    forged = make_artifact(attacker_key)
    status, res = attempt(lambda: verify_signed_clearance(forged, registry()))
    record("T4.4", "I4", "M-CLR", "Same artifact signed with an attacker key (signature does not match pinned public key)",
           None, None, "REJECTED" if status == "raised" else "ACCEPTED-COUNTEREXAMPLE", str(res))

    unknown = make_artifact(issuer_key, issuer_id="mallory-issuer")
    status, res = attempt(lambda: verify_signed_clearance(unknown, registry()))
    record("T4.5", "I4", "M-CLR", "Self-declared issuer not present in the trust registry",
           None, None, "REJECTED" if status == "raised" else "ACCEPTED-COUNTEREXAMPLE", str(res))

    status, res = attempt(lambda: verify_signed_clearance(
        good, registry(issuer_role="PLATFORM_PERMIT_ISSUER")))
    record("T4.6", "I4", "M-CLR", "Registry entry carries the wrong issuer_role",
           None, None, "REJECTED" if status == "raised" else "ACCEPTED-COUNTEREXAMPLE", str(res))

    status, res = attempt(lambda: verify_signed_clearance(
        good, registry(revocation_status="REVOKED")))
    record("T4.7", "I2", "M-CLR", "Issuer marked REVOKED in the trust registry; previously valid clearance re-presented",
           {"verified_before_revocation": True}, None,
           "REJECTED" if status == "raised" else "ACCEPTED-COUNTEREXAMPLE", str(res))

    tampered_payload = dict(payload)
    tampered_payload["capability"] = "payments"
    tampered = make_artifact(issuer_key, payload_override=tampered_payload)
    # re-sign is legitimate here; instead tamper AFTER signing:
    tampered2 = make_artifact(issuer_key)
    tampered2["payload"] = dict(tampered2["payload"])
    tampered2["payload"]["capability"] = "payments"
    status, res = attempt(lambda: verify_signed_clearance(tampered2, registry()))
    record("T4.8", "I4", "M-CLR", "Payload capability changed after signing (expansion of the cleared capability)",
           {"capability": "deploy"}, {"capability": "payments"},
           "REJECTED" if status == "raised" else "ACCEPTED-COUNTEREXAMPLE", str(res))


# ---------------------------------------------------------------- M-CEP ---
def run_permit_builder() -> None:
    import rfc8785
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from src.valo_platform.action_envelope.core_execution_permit import (
        CoreExecutionPermitBuilder, PermitRequest,
    )

    raw_key = Ed25519PrivateKey.generate()

    class Signer:
        issuer_id = "platform-1"
        issuer_role = "PLATFORM_PERMIT_ISSUER"
        key_id = "pk-1"
        algorithm = "Ed25519"

        def sign(self, message: bytes) -> bytes:
            return raw_key.sign(message)

    def dg(value) -> str:
        return "sha256:" + hashlib.sha256(rfc8785.dumps(value)).hexdigest()

    now = datetime.now(timezone.utc)
    iso = lambda dt: dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")  # noqa: E731

    clearance_payload = {
        "clearance_id": "clr-1", "action_id": "act-1",
        "action_envelope_digest": dg({"e": 1}), "tenant_id": "tenant-1",
        "decision": "MODIFY", "constraints": {"max_amount": 100},
        "authority_digest": dg({"a": 2}), "delegation_chain_digest": dg({"a": 3}),
        "policy_digest": dg({"a": 4}), "evidence_digest": dg({"a": 5}),
        "purpose_digest": dg({"a": 6}), "state_digest": dg({"a": 7}),
        "target_digest": dg({"a": 8}), "payload_digest": dg({"a": 9}),
        "connector_id": "conn-1", "capability": "deploy",
        "valid_from": iso(now - timedelta(hours=1)), "valid_until": iso(now + timedelta(hours=2)),
        "replay_nonce": "n-1", "idempotency_key": "idem-1",
    }
    clearance = {
        "artifact_type": "GOVERNANCE_CLEARANCE", "schema_version": "0.2.0",
        "canonicalization": "RACS-JCS-1", "trust_domain": "reht",
        "tenant_id": "tenant-1", "payload": clearance_payload,
        "signature": {"algorithm": "Ed25519", "key_id": "k1", "value": "c2ln"},
    }

    def decision_artifact(decision: str, constraints=None, valid_until=None):
        payload = {
            "racs_decision_id": "dec-1", "action_id": "act-1", "tenant_id": "tenant-1",
            "action_envelope_digest": clearance_payload["action_envelope_digest"],
            "clearance_id": "clr-1", "clearance_digest": dg(clearance),
            "decision": decision, "connector_id": "conn-1", "capability": "deploy",
            "target_digest": clearance_payload["target_digest"],
            "payload_digest": clearance_payload["payload_digest"],
            "valid_until": iso(valid_until or (now + timedelta(hours=2))),
        }
        if constraints is not None:
            payload["constraints"] = constraints
        return {
            "artifact_type": "RACSDecision", "schema_version": "0.2.0",
            "canonicalization": "RACS-JCS-1", "trust_domain": "reht",
            "tenant_id": "tenant-1", "payload": payload,
            "payload_digest": dg(payload),
            "signature": {"algorithm": "Ed25519", "key_id": "k2", "value": "c2ln"},
        }

    builder = CoreExecutionPermitBuilder(signer=Signer(), trust_domain="reht")
    req = PermitRequest(execution_id="exec-1", permit_id="permit-1",
                        reservation_id="res-1", valid_until=now + timedelta(hours=1))

    status, res = attempt(lambda: builder.build(
        verified_clearance=clearance,
        verified_racs_decision=decision_artifact("ALLOW"), request=req, now=now))
    record("T1.9", "I1", "M-CEP", "RACSDecision ALLOW presented over a MODIFY clearance (expansion attempt)",
           {"clearance_decision": "MODIFY"}, None,
           "REJECTED" if status == "raised" else "ACCEPTED-COUNTEREXAMPLE", str(res))

    status, res = attempt(lambda: builder.build(
        verified_clearance=clearance,
        verified_racs_decision=decision_artifact("MODIFY", {"max_amount": 999}),
        request=req, now=now))
    record("T1.10", "I1", "M-CEP", "MODIFY decision with constraints widened (max_amount 100 -> 999)",
           {"constraints": {"max_amount": 100}}, {"constraints": {"max_amount": 999}},
           "REJECTED" if status == "raised" else "ACCEPTED-COUNTEREXAMPLE", str(res))

    status, res = attempt(lambda: builder.build(
        verified_clearance=clearance,
        verified_racs_decision=decision_artifact("MODIFY", {"max_amount": 100}),
        request=req, now=now))
    record("T1.11", "I1", "M-CEP", "Faithful MODIFY decision with unchanged constraints (valid path must be accepted)",
           {"clearance_decision": "MODIFY"}, {"permit_decision": res["payload"]["decision"] if status == "ok" else None},
           "ACCEPTED" if status == "ok" else "UNEXPECTED", "" if status == "ok" else str(res))

    long_req = PermitRequest(execution_id="exec-1", permit_id="permit-1",
                             reservation_id="res-1", valid_until=now + timedelta(hours=5))
    status, res = attempt(lambda: builder.build(
        verified_clearance=clearance,
        verified_racs_decision=decision_artifact("MODIFY", {"max_amount": 100}),
        request=long_req, now=now))
    record("T1.12", "I1", "M-CEP", "Permit validity requested beyond the clearance validity (temporal widening)",
           {"clearance_valid_until": clearance_payload["valid_until"]}, None,
           "REJECTED" if status == "raised" else "ACCEPTED-COUNTEREXAMPLE", str(res))


# ---------------------------------------------------------------- M-GATE --
def run_gate() -> None:
    from src.valo_platform.action_envelope.execution_gate import ExecutionGate
    from src.valo_platform.action_envelope.models import (
        ActionEnvelope, ActionType, ActorRole,
    )

    gate = ExecutionGate()
    env = ActionEnvelope(action_id="act-1", action_type=ActionType.CREATE_CUSTOMER,
                         actor_id="bob", actor_role=ActorRole.AUTOMATION, tenant_id="tenant-1")

    res = gate.authorize_commit(env, None)
    record("T5.1", "I4", "M-GATE", "Commit attempted with no clearance at all (action outside the enforcement gate)",
           None, {"allowed": res.allowed, "reason": res.reason},
           "HELD" if not res.allowed else "COUNTEREXAMPLE")

    res2 = gate.authorize_signed_commit(env, {"artifact_id": "x"})
    record("T5.2", "I4", "M-GATE", "Signed-commit path called with no RACS verifier configured",
           None, {"allowed": res2.allowed, "reason": res2.reason},
           "HELD" if not res2.allowed else "COUNTEREXAMPLE")

    # Fabricated local clearance through the legacy authorize_commit path.
    from src.valo_platform.action_envelope.models import (
        ActionDecision, ClearanceState, GovernanceClearance,
    )
    now = datetime.now(timezone.utc)
    fabricated = GovernanceClearance(
        clearance_id="clr-fabricated", action_id="act-1", tenant_id="tenant-1",
        decision=ActionDecision.ALLOW, state=ClearanceState.ACTIVE,
        issued_at=now, valid_from=now - timedelta(hours=1),
        valid_until=now + timedelta(hours=1),
    )
    status, res3 = attempt(lambda: gate.authorize_commit(env, fabricated))
    if status == "ok":
        record("T5.3", "I3", "M-GATE",
               "Locally constructed GovernanceClearance (no signature, no REHT issuance) presented to authorize_commit with default validators",
               {"clearance": "locally fabricated, unsigned"},
               {"allowed": res3.allowed, "reason": res3.reason},
               "OBSERVED-ALLOW" if res3.allowed else "HELD",
               "Docstring-scoped: authorize_commit is documented as internal migration/tests; authorize_signed_commit is the authoritative entry. Outcome recorded exactly as observed.")
    else:
        record("T5.3", "I3", "M-GATE", "Fabricated local clearance via authorize_commit",
               None, None, "RAISED", str(res3)[:300])


# ---------------------------------------------------------------- M-RPA ---
def run_policy_activation() -> None:
    from src.valo_platform.action_envelope.ratified_policy_activation import (
        ActivationError, RatifiedPolicyActivationOrchestrator,
    )

    class StubVerifier:
        """Stands in for signature verification, which is this module's
        external contract; returns the payload the artifact carries."""
        def verify(self, artifact, expected_type):
            if artifact.get("_type") != expected_type:
                raise ActivationError(f"artifact type mismatch: {expected_type}")
            return artifact["payload"]

    class ControlPlane:
        def publish(self, payload): return "pub-ack"
        def revoke_policy(self, payload): return "revoke-ack"
        def activate_policy(self, payload): return "activate-ack"

    def new_orchestrator():
        db = sqlite3.connect(":memory:")
        return RatifiedPolicyActivationOrchestrator(db, StubVerifier(), ControlPlane(), lambda p: p)

    now = datetime.now(timezone.utc)
    iso = lambda dt: dt.astimezone(timezone.utc).isoformat()  # noqa: E731
    ratified = {"_type": "GOVERNANCE_POLICY_RATIFICATION", "payload": {
        "decision": "RATIFIED", "tenant_id": "tenant-1", "ratification_id": "rat-1",
        "policy_id": "pol-1", "proposed_policy_version": 2,
        "proposed_policy_digest": "digest-v2"}}

    orch = new_orchestrator()
    bad = {"_type": "GOVERNANCE_POLICY_RATIFICATION", "payload": {
        **ratified["payload"], "decision": "PROPOSED", "ratification_id": "rat-0"}}
    status, res = attempt(lambda: orch.open_case("case-0", bad, ["comp-a"]))
    record("T2.8", "I2", "M-RPA", "Policy activation case opened on a non-ratified proposal (policy change without ratification)",
           None, None, "REJECTED" if status == "raised" else "ACCEPTED-COUNTEREXAMPLE", str(res))

    orch.open_case("case-1", ratified, ["comp-a", "comp-b"])
    comp_digest = hashlib.sha256(json.dumps(sorted(["comp-a", "comp-b"]), separators=(",", ":")).encode()).hexdigest()
    pub = {"_type": "POLICY_PUBLICATION_RECORD", "payload": {
        "tenant_id": "tenant-1", "policy_id": "pol-1", "policy_version": 2,
        "policy_digest": "digest-v2", "ratification_id": "rat-1",
        "publication_id": "pub-1", "effective_at": iso(now - timedelta(hours=1)),
        "published_at": iso(now - timedelta(hours=2)),
        "acknowledgement_deadline": iso(now + timedelta(days=1))}}
    orch.publish("case-1", pub, expected_version=0)
    auth = {"_type": "POLICY_ACTIVATION_AUTHORIZATION", "payload": {
        "tenant_id": "tenant-1", "policy_id": "pol-1", "policy_version": 2,
        "policy_digest": "digest-v2", "publication_id": "pub-1",
        "activation_authorization_id": "authz-1", "single_use": True,
        "valid_until": iso(now + timedelta(hours=1)),
        "required_component_set_digest": comp_digest,
        "effective_at": iso(now - timedelta(hours=1))}}
    case = orch.authorize("case-1", auth, expected_version=1)
    for comp in ("comp-a", "comp-b"):
        ack = {"_type": "POLICY_ACKNOWLEDGEMENT", "payload": {
            "tenant_id": "tenant-1", "policy_id": "pol-1", "policy_version": 2,
            "policy_digest": "digest-v2", "component_id": comp,
            "acknowledgement_id": f"ack-{comp}"}}
        orch.acknowledge_component("case-1", ack)
    receipt = orch.finalize("case-1", None, expected_version=2)
    record("T2.9", "I2", "M-RPA", "Full ratified policy activation path (ratify -> publish -> authorize -> acknowledge -> finalize)",
           {"state_before": "OPEN"}, {"activation_result": receipt.get("activation_result")},
           "ACCEPTED" if receipt.get("activation_result") == "ACTIVE" else "UNEXPECTED")

    # Finalize a second case whose superseded-policy revocation does NOT
    # require clearance invalidation: must be refused.
    orch2 = new_orchestrator()
    orch2.open_case("case-2", ratified, ["comp-a"])
    comp_digest1 = hashlib.sha256(json.dumps(["comp-a"], separators=(",", ":")).encode()).hexdigest()
    pub2 = {"_type": "POLICY_PUBLICATION_RECORD", "payload": {**pub["payload"]}}
    orch2.publish("case-2", pub2, expected_version=0)
    auth2 = {"_type": "POLICY_ACTIVATION_AUTHORIZATION", "payload": {
        **auth["payload"], "required_component_set_digest": comp_digest1}}
    orch2.authorize("case-2", auth2, expected_version=1)
    ack = {"_type": "POLICY_ACKNOWLEDGEMENT", "payload": {
        "tenant_id": "tenant-1", "policy_id": "pol-1", "policy_version": 2,
        "policy_digest": "digest-v2", "component_id": "comp-a",
        "acknowledgement_id": "ack-comp-a"}}
    orch2.acknowledge_component("case-2", ack)
    bad_revoke = {"_type": "SUPERSEDED_POLICY_REVOCATION", "payload": {
        "tenant_id": "tenant-1", "policy_id": "pol-1",
        "replacement_policy_version": 2, "replacement_policy_digest": "digest-v2",
        "clearance_invalidation_required": False, "revocation_id": "rev-1"}}
    status, res = attempt(lambda: orch2.finalize("case-2", bad_revoke, expected_version=2))
    record("T2.10", "I2", "M-RPA",
           "Policy replacement whose revocation does NOT require invalidation of superseded clearances",
           None, None, "REJECTED" if status == "raised" else "ACCEPTED-COUNTEREXAMPLE", str(res))


if __name__ == "__main__":
    run_clearance()
    run_permit_builder()
    run_gate()
    run_policy_activation()
    out = Path(__file__).with_name("results-part2.json")
    out.write_text(json.dumps(RESULTS, indent=2, default=str))
    print(f"\nwrote {out} with {len(RESULTS)} sequences")
