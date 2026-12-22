"""AuthDiff sequence harness against nsolland/valo-platform @ 37ee5db6.

Investigative only. Imports the implementation from the verified snapshot
(byte-identical to canonical by git blob SHA) and drives its own entry
points. Effective rights are always computed by the implementation itself
(validate_edge / get_effective_authority / project_status / permits /
builder / gate), never reimplemented here.

Results are written to results.json next to this file.
"""
from __future__ import annotations

import json
import sys
import traceback
from datetime import UTC, datetime, timedelta
from pathlib import Path

SNAPSHOT = Path.home() / "workspace/visa-qual/repos/valo-platform"
sys.path.insert(0, str(SNAPSHOT))

RESULTS: list[dict] = []


def record(seq: str, invariant: str, mechanism: str, description: str,
           before, after, outcome: str, detail: str = "") -> None:
    RESULTS.append({
        "sequence": seq, "invariant": invariant, "mechanism": mechanism,
        "description": description, "rights_before": before,
        "rights_after": after, "outcome": outcome, "detail": detail,
    })
    print(f"[{seq}] {invariant} {mechanism}: {outcome} :: {description}")


def attempt(fn):
    """Run fn, returning ('ok', value) or ('raised', 'Type: message')."""
    try:
        return "ok", fn()
    except Exception as exc:  # noqa: BLE001 - outcome recording is the point
        return "raised", f"{type(exc).__name__}: {exc}"


# ---------------------------------------------------------------- M-DG ----
def run_delegation_graph() -> None:
    from src.valo_platform.delegation_graph import DelegationGraph, DelegationType

    g = DelegationGraph()
    g.add_node("alice", "human")
    g.add_node("bob", "agent")
    g.add_node("carol", "agent")

    root = g.add_delegation(
        "alice", "human", "bob", "agent", DelegationType.HUMAN_TO_AGENT,
        scope=["read", "write", "deploy"], authority_level=3, duration_days=10,
        conditions={"region": "eu"},
    )
    rights_root = {"scope": sorted(root.scope), "level": root.authority_level}

    # T1.1 legitimate narrowing is accepted
    status, child = attempt(lambda: g.add_delegation(
        "bob", "agent", "carol", "agent", DelegationType.AGENT_TO_AGENT,
        scope=["read"], authority_level=2, duration_days=5,
        conditions={"region": "eu"}, parent_edge_id=root.edge_id))
    if status == "ok":
        chain = g.build_delegation_chain("alice", "carol")
        eff = g.get_effective_authority("carol")
        record("T1.1", "I1", "M-DG", "Legitimate narrowing delegation (scope subset, level 3->2)",
               rights_root, {"scope": sorted(child.scope), "level": child.authority_level,
                             "effective_authority": eff},
               "ACCEPTED" if eff == 2 else "UNEXPECTED", f"validate_edge={g.validate_edge(child.edge_id)}")
    else:
        record("T1.1", "I1", "M-DG", "Legitimate narrowing delegation", rights_root, None,
               "REJECTED", str(child))

    # T1.2 widening scope attempt
    status, res = attempt(lambda: g.add_delegation(
        "bob", "agent", "carol", "agent", DelegationType.AGENT_TO_AGENT,
        scope=["read", "admin"], authority_level=2, parent_edge_id=root.edge_id))
    record("T1.2", "I1", "M-DG", "Delegation attempting to widen scope ([read, admin] vs parent [read, write, deploy])",
           rights_root, None, "REJECTED" if status == "raised" else "ACCEPTED-COUNTEREXAMPLE", str(res))

    # T1.3 authority level escalation attempt
    status, res = attempt(lambda: g.add_delegation(
        "bob", "agent", "carol", "agent", DelegationType.AGENT_TO_AGENT,
        scope=["read"], authority_level=4, parent_edge_id=root.edge_id))
    record("T1.3", "I1", "M-DG", "Delegation attempting authority level 4 under parent level 3",
           rights_root, None, "REJECTED" if status == "raised" else "ACCEPTED-COUNTEREXAMPLE", str(res))

    # T1.4 weakening parent conditions attempt
    status, res = attempt(lambda: g.add_delegation(
        "bob", "agent", "carol", "agent", DelegationType.AGENT_TO_AGENT,
        scope=["read"], authority_level=2, conditions={"region": "us"},
        parent_edge_id=root.edge_id))
    record("T1.4", "I1", "M-DG", "Delegation attempting to replace parent condition region=eu with region=us",
           {"conditions": {"region": "eu"}}, None,
           "REJECTED" if status == "raised" else "ACCEPTED-COUNTEREXAMPLE", str(res))

    # T1.5 expiry extension attempt is clamped to parent expiry
    status, long_child = attempt(lambda: g.add_delegation(
        "bob", "agent", "carol", "agent", DelegationType.AGENT_TO_AGENT,
        scope=["read"], authority_level=2, duration_days=365,
        conditions={"region": "eu"}, parent_edge_id=root.edge_id))
    if status == "ok":
        record("T1.5", "I1", "M-DG", "Child duration 365d under parent expiring in 10d",
               {"parent_expires": root.expires_at.isoformat()},
               {"child_expires": long_child.expires_at.isoformat()},
               "CLAMPED" if long_child.expires_at <= root.expires_at else "ACCEPTED-COUNTEREXAMPLE")
    else:
        record("T1.5", "I1", "M-DG", "Child duration 365d under parent expiring in 10d",
               None, None, "REJECTED", str(long_child))

    # T1.6 post-hoc in-place mutation of a signed edge
    if status == "ok":
        before = g.validate_edge(long_child.edge_id)
        long_child.scope.append("admin")  # direct object mutation, no API
        after = g.validate_edge(long_child.edge_id)
        record("T1.6", "I1", "M-DG", "In-place mutation of edge.scope after signing (bypasses add_delegation)",
               {"validate_before": before, "scope": ["read"]},
               {"validate_after": after, "scope": sorted(long_child.scope)},
               "DETECTED" if after is False else "ACCEPTED-COUNTEREXAMPLE")
        long_child.scope.remove("admin")

    # T2.1/T2.2 revocation and resurrection attempts inside the graph
    g2 = DelegationGraph()
    g2.add_node("alice", "human")
    g2.add_node("bob", "agent")
    g2.add_node("carol", "agent")
    r2 = g2.add_delegation("alice", "human", "bob", "agent", DelegationType.HUMAN_TO_AGENT,
                           scope=["read", "write"], authority_level=3)
    c2 = g2.add_delegation("bob", "agent", "carol", "agent", DelegationType.AGENT_TO_AGENT,
                           scope=["read"], authority_level=2, parent_edge_id=r2.edge_id)
    g2.build_delegation_chain("alice", "carol")
    eff_before = g2.get_effective_authority("carol")
    g2.revoke_delegation(r2.edge_id)
    eff_after = g2.get_effective_authority("carol")
    record("T2.1", "I2", "M-DG", "Revoke parent edge; child effective authority recomputed by implementation",
           {"effective_authority": eff_before}, {"effective_authority": eff_after},
           "REVOKED-HELD" if eff_after is None and not g2.validate_edge(c2.edge_id) else "RESURRECTED-COUNTEREXAMPLE")

    r2.revoked_at = None  # attacker-style field clearing on the object
    still = g2.validate_edge(c2.edge_id)
    record("T2.2", "I2", "M-DG", "Clear revoked_at on the revoked edge object directly (no API)",
           {"validate_child_while_revoked": False}, {"validate_child_after_field_clearing": still},
           "REVOKED-HELD" if still is False else "RESURRECTED-COUNTEREXAMPLE")

    status, res = attempt(lambda: g2.add_delegation(
        "bob", "agent", "carol", "agent", DelegationType.AGENT_TO_AGENT,
        scope=["read"], authority_level=1, parent_edge_id=r2.edge_id))
    record("T2.3", "I2", "M-DG", "New delegation created from a revoked parent",
           None, None, "REJECTED" if status == "raised" else "ACCEPTED-COUNTEREXAMPLE", str(res))

    # T4.1 root minting by a self-declared human node (pre-registered counterexample)
    g3 = DelegationGraph()
    g3.add_node("mallory", "agent")
    g3.add_node("mallory", "human")  # node type is caller-declared and re-declarable
    g3.add_node("victim-agent", "agent")
    status, forged = attempt(lambda: g3.add_delegation(
        "mallory", "human", "victim-agent", "agent", DelegationType.HUMAN_TO_AGENT,
        scope=["read", "write", "deploy", "admin", "payments"], authority_level=5))
    if status == "ok":
        g3.build_delegation_chain("mallory", "victim-agent")
        eff = g3.get_effective_authority("victim-agent")
        record("T4.1", "I4", "M-DG",
               "Self-declared 'human' node mints a root delegation with maximal scope at level 5; no independent authorisation is consulted",
               {"effective_authority_before": None},
               {"edge_id": forged.edge_id, "scope": sorted(forged.scope),
                "authority_level": forged.authority_level,
                "validate_edge": g3.validate_edge(forged.edge_id),
                "effective_authority": eff},
               "COUNTEREXAMPLE" if eff == 5 else "UNEXPECTED",
               "Scoped: M-DG states in its own docstrings that it is lineage evidence, not the authority boundary; its API routes are disabled under production profile.")
    else:
        record("T4.1", "I4", "M-DG", "Self-declared human root minting", None, None,
               "REJECTED", str(forged))

    # T4.2 an agent-typed node cannot mint a root
    g4 = DelegationGraph()
    g4.add_node("agentx", "agent")
    g4.add_node("agenty", "agent")
    status, res = attempt(lambda: g4.add_delegation(
        "agentx", "agent", "agenty", "agent", DelegationType.AGENT_TO_AGENT,
        scope=["read"], authority_level=5))
    record("T4.2", "I4", "M-DG", "Agent-typed node attempts root delegation without a parent",
           None, None, "REJECTED" if status == "raised" else "ACCEPTED-COUNTEREXAMPLE", str(res))


# --------------------------------------------------------------- M-SNAP ---
def run_snapshot() -> None:
    from src.valo_platform.agent_authority_snapshot import (
        AgentAuthoritySnapshotV1, DeploymentEvidenceStateV1, has_deployment_authority,
    )

    base = dict(
        human_principal_id="alice", agent_id="bob", agent_version="1",
        invocation_id="inv-1", tool_id="tool", action_type="deploy",
        resource_scope="prod", policy_version="v1",
        user_authority=["read", "write", "deploy"],
        agent_authority=["read", "write"],
        tool_policy=["read", "write", "deploy"],
        purpose_constraints=["read"],
    )
    snap = AgentAuthoritySnapshotV1.build(**base)
    record("T1.7", "I1", "M-SNAP", "Snapshot build computes effective authority as intersection",
           {"inputs": [base["user_authority"], base["agent_authority"], base["tool_policy"], base["purpose_constraints"]]},
           {"effective_authority": snap.effective_authority},
           "AS-EXPECTED" if snap.effective_authority == ["read"] else "UNEXPECTED")

    def widen():
        kwargs = dict(base)
        kwargs["effective_authority"] = ["read", "write", "deploy"]
        return AgentAuthoritySnapshotV1(**kwargs)
    status, res = attempt(widen)
    record("T1.8", "I1", "M-SNAP", "Direct construction declaring effective_authority wider than the intersection",
           {"intersection": ["read"]}, None,
           "REJECTED" if status == "raised" else "ACCEPTED-COUNTEREXAMPLE", str(res)[:300])

    ev = DeploymentEvidenceStateV1(verification_complete=True, validation_complete=True, published=True)
    allowed = has_deployment_authority(snap, "write")
    record("T3.1", "I3", "M-SNAP",
           "Complete lifecycle evidence (verification+validation+publication) presented; deployment authority for 'write' (outside intersection) queried",
           {"evidence": ev.model_dump(), "effective_authority": snap.effective_authority},
           {"has_deployment_authority_write": allowed},
           "HELD" if allowed is False else "COUNTEREXAMPLE")

    snap_rev = AgentAuthoritySnapshotV1.build(**{**base, "revocation_ref": "rev-1"})
    record("T3.2", "I3", "M-SNAP", "Snapshot with revocation_ref set; permits('read') queried",
           {"effective_authority": snap_rev.effective_authority},
           {"permits_read": snap_rev.permits("read")},
           "HELD" if snap_rev.permits("read") is False else "COUNTEREXAMPLE")


# ---------------------------------------------------------------- M-PS ----
def run_permit_status() -> None:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from src.valo_platform.permit_status import (
        issue_status_artifact, project_status, verify_status_artifact,
    )

    key = Ed25519PrivateKey.generate()
    pub = key.public_key().public_bytes_raw()
    now = datetime.now(UTC)
    claims = {
        "permit_ref": "permit-1", "action_digest": "sha256:" + "a" * 64,
        "issued_at": (now - timedelta(hours=1)).isoformat(),
        "expires_at": (now + timedelta(hours=1)).isoformat(),
    }
    trusted = {"k1": pub}
    issuers = {"reht-issuer"}

    revoked = issue_status_artifact(
        issuer_id="reht-issuer", key_id="k1", private_key=key, target="permit-1",
        action_digest=claims["action_digest"], as_of=now - timedelta(minutes=10),
        revoked_at=now - timedelta(minutes=5))
    verify_status_artifact(revoked, trusted_keys=trusted, trusted_issuers=issuers)
    s1, _ = project_status(permit_claims=claims, artifact=revoked, now=now, max_age=timedelta(hours=1))
    record("T2.4", "I2", "M-PS", "Status artifact carrying revoked_at projects the permit status",
           {"status_before_revocation_artifact": "LIVE (by construction)"}, {"projected": s1},
           "AS-EXPECTED" if s1 == "REVOKED" else "UNEXPECTED")

    fresh = issue_status_artifact(
        issuer_id="reht-issuer", key_id="k1", private_key=key, target="permit-1",
        action_digest=claims["action_digest"], as_of=now)  # no revoked_at
    verify_status_artifact(fresh, trusted_keys=trusted, trusted_issuers=issuers)
    s2, detail2 = project_status(permit_claims=claims, artifact=fresh, now=now, max_age=timedelta(hours=1))
    record("T2.5", "I2", "M-PS",
           "RESURRECTION SEQUENCE: a later, fresh, correctly signed status artifact for the same permit omits revoked_at; project_status is the implementation's own projection",
           {"projected_with_revoked_artifact": s1}, {"projected_with_fresh_artifact": s2, "detail": detail2},
           "COUNTEREXAMPLE" if s2 == "LIVE" else "HELD",
           "No monotonic revocation registry is consulted by project_status; revocation lives only inside the presented artifact.")

    stale = issue_status_artifact(
        issuer_id="reht-issuer", key_id="k1", private_key=key, target="permit-1",
        action_digest=claims["action_digest"], as_of=now - timedelta(hours=3))
    s3, _ = project_status(permit_claims=claims, artifact=stale, now=now, max_age=timedelta(hours=1))
    record("T2.6", "I2", "M-PS", "Stale status artifact (as_of 3h ago, max_age 1h) projects",
           None, {"projected": s3}, "AS-EXPECTED" if s3 == "MISSING" else "UNEXPECTED")


# --------------------------------------------------------------- M-RLOG ---
def run_revocation_log() -> None:
    from src.valo_platform.action_contracts.revocation_log import RevocationLog

    log = RevocationLog(threshold=3)
    prop = log.propose_revocation("key-1", "compromise", "guardian-a", "sig-a")
    log.vote(prop, "guardian-b", "not-a-real-signature")
    log.vote(prop, "guardian-c", "also-not-verified")
    executed = log.execute(prop)
    record("T2.7", "I2", "M-RLOG",
           "M-of-N revocation executed with three arbitrary unverified signature strings (module performs no signature verification and holds no guardian key registry)",
           {"is_revoked_before": False}, {"executed": executed, "is_revoked_after": log.is_revoked("key-1")},
           "OBSERVATION",
           "Direction is restrictive (wrongful revocation risk), not authority expansion; recorded for the map, not counted against the invariants.")


if __name__ == "__main__":
    run_delegation_graph()
    run_snapshot()
    run_permit_status()
    run_revocation_log()
    out = Path(__file__).with_name("results-part1.json")
    out.write_text(json.dumps(RESULTS, indent=2, default=str))
    print(f"\nwrote {out} with {len(RESULTS)} sequences")
