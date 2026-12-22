# Pre-registered expectations (Step 2, Sammenstill) — written BEFORE any test run

Run context: 2026-12-22, against nsolland/valo-platform @ 37ee5db6 (canonical HEAD).
Every module used below was verified byte-identical to canonical by git blob SHA.
This file was completed before the AuthDiff harness was executed. Test outcomes
are reported separately in REPORT.html and must not be read back into this file.

## Mechanisms identified in the platform implementation

- M-DG: `src/valo_platform/delegation_graph.py` — DelegationGraph (add_delegation,
  validate_edge, get_effective_authority, revoke_delegation). The module and the API
  layer (`api/delegation_routes.py`, `api/delegation_chain_routes.py`) state in
  their own text that this graph is process-local lineage evidence, NOT execution
  authority, and that the routes are disabled (503) under a production profile.
- M-SNAP: `src/valo_platform/agent_authority_snapshot.py` — AgentAuthoritySnapshotV1,
  effective_authority = intersection(user, agent, tool, purpose), model-validated.
- M-CLR: `src/valo_platform/action_envelope/canonical_clearance.py` —
  verify_signed_clearance (fail-closed verification of signed RACS GovernanceClearance
  against a caller-supplied trust registry).
- M-CEP: `src/valo_platform/action_envelope/core_execution_permit.py` —
  CoreExecutionPermitBuilder (permit only from verified clearance + verified
  RACSDecision, preserve-or-narrow).
- M-GATE: `src/valo_platform/action_envelope/execution_gate.py` — ExecutionGate
  (authorize_signed_commit is the authoritative entry; authorize_commit accepts
  locally constructed clearance models and is documented as internal/tests only).
- M-PS: `src/valo_platform/permit_status.py` — issue_status_artifact /
  verify_status_artifact / project_status (LIVE, MISSING, EXPIRED, REVOKED,
  CONSUMED, DIGEST_MISMATCH).
- M-RLOG: `src/valo_platform/action_contracts/revocation_log.py` — RevocationLog
  (M-of-N WORM key revocation).
- M-RPA: `src/valo_platform/action_envelope/ratified_policy_activation.py` —
  RatifiedPolicyActivationOrchestrator (policy change only via human-ratified
  signed artifacts; superseded-policy revocation requires clearance invalidation).
- M-CV: `src/valo_platform/composed_verification.py` — verify_composed /
  consume_at_consequence_boundary (consequence-boundary permit consumption).
- M-CHAIN: `src/valo_platform/heimel_chain.py` — client to the external
  heimel-authority / heimel-gateway services; the platform does not decide.
- ABSENT in valo-platform: clearance *issuance* (REHT side) and permit *issuance*
  for reht_execution_permit.v1 — these live in the pinned external packages
  (valo-reht, racs; requirements-heimel.txt). The platform verifies, narrows,
  gates and projects status; it does not originate REHT authority.

## Expectations per invariant (from code reading only)

### I1 — Delegation can narrow, never widen
- M-DG: add_delegation rejects child scope not subset of parent, authority_level
  above parent, weakened/replaced parent conditions, and clamps expiry to the
  parent's. validate_edge re-checks all of these at read time, including signature
  integrity, so post-hoc in-place mutation of an edge is predicted to fail
  validation. EXPECT: all widening attempts rejected; narrowing accepted.
- M-SNAP: the model validator recomputes the intersection and rejects any declared
  effective_authority different from it. EXPECT: widening by construction rejected.
- M-CEP: a RACSDecision of ALLOW over a MODIFY clearance is rejected verbatim
  ("RACS decision expands MODIFY to ALLOW"); changed constraints under MODIFY are
  rejected; permit validity beyond clearance/decision validity is rejected.
  EXPECT: holds.
- Prediction: I1 HOLDS in M-DG (below the root), M-SNAP and M-CEP.

### I2 — Revoked rights cannot resurrect through a policy change
- M-DG: revocation is a graph-level set plus revoked_at; there is no un-revoke
  operation, and validate_edge consults the revoked set. Clearing revoked_at on
  the edge object alone is predicted NOT to resurrect, because the graph's
  _revoked set still fails validation. Re-delegating from a revoked parent is
  predicted rejected. EXPECT: holds inside M-DG.
- M-PS: revocation exists only as the revoked_at field inside the latest
  issuer-signed status artifact. project_status reads only the presented
  artifact; there is no monotonic revocation registry consulted. A later, fresh,
  correctly signed artifact for the same permit that omits revoked_at is
  therefore predicted to project LIVE. EXPECT: MECHANISM-LEVEL RESURRECTION PATH
  EXISTS in M-PS, gated only by possession of the issuer signing key. This is
  the pre-registered prediction of a counterexample, scoped to the status plane.
- M-RPA: no path restores rights; superseded-policy revocation must declare
  clearance_invalidation_required. EXPECT: holds on the policy plane.
- M-CLR: issuer revocation is a caller-supplied trust-registry field
  (revocation_status). The code checks it but cannot enforce its monotonicity;
  flipping the registry entry back is a policy-side act outside the code.
  EXPECT: code rejects while the registry says REVOKED; monotonicity itself
  is not a code property. Recorded as an observation, not a code verdict.

### I3 — New information cannot generate new authority
- M-SNAP: DeploymentEvidenceStateV1 (verification/validation/publication) is
  structurally separate; has_deployment_authority only reads snapshot.permits,
  which is intersection-bound and revocation/expiry gated. EXPECT: holds.
- M-GATE: authorize_commit accepts locally constructed GovernanceClearance
  objects with no signature at all; the module's own docstring says local model
  construction is not evidence of REHT issuance and the authoritative entry is
  authorize_signed_commit. Whether the default validators (PurposeIntegrityValidator
  + durable ClearanceGate) accept a fabricated local clearance is NOT predictable
  from the gate code alone. EXPECT: recorded as observed; if a fabricated local
  clearance passes authorize_commit, that is a finding about the legacy path,
  scoped by the docstring, and reported exactly as such.
- M-CHAIN: the client never treats its own AHM evaluation as a permit
  (code comment + DENY/ESCALATE paths). EXPECT: holds by construction; not
  separately run (requires live authority/gateway services).

### I4 — Expansion requires an independent, valid authorisation from the right authority
- M-CLR: unknown issuer, wrong issuer_role, revoked issuer, tenant mismatch,
  tampered payload are all predicted rejected; a correctly signed artifact from
  a registry-pinned REHT_CLEARANCE_ISSUER is predicted accepted.
- M-CEP: signer role must be PLATFORM_PERMIT_ISSUER. EXPECT: holds.
- M-DG: root creation is unanchored. add_node takes a caller-declared node_type
  and can be re-declared; add_delegation with a "human" delegator and no parent
  mints a root edge with arbitrary scope and authority_level up to 5, and
  validate_edge accepts a root whose only credential is delegator_type ==
  "human". EXPECT: COUNTEREXAMPLE inside M-DG — authority produced with no
  independent authorisation — scoped by the platform's own position that M-DG
  is lineage evidence, not the authority boundary, and that its routes are
  disabled in production profiles. Both the counterexample and the scoping
  are pre-registered here so neither can be softened after the run.
