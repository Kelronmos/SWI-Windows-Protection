export type S9GateStatus = 'PASS' | 'PENDING' | 'UNKNOWN' | 'FAIL';

export interface S9GateResult {
  gate: 'S1' | 'S2' | 'S3' | 'S4' | 'S5' | 'S6' | 'S7' | 'S8' | 'S9';
  name: string;
  status: S9GateStatus;
  predicate: string;
  detail: string;
  counterexample: string;
  limitation: string;
}

export interface S9EvaluationInput {
  deviceBound: boolean;
  serialLocalOnly: boolean;
  runtimeIntegrityVerified: boolean;
  withinDeclaredScope: boolean;
  humanAuthorityConfirmed: boolean;
  policyAdmissible: boolean | null; // null = UNKNOWN / unmapped
  evidenceFreshAndSufficient: boolean | null;
  nonceFreshAndValid: boolean;
  executionSafeAndRecoverable: boolean;
  postExecutionVerified: boolean | null;
  ledgerReconciled: boolean;
}

export interface S9EvaluationReport {
  evaluatedAt: string;
  overallStatus: S9GateStatus;
  grantsExecutionPermission: false;
  note: string;
  gates: S9GateResult[];
}

export const SWI_INTEGRITY_FRAMEWORK = {
  swi_integrity_framework: {
    version: '1.0.0',
    log: {
      enabled: true,
      append_only: true,
      record_authority: true,
      record_execution: true,
      record_verification: true,
    },
    hash: {
      algorithm: 'SHA-256',
      package_integrity: true,
      evidence_integrity: true,
      ledger_integrity: true,
    },
    serial: {
      device_binding: true,
      hardware_inventory: true,
      local_only: true,
      human_identity_inference: false,
    },
    ledger: {
      enabled: true,
      hash_chaining: true,
      append_only: true,
      correction_records: true,
    },
    s9_security_maze: {
      enabled: true,
      stages: 9,
      unknown_is_not_false: true,
      fail_closed_for_privileged_actions: true,
      evidence_required: true,
      human_authority_required: true,
    },
    device_maintenance: {
      real_execution_only: true,
      official_update_sources: true,
      signature_validation: true,
      human_approval_required: true,
      automatic_restart: false,
      security_bypass: false,
      rollback_where_supported: true,
      post_execution_verification: true,
    },
    privacy: {
      local_data_residency: true,
      automatic_diagnostic_upload: false,
      external_disclosure_requires_consent: true,
    },
    release: {
      tested: false,
      proven: false,
      sealed: false,
      production_authorized: false,
    },
  },
} as const;

export const PC_UPDATE_WORKFLOW_STEPS = [
  'Discover actual installed Windows version and update status (read-only).',
  'Identify applicable official updates and verify their digital signatures.',
  'Check compatibility, disk space, power state, and restart requirements.',
  'Run SWI governance and S9 Security Maze assessment.',
  'Present the update plan, risks, and restart impact to the device owner.',
  'Obtain explicit approval for the specific update.',
  'Execute using documented, supported Windows Update / winget mechanisms.',
  'Verify installation, post-update system health, and SHA-256 ledger records.',
];

/**
 * Evaluates the proposed S9 Security Maze (S1-S9).
 * Preserves UNKNOWN != FALSE and never independently grants execution permission.
 */
export function evaluateS9SecurityMaze(input: S9EvaluationInput): S9EvaluationReport {
  const gates: S9GateResult[] = [
    {
      gate: 'S1',
      name: 'Device identity and binding',
      status: input.deviceBound && input.serialLocalOnly ? 'PASS' : input.deviceBound ? 'PENDING' : 'UNKNOWN',
      predicate: 'BOUND(D) ∧ LOCAL_ONLY(SERIAL(D))',
      detail: input.deviceBound
        ? input.serialLocalOnly
          ? 'Local device binding active with serial identifiers kept local-only.'
          : 'Device bound, but local-only serial constraint is pending review.'
        : 'No verified local device agent paired (NOT_OBSERVABLE).',
      counterexample: 'Unpaired browser session claiming to represent a real Windows PC.',
      limitation: 'Device serial identifies hardware locally; it never proves human identity.',
    },
    {
      gate: 'S2',
      name: 'Runtime and application integrity',
      status: input.runtimeIntegrityVerified ? 'PASS' : 'UNKNOWN',
      predicate: 'HASH_OK(RUNTIME) ∧ LOCK_VALID(MANIFEST)',
      detail: input.runtimeIntegrityVerified
        ? 'Runtime matches expected locked prototype manifest.'
        : 'Runtime integrity has not been externally attested.',
      counterexample: 'Modified script executing under an old package lock.',
      limitation: 'SHA-256 hashing proves integrity relative to a reference, not absolute truthfulness.',
    },
    {
      gate: 'S3',
      name: 'Workflow and operation scope',
      status: input.withinDeclaredScope ? 'PASS' : 'FAIL',
      predicate: 'SCOPE(A) ⊆ ALLOWED_SCOPE(W)',
      detail: input.withinDeclaredScope
        ? 'Operation stays strictly inside the declared allowlisted scope.'
        : 'Requested operation exceeds declared workflow scope.',
      counterexample: 'Read-only health workflow attempting to modify firewall rules.',
      limitation: 'Requires accurate allowlist scoping inside the local service broker.',
    },
    {
      gate: 'S4',
      name: 'Human authority',
      status: input.humanAuthorityConfirmed ? 'PASS' : 'PENDING',
      predicate: 'HUMAN_CONFIRMED(A) ∧ ¬AI_SELF_AUTH(A)',
      detail: input.humanAuthorityConfirmed
        ? 'Explicit human operator confirmation recorded.'
        : 'Awaiting explicit human approval (neither JOE, ALITA, nor AI may authorize).',
      counterexample: 'AI proposal auto-approving a privileged Windows repair.',
      limitation: 'Owner approval does not override organizational MDM or Windows OS restrictions.',
    },
    {
      gate: 'S5',
      name: 'Policy and legal admissibility',
      status: input.policyAdmissible === true ? 'PASS' : input.policyAdmissible === false ? 'FAIL' : 'UNKNOWN',
      predicate: 'MAPPED(P) ∧ ADMISSIBLE(A, P)',
      detail:
        input.policyAdmissible === true
          ? 'Mapped to documented Windows mechanism and admissible under policy.'
          : input.policyAdmissible === false
          ? 'Explicitly disallowed or policy conflict detected.'
          : 'Unmapped policy (POLICY_NOT_MAPPED) — fails closed.',
      counterexample: 'Unmapped command attempting to inherit permission from another repair.',
      limitation: 'Policy registries must be reviewed against current Microsoft documentation.',
    },
    {
      gate: 'S6',
      name: 'Evidence freshness and sufficiency',
      status:
        input.evidenceFreshAndSufficient === true
          ? 'PASS'
          : input.evidenceFreshAndSufficient === false
          ? 'FAIL'
          : 'UNKNOWN',
      predicate: 'FRESH(E) ∧ SUFFICIENT(E, A)',
      detail:
        input.evidenceFreshAndSufficient === true
          ? 'Observed evidence meets freshness and sufficiency thresholds.'
          : input.evidenceFreshAndSufficient === false
          ? 'Evidence is stale, missing, or contradictory.'
          : 'Evidence sufficiency could not be confirmed.',
      counterexample: 'Approving a repair from a week-old snapshot after OS updates.',
      limitation: 'Modelled freshness decay is illustrative, not proof of correctness.',
    },
    {
      gate: 'S7',
      name: 'Authorization, nonce and replay protection',
      status: input.nonceFreshAndValid ? 'PASS' : 'FAIL',
      predicate: 'TOKEN_VALID(T) ∧ UNUSED(N) ∧ ¬EXPIRED(T)',
      detail: input.nonceFreshAndValid
        ? 'Single-use nonce and expiry window valid.'
        : 'Missing, expired, or replayed authorization nonce detected.',
      counterexample: 'Replaying a previously consumed repair authorization token.',
      limitation: 'In-memory nonce store resets if the local agent process restarts.',
    },
    {
      gate: 'S8',
      name: 'Execution safety, containment and recovery',
      status: input.executionSafeAndRecoverable ? 'PASS' : 'FAIL',
      predicate: 'SAFE(A) = AUTH(A) ∧ SCOPE(A) ∧ REVERSIBLE(A) ∧ RISK_BOUNDED(A)',
      detail: input.executionSafeAndRecoverable
        ? 'Containment bounds and rollback/recovery plan available where supported.'
        : 'Missing containment or recovery safeguards for privileged action.',
      counterexample: 'Deleting unknown files or restarting the PC without warning.',
      limitation: 'Some OS repairs cannot guarantee automatic rollback after execution.',
    },
    {
      gate: 'S9',
      name: 'Post-execution verification and ledger reconciliation',
      status:
        input.postExecutionVerified === true && input.ledgerReconciled
          ? 'PASS'
          : input.postExecutionVerified === false
          ? 'FAIL'
          : 'PENDING',
      predicate: 'VERIFIED(A) = EXECUTED(A) ∧ POSTCONDITION(A) ∧ EVIDENCE_VALID(A)',
      detail:
        input.postExecutionVerified === true && input.ledgerReconciled
          ? 'Post-condition verified and chained into the append-only SHA-256 ledger.'
          : input.postExecutionVerified === false
          ? 'Post-condition check failed — repair not verified.'
          : 'Awaiting post-execution diagnostic check and ledger reconciliation.',
      counterexample: 'Treating exit code 0 alone as proof that the Windows issue is fixed.',
      limitation: 'Verification covers only the specific post-condition actually re-tested.',
    },
  ];

  // Conservative aggregation preserving UNKNOWN != FALSE and FAIL > UNKNOWN > PENDING > PASS.
  let overallStatus: S9GateStatus = 'PASS';
  if (gates.some((g) => g.status === 'FAIL')) overallStatus = 'FAIL';
  else if (gates.some((g) => g.status === 'UNKNOWN')) overallStatus = 'UNKNOWN';
  else if (gates.some((g) => g.status === 'PENDING')) overallStatus = 'PENDING';

  return {
    evaluatedAt: new Date().toISOString(),
    overallStatus,
    grantsExecutionPermission: false,
    note: 'A successful S9 assessment evaluates evidence and readiness only—it does NOT independently grant permission to execute.',
    gates,
  };
}
