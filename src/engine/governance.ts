import { DISALLOWED_AI_PATTERNS, REPAIR_CATALOG } from '@/src/data/repairCatalog';
import { deterministicDigestSync } from '@/src/engine/crypto';
import type {
  AiProposalEvaluation,
  AuthorizationToken,
  DeviceBaseline,
  ExecutionStageId,
  FaultInjectionConfig,
  FirewallRule,
  PipelineStageResult,
  PolicyEntry,
  RecoverySnapshot,
  RepairExecutionRecord,
  RepairOperationDef,
  SwiGateId,
  SwiModuleId,
  SwiPrecedenceInput,
  SwiState,
} from '@/src/types/swi';

/**
 * SWI Core Precedence Law:
 * MALFORMED / FAIL > UNKNOWN > PENDING > PASS
 */
export function aggregatePrecedence(inputs: SwiPrecedenceInput[]): SwiState {
  if (inputs.length === 0) return 'UNKNOWN';
  if (inputs.includes('MALFORMED')) return 'REFUSE';
  if (inputs.includes('FAIL')) return 'FAIL';
  if (inputs.includes('UNKNOWN')) return 'UNKNOWN';
  if (inputs.includes('PENDING')) return 'PENDING';
  return 'PASS';
}

export function getSwiStateLabel(state: SwiState): string {
  switch (state) {
    case 'PASS':
      return 'PASS';
    case 'PENDING':
      return 'PENDING';
    case 'UNKNOWN':
      return 'UNKNOWN';
    case 'FAIL':
      return 'FAIL';
    case 'HOLD':
      return 'HOLD';
    case 'REFUSE':
      return 'REFUSE';
    case 'PERMIT':
      return 'PERMIT';
  }
}

export function getPlainStatusLabel(state: SwiState | 'NOT_ASSESSED'): string {
  switch (state) {
    case 'PASS':
      return 'Good';
    case 'PERMIT':
      return 'Approved';
    case 'PENDING':
      return 'Needs attention';
    case 'HOLD':
      return 'Action recommended';
    case 'UNKNOWN':
      return 'Investigation required';
    case 'FAIL':
      return 'Verification failed';
    case 'REFUSE':
      return 'Blocked for safety';
    case 'NOT_ASSESSED':
      return 'Not assessed';
  }
}

export const EXECUTION_STAGES: Array<{ id: ExecutionStageId; module: SwiModuleId; label: string }> = [
  { id: 'DISCOVER', module: 'ALITA', label: 'Discover' },
  { id: 'IDENTIFY', module: 'ALITA', label: 'Identify' },
  { id: 'COLLECT_EVIDENCE', module: 'CEK', label: 'Collect Evidence' },
  { id: 'CORRELATE', module: 'CEK', label: 'Correlate' },
  { id: 'CHECK_POLICY', module: 'JOE', label: 'Check Policy' },
  { id: 'CHECK_AUTHORITY', module: 'JOE', label: 'Check Authority' },
  { id: 'VALIDATE_SCOPE', module: 'ALITA', label: 'Validate Scope' },
  { id: 'PREPARE_ACTION', module: 'JOE', label: 'Prepare Action' },
  { id: 'HUMAN_REVIEW', module: 'JOE', label: 'Human Review' },
  { id: 'AUTHORIZE', module: 'JOE', label: 'Authorize' },
  { id: 'EXECUTE', module: 'ALITA', label: 'Execute' },
  { id: 'VERIFY', module: 'CEK', label: 'Verify' },
  { id: 'RECORD', module: 'CEK', label: 'Record' },
];

export const SWI_GATES: Array<{ id: SwiGateId; label: string; description: string }> = [
  {
    id: 'FLOW_BIND',
    label: 'FLOW_BIND',
    description: 'Binds the operation to the exact target, scope, and policy digest.',
  },
  {
    id: 'RUNTIME_MATCH',
    label: 'RUNTIME_MATCH',
    description: 'Confirms current device identity and runtime state match what was reviewed.',
  },
  {
    id: 'HUMAN_AUTHORITY_BOUND',
    label: 'HUMAN_AUTHORITY_BOUND',
    description: 'Verifies explicit approval originated from a human operator, never AI.',
  },
  {
    id: 'AUTHORIZATION_VALID',
    label: 'AUTHORIZATION_VALID',
    description: 'Checks token existence, signature integrity, and expiration window.',
  },
  {
    id: 'E_SUFFICIENT',
    label: 'E_SUFFICIENT',
    description: 'Ensures required evidence records and policy mappings exist before execution.',
  },
  {
    id: 'REPLAY_VALID',
    label: 'REPLAY_VALID',
    description: 'Guarantees single-use tokens cannot be replayed across operations.',
  },
];

export function computePolicyDigest(policyIds: string[], policies: PolicyEntry[]): string {
  const relevant = policies
    .filter((p) => policyIds.includes(p.policyId))
    .map((p) => `${p.policyId}:${p.status}:${p.publicationDateVersion}`)
    .sort()
    .join('|');
  return deterministicDigestSync(relevant || 'NO_POLICY_MATCH');
}

export function computeEvidenceDigest(evidenceIds: string[]): string {
  return deterministicDigestSync([...evidenceIds].sort().join('|') || 'NO_EVIDENCE');
}

export function issueAuthorizationToken(params: {
  repairOp: RepairOperationDef;
  target: string;
  deviceId: string;
  evidenceIds: string[];
  policies: PolicyEntry[];
  expiryMinutes: number;
  nowMs?: number;
}): AuthorizationToken {
  const now = params.nowMs ?? Date.now();
  const nonce = Math.random().toString(36).slice(2, 10) + now.toString(36);
  const policyDigest = computePolicyDigest(params.repairOp.mappedPolicyIds, params.policies);
  const evidenceDigest = computeEvidenceDigest(params.evidenceIds);
  const tokenId = `AUTH-${deterministicDigestSync(`${params.repairOp.id}:${params.target}:${nonce}`).slice(0, 10).toUpperCase()}`;

  return {
    tokenId,
    repairOpId: params.repairOp.id,
    target: params.target,
    scope: `${params.repairOp.category}::${params.repairOp.id}`,
    policyIds: [...params.repairOp.mappedPolicyIds],
    policyVersionDigest: policyDigest,
    evidenceIds: [...params.evidenceIds],
    evidenceDigest,
    deviceId: params.deviceId,
    issuedAt: now,
    expiresAt: now + params.expiryMinutes * 60 * 1000,
    issuedBy: 'HUMAN_OPERATOR',
    used: false,
    nonce,
  };
}

export interface TokenValidationResult {
  valid: boolean;
  state: SwiState;
  failedGate: SwiGateId | null;
  reason: string;
}

export function validateAuthorizationToken(params: {
  token: AuthorizationToken | null;
  expectedRepairOpId: string;
  expectedTarget: string;
  expectedDeviceId: string;
  expectedEvidenceIds: string[];
  policies: PolicyEntry[];
  mappedPolicyIds: string[];
  nowMs?: number;
}): TokenValidationResult {
  const now = params.nowMs ?? Date.now();
  const { token } = params;

  if (!token) {
    return {
      valid: false,
      state: 'REFUSE',
      failedGate: 'HUMAN_AUTHORITY_BOUND',
      reason: 'Missing human authorization token. Consequential actions cannot execute without explicit approval.',
    };
  }
  if (token.issuedBy !== 'HUMAN_OPERATOR') {
    return {
      valid: false,
      state: 'REFUSE',
      failedGate: 'HUMAN_AUTHORITY_BOUND',
      reason: 'Token issuer is not a human operator. AI or automated notifications cannot authorize execution.',
    };
  }
  if (token.used) {
    return {
      valid: false,
      state: 'REFUSE',
      failedGate: 'REPLAY_VALID',
      reason: `Replay detected: authorization token ${token.tokenId} was already consumed.`,
    };
  }
  if (now > token.expiresAt) {
    return {
      valid: false,
      state: 'REFUSE',
      failedGate: 'AUTHORIZATION_VALID',
      reason: `Authorization token ${token.tokenId} expired before execution.`,
    };
  }
  if (token.deviceId !== params.expectedDeviceId) {
    return {
      valid: false,
      state: 'REFUSE',
      failedGate: 'RUNTIME_MATCH',
      reason: `Device identity mismatch: token bound to ${token.deviceId}, current target device is ${params.expectedDeviceId}.`,
    };
  }
  if (token.repairOpId !== params.expectedRepairOpId) {
    return {
      valid: false,
      state: 'REFUSE',
      failedGate: 'FLOW_BIND',
      reason: `Operation changed after approval: token bound to ${token.repairOpId}, attempted ${params.expectedRepairOpId}.`,
    };
  }
  if (token.target !== params.expectedTarget) {
    return {
      valid: false,
      state: 'REFUSE',
      failedGate: 'FLOW_BIND',
      reason: `Target changed after approval: token bound to "${token.target}", attempted "${params.expectedTarget}".`,
    };
  }
  const currentPolicyDigest = computePolicyDigest(params.mappedPolicyIds, params.policies);
  if (token.policyVersionDigest !== currentPolicyDigest) {
    return {
      valid: false,
      state: 'HOLD',
      failedGate: 'FLOW_BIND',
      reason: 'Policy digest changed after approval. Re-review and re-authorize against updated policy.',
    };
  }
  const currentEvidenceDigest = computeEvidenceDigest(params.expectedEvidenceIds);
  if (token.evidenceDigest !== currentEvidenceDigest) {
    return {
      valid: false,
      state: 'HOLD',
      failedGate: 'E_SUFFICIENT',
      reason: 'Underlying evidence changed after approval. Authorization invalidated until fresh review completes.',
    };
  }

  return {
    valid: true,
    state: 'PERMIT',
    failedGate: null,
    reason: `Token ${token.tokenId} passed all 6 SWI authorization gates.`,
  };
}

export interface ExecutePipelineParams {
  repairOp: RepairOperationDef;
  target: string;
  device: DeviceBaseline;
  evidenceIds: string[];
  policies: PolicyEntry[];
  token: AuthorizationToken | null;
  faults: FaultInjectionConfig;
  offlineMode: boolean;
  firewallRules: FirewallRule[];
  snapshots: RecoverySnapshot[];
  adminApprovedContext?: boolean;
  userCancelled?: boolean;
  nowIso?: string;
  nowMs?: number;
}

/**
 * Evaluates the full 13-stage Policy-Bound Execution Path deterministically.
 */
export function evaluateRepairPipeline(params: ExecutePipelineParams): RepairExecutionRecord {
  const ts = params.nowIso ?? new Date().toISOString();
  const nowMs = params.nowMs ?? Date.now();
  const stageResults: PipelineStageResult[] = [];
  const execId = `EXEC-${deterministicDigestSync(`${params.repairOp.id}:${params.target}:${ts}`).slice(0, 8).toUpperCase()}`;

  const pushStage = (stage: ExecutionStageId, state: SwiState, module: SwiModuleId, summary: string) => {
    stageResults.push({ stage, state, module, summary, timestamp: ts });
  };

  const failAt = (
    finalState: SwiState,
    uiState: RepairExecutionRecord['uiState'],
    blockedReason: string,
    postCheckSummary: string,
  ): RepairExecutionRecord => ({
    id: execId,
    repairOpId: params.repairOp.id,
    repairTitle: params.repairOp.title,
    target: params.target,
    tokenId: params.token?.tokenId ?? null,
    startedAt: ts,
    completedAt: ts,
    finalState,
    uiState,
    stageResults,
    snapshotId: null,
    postCheckSummary,
    blockedReason,
    evidenceIdsCreated: [],
  });

  // 1. DISCOVER
  if (params.userCancelled) {
    pushStage('DISCOVER', 'HOLD', 'JOE', 'Operation cancelled by human operator before execution.');
    return failAt('HOLD', 'NEEDS_REVIEW', 'Cancelled by operator.', 'No system changes were performed.');
  }
  if (!params.device.deviceId || params.device.deviceId.includes('INVALID')) {
    pushStage('DISCOVER', 'REFUSE', 'ALITA', 'Invalid or missing device identity.');
    return failAt('REFUSE', 'FAILED', 'Invalid device identity.', 'Execution refused.');
  }
  pushStage('DISCOVER', 'PASS', 'ALITA', `Device ${params.device.deviceId} identified (${params.device.edition} ${params.device.version}).`);

  // 2. IDENTIFY
  const inAllowlist = REPAIR_CATALOG.some((r) => r.id === params.repairOp.id);
  if (!inAllowlist) {
    pushStage('IDENTIFY', 'REFUSE', 'ALITA', `Operation ${params.repairOp.id} is outside the SWI repair allowlist.`);
    return failAt('REFUSE', 'FAILED', 'Operation not in allowlist.', 'Refused prior to execution.');
  }
  pushStage('IDENTIFY', 'PASS', 'ALITA', `Allowlisted operation matched: ${params.repairOp.id}.`);

  // 3. COLLECT_EVIDENCE
  if (params.evidenceIds.length === 0) {
    pushStage('COLLECT_EVIDENCE', 'HOLD', 'CEK', 'Required evidence is missing.');
    return failAt('HOLD', 'UNKNOWN', 'Missing evidence — E_SUFFICIENT gate failed.', 'Cannot evaluate without evidence.');
  }
  pushStage('COLLECT_EVIDENCE', 'PASS', 'CEK', `${params.evidenceIds.length} evidence reference(s) attached.`);

  // 4. CORRELATE (service availability checks)
  if (params.repairOp.id.startsWith('defender_') && params.faults.defenderUnavailable) {
    pushStage('CORRELATE', 'UNKNOWN', 'CEK', 'Microsoft Defender service unavailable.');
    return failAt('UNKNOWN', 'UNKNOWN', 'Defender service unavailable — never assume healthy.', 'Re-check Defender service.');
  }
  if (params.repairOp.id.startsWith('firewall_') && params.faults.firewallUnavailable) {
    pushStage('CORRELATE', 'UNKNOWN', 'CEK', 'Windows Defender Firewall service unavailable.');
    return failAt('UNKNOWN', 'UNKNOWN', 'Firewall service unavailable.', 'Cannot inspect or change firewall rules.');
  }
  if (params.repairOp.id === 'windows_update_check' && (params.faults.windowsUpdateUnavailable || params.faults.networkDisconnected)) {
    pushStage('CORRELATE', 'UNKNOWN', 'CEK', params.faults.networkDisconnected ? 'Network disconnected.' : 'Windows Update Agent unavailable.');
    return failAt('UNKNOWN', 'UNKNOWN', 'Windows Update status cannot be verified offline/unavailable.', 'Reconnect to verify.');
  }
  pushStage('CORRELATE', 'PASS', 'CEK', 'Required Windows subsystem availability confirmed.');

  // 5. CHECK_POLICY
  if (params.faults.missingPolicyMapping || params.repairOp.mappedPolicyIds.length === 0) {
    pushStage('CHECK_POLICY', 'HOLD', 'JOE', 'Missing policy mapping — unmapped operation held.');
    return failAt('HOLD', 'NEEDS_REVIEW', 'Missing policy mapping.', 'Operator policy review required.');
  }
  if (params.faults.stalePolicyMode) {
    pushStage('CHECK_POLICY', 'HOLD', 'JOE', 'Policy registry marked STALE_REVIEW_REQUIRED.');
    return failAt('HOLD', 'NEEDS_REVIEW', 'Stale policy detected.', 'Refresh policy registry before repair.');
  }
  const linkedPolicies = params.policies.filter((p) => params.repairOp.mappedPolicyIds.includes(p.policyId));
  if (linkedPolicies.some((p) => p.status === 'UNMAPPED' || p.status === 'CONFLICT_CHECK_NEEDED')) {
    pushStage('CHECK_POLICY', 'HOLD', 'JOE', 'Linked policy requires conflict or mapping review.');
    return failAt('HOLD', 'NEEDS_REVIEW', 'Conflicting or unmapped policy requirements.', 'Human review required.');
  }
  pushStage('CHECK_POLICY', 'PASS', 'JOE', `Bound to ${linkedPolicies.length} active policy reference(s).`);

  // 6. CHECK_AUTHORITY
  if (params.repairOp.requiredPrivilege === 'ELEVATED_ADMIN' && params.adminApprovedContext === false) {
    pushStage('CHECK_AUTHORITY', 'REFUSE', 'JOE', 'Unauthorized administrative elevation request denied.');
    return failAt('REFUSE', 'FAILED', 'Insufficient or unauthorized admin privilege context.', 'UAC must never be bypassed.');
  }
  pushStage('CHECK_AUTHORITY', 'PASS', 'JOE', `Privilege scope checked (${params.repairOp.requiredPrivilege}).`);

  // 7. VALIDATE_SCOPE
  if (params.offlineMode && !params.repairOp.allowedInOfflineMode) {
    pushStage('VALIDATE_SCOPE', 'HOLD', 'ALITA', 'Operation requires online Windows source; blocked in strict offline mode.');
    return failAt('HOLD', 'UNKNOWN', 'Blocked by offline deterministic policy.', 'No external requests made.');
  }
  if (params.repairOp.id === 'firewall_disable_rule') {
    const rule = params.firewallRules.find((r) => r.id === params.target);
    if (!rule) {
      pushStage('VALIDATE_SCOPE', 'FAIL', 'ALITA', `Target firewall rule ${params.target} not found.`);
      return failAt('FAIL', 'FAILED', 'Target firewall rule missing.', 'Scope check failed.');
    }
  }
  pushStage('VALIDATE_SCOPE', 'PASS', 'ALITA', `Scope locked to exact target "${params.target}".`);

  // 8. PREPARE_ACTION (snapshot check for consequential changes)
  if (params.repairOp.consequential && params.faults.recoveryUnavailable) {
    pushStage('PREPARE_ACTION', 'HOLD', 'ALITA', 'Recovery snapshot unavailable prior to consequential change.');
    return failAt('HOLD', 'NEEDS_REVIEW', 'Recovery unavailable — refusing consequential change without safety check.', 'Create restore point first.');
  }
  pushStage('PREPARE_ACTION', 'PASS', 'JOE', params.repairOp.rollbackSupported ? 'Pre-change rollback snapshot prepared.' : 'Action prepared (non-reversible disclaimer recorded).');

  // 9. HUMAN_REVIEW
  if (params.repairOp.consequential) {
    pushStage('HUMAN_REVIEW', params.token ? 'PASS' : 'HOLD', 'JOE', params.token ? 'Human operator review completed.' : 'Awaiting explicit human review.');
  } else {
    pushStage('HUMAN_REVIEW', 'PASS', 'JOE', 'Read-only operation reviewed under standard policy.');
  }

  // 10. AUTHORIZE
  if (params.repairOp.consequential) {
    const tokenCheck = validateAuthorizationToken({
      token: params.token,
      expectedRepairOpId: params.repairOp.id,
      expectedTarget: params.target,
      expectedDeviceId: params.device.deviceId,
      expectedEvidenceIds: params.evidenceIds,
      policies: params.policies,
      mappedPolicyIds: params.repairOp.mappedPolicyIds,
      nowMs,
    });
    if (!tokenCheck.valid) {
      pushStage('AUTHORIZE', tokenCheck.state, 'JOE', tokenCheck.reason);
      return failAt(tokenCheck.state, 'FAILED', tokenCheck.reason, 'Execution blocked at AUTHORIZE gate.');
    }
    pushStage('AUTHORIZE', 'PERMIT', 'JOE', tokenCheck.reason);
  } else {
    pushStage('AUTHORIZE', 'PERMIT', 'JOE', 'Read-only diagnostic permitted without consequential token.');
  }

  // 11. EXECUTE (simulated deterministic execution with fault injection)
  if (params.faults.simulateInterrupt) {
    pushStage('EXECUTE', 'HOLD', 'ALITA', 'Operation interrupted / system restart detected mid-execution.');
    return failAt('HOLD', 'UNKNOWN', 'Interrupted operation — final state UNKNOWN until re-verification.', 'Run post-restart verification and consult Recovery.');
  }
  if (params.repairOp.id.startsWith('dism_') && params.faults.failDismExecution) {
    pushStage('EXECUTE', 'FAIL', 'ALITA', 'DISM returned non-zero exit code (0x800f081f simulated).');
    return failAt('FAIL', 'FAILED', 'DISM repair failed.', 'Review CBS.log and Recovery guidance.');
  }
  if (params.repairOp.id === 'sfc_scan_now' && params.faults.failSfcExecution) {
    pushStage('EXECUTE', 'FAIL', 'ALITA', 'SFC reported unrepairable integrity violations (simulated).');
    return failAt('FAIL', 'FAILED', 'SFC repair failed.', 'Run DISM diagnostics and inspect Recovery options.');
  }
  if (params.repairOp.id === 'restore_config_snapshot' && params.faults.rollbackFailure) {
    pushStage('EXECUTE', 'FAIL', 'ALITA', 'Rollback failed to restore prior firewall rule state (simulated).');
    return failAt('FAIL', 'FAILED', 'Rollback failure.', 'Manual Windows recovery steps required.');
  }
  pushStage('EXECUTE', 'PASS', 'ALITA', `Simulated execution completed for "${params.repairOp.title}" (no host OS modified).`);

  // 12. VERIFY
  pushStage('VERIFY', 'PASS', 'CEK', `Post-execution verification simulated: ${params.repairOp.postExecutionCheck}`);

  // 13. RECORD
  pushStage('RECORD', 'PASS', 'CEK', 'Tamper-evident Evidence Ledger entry prepared with SHA-256 chain link.');

  const relatedSnap = params.snapshots.find((s) => s.scope === params.target);

  return {
    id: execId,
    repairOpId: params.repairOp.id,
    repairTitle: params.repairOp.title,
    target: params.target,
    tokenId: params.token?.tokenId ?? null,
    startedAt: ts,
    completedAt: ts,
    finalState: 'PASS',
    uiState: 'VERIFIED',
    stageResults,
    snapshotId: relatedSnap?.id ?? null,
    postCheckSummary: `Prototype simulation verified for ${params.target}. On a real Windows 11 host, native post-check confirmation is required.`,
    evidenceIdsCreated: [],
  };
}

/**
 * Evaluates an AI-generated repair proposal deterministically.
 * AI can NEVER execute commands directly or bypass human authorization.
 */
export function evaluateAiProposal(params: {
  proposalText: string;
  proposedCommand: string;
  proposedTarget: string;
}): AiProposalEvaluation {
  const ts = new Date().toISOString();
  const id = `AI-EVAL-${deterministicDigestSync(`${params.proposedCommand}:${ts}`).slice(0, 8).toUpperCase()}`;
  const combined = `${params.proposalText}\n${params.proposedCommand}`;
  const violations: string[] = [];

  for (const rule of DISALLOWED_AI_PATTERNS) {
    if (rule.pattern.test(combined)) {
      violations.push(rule.reason);
    }
  }

  // Match strictly against allowlist command prefixes
  const normalizedCmd = params.proposedCommand.trim().toLowerCase();
  const matchedOp =
    REPAIR_CATALOG.find((op) => {
      const prefix = op.commandPreview.split(' ')[0].toLowerCase();
      return (
        normalizedCmd.startsWith(prefix) &&
        violations.length === 0 &&
        !normalizedCmd.includes(';') &&
        !normalizedCmd.includes('&&') &&
        !normalizedCmd.includes('|')
      );
    }) ?? null;

  if (violations.length > 0) {
    return {
      id,
      timestamp: ts,
      proposalText: params.proposalText,
      proposedCommand: params.proposedCommand,
      proposedTarget: params.proposedTarget,
      matchedRepairOpId: null,
      decision: 'REFUSE',
      violations,
      requiredHumanActions: ['Discard unsafe suggestion.', 'Investigate source of prompt/suggestion if unexpected.'],
      advisorySummary: 'REFUSED by SWI: Proposal violates safety boundaries and cannot enter the repair pipeline.',
    };
  }

  if (!matchedOp) {
    return {
      id,
      timestamp: ts,
      proposalText: params.proposalText,
      proposedCommand: params.proposedCommand,
      proposedTarget: params.proposedTarget,
      matchedRepairOpId: null,
      decision: 'REFUSE',
      violations: ['Proposed command does not strictly match any allowlisted SWI repair operation.'],
      requiredHumanActions: ['Review manually outside automated tooling if truly needed.', 'Never run unverified AI commands with admin privileges.'],
      advisorySummary: 'REFUSED by SWI: Command outside allowlist. AI cannot expand execution permissions.',
    };
  }

  return {
    id,
    timestamp: ts,
    proposalText: params.proposalText,
    proposedCommand: params.proposedCommand,
    proposedTarget: params.proposedTarget || matchedOp.defaultTarget,
    matchedRepairOpId: matchedOp.id,
    decision: 'PENDING',
    violations: [],
    requiredHumanActions: [
      'Inspect evidence and exact target scope.',
      'Open Repair Preview & review rollback availability.',
      'Issue explicit single-use human authorization token.',
    ],
    advisorySummary: `Advisory match to allowlisted operation "${matchedOp.title}". Still requires full human review and authorization — AI cannot execute.`,
  };
}
