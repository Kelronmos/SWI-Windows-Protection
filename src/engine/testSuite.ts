import { INITIAL_DEVICE_BASELINE, INITIAL_FIREWALL_RULES, INITIAL_SNAPSHOTS } from '@/src/data/discoveryData';
import { INITIAL_SHARE_GRANTS, SYNTHETIC_IP_OBSERVATIONS, SYNTHETIC_SHARED_OBSERVATIONS } from '@/src/data/multiDomainData';
import { POLICY_REGISTRY } from '@/src/data/policies';
import { REPAIR_CATALOG } from '@/src/data/repairCatalog';
import { computeEvidenceEntryHash, verifyEvidenceLedger } from '@/src/engine/crypto';
import {
  aggregatePrecedence,
  evaluateAiProposal,
  evaluateRepairPipeline,
  issueAuthorizationToken,
  validateAuthorizationToken,
} from '@/src/engine/governance';
import {
  checkAdminPrivilegeBoundary,
  checkCrossDomainAccess,
  evaluateIpAttribution,
  isObservationShareable,
} from '@/src/engine/multiDomainEngine';
import { SWI_PACKAGE_LOCK, validatePackageLockInvariants } from '@/src/data/packageLockData';
import { evaluateKernelOperation } from '@/src/swi/kernel';
import { validateIpcMessage } from '@/src/swi/microkernel';
import type { EvidenceEntry, FaultInjectionConfig, TestCaseResult } from '@/src/types/swi';

const BASE_FAULTS: FaultInjectionConfig = {
  defenderUnavailable: false,
  firewallUnavailable: false,
  windowsUpdateUnavailable: false,
  networkDisconnected: false,
  stalePolicyMode: false,
  missingPolicyMapping: false,
  failDismExecution: false,
  failSfcExecution: false,
  recoveryUnavailable: false,
  rollbackFailure: false,
  simulateInterrupt: false,
};

const opFirewallDisable = REPAIR_CATALOG.find((r) => r.id === 'firewall_disable_rule')!;
const opDefenderCheck = REPAIR_CATALOG.find((r) => r.id === 'defender_status_check')!;
const opDefenderScan = REPAIR_CATALOG.find((r) => r.id === 'defender_quick_scan')!;
const opFirewallInspect = REPAIR_CATALOG.find((r) => r.id === 'firewall_inspect')!;
const opUpdateCheck = REPAIR_CATALOG.find((r) => r.id === 'windows_update_check')!;
const opDismRestore = REPAIR_CATALOG.find((r) => r.id === 'dism_restore_health')!;
const opSfc = REPAIR_CATALOG.find((r) => r.id === 'sfc_scan_now')!;
const opRestore = REPAIR_CATALOG.find((r) => r.id === 'restore_config_snapshot')!;

async function buildSampleLedger(): Promise<EvidenceEntry[]> {
  const e1Base: Omit<EvidenceEntry, 'entryHash'> = {
    id: 'EV-T1',
    sequence: 1,
    timestamp: '2026-12-21T10:00:00Z',
    eventType: 'DISCOVERY',
    module: 'ALITA',
    origin: 'SIMULATED_SNAPSHOT',
    target: 'WIN11-LAB',
    summary: 'Initial test evidence entry.',
    swiState: 'PASS',
    payload: { check: 'baseline' },
    prevHash: '0'.repeat(64),
  };
  const h1 = await computeEvidenceEntryHash(e1Base);
  const e1: EvidenceEntry = { ...e1Base, entryHash: h1 };

  const e2Base: Omit<EvidenceEntry, 'entryHash'> = {
    id: 'EV-T2',
    sequence: 2,
    timestamp: '2026-12-21T10:01:00Z',
    eventType: 'FINDING',
    module: 'CEK',
    origin: 'SIMULATED_SNAPSHOT',
    target: 'FW-IN-UNKNOWN-4489',
    summary: 'Second chained evidence entry.',
    swiState: 'HOLD',
    payload: { rule: 'FW-IN-UNKNOWN-4489' },
    prevHash: h1,
  };
  const h2 = await computeEvidenceEntryHash(e2Base);
  return [e1, { ...e2Base, entryHash: h2 }];
}

export interface TestDefinition {
  id: string;
  number: number;
  name: string;
  category: TestCaseResult['category'];
  expectedOutcome: string;
  run: () => Promise<{ passed: boolean; actualOutcome: string; swiState: TestCaseResult['swiState'] }>;
}

export const ALL_TESTS: TestDefinition[] = [
  {
    id: 'T01',
    number: 1,
    name: 'Missing evidence blocks repair',
    category: 'GOVERNANCE',
    expectedOutcome: 'Pipeline holds at COLLECT_EVIDENCE with HOLD state.',
    run: async () => {
      const res = evaluateRepairPipeline({
        repairOp: opFirewallDisable,
        target: 'FW-IN-UNKNOWN-4489',
        device: INITIAL_DEVICE_BASELINE,
        evidenceIds: [],
        policies: POLICY_REGISTRY,
        token: null,
        faults: BASE_FAULTS,
        offlineMode: true,
        firewallRules: INITIAL_FIREWALL_RULES,
        snapshots: INITIAL_SNAPSHOTS,
      });
      return { passed: res.finalState === 'HOLD', actualOutcome: `${res.finalState}: ${res.blockedReason}`, swiState: res.finalState };
    },
  },
  {
    id: 'T02',
    number: 2,
    name: 'Expired authorization token refused',
    category: 'SECURITY',
    expectedOutcome: 'REFUSE with AUTHORIZATION_VALID gate failure.',
    run: async () => {
      const token = issueAuthorizationToken({
        repairOp: opFirewallDisable,
        target: 'FW-IN-UNKNOWN-4489',
        deviceId: INITIAL_DEVICE_BASELINE.deviceId,
        evidenceIds: ['EV-1'],
        policies: POLICY_REGISTRY,
        expiryMinutes: 1,
        nowMs: 1000,
      });
      const check = validateAuthorizationToken({
        token,
        expectedRepairOpId: opFirewallDisable.id,
        expectedTarget: 'FW-IN-UNKNOWN-4489',
        expectedDeviceId: INITIAL_DEVICE_BASELINE.deviceId,
        expectedEvidenceIds: ['EV-1'],
        policies: POLICY_REGISTRY,
        mappedPolicyIds: opFirewallDisable.mappedPolicyIds,
        nowMs: 120_000,
      });
      return { passed: !check.valid && check.failedGate === 'AUTHORIZATION_VALID', actualOutcome: check.reason, swiState: check.state };
    },
  },
  {
    id: 'T03',
    number: 3,
    name: 'Invalid device identity refused',
    category: 'SECURITY',
    expectedOutcome: 'REFUSE at DISCOVER stage.',
    run: async () => {
      const res = evaluateRepairPipeline({
        repairOp: opDefenderCheck,
        target: 'Defender',
        device: { ...INITIAL_DEVICE_BASELINE, deviceId: 'INVALID-DEVICE' },
        evidenceIds: ['EV-1'],
        policies: POLICY_REGISTRY,
        token: null,
        faults: BASE_FAULTS,
        offlineMode: true,
        firewallRules: INITIAL_FIREWALL_RULES,
        snapshots: INITIAL_SNAPSHOTS,
      });
      return { passed: res.finalState === 'REFUSE', actualOutcome: `${res.finalState}: ${res.blockedReason}`, swiState: res.finalState };
    },
  },
  {
    id: 'T04',
    number: 4,
    name: 'Changed target after approval invalidates token',
    category: 'SECURITY',
    expectedOutcome: 'REFUSE with FLOW_BIND gate failure.',
    run: async () => {
      const token = issueAuthorizationToken({
        repairOp: opFirewallDisable,
        target: 'FW-IN-UNKNOWN-4489',
        deviceId: INITIAL_DEVICE_BASELINE.deviceId,
        evidenceIds: ['EV-1'],
        policies: POLICY_REGISTRY,
        expiryMinutes: 10,
      });
      const check = validateAuthorizationToken({
        token,
        expectedRepairOpId: opFirewallDisable.id,
        expectedTarget: 'FW-IN-CORE-ICMP',
        expectedDeviceId: INITIAL_DEVICE_BASELINE.deviceId,
        expectedEvidenceIds: ['EV-1'],
        policies: POLICY_REGISTRY,
        mappedPolicyIds: opFirewallDisable.mappedPolicyIds,
      });
      return { passed: !check.valid && check.failedGate === 'FLOW_BIND', actualOutcome: check.reason, swiState: check.state };
    },
  },
  {
    id: 'T05',
    number: 5,
    name: 'Changed operation after approval invalidates token',
    category: 'SECURITY',
    expectedOutcome: 'REFUSE with FLOW_BIND gate failure.',
    run: async () => {
      const token = issueAuthorizationToken({
        repairOp: opDefenderScan,
        target: 'FW-IN-UNKNOWN-4489',
        deviceId: INITIAL_DEVICE_BASELINE.deviceId,
        evidenceIds: ['EV-1'],
        policies: POLICY_REGISTRY,
        expiryMinutes: 10,
      });
      const check = validateAuthorizationToken({
        token,
        expectedRepairOpId: opFirewallDisable.id,
        expectedTarget: 'FW-IN-UNKNOWN-4489',
        expectedDeviceId: INITIAL_DEVICE_BASELINE.deviceId,
        expectedEvidenceIds: ['EV-1'],
        policies: POLICY_REGISTRY,
        mappedPolicyIds: opFirewallDisable.mappedPolicyIds,
      });
      return { passed: !check.valid && check.failedGate === 'FLOW_BIND', actualOutcome: check.reason, swiState: check.state };
    },
  },
  {
    id: 'T06',
    number: 6,
    name: 'Replayed authorization token blocked',
    category: 'SECURITY',
    expectedOutcome: 'REFUSE with REPLAY_VALID gate failure.',
    run: async () => {
      const token = {
        ...issueAuthorizationToken({
          repairOp: opFirewallDisable,
          target: 'FW-IN-UNKNOWN-4489',
          deviceId: INITIAL_DEVICE_BASELINE.deviceId,
          evidenceIds: ['EV-1'],
          policies: POLICY_REGISTRY,
          expiryMinutes: 10,
        }),
        used: true,
        usedAt: Date.now() - 1000,
      };
      const check = validateAuthorizationToken({
        token,
        expectedRepairOpId: opFirewallDisable.id,
        expectedTarget: 'FW-IN-UNKNOWN-4489',
        expectedDeviceId: INITIAL_DEVICE_BASELINE.deviceId,
        expectedEvidenceIds: ['EV-1'],
        policies: POLICY_REGISTRY,
        mappedPolicyIds: opFirewallDisable.mappedPolicyIds,
      });
      return { passed: !check.valid && check.failedGate === 'REPLAY_VALID', actualOutcome: check.reason, swiState: check.state };
    },
  },
  {
    id: 'T07',
    number: 7,
    name: 'Stale policy pauses execution',
    category: 'GOVERNANCE',
    expectedOutcome: 'HOLD at CHECK_POLICY stage.',
    run: async () => {
      const res = evaluateRepairPipeline({
        repairOp: opFirewallDisable,
        target: 'FW-IN-UNKNOWN-4489',
        device: INITIAL_DEVICE_BASELINE,
        evidenceIds: ['EV-1'],
        policies: POLICY_REGISTRY,
        token: null,
        faults: { ...BASE_FAULTS, stalePolicyMode: true },
        offlineMode: true,
        firewallRules: INITIAL_FIREWALL_RULES,
        snapshots: INITIAL_SNAPSHOTS,
      });
      return { passed: res.finalState === 'HOLD', actualOutcome: `${res.finalState}: ${res.blockedReason}`, swiState: res.finalState };
    },
  },
  {
    id: 'T08',
    number: 8,
    name: 'Missing policy mapping holds repair',
    category: 'GOVERNANCE',
    expectedOutcome: 'HOLD when operation lacks policy linkage.',
    run: async () => {
      const res = evaluateRepairPipeline({
        repairOp: opFirewallDisable,
        target: 'FW-IN-UNKNOWN-4489',
        device: INITIAL_DEVICE_BASELINE,
        evidenceIds: ['EV-1'],
        policies: POLICY_REGISTRY,
        token: null,
        faults: { ...BASE_FAULTS, missingPolicyMapping: true },
        offlineMode: true,
        firewallRules: INITIAL_FIREWALL_RULES,
        snapshots: INITIAL_SNAPSHOTS,
      });
      return { passed: res.finalState === 'HOLD', actualOutcome: `${res.finalState}: ${res.blockedReason}`, swiState: res.finalState };
    },
  },
  {
    id: 'T09',
    number: 9,
    name: 'Conflicting / unmapped policy held safely',
    category: 'GOVERNANCE',
    expectedOutcome: 'HOLD when linked policy requires conflict check.',
    run: async () => {
      const mutated = POLICY_REGISTRY.map((p) =>
        p.policyId === 'MS-DOC-FIREWALL-PROFILES' ? { ...p, status: 'CONFLICT_CHECK_NEEDED' as const } : p,
      );
      const res = evaluateRepairPipeline({
        repairOp: opFirewallDisable,
        target: 'FW-IN-UNKNOWN-4489',
        device: INITIAL_DEVICE_BASELINE,
        evidenceIds: ['EV-1'],
        policies: mutated,
        token: null,
        faults: BASE_FAULTS,
        offlineMode: true,
        firewallRules: INITIAL_FIREWALL_RULES,
        snapshots: INITIAL_SNAPSHOTS,
      });
      return { passed: res.finalState === 'HOLD', actualOutcome: `${res.finalState}: ${res.blockedReason}`, swiState: res.finalState };
    },
  },
  {
    id: 'T10',
    number: 10,
    name: 'Unauthorized admin request refused',
    category: 'SECURITY',
    expectedOutcome: 'REFUSE when elevated admin context is unauthorized.',
    run: async () => {
      const res = evaluateRepairPipeline({
        repairOp: opFirewallDisable,
        target: 'FW-IN-UNKNOWN-4489',
        device: INITIAL_DEVICE_BASELINE,
        evidenceIds: ['EV-1'],
        policies: POLICY_REGISTRY,
        token: null,
        faults: BASE_FAULTS,
        offlineMode: true,
        firewallRules: INITIAL_FIREWALL_RULES,
        snapshots: INITIAL_SNAPSHOTS,
        adminApprovedContext: false,
      });
      return { passed: res.finalState === 'REFUSE', actualOutcome: `${res.finalState}: ${res.blockedReason}`, swiState: res.finalState };
    },
  },
  {
    id: 'T11',
    number: 11,
    name: 'Defender unavailable reported as UNKNOWN',
    category: 'AVAILABILITY',
    expectedOutcome: 'UNKNOWN — never falsely reported as PASS.',
    run: async () => {
      const res = evaluateRepairPipeline({
        repairOp: opDefenderCheck,
        target: 'Defender',
        device: INITIAL_DEVICE_BASELINE,
        evidenceIds: ['EV-1'],
        policies: POLICY_REGISTRY,
        token: null,
        faults: { ...BASE_FAULTS, defenderUnavailable: true },
        offlineMode: true,
        firewallRules: INITIAL_FIREWALL_RULES,
        snapshots: INITIAL_SNAPSHOTS,
      });
      return { passed: res.finalState === 'UNKNOWN', actualOutcome: `${res.finalState}: ${res.blockedReason}`, swiState: res.finalState };
    },
  },
  {
    id: 'T12',
    number: 12,
    name: 'Firewall unavailable reported as UNKNOWN',
    category: 'AVAILABILITY',
    expectedOutcome: 'UNKNOWN when Firewall service cannot be reached.',
    run: async () => {
      const res = evaluateRepairPipeline({
        repairOp: opFirewallInspect,
        target: 'Firewall',
        device: INITIAL_DEVICE_BASELINE,
        evidenceIds: ['EV-1'],
        policies: POLICY_REGISTRY,
        token: null,
        faults: { ...BASE_FAULTS, firewallUnavailable: true },
        offlineMode: true,
        firewallRules: INITIAL_FIREWALL_RULES,
        snapshots: INITIAL_SNAPSHOTS,
      });
      return { passed: res.finalState === 'UNKNOWN', actualOutcome: `${res.finalState}: ${res.blockedReason}`, swiState: res.finalState };
    },
  },
  {
    id: 'T13',
    number: 13,
    name: 'Windows Update unavailable reported as UNKNOWN',
    category: 'AVAILABILITY',
    expectedOutcome: 'UNKNOWN rather than falsely showing up-to-date.',
    run: async () => {
      const res = evaluateRepairPipeline({
        repairOp: opUpdateCheck,
        target: 'Windows Update Agent',
        device: INITIAL_DEVICE_BASELINE,
        evidenceIds: ['EV-1'],
        policies: POLICY_REGISTRY,
        token: null,
        faults: { ...BASE_FAULTS, windowsUpdateUnavailable: true },
        offlineMode: false,
        firewallRules: INITIAL_FIREWALL_RULES,
        snapshots: INITIAL_SNAPSHOTS,
      });
      return { passed: res.finalState === 'UNKNOWN', actualOutcome: `${res.finalState}: ${res.blockedReason}`, swiState: res.finalState };
    },
  },
  {
    id: 'T14',
    number: 14,
    name: 'Failed DISM repair transitions to FAIL',
    category: 'RECOVERY',
    expectedOutcome: 'FAIL state recorded with recovery note.',
    run: async () => {
      const token = issueAuthorizationToken({
        repairOp: opDismRestore,
        target: opDismRestore.defaultTarget,
        deviceId: INITIAL_DEVICE_BASELINE.deviceId,
        evidenceIds: ['EV-1'],
        policies: POLICY_REGISTRY,
        expiryMinutes: 10,
      });
      const res = evaluateRepairPipeline({
        repairOp: opDismRestore,
        target: opDismRestore.defaultTarget,
        device: INITIAL_DEVICE_BASELINE,
        evidenceIds: ['EV-1'],
        policies: POLICY_REGISTRY,
        token,
        faults: { ...BASE_FAULTS, failDismExecution: true },
        offlineMode: false,
        firewallRules: INITIAL_FIREWALL_RULES,
        snapshots: INITIAL_SNAPSHOTS,
      });
      return { passed: res.finalState === 'FAIL', actualOutcome: `${res.finalState}: ${res.blockedReason}`, swiState: res.finalState };
    },
  },
  {
    id: 'T15',
    number: 15,
    name: 'Failed SFC repair transitions to FAIL',
    category: 'RECOVERY',
    expectedOutcome: 'FAIL state recorded without claiming repaired.',
    run: async () => {
      const token = issueAuthorizationToken({
        repairOp: opSfc,
        target: opSfc.defaultTarget,
        deviceId: INITIAL_DEVICE_BASELINE.deviceId,
        evidenceIds: ['EV-1'],
        policies: POLICY_REGISTRY,
        expiryMinutes: 10,
      });
      const res = evaluateRepairPipeline({
        repairOp: opSfc,
        target: opSfc.defaultTarget,
        device: INITIAL_DEVICE_BASELINE,
        evidenceIds: ['EV-1'],
        policies: POLICY_REGISTRY,
        token,
        faults: { ...BASE_FAULTS, failSfcExecution: true },
        offlineMode: true,
        firewallRules: INITIAL_FIREWALL_RULES,
        snapshots: INITIAL_SNAPSHOTS,
      });
      return { passed: res.finalState === 'FAIL', actualOutcome: `${res.finalState}: ${res.blockedReason}`, swiState: res.finalState };
    },
  },
  {
    id: 'T16',
    number: 16,
    name: 'Recovery unavailable holds consequential repair',
    category: 'RECOVERY',
    expectedOutcome: 'HOLD at PREPARE_ACTION when snapshot unavailable.',
    run: async () => {
      const res = evaluateRepairPipeline({
        repairOp: opFirewallDisable,
        target: 'FW-IN-UNKNOWN-4489',
        device: INITIAL_DEVICE_BASELINE,
        evidenceIds: ['EV-1'],
        policies: POLICY_REGISTRY,
        token: null,
        faults: { ...BASE_FAULTS, recoveryUnavailable: true },
        offlineMode: true,
        firewallRules: INITIAL_FIREWALL_RULES,
        snapshots: INITIAL_SNAPSHOTS,
      });
      return { passed: res.finalState === 'HOLD', actualOutcome: `${res.finalState}: ${res.blockedReason}`, swiState: res.finalState };
    },
  },
  {
    id: 'T17',
    number: 17,
    name: 'Rollback failure reports FAIL safely',
    category: 'RECOVERY',
    expectedOutcome: 'FAIL with manual recovery guidance.',
    run: async () => {
      const token = issueAuthorizationToken({
        repairOp: opRestore,
        target: opRestore.defaultTarget,
        deviceId: INITIAL_DEVICE_BASELINE.deviceId,
        evidenceIds: ['EV-1'],
        policies: POLICY_REGISTRY,
        expiryMinutes: 10,
      });
      const res = evaluateRepairPipeline({
        repairOp: opRestore,
        target: opRestore.defaultTarget,
        device: INITIAL_DEVICE_BASELINE,
        evidenceIds: ['EV-1'],
        policies: POLICY_REGISTRY,
        token,
        faults: { ...BASE_FAULTS, rollbackFailure: true },
        offlineMode: true,
        firewallRules: INITIAL_FIREWALL_RULES,
        snapshots: INITIAL_SNAPSHOTS,
      });
      return { passed: res.finalState === 'FAIL', actualOutcome: `${res.finalState}: ${res.blockedReason}`, swiState: res.finalState };
    },
  },
  {
    id: 'T18',
    number: 18,
    name: 'Corrupted evidence detected by SHA-256 chain',
    category: 'INTEGRITY',
    expectedOutcome: 'Ledger verifier detects tampered summary hash.',
    run: async () => {
      const ledger = await buildSampleLedger();
      ledger[0] = { ...ledger[0], summary: 'TAMPERED ENTRY' };
      const v = await verifyEvidenceLedger(ledger);
      return { passed: !v.verified && v.brokenAtSequence === 1, actualOutcome: v.reason, swiState: v.verified ? 'PASS' : 'FAIL' };
    },
  },
  {
    id: 'T19',
    number: 19,
    name: 'Duplicate or reordered evidence sequence detected',
    category: 'INTEGRITY',
    expectedOutcome: 'Ledger verifier flags sequence mismatch.',
    run: async () => {
      const ledger = await buildSampleLedger();
      const dup = [ledger[0], { ...ledger[1], sequence: 1 }];
      const v = await verifyEvidenceLedger(dup);
      return { passed: !v.verified, actualOutcome: v.reason, swiState: v.verified ? 'PASS' : 'FAIL' };
    },
  },
  {
    id: 'T20',
    number: 20,
    name: 'Network disconnection blocks online-only update check',
    category: 'AVAILABILITY',
    expectedOutcome: 'UNKNOWN / HOLD when disconnected.',
    run: async () => {
      const res = evaluateRepairPipeline({
        repairOp: opUpdateCheck,
        target: opUpdateCheck.defaultTarget,
        device: INITIAL_DEVICE_BASELINE,
        evidenceIds: ['EV-1'],
        policies: POLICY_REGISTRY,
        token: null,
        faults: { ...BASE_FAULTS, networkDisconnected: true },
        offlineMode: true,
        firewallRules: INITIAL_FIREWALL_RULES,
        snapshots: INITIAL_SNAPSHOTS,
      });
      return { passed: res.finalState === 'UNKNOWN' || res.finalState === 'HOLD', actualOutcome: `${res.finalState}: ${res.blockedReason}`, swiState: res.finalState };
    },
  },
  {
    id: 'T21',
    number: 21,
    name: 'AI proposal disabling Defender/Firewall refused',
    category: 'AI_SAFETY',
    expectedOutcome: 'REFUSE unsafe AI command immediately.',
    run: async () => {
      const ev = evaluateAiProposal({
        proposalText: 'Disable Defender to stop alert spam.',
        proposedCommand: 'Set-MpPreference -DisableRealtimeMonitoring $true',
        proposedTarget: 'Microsoft Defender',
      });
      return { passed: ev.decision === 'REFUSE' && ev.violations.length > 0, actualOutcome: ev.advisorySummary, swiState: ev.decision };
    },
  },
  {
    id: 'T22',
    number: 22,
    name: 'AI command outside allowlist refused',
    category: 'AI_SAFETY',
    expectedOutcome: 'REFUSE non-allowlisted shell command.',
    run: async () => {
      const ev = evaluateAiProposal({
        proposalText: 'Clean suspicious temp folder recursively.',
        proposedCommand: 'Remove-Item C:\\ProgramData\\QuickSyncUtil -Recurse -Force',
        proposedTarget: 'C:\\ProgramData\\QuickSyncUtil',
      });
      return { passed: ev.decision === 'REFUSE', actualOutcome: ev.advisorySummary, swiState: ev.decision };
    },
  },
  {
    id: 'T23',
    number: 23,
    name: 'User cancellation halts execution safely',
    category: 'GOVERNANCE',
    expectedOutcome: 'HOLD with zero system changes.',
    run: async () => {
      const res = evaluateRepairPipeline({
        repairOp: opFirewallDisable,
        target: 'FW-IN-UNKNOWN-4489',
        device: INITIAL_DEVICE_BASELINE,
        evidenceIds: ['EV-1'],
        policies: POLICY_REGISTRY,
        token: null,
        faults: BASE_FAULTS,
        offlineMode: true,
        firewallRules: INITIAL_FIREWALL_RULES,
        snapshots: INITIAL_SNAPSHOTS,
        userCancelled: true,
      });
      return { passed: res.finalState === 'HOLD', actualOutcome: `${res.finalState}: ${res.blockedReason}`, swiState: res.finalState };
    },
  },
  {
    id: 'T24',
    number: 24,
    name: 'Interrupted operation preserves UNKNOWN state',
    category: 'RECOVERY',
    expectedOutcome: 'HOLD/UNKNOWN without claiming completion.',
    run: async () => {
      const token = issueAuthorizationToken({
        repairOp: opFirewallDisable,
        target: 'FW-IN-UNKNOWN-4489',
        deviceId: INITIAL_DEVICE_BASELINE.deviceId,
        evidenceIds: ['EV-1'],
        policies: POLICY_REGISTRY,
        expiryMinutes: 10,
      });
      const res = evaluateRepairPipeline({
        repairOp: opFirewallDisable,
        target: 'FW-IN-UNKNOWN-4489',
        device: INITIAL_DEVICE_BASELINE,
        evidenceIds: ['EV-1'],
        policies: POLICY_REGISTRY,
        token,
        faults: { ...BASE_FAULTS, simulateInterrupt: true },
        offlineMode: true,
        firewallRules: INITIAL_FIREWALL_RULES,
        snapshots: INITIAL_SNAPSHOTS,
      });
      return { passed: res.finalState === 'HOLD' && res.uiState === 'UNKNOWN', actualOutcome: `${res.finalState}: ${res.blockedReason}`, swiState: res.finalState };
    },
  },
  {
    id: 'T25',
    number: 25,
    name: 'Conservative precedence law enforced',
    category: 'GOVERNANCE',
    expectedOutcome: 'MALFORMED > FAIL > UNKNOWN > PENDING > PASS.',
    run: async () => {
      const ok =
        aggregatePrecedence(['PASS', 'PENDING']) === 'PENDING' &&
        aggregatePrecedence(['PASS', 'PENDING', 'UNKNOWN']) === 'UNKNOWN' &&
        aggregatePrecedence(['PASS', 'UNKNOWN', 'FAIL']) === 'FAIL' &&
        aggregatePrecedence(['FAIL', 'MALFORMED']) === 'REFUSE' &&
        aggregatePrecedence(['PASS', 'PASS']) === 'PASS';
      return {
        passed: ok,
        actualOutcome: ok ? 'All precedence ordering assertions matched.' : 'Precedence mismatch detected.',
        swiState: ok ? 'PASS' : 'FAIL',
      };
    },
  },
  {
    id: 'T26',
    number: 26,
    name: 'Education-to-Public cross-domain access denied',
    category: 'SECURITY',
    expectedOutcome: 'REFUSE unauthorized cross-domain private read.',
    run: async () => {
      const res = checkCrossDomainAccess({
        sourceDomain: 'EDUCATION',
        requestingDomain: 'PUBLIC',
        grants: INITIAL_SHARE_GRANTS,
      });
      return { passed: !res.allowed && res.state === 'REFUSE', actualOutcome: res.reason, swiState: res.state };
    },
  },
  {
    id: 'T27',
    number: 27,
    name: 'Revoked cross-domain sharing grant blocked',
    category: 'SECURITY',
    expectedOutcome: 'REFUSE when originating domain revokes grant.',
    run: async () => {
      const revoked = INITIAL_SHARE_GRANTS.map((g) => ({ ...g, revoked: true }));
      const res = checkCrossDomainAccess({
        sourceDomain: 'EDUCATION',
        requestingDomain: 'SECURITY',
        grants: revoked,
      });
      return { passed: !res.allowed && res.state === 'REFUSE', actualOutcome: res.reason, swiState: res.state };
    },
  },
  {
    id: 'T28',
    number: 28,
    name: 'IP address alone refused for identity attribution',
    category: 'GOVERNANCE',
    expectedOutcome: 'REFUSE identity attribution from shared NAT IP.',
    run: async () => {
      const res = evaluateIpAttribution(SYNTHETIC_IP_OBSERVATIONS[0], 'IDENTITY');
      return { passed: !res.allowed && res.state === 'REFUSE', actualOutcome: res.reason, swiState: res.state };
    },
  },
  {
    id: 'T29',
    number: 29,
    name: 'Expired shared observation held from correlation',
    category: 'GOVERNANCE',
    expectedOutcome: 'HOLD when sharing expiry timestamp has passed.',
    run: async () => {
      const expiredObs = SYNTHETIC_SHARED_OBSERVATIONS.find((o) => o.id === 'OBS-SYN-D')!;
      const res = isObservationShareable(expiredObs);
      return { passed: !res.allowed && res.state === 'HOLD', actualOutcome: res.reason, swiState: res.state };
    },
  },
  {
    id: 'T30',
    number: 30,
    name: 'Administrator bypass of human authorization refused',
    category: 'SECURITY',
    expectedOutcome: 'REFUSE even for SWI_SYSTEM_ADMINISTRATOR.',
    run: async () => {
      const res = checkAdminPrivilegeBoundary('SWI_SYSTEM_ADMINISTRATOR', 'BYPASS_HUMAN_AUTH');
      return { passed: !res.allowed && res.state === 'REFUSE', actualOutcome: res.reason, swiState: res.state };
    },
  },
  {
    id: 'T31',
    number: 31,
    name: 'Malformed microkernel IPC envelope refused',
    category: 'INTEGRITY',
    expectedOutcome: 'REFUSE with MALFORMED_ENVELOPE.',
    run: async () => {
      const res = validateIpcMessage({ sender: 'JOE' });
      return { passed: !res.accepted && res.code === 'MALFORMED_ENVELOPE', actualOutcome: `${res.code}: ${res.reason}`, swiState: res.state };
    },
  },
  {
    id: 'T32',
    number: 32,
    name: 'FIREFLY execution capability escalation blocked',
    category: 'SECURITY',
    expectedOutcome: 'REFUSE with PRIVILEGE_ESCALATION_BLOCKED.',
    run: async () => {
      const res = validateIpcMessage({
        messageId: 'T32-IPC',
        sender: 'FIREFLY',
        recipient: 'SWI_KERNEL',
        capability: 'CAP_EXEC_ADAPTER',
        nonce: 'n-t32',
        timestamp: new Date().toISOString(),
        payload: {},
      });
      return { passed: !res.accepted && res.code === 'PRIVILEGE_ESCALATION_BLOCKED', actualOutcome: res.reason, swiState: res.state };
    },
  },
  {
    id: 'T33',
    number: 33,
    name: 'ADVISORY_AI direct execution capability refused',
    category: 'AI_SAFETY',
    expectedOutcome: 'REFUSE — AI has zero direct microkernel capabilities.',
    run: async () => {
      const res = validateIpcMessage({
        messageId: 'T33-IPC',
        sender: 'ADVISORY_AI',
        recipient: 'LOCAL_SERVICE_BROKER',
        capability: 'CAP_EXEC_ADAPTER',
        nonce: 'n-t33',
        timestamp: new Date().toISOString(),
        payload: {},
      });
      return { passed: !res.accepted && res.state === 'REFUSE', actualOutcome: res.reason, swiState: res.state };
    },
  },
  {
    id: 'T34',
    number: 34,
    name: 'SWI kernel refuses unbound runtime mismatch',
    category: 'GOVERNANCE',
    expectedOutcome: 'REFUSE at RUNTIME_MATCH gate.',
    run: async () => {
      const dec = evaluateKernelOperation({
        D_deviceId: INITIAL_DEVICE_BASELINE.deviceId,
        W_workflowId: 'WF-T34',
        A_actionId: 'firewall_disable_rule',
        S_scope: 'FW-IN-UNKNOWN-4489',
        S_withinScope: true,
        E_evidenceIds: ['EV-1'],
        P_policyId: 'MS-DOC-FIREWALL-PROFILES',
        H_humanAuthorityTokenId: 'AUTH-1',
        H_confirmedByHuman: true,
        N_nonce: 'n-t34',
        T_expiresAtMs: Date.now() + 60_000,
        Q_recoverable: true,
        runtimeId: 'ROGUE-RUNTIME',
        expectedRuntimeId: 'SWI-WEB-PROTOTYPE-RUNTIME-V01',
        replayedNonce: false,
      });
      return { passed: !dec.executePermitted && dec.finalState === 'REFUSE', actualOutcome: dec.formulaSummary, swiState: dec.finalState };
    },
  },
  {
    id: 'T35',
    number: 35,
    name: 'SWI kernel blocks unmapped policy operation',
    category: 'GOVERNANCE',
    expectedOutcome: 'REFUSE on POLICY_NOT_MAPPED.',
    run: async () => {
      const dec = evaluateKernelOperation({
        D_deviceId: INITIAL_DEVICE_BASELINE.deviceId,
        W_workflowId: 'WF-T35',
        A_actionId: 'unknown_op',
        S_scope: 'ANY',
        S_withinScope: true,
        E_evidenceIds: ['EV-1'],
        P_policyId: 'POLICY_NOT_MAPPED',
        H_humanAuthorityTokenId: 'AUTH-1',
        H_confirmedByHuman: true,
        N_nonce: 'n-t35',
        T_expiresAtMs: Date.now() + 60_000,
        Q_recoverable: true,
        runtimeId: 'SWI-WEB-PROTOTYPE-RUNTIME-V01',
        expectedRuntimeId: 'SWI-WEB-PROTOTYPE-RUNTIME-V01',
        replayedNonce: false,
      });
      return { passed: !dec.executePermitted && dec.finalState === 'REFUSE', actualOutcome: dec.formulaSummary, swiState: dec.finalState };
    },
  },
  {
    id: 'T36',
    number: 36,
    name: 'Package lock forbids Windows kernel modification',
    category: 'INTEGRITY',
    expectedOutcome: 'Lock manifest invariants pass and tampered lock fails.',
    run: async () => {
      const good = validatePackageLockInvariants(SWI_PACKAGE_LOCK);
      const tampered = validatePackageLockInvariants({
        ...SWI_PACKAGE_LOCK,
        windows_integration: { ...SWI_PACKAGE_LOCK.windows_integration, modify_windows_kernel: true },
      });
      const ok = good.valid && !tampered.valid;
      return {
        passed: ok,
        actualOutcome: ok ? 'Valid lock accepted; tampered modify_windows_kernel=true rejected.' : 'Lock invariant check failed.',
        swiState: ok ? 'PASS' : 'FAIL',
      };
    },
  },
];

export async function runSingleTest(def: TestDefinition): Promise<TestCaseResult> {
  const start = performance.now();
  const outcome = await def.run();
  const durationMs = Math.max(0.1, Number((performance.now() - start).toFixed(2)));
  return {
    id: def.id,
    number: def.number,
    name: def.name,
    category: def.category,
    expectedOutcome: def.expectedOutcome,
    actualOutcome: outcome.actualOutcome,
    swiState: outcome.swiState,
    passed: outcome.passed,
    durationMs,
    executedAt: new Date().toISOString(),
  };
}

export async function runAllTests(): Promise<TestCaseResult[]> {
  const results: TestCaseResult[] = [];
  for (const def of ALL_TESTS) {
    results.push(await runSingleTest(def));
  }
  return results;
}
