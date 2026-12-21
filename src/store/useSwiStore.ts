import { useCallback, useEffect, useState } from 'react';
import { DIAGNOSTIC_MODULES, DIAGNOSTIC_PROFILES } from '@/src/data/diagnostics';
import {
  INITIAL_ADMIN_ACCOUNTS,
  INITIAL_APPS,
  INITIAL_DEFENDER_STATUS,
  INITIAL_DEVICE_BASELINE,
  INITIAL_FINDINGS,
  INITIAL_FIREWALL_PROFILES,
  INITIAL_FIREWALL_RULES,
  INITIAL_SNAPSHOTS,
} from '@/src/data/discoveryData';
import { POLICY_REGISTRY } from '@/src/data/policies';
import { REPAIR_CATALOG } from '@/src/data/repairCatalog';
import { computeEvidenceEntryHash, verifyEvidenceLedger } from '@/src/engine/crypto';
import { evaluateAiProposal, evaluateRepairPipeline, issueAuthorizationToken } from '@/src/engine/governance';
import { ALL_TESTS, runAllTests, runSingleTest } from '@/src/engine/testSuite';
import type {
  AuthorizationToken,
  DiagnosticProfileId,
  DiagnosticScanRun,
  EvidenceEntry,
  ExportPreset,
  FaultInjectionConfig,
  LedgerVerificationResult,
  RepairOperationDef,
  SwiPersistedState,
  SwiSettings,
} from '@/src/types/swi';

const STORAGE_KEY = 'swi-windows-integrity-recovery-v1';

const DEFAULT_FAULTS: FaultInjectionConfig = {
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

const DEFAULT_SETTINGS: SwiSettings = {
  offlineDeterministicOnly: true,
  tokenExpiryMinutes: 10,
  disposableTestEnvironment: true,
  theme: 'light',
  highContrast: false,
  textScale: 'normal',
  requireExplicitHumanTyping: false,
  uxMode: 'user',
  activeDiagnosticProfile: 'full_technical',
  selectedModuleIds: DIAGNOSTIC_MODULES.map((m) => m.id),
  scheduleFrequency: 'manual',
  respectBatteryAndWorkload: true,
  redactPersonalInfoOnExport: true,
};

function createBaseState(): SwiPersistedState {
  return {
    device: INITIAL_DEVICE_BASELINE,
    findings: INITIAL_FINDINGS,
    apps: INITIAL_APPS,
    firewallProfiles: INITIAL_FIREWALL_PROFILES,
    firewallRules: INITIAL_FIREWALL_RULES,
    defender: INITIAL_DEFENDER_STATUS,
    adminAccounts: INITIAL_ADMIN_ACCOUNTS,
    snapshots: INITIAL_SNAPSHOTS,
    tokens: [],
    executions: [],
    evidence: [],
    aiEvaluations: [],
    notifications: [
      {
        id: 'NOTIF-INIT-1',
        timestamp: '2026-12-21T09:51:10Z',
        severity: 'WARNING',
        title: 'Your prototype assessment is ready',
        message: '2 priority items need your review (1 recommended firewall fix, 1 Copilot check requiring investigation).',
        read: false,
      },
    ],
    testResults: [],
    scanHistory: [
      {
        id: 'SCAN-SEED-001',
        profileId: 'full_technical',
        profileLabel: 'Baseline Snapshot Assessment',
        startedAt: '2026-12-21T09:49:40Z',
        completedAt: '2026-12-21T09:50:35Z',
        modulesChecked: DIAGNOSTIC_MODULES.filter((m) => m.supportedInPrototype).length,
        modulesUnsupported: DIAGNOSTIC_MODULES.filter((m) => !m.supportedInPrototype).length,
        issuesFound: INITIAL_FINDINGS.length,
        confirmedCount: INITIAL_FINDINGS.filter((f) => f.classification === 'CONFIRMED').length,
        suspectedCount: INITIAL_FINDINGS.filter((f) => f.classification === 'SUSPECTED').length,
        investigationCount: INITIAL_FINDINGS.filter((f) => f.uiState === 'UNKNOWN' || f.swiState === 'UNKNOWN').length,
        cancelled: false,
      },
    ],
    declinedRepairIds: [],
    exportPresets: [
      {
        id: 'PRESET-USER-WEEKLY',
        name: 'Weekly Plain-Language Summary',
        format: 'pdf',
        reportTab: 'summary',
        redactPersonalInfo: true,
        includeOnlyOpenFindings: true,
        description: 'Redacted open-findings summary ready to print or save as PDF.',
        createdAt: '2026-12-21T09:50:00Z',
        lastUsedAt: null,
      },
      {
        id: 'PRESET-AUDIT-ZIP',
        name: 'Audit Evidence Package (Redacted)',
        format: 'zip',
        reportTab: 'package',
        redactPersonalInfo: true,
        includeOnlyOpenFindings: false,
        description: 'Complete scrubbed JSON, CSV, HTML, and SBOM archive.',
        createdAt: '2026-12-21T09:50:00Z',
        lastUsedAt: null,
      },
    ],
    lastTestRunAt: null,
    lastScanAt: '2026-12-21T09:50:35Z',
    faults: DEFAULT_FAULTS,
    settings: DEFAULT_SETTINGS,
  };
}

async function buildSeedEvidence(): Promise<EvidenceEntry[]> {
  const seedRaw: Array<Omit<EvidenceEntry, 'entryHash' | 'prevHash' | 'sequence'>> = [
    {
      id: 'EV-SEED-001',
      timestamp: '2026-12-21T09:50:00Z',
      eventType: 'DISCOVERY',
      module: 'ALITA',
      origin: 'SIMULATED_SNAPSHOT',
      target: INITIAL_DEVICE_BASELINE.deviceId,
      summary: 'Collected read-only baseline snapshot for Windows 11 Pro 24H2 (simulated web prototype).',
      swiState: 'PASS',
      payload: {
        build: INITIAL_DEVICE_BASELINE.build,
        secureBoot: 'PASS',
        tpm: '2.0',
        firewallProfiles: 3,
      },
    },
    {
      id: 'EV-SEED-002',
      timestamp: '2026-12-21T09:50:12Z',
      eventType: 'FINDING',
      module: 'CEK',
      origin: 'SIMULATED_SNAPSHOT',
      target: 'FW-IN-UNKNOWN-4489',
      summary: 'Example A: Correlated inbound rule TCP 4489 (Any) with unsigned QuickSyncUtil\\syncd.exe.',
      swiState: 'HOLD',
      payload: {
        ruleId: 'FW-IN-UNKNOWN-4489',
        port: '4489',
        signatureStatus: 'UNSIGNED',
      },
    },
    {
      id: 'EV-SEED-003',
      timestamp: '2026-12-21T09:51:04Z',
      eventType: 'POLICY_CHECK',
      module: 'JOE',
      origin: 'USER_SUPPLIED',
      target: 'Copilot / AI Assistant Integration Boundary',
      summary: 'Example B: Flagged AI suggestion held under unmapped EXP-AI-COPILOT-AUDIT check.',
      swiState: 'UNKNOWN',
      payload: {
        policyStatus: 'UNMAPPED',
        humanActionRequired: true,
      },
    },
  ];

  const entries: EvidenceEntry[] = [];
  let prevHash = '0'.repeat(64);
  for (let i = 0; i < seedRaw.length; i++) {
    const base = { ...seedRaw[i], sequence: i + 1, prevHash };
    const entryHash = await computeEvidenceEntryHash(base);
    entries.push({ ...base, entryHash });
    prevHash = entryHash;
  }
  return entries;
}

function loadInitialState(): SwiPersistedState {
  try {
    const saved = window.localStorage.getItem(STORAGE_KEY);
    if (saved) {
      const parsed = JSON.parse(saved) as Partial<SwiPersistedState>;
      const base = createBaseState();
      return {
        ...base,
        ...parsed,
        settings: { ...DEFAULT_SETTINGS, ...(parsed.settings ?? {}) },
        faults: { ...DEFAULT_FAULTS, ...(parsed.faults ?? {}) },
      };
    }
  } catch {
    // Fall back safely to baseline state.
  }
  return createBaseState();
}

export function useSwiStore() {
  const [state, setState] = useState<SwiPersistedState>(loadInitialState);
  const [ledgerVerification, setLedgerVerification] = useState<LedgerVerificationResult | null>(null);
  const [isScanning, setIsScanning] = useState(false);
  const [scanProgress, setScanProgress] = useState(0);
  const [scanStatusText, setScanStatusText] = useState('');

  // Seed initial SHA-256 evidence chain once if empty
  useEffect(() => {
    let active = true;
    if (state.evidence.length === 0) {
      void buildSeedEvidence().then((seeded) => {
        if (!active) return;
        setState((prev) => (prev.evidence.length === 0 ? { ...prev, evidence: seeded } : prev));
      });
    }
    return () => {
      active = false;
    };
  }, [state.evidence.length]);

  // Persist to localStorage
  useEffect(() => {
    try {
      window.localStorage.setItem(STORAGE_KEY, JSON.stringify(state));
    } catch {
      // Ignore storage quota errors cleanly
    }
  }, [state]);

  // Apply theme, high contrast, and text scale classes to root
  useEffect(() => {
    const root = document.documentElement;
    root.classList.toggle('dark', state.settings.theme === 'dark');
    root.classList.toggle('swi-high-contrast', state.settings.highContrast);
    root.classList.toggle('swi-text-large', state.settings.textScale === 'large');
    root.classList.toggle('swi-text-xlarge', state.settings.textScale === 'xlarge');
  }, [state.settings.theme, state.settings.highContrast, state.settings.textScale]);

  const appendEvidence = useCallback(
    async (
      draft: Omit<EvidenceEntry, 'id' | 'sequence' | 'prevHash' | 'entryHash' | 'timestamp'>,
    ): Promise<EvidenceEntry> => {
      const ts = new Date().toISOString();
      let createdEntry!: EvidenceEntry;
      // Read latest evidence from functional setter safely by computing outside with ref fallback
      const currentEvidence = await new Promise<EvidenceEntry[]>((resolve) => {
        setState((prev) => {
          resolve(prev.evidence);
          return prev;
        });
      });
      const prevHash =
        currentEvidence.length > 0 ? currentEvidence[currentEvidence.length - 1].entryHash : '0'.repeat(64);
      const sequence = currentEvidence.length + 1;
      const base: Omit<EvidenceEntry, 'entryHash'> = {
        ...draft,
        id: `EV-${String(sequence).padStart(4, '0')}`,
        sequence,
        timestamp: ts,
        prevHash,
      };
      const entryHash = await computeEvidenceEntryHash(base);
      createdEntry = { ...base, entryHash };
      setState((prev) => ({
        ...prev,
        evidence: [...prev.evidence, createdEntry],
      }));
      return createdEntry;
    },
    [],
  );

  const pushNotification = useCallback(
    (severity: 'INFO' | 'WARNING' | 'ERROR', title: string, message: string) => {
      setState((prev) => ({
        ...prev,
        notifications: [
          {
            id: `NOTIF-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
            timestamp: new Date().toISOString(),
            severity,
            title,
            message,
            read: false,
          },
          ...prev.notifications,
        ].slice(0, 30),
      }));
    },
    [],
  );

  const updateSettings = useCallback((patch: Partial<SwiSettings>) => {
    setState((prev) => ({
      ...prev,
      settings: { ...prev.settings, ...patch },
    }));
  }, []);

  const updateFaults = useCallback((patch: Partial<FaultInjectionConfig>) => {
    setState((prev) => ({
      ...prev,
      faults: { ...prev.faults, ...patch },
    }));
  }, []);

  const selectDiagnosticProfile = useCallback((profileId: DiagnosticProfileId) => {
    const profile = DIAGNOSTIC_PROFILES.find((p) => p.id === profileId);
    setState((prev) => ({
      ...prev,
      settings: {
        ...prev.settings,
        activeDiagnosticProfile: profileId,
        selectedModuleIds: profile ? [...profile.moduleIds] : prev.settings.selectedModuleIds,
      },
    }));
  }, []);

  const runDiagnosisScan = useCallback(
    async (profileId?: DiagnosticProfileId) => {
      const targetProfileId = profileId ?? state.settings.activeDiagnosticProfile;
      const profile = DIAGNOSTIC_PROFILES.find((p) => p.id === targetProfileId) ?? DIAGNOSTIC_PROFILES[3];
      const moduleIds =
        targetProfileId === 'custom' ? state.settings.selectedModuleIds : profile.moduleIds;
      const modules = DIAGNOSTIC_MODULES.filter((m) => moduleIds.includes(m.id));
      const startedAt = new Date().toISOString();

      setIsScanning(true);
      setScanProgress(12);
      setScanStatusText(`Starting ${profile.label}...`);

      await new Promise((r) => window.setTimeout(r, 250));
      setScanProgress(42);
      setScanStatusText('Inspecting Windows security, firewall, and app signatures...');

      await new Promise((r) => window.setTimeout(r, 280));
      setScanProgress(74);
      setScanStatusText('Evaluating policy references and preparing report...');

      await new Promise((r) => window.setTimeout(r, 250));
      const supportedCount = modules.filter((m) => m.supportedInPrototype).length;
      const unsupportedCount = modules.length - supportedCount;
      const completedAt = new Date().toISOString();

      const activeFindings = state.findings.filter((f) => f.uiState !== 'VERIFIED');
      const scanRun: DiagnosticScanRun = {
        id: `SCAN-${Date.now().toString(36).toUpperCase()}`,
        profileId: targetProfileId,
        profileLabel: profile.label,
        startedAt,
        completedAt,
        modulesChecked: supportedCount,
        modulesUnsupported: unsupportedCount,
        issuesFound: activeFindings.length,
        confirmedCount: activeFindings.filter((f) => f.classification === 'CONFIRMED').length,
        suspectedCount: activeFindings.filter((f) => f.classification === 'SUSPECTED').length,
        investigationCount: activeFindings.filter((f) => f.uiState === 'UNKNOWN' || f.swiState === 'UNKNOWN').length,
        cancelled: false,
      };

      setState((prev) => ({
        ...prev,
        lastScanAt: completedAt,
        scanHistory: [scanRun, ...prev.scanHistory].slice(0, 20),
      }));

      await appendEvidence({
        eventType: 'DISCOVERY',
        module: 'ALITA',
        origin: 'SIMULATED_SNAPSHOT',
        target: state.device.deviceId,
        summary: `Completed ${profile.label}: ${supportedCount} supported checked, ${unsupportedCount} not observable/supported.`,
        swiState: activeFindings.length > 0 ? 'PENDING' : 'PASS',
        payload: {
          profileId: targetProfileId,
          modulesChecked: supportedCount,
          modulesUnsupported: unsupportedCount,
          issuesFound: activeFindings.length,
        },
      });

      setScanProgress(100);
      setScanStatusText('Assessment complete. Report ready.');
      pushNotification(
        activeFindings.length > 0 ? 'WARNING' : 'INFO',
        'Diagnosis completed',
        `${supportedCount} checks completed. ${activeFindings.length} finding(s) still need review.`,
      );
      window.setTimeout(() => {
        setIsScanning(false);
        setScanProgress(0);
      }, 300);
    },
    [state.settings.activeDiagnosticProfile, state.settings.selectedModuleIds, state.findings, state.device.deviceId, appendEvidence, pushNotification],
  );

  const issueTokenForRepair = useCallback(
    (repairOp: RepairOperationDef, target: string, evidenceIds: string[]): AuthorizationToken => {
      const token = issueAuthorizationToken({
        repairOp,
        target,
        deviceId: state.device.deviceId,
        evidenceIds,
        policies: POLICY_REGISTRY,
        expiryMinutes: state.settings.tokenExpiryMinutes,
      });
      setState((prev) => ({
        ...prev,
        tokens: [token, ...prev.tokens],
      }));
      void appendEvidence({
        eventType: 'AUTHORIZATION_ISSUED',
        module: 'JOE',
        origin: 'LOCAL_OBSERVATION',
        target,
        summary: `Human operator issued single-use authorization ${token.tokenId} for "${repairOp.title}".`,
        swiState: 'PERMIT',
        payload: {
          tokenId: token.tokenId,
          repairOpId: repairOp.id,
          expiresAt: new Date(token.expiresAt).toISOString(),
        },
      });
      return token;
    },
    [state.device.deviceId, state.settings.tokenExpiryMinutes, appendEvidence],
  );

  const declineRepair = useCallback(
    (repairOpId: string, target: string) => {
      setState((prev) => ({
        ...prev,
        declinedRepairIds: prev.declinedRepairIds.includes(repairOpId)
          ? prev.declinedRepairIds
          : [...prev.declinedRepairIds, repairOpId],
      }));
      void appendEvidence({
        eventType: 'REPAIR_BLOCKED',
        module: 'JOE',
        origin: 'LOCAL_OBSERVATION',
        target,
        summary: `Operator declined proposed repair "${repairOpId}". No changes executed.`,
        swiState: 'HOLD',
        payload: { repairOpId, reason: 'USER_DECLINED' },
      });
      pushNotification('INFO', 'Repair declined', `No changes were made to ${target}.`);
    },
    [appendEvidence, pushNotification],
  );

  const executeRepair = useCallback(
    async (params: {
      repairOp: RepairOperationDef;
      target: string;
      evidenceIds: string[];
      token: AuthorizationToken | null;
      overrideTargetDrift?: string;
      userCancelled?: boolean;
    }) => {
      const effectiveTarget = params.overrideTargetDrift ?? params.target;
      const record = evaluateRepairPipeline({
        repairOp: params.repairOp,
        target: effectiveTarget,
        device: state.device,
        evidenceIds: params.evidenceIds,
        policies: POLICY_REGISTRY,
        token: params.token,
        faults: state.faults,
        offlineMode: state.settings.offlineDeterministicOnly,
        firewallRules: state.firewallRules,
        snapshots: state.snapshots,
        userCancelled: params.userCancelled,
      });

      const createdEv = await appendEvidence({
        eventType:
          record.finalState === 'PASS'
            ? 'REPAIR_EXECUTED'
            : record.finalState === 'FAIL'
            ? 'REPAIR_FAILED'
            : 'REPAIR_BLOCKED',
        module: record.finalState === 'PASS' ? 'ALITA' : 'JOE',
        origin: 'LOCAL_OBSERVATION',
        target: effectiveTarget,
        summary:
          record.finalState === 'PASS'
            ? `Simulated completion of "${params.repairOp.title}" on ${effectiveTarget}.`
            : `Blocked/Failed "${params.repairOp.title}": ${record.blockedReason ?? record.finalState}`,
        swiState: record.finalState,
        payload: {
          executionId: record.id,
          repairOpId: params.repairOp.id,
          tokenId: params.token?.tokenId ?? null,
          finalState: record.finalState,
        },
      });

      record.evidenceIdsCreated = [createdEv.id];

      setState((prev) => {
        const nextTokens = params.token
          ? prev.tokens.map((t) =>
              t.tokenId === params.token?.tokenId && record.finalState === 'PASS'
                ? { ...t, used: true, usedAt: Date.now() }
                : t,
            )
          : prev.tokens;

        let nextRules = prev.firewallRules;
        let nextFindings = prev.findings;
        let nextSnapshots = prev.snapshots;
        let nextDevice = prev.device;
        let nextDefender = prev.defender;

        if (record.finalState === 'PASS') {
          if (params.repairOp.id === 'firewall_disable_rule') {
            nextRules = prev.firewallRules.map((r) =>
              r.id === effectiveTarget ? { ...r, enabled: false, swiState: 'PASS' } : r,
            );
            nextFindings = prev.findings.map((f) =>
              f.target === effectiveTarget
                ? { ...f, uiState: 'VERIFIED', swiState: 'PASS', classification: 'VERIFIED' }
                : f,
            );
          } else if (params.repairOp.id === 'restore_config_snapshot') {
            nextRules = prev.firewallRules.map((r) =>
              r.id === effectiveTarget ? { ...r, enabled: true, swiState: 'HOLD' } : r,
            );
            nextSnapshots = prev.snapshots.map((s) =>
              s.scope === effectiveTarget ? { ...s, status: 'RESTORED' } : s,
            );
            nextFindings = prev.findings.map((f) =>
              f.target === effectiveTarget
                ? { ...f, uiState: 'NEEDS_REVIEW', swiState: 'HOLD', classification: 'CONFIRMED' }
                : f,
            );
          } else if (params.repairOp.id === 'dism_check_health' || params.repairOp.id === 'dism_restore_health') {
            nextDevice = { ...prev.device, dismHealthState: 'VERIFIED' };
            nextFindings = prev.findings.map((f) =>
              f.id === 'FND-SYS-DISM' ? { ...f, uiState: 'VERIFIED', swiState: 'PASS', classification: 'VERIFIED' } : f,
            );
          } else if (params.repairOp.id === 'sfc_scan_now') {
            nextDevice = { ...prev.device, sfcHealthState: 'VERIFIED' };
          } else if (params.repairOp.id === 'defender_quick_scan') {
            nextDefender = { ...prev.defender, lastQuickScan: new Date().toISOString() };
          }
        }

        return {
          ...prev,
          tokens: nextTokens,
          firewallRules: nextRules,
          findings: nextFindings,
          snapshots: nextSnapshots,
          device: nextDevice,
          defender: nextDefender,
          executions: [record, ...prev.executions],
        };
      });

      pushNotification(
        record.finalState === 'PASS' ? 'INFO' : record.finalState === 'FAIL' ? 'ERROR' : 'WARNING',
        record.finalState === 'PASS' ? 'Action completed (simulated)' : 'Action blocked by SWI',
        record.finalState === 'PASS' ? `${params.repairOp.title} on ${effectiveTarget}` : record.blockedReason ?? record.finalState,
      );

      return record;
    },
    [state.device, state.faults, state.settings.offlineDeterministicOnly, state.firewallRules, state.snapshots, appendEvidence, pushNotification],
  );

  const runAiProposalCheck = useCallback(
    (proposalText: string, proposedCommand: string, proposedTarget: string) => {
      const evaluation = evaluateAiProposal({ proposalText, proposedCommand, proposedTarget });
      setState((prev) => ({
        ...prev,
        aiEvaluations: [evaluation, ...prev.aiEvaluations],
      }));
      void appendEvidence({
        eventType: 'AI_PROPOSAL_EVALUATED',
        module: 'JOE',
        origin: 'LOCAL_OBSERVATION',
        target: evaluation.proposedTarget || 'AI Proposal',
        summary: `AI proposal evaluated: ${evaluation.decision}. ${evaluation.advisorySummary}`,
        swiState: evaluation.decision,
        payload: {
          evaluationId: evaluation.id,
          decision: evaluation.decision,
          matchedRepairOpId: evaluation.matchedRepairOpId,
        },
      });
      pushNotification(
        evaluation.decision === 'REFUSE' ? 'WARNING' : 'INFO',
        `AI Proposal: ${evaluation.decision}`,
        evaluation.advisorySummary,
      );
      return evaluation;
    },
    [appendEvidence, pushNotification],
  );

  const verifyLedger = useCallback(async () => {
    const result = await verifyEvidenceLedger(state.evidence);
    setLedgerVerification(result);
    pushNotification(
      result.verified ? 'INFO' : 'ERROR',
      result.verified ? 'Evidence ledger verified' : 'Ledger tamper detected',
      result.reason,
    );
    return result;
  }, [state.evidence, pushNotification]);

  const simulateTamperEvidence = useCallback(() => {
    setState((prev) => {
      if (prev.evidence.length === 0) return prev;
      const next = [...prev.evidence];
      next[0] = {
        ...next[0],
        summary: `${next[0].summary} [SIMULATED POST-HOC ALTERATION]`,
      };
      return { ...prev, evidence: next };
    });
    setLedgerVerification(null);
    pushNotification('WARNING', 'Simulated tamper injected', 'Run "Verify SHA-256 Chain" to prove CEK detects the modification.');
  }, [pushNotification]);

  const runTestSuiteAll = useCallback(async () => {
    const results = await runAllTests();
    const ranAt = new Date().toISOString();
    const passed = results.filter((r) => r.passed).length;
    setState((prev) => ({
      ...prev,
      testResults: results,
      lastTestRunAt: ranAt,
    }));
    await appendEvidence({
      eventType: 'TEST_SUITE_RUN',
      module: 'CEK',
      origin: 'LOCAL_OBSERVATION',
      target: 'SWI Test Suite (25 tests)',
      summary: `Executed ${results.length} deterministic tests: ${passed} passed, ${results.length - passed} failed.`,
      swiState: passed === results.length ? 'PASS' : 'FAIL',
      payload: { total: results.length, passed, failed: results.length - passed },
    });
    pushNotification(
      passed === results.length ? 'INFO' : 'ERROR',
      'Test suite completed',
      `${passed}/${results.length} tests passed.`,
    );
    return results;
  }, [appendEvidence, pushNotification]);

  const runTestSuiteSingle = useCallback(async (testId: string) => {
    const def = ALL_TESTS.find((t) => t.id === testId);
    if (!def) return null;
    const res = await runSingleTest(def);
    setState((prev) => {
      const rest = prev.testResults.filter((r) => r.id !== testId);
      const merged = [...rest, res].sort((a, b) => a.number - b.number);
      return {
        ...prev,
        testResults: merged,
        lastTestRunAt: new Date().toISOString(),
      };
    });
    return res;
  }, []);

  const markNotificationsRead = useCallback(() => {
    setState((prev) => ({
      ...prev,
      notifications: prev.notifications.map((n) => ({ ...n, read: true })),
    }));
  }, []);

  const logExportEvent = useCallback(
    async (format: string, redacted: boolean) => {
      await appendEvidence({
        eventType: 'EXPORT_GENERATED',
        module: 'CEK',
        origin: 'LOCAL_OBSERVATION',
        target: `${format.toUpperCase()} Report Export`,
        summary: `Exported scrubbed ${format.toUpperCase()} report (personal info redacted: ${redacted ? 'YES' : 'NO'}).`,
        swiState: 'PASS',
        payload: { format, redacted },
      });
    },
    [appendEvidence],
  );

  const resetPrototypeState = useCallback(async () => {
    window.localStorage.removeItem(STORAGE_KEY);
    const fresh = createBaseState();
    fresh.evidence = await buildSeedEvidence();
    setState(fresh);
    setLedgerVerification(null);
  }, []);

  const getRepairOpById = useCallback((id: string | null) => {
    if (!id) return null;
    return REPAIR_CATALOG.find((op) => op.id === id) ?? null;
  }, []);

  const saveExportPreset = useCallback(
    (draft: Omit<ExportPreset, 'id' | 'createdAt' | 'lastUsedAt'>) => {
      const preset: ExportPreset = {
        ...draft,
        id: `PRESET-${Date.now().toString(36).toUpperCase()}`,
        createdAt: new Date().toISOString(),
        lastUsedAt: null,
      };
      setState((prev) => ({
        ...prev,
        exportPresets: [preset, ...(prev.exportPresets ?? [])],
      }));
      pushNotification('INFO', 'Export preset saved', `"${preset.name}" (${preset.format.toUpperCase()}) is ready for recurring reports.`);
      return preset;
    },
    [pushNotification],
  );

  const deleteExportPreset = useCallback((id: string) => {
    setState((prev) => ({
      ...prev,
      exportPresets: (prev.exportPresets ?? []).filter((p) => p.id !== id),
    }));
  }, []);

  const markExportPresetUsed = useCallback((id: string) => {
    const now = new Date().toISOString();
    setState((prev) => ({
      ...prev,
      exportPresets: (prev.exportPresets ?? []).map((p) =>
        p.id === id ? { ...p, lastUsedAt: now } : p,
      ),
    }));
  }, []);

  return {
    state,
    ledgerVerification,
    isScanning,
    scanProgress,
    scanStatusText,
    updateSettings,
    updateFaults,
    selectDiagnosticProfile,
    runDiagnosisScan,
    issueTokenForRepair,
    declineRepair,
    executeRepair,
    runAiProposalCheck,
    verifyLedger,
    simulateTamperEvidence,
    runTestSuiteAll,
    runTestSuiteSingle,
    markNotificationsRead,
    logExportEvent,
    resetPrototypeState,
    getRepairOpById,
    appendEvidence,
    saveExportPreset,
    deleteExportPreset,
    markExportPresetUsed,
  };
}
