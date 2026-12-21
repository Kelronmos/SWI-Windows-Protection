/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { useState } from 'react';
import { Bell, Menu } from 'lucide-react';
import { AppIntegrityView } from '@/src/components/AppIntegrityView';
import { AssistantsIntegrationsView } from '@/src/components/AssistantsIntegrationsView';
import { ChildProtectionView } from '@/src/components/ChildProtectionView';
import { DefenderFirewallView } from '@/src/components/DefenderFirewallView';
import { DeviceAgentView } from '@/src/components/DeviceAgentView';
import { DeviceIntegrityView } from '@/src/components/DeviceIntegrityView';
import { DiagnosisView } from '@/src/components/DiagnosisView';
import { DomainsView } from '@/src/components/DomainsView';
import { DriveArchivesView } from '@/src/components/DriveArchivesView';
import { EvidenceLedgerView } from '@/src/components/EvidenceLedgerView';
import { MathematicianView } from '@/src/components/MathematicianView';
import { OverviewView } from '@/src/components/OverviewView';
import { PolicyRegistryView } from '@/src/components/PolicyRegistryView';
import { RecoveryView } from '@/src/components/RecoveryView';
import { RepairAuthModal } from '@/src/components/RepairAuthModal';
import { RepairView } from '@/src/components/RepairView';
import { ReportsView } from '@/src/components/ReportsView';
import { S9EvidenceView } from '@/src/components/S9EvidenceView';
import { SettingsView } from '@/src/components/SettingsView';
import { SharedIntelligenceView } from '@/src/components/SharedIntelligenceView';
import { Sidebar } from '@/src/components/Sidebar';
import { SwiGovernanceView } from '@/src/components/SwiGovernanceView';
import { SwiReportEngineView } from '@/src/components/SwiReportEngineView';
import { TestingView } from '@/src/components/TestingView';
import { UserHomeView } from '@/src/components/UserHomeView';
import { VulnerabilityView } from '@/src/components/VulnerabilityView';
import { WindowsWorkspaceView } from '@/src/components/WindowsWorkspaceView';
import { POLICY_REGISTRY } from '@/src/data/policies';
import { useSwiStore } from '@/src/store/useSwiStore';
import type {
  AgentConnectionState,
  AgentHealthResponse,
  NavSectionId,
  NotificationItem,
  RecoverySnapshot,
  RepairOperationDef,
  SecurityFinding,
  SwiDeviceRepairReport,
  UxMode,
} from '@/src/types/swi';

const SECTION_TITLES: Record<NavSectionId, string> = {
  home: 'Home',
  diagnosis: 'Diagnosis',
  overview: 'Security Overview',
  device: 'Device Integrity',
  vulnerabilities: 'Vulnerability Assessment',
  policies: 'Microsoft Policy Registry',
  apps: 'Application Integrity',
  defender: 'Defender & Firewall',
  repair: 'Windows Repair',
  recovery: 'Recovery',
  evidence: 'Evidence Ledger',
  governance: 'SWI Governance',
  testing: 'Acceptance Tests',
  reports: 'Reports & Export',
  shared_intel: 'Shared Intelligence',
  domains: 'Multi-Domain Workspaces',
  agent: 'Device Agent (Live)',
  windows_workspace: 'Windows Workspace',
  drive_archives: 'Drive Archives',
  assistants_integrations: 'JOE, ALITA & Integrations',
  s9_evidence: 'S9 & Evidence Layer',
  mathematician: 'SWI Mathematician',
  report_engine: 'Desktop Report Engine',
  child_protection: 'Child Protection & Safeguarding',
  settings: 'Settings',
};

interface ModalTarget {
  op: RepairOperationDef;
  target: string;
  evidenceIds: string[];
}

export default function App() {
  const store = useSwiStore();
  const [activeSection, setActiveSection] = useState<NavSectionId>('home');
  const [mobileOpen, setMobileOpen] = useState(false);
  const [notifOpen, setNotifOpen] = useState(false);
  const [modalTarget, setModalTarget] = useState<ModalTarget | null>(null);
  const [agentState, setAgentState] = useState<AgentConnectionState>('DISCONNECTED');
  const [agentHealth, setAgentHealth] = useState<AgentHealthResponse | null>(null);
  const [liveRecordCount, setLiveRecordCount] = useState(0);
  const [selectedNotice, setSelectedNotice] = useState<NotificationItem | null>(null);

  const uxMode = store.state.settings.uxMode;
  const unreadCount = store.state.notifications.filter((n) => !n.read).length;

  const handleChangeMode = (mode: UxMode) => {
    store.updateSettings({ uxMode: mode });
    if (mode === 'user') setActiveSection('home');
    else if (mode === 'advanced') setActiveSection('overview');
    else if (mode === 'audit') setActiveSection('evidence');
    else setActiveSection('shared_intel');
  };

  const openRepair = (op: RepairOperationDef, target?: string, evidenceIds?: string[]) => {
    const fallbackEvidence = store.state.evidence.slice(0, 2).map((e) => e.id);
    setModalTarget({
      op,
      target: target ?? op.defaultTarget,
      evidenceIds: evidenceIds && evidenceIds.length > 0 ? evidenceIds : fallbackEvidence,
    });
  };

  const openRepairForFinding = (finding: SecurityFinding) => {
    const op = store.getRepairOpById(finding.recommendedRepairOpId);
    if (!op) return;
    openRepair(op, finding.target, finding.evidenceIds);
  };

  const openRestoreForSnapshot = (snap: RecoverySnapshot) => {
    const op = store.getRepairOpById('restore_config_snapshot');
    if (!op) return;
    openRepair(op, snap.scope, store.state.evidence.slice(0, 1).map((e) => e.id));
  };

  const handleToggleCustomModule = (moduleId: string) => {
    const curr = store.state.settings.selectedModuleIds;
    const next = curr.includes(moduleId) ? curr.filter((id) => id !== moduleId) : [...curr, moduleId];
    store.updateSettings({ selectedModuleIds: next });
  };

  const modeLabel =
    uxMode === 'user'
      ? 'User Mode'
      : uxMode === 'advanced'
      ? 'Advanced Mode'
      : uxMode === 'audit'
      ? 'Technician / Audit'
      : 'Governance Admin';

  return (
    <div className="flex min-h-screen bg-[#F4F6F9] text-slate-900 dark:bg-[#0B0F17] dark:text-slate-100">
      <Sidebar
        uxMode={uxMode}
        activeSection={activeSection}
        mobileOpen={mobileOpen}
        onSelect={setActiveSection}
        onCloseMobile={() => setMobileOpen(false)}
        onChangeMode={handleChangeMode}
      />

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="no-print sticky top-0 z-20 flex h-14 items-center justify-between gap-4 border-b border-slate-200 bg-white px-4 sm:px-6 dark:border-slate-800 dark:bg-slate-900">
          <div className="flex min-w-0 items-center gap-3">
            <button
              type="button"
              onClick={() => setMobileOpen(true)}
              className="rounded-md p-1.5 text-slate-600 hover:bg-slate-100 lg:hidden dark:text-slate-300 dark:hover:bg-slate-800"
              aria-label="Open navigation menu"
            >
              <Menu className="h-5 w-5" />
            </button>
            <div className="flex min-w-0 items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
              <span className="truncate font-medium whitespace-nowrap">{modeLabel}</span>
              <span aria-hidden="true">/</span>
              <span className="truncate font-semibold text-slate-900 whitespace-nowrap dark:text-slate-100">
                {SECTION_TITLES[activeSection]}
              </span>
            </div>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => setActiveSection('agent')}
              className={`hidden items-center gap-1.5 rounded-md border px-2.5 py-1 font-mono text-[11px] font-semibold transition-colors md:inline-flex whitespace-nowrap ${
                agentState === 'PAIRED_VERIFIED'
                  ? 'border-emerald-300 bg-emerald-50 text-emerald-900 dark:border-emerald-800 dark:bg-emerald-950/40 dark:text-emerald-200'
                  : 'border-amber-300 bg-amber-50 text-amber-900 dark:border-amber-800 dark:bg-amber-950/40 dark:text-amber-200'
              }`}
              title="Open SWI Windows Device Agent pairing"
            >
              <span>{agentState === 'PAIRED_VERIFIED' ? 'AGENT: PAIRED' : 'AGENT: DISCONNECTED'}</span>
            </button>
            <div
              className="hidden items-center rounded-md border border-slate-200 bg-slate-50 p-0.5 sm:flex dark:border-slate-700 dark:bg-slate-950"
              role="group"
              aria-label="Switch interface mode"
            >
              {([
                ['user', 'User'],
                ['advanced', 'Advanced'],
                ['audit', 'Audit'],
                ['admin', 'Admin'],
              ] as Array<[UxMode, string]>).map(([mode, label]) => (
                <button
                  key={mode}
                  type="button"
                  onClick={() => handleChangeMode(mode)}
                  className={`rounded px-2.5 py-1 text-xs font-semibold transition-colors whitespace-nowrap shrink-0 ${
                    uxMode === mode
                      ? 'bg-white text-[#0F4C81] shadow-xs dark:bg-slate-800 dark:text-sky-400'
                      : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-200'
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>

            <div className="relative">
              <button
                type="button"
                onClick={() => {
                  setNotifOpen((v) => !v);
                  if (!notifOpen) store.markNotificationsRead();
                }}
                className="relative rounded-md p-2 text-slate-600 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800"
                aria-label="Notifications (FIREFLY advisory only)"
              >
                <Bell className="h-4 w-4" />
                {unreadCount > 0 && (
                  <span className="absolute right-1 top-1 flex h-3.5 w-3.5 items-center justify-center rounded-full bg-[#0F4C81] font-mono text-[9px] font-bold text-white">
                    {unreadCount}
                  </span>
                )}
              </button>

              {notifOpen && (
                <div className="absolute right-0 mt-2 w-80 overflow-hidden rounded-lg border border-slate-200 bg-white shadow-lg dark:border-slate-700 dark:bg-slate-900">
                  <div className="border-b border-slate-200 px-4 py-2.5 text-xs font-semibold text-slate-900 dark:border-slate-800 dark:text-slate-100">
                    FIREFLY Notifications (advisory only)
                  </div>
                  <div className="max-h-72 divide-y divide-slate-200 overflow-y-auto dark:divide-slate-800">
                    {store.state.notifications.length === 0 ? (
                      <div className="px-4 py-4 text-xs text-slate-500">No notifications yet.</div>
                    ) : (
                      store.state.notifications.map((n) => (
                        <button
                          key={n.id}
                          type="button"
                          onClick={() => {
                            setSelectedNotice(n);
                            setNotifOpen(false);
                            setActiveSection('reports');
                          }}
                          className="block w-full px-4 py-3 text-left text-xs transition-colors hover:bg-slate-50 dark:hover:bg-slate-800/70"
                        >
                          <div className="font-semibold text-slate-900 dark:text-slate-100">{n.title}</div>
                          <p className="mt-0.5 text-slate-600 dark:text-slate-400">{n.message}</p>
                          <div className="mt-1 font-mono text-[10px] font-semibold text-[#0F4C81] dark:text-sky-400">
                            Open notice report →
                          </div>
                        </button>
                      ))
                    )}
                  </div>
                  <button
                    type="button"
                    onClick={() => {
                      setNotifOpen(false);
                      setActiveSection('reports');
                    }}
                    className="block w-full border-t border-slate-200 bg-slate-50 px-4 py-2 text-center text-[11px] font-semibold text-[#0F4C81] hover:bg-slate-100 dark:border-slate-800 dark:bg-slate-950 dark:text-sky-400 dark:hover:bg-slate-800"
                  >
                    Open Reports Centre
                  </button>
                </div>
              )}
            </div>
          </div>
        </header>

        <main className="mx-auto w-full max-w-[1440px] flex-1 px-4 py-6 sm:px-6 lg:px-8">
          {activeSection === 'home' && (
            <UserHomeView
              findings={store.state.findings}
              lastScanAt={store.state.lastScanAt}
              isScanning={store.isScanning}
              scanProgress={store.scanProgress}
              scanStatusText={store.scanStatusText}
              onScanNow={() => void store.runDiagnosisScan('full_technical')}
              onNavigate={setActiveSection}
              onOpenRepairForFinding={openRepairForFinding}
              onSwitchToAdvanced={() => handleChangeMode('advanced')}
            />
          )}

          {activeSection === 'diagnosis' && (
            <DiagnosisView
              uxMode={uxMode}
              activeProfileId={store.state.settings.activeDiagnosticProfile}
              selectedModuleIds={store.state.settings.selectedModuleIds}
              scanHistory={store.state.scanHistory}
              isScanning={store.isScanning}
              scanProgress={store.scanProgress}
              scanStatusText={store.scanStatusText}
              onSelectProfile={store.selectDiagnosticProfile}
              onToggleCustomModule={handleToggleCustomModule}
              onRunScan={(id) => void store.runDiagnosisScan(id)}
            />
          )}

          {activeSection === 'overview' && (
            <OverviewView
              device={store.state.device}
              findings={store.state.findings}
              tokens={store.state.tokens}
              executions={store.state.executions}
              testResults={store.state.testResults}
            />
          )}

          {activeSection === 'device' && <DeviceIntegrityView device={store.state.device} />}

          {activeSection === 'vulnerabilities' && (
            <VulnerabilityView findings={store.state.findings} onReviewRepair={openRepairForFinding} />
          )}

          {activeSection === 'policies' && <PolicyRegistryView />}

          {activeSection === 'apps' && (
            <AppIntegrityView
              apps={store.state.apps}
              adminAccounts={store.state.adminAccounts}
              onVerifySignatures={() => {
                const op = store.getRepairOpById('verify_app_signatures');
                if (op) openRepair(op);
              }}
              onAuditPrivileges={() => {
                const op = store.getRepairOpById('audit_local_privileges');
                if (op) openRepair(op);
              }}
            />
          )}

          {activeSection === 'defender' && (
            <DefenderFirewallView
              defender={store.state.defender}
              firewallProfiles={store.state.firewallProfiles}
              firewallRules={store.state.firewallRules}
              defenderUnavailable={store.state.faults.defenderUnavailable}
              firewallUnavailable={store.state.faults.firewallUnavailable}
              onRunDefenderCheck={() => {
                const op = store.getRepairOpById('defender_status_check');
                if (op) openRepair(op);
              }}
              onRunDefenderScan={() => {
                const op = store.getRepairOpById('defender_quick_scan');
                if (op) openRepair(op);
              }}
              onRunFirewallInspect={() => {
                const op = store.getRepairOpById('firewall_inspect');
                if (op) openRepair(op);
              }}
              onDisableRuleProposal={(ruleId) => {
                const op = store.getRepairOpById('firewall_disable_rule');
                if (op) openRepair(op, ruleId);
              }}
            />
          )}

          {activeSection === 'repair' && (
            <RepairView
              executions={store.state.executions}
              aiEvaluations={store.state.aiEvaluations}
              faults={store.state.faults}
              onUpdateFaults={store.updateFaults}
              onOpenRepair={(op, target) => openRepair(op, target)}
              onEvaluateAiProposal={(t, c, tgt) => void store.runAiProposalCheck(t, c, tgt)}
            />
          )}

          {activeSection === 'recovery' && (
            <RecoveryView snapshots={store.state.snapshots} onTriggerRestore={openRestoreForSnapshot} />
          )}

          {activeSection === 'evidence' && (
            <EvidenceLedgerView
              evidence={store.state.evidence}
              verification={store.ledgerVerification}
              onVerify={() => void store.verifyLedger()}
              onSimulateTamper={store.simulateTamperEvidence}
            />
          )}

          {activeSection === 'governance' && (
            <SwiGovernanceView
              device={store.state.device}
              tokens={store.state.tokens}
              executions={store.state.executions}
            />
          )}

          {activeSection === 'testing' && (
            <TestingView
              results={store.state.testResults}
              lastRunAt={store.state.lastTestRunAt}
              onRunAll={store.runTestSuiteAll}
              onRunSingle={store.runTestSuiteSingle}
            />
          )}

          {activeSection === 'reports' && (
            <ReportsView
              uxMode={uxMode}
              device={store.state.device}
              findings={store.state.findings}
              executions={store.state.executions}
              evidence={store.state.evidence}
              testResults={store.state.testResults}
              lastScanAt={store.state.lastScanAt}
              redactPii={store.state.settings.redactPersonalInfoOnExport}
              exportPresets={store.state.exportPresets ?? []}
              onToggleRedactPii={(val) => store.updateSettings({ redactPersonalInfoOnExport: val })}
              onSavePreset={store.saveExportPreset}
              onDeletePreset={store.deleteExportPreset}
              onMarkPresetUsed={store.markExportPresetUsed}
              onReviewRepair={openRepairForFinding}
              onLogExport={store.logExportEvent}
              selectedNotice={selectedNotice}
              onDismissNotice={() => setSelectedNotice(null)}
            />
          )}

          {activeSection === 'shared_intel' && (
            <SharedIntelligenceView
              findings={store.state.findings}
              executions={store.state.executions}
              evidenceCount={store.state.evidence.length}
              onLogAuditNote={(summary) => {
                void store.appendEvidence({
                  eventType: 'POLICY_CHECK',
                  module: 'CEK',
                  origin: 'USER_SUPPLIED',
                  target: 'INC-SYN-2026-001',
                  summary,
                  swiState: 'UNKNOWN',
                  payload: { synthetic: true },
                });
              }}
            />
          )}

          {activeSection === 'domains' && <DomainsView />}

          {activeSection === 'agent' && (
            <DeviceAgentView
              connectionState={agentState}
              agentHealth={agentHealth}
              onConnectionChange={(state, health) => {
                setAgentState(state);
                setAgentHealth(health);
              }}
              onLogLiveEvidence={(report: SwiDeviceRepairReport) => {
                setLiveRecordCount((c) => c + 1);
                void store.appendEvidence({
                  eventType: report.execution_status === 'FAILED' ? 'REPAIR_FAILED' : 'DISCOVERY',
                  module: 'CEK',
                  origin: report.device_binding === 'VERIFIED' ? 'LOCAL_OBSERVATION' : 'USER_SUPPLIED',
                  target: report.operation,
                  summary: `Agent ${report.execution_status} (${report.verification_status}) — ${report.evidence.command_reference}`,
                  swiState:
                    report.verification_status === 'VERIFIED'
                      ? 'PASS'
                      : report.execution_status === 'FAILED'
                      ? 'FAIL'
                      : 'UNKNOWN',
                  payload: {
                    reportType: report.report_type,
                    deviceBinding: report.device_binding,
                    exitCode: report.evidence.exit_code,
                    outputHash: report.evidence.output_hash,
                    dataTransmission: report.data_transmission,
                  },
                });
              }}
            />
          )}

          {activeSection === 'windows_workspace' && (
            <WindowsWorkspaceView
              agentState={agentState}
              agentHealth={agentHealth}
              evidence={store.state.evidence}
              onOpenAgentPairing={() => setActiveSection('agent')}
              onDisconnectAgent={() => {
                setAgentState('DISCONNECTED');
                setAgentHealth(null);
              }}
            />
          )}

          {activeSection === 'drive_archives' && <DriveArchivesView />}

          {activeSection === 'assistants_integrations' && (
            <AssistantsIntegrationsView
              uxMode={uxMode}
              agentState={agentState}
              agentHealth={agentHealth}
              liveRecordCount={liveRecordCount}
              onOpenAgentPairing={() => setActiveSection('agent')}
              onSwitchToAdmin={() => handleChangeMode('admin')}
            />
          )}

          {activeSection === 's9_evidence' && (
            <S9EvidenceView
              agentState={agentState}
              evidence={store.state.evidence}
              ledgerVerification={store.ledgerVerification}
              onVerifyLedger={() => void store.verifyLedger()}
              onOpenAgentPairing={() => setActiveSection('agent')}
              onOpenEvidenceLedger={() => setActiveSection('evidence')}
            />
          )}

          {activeSection === 'mathematician' && <MathematicianView />}

          {activeSection === 'report_engine' && (
            <SwiReportEngineView
              agentState={agentState}
              agentHealth={agentHealth}
              findings={store.state.findings}
              executions={store.state.executions}
              evidence={store.state.evidence}
              testResults={store.state.testResults}
            />
          )}

          {activeSection === 'child_protection' && <ChildProtectionView />}

          {activeSection === 'settings' && (
            <SettingsView
              settings={store.state.settings}
              onUpdate={store.updateSettings}
              onReset={() => void store.resetPrototypeState()}
            />
          )}
        </main>
      </div>

      {modalTarget && (
        <RepairAuthModal
          repairOp={modalTarget.op}
          target={modalTarget.target}
          evidenceIds={modalTarget.evidenceIds}
          policies={POLICY_REGISTRY}
          deviceId={store.state.device.deviceId}
          uxMode={uxMode}
          requireTyping={store.state.settings.requireExplicitHumanTyping}
          expiryMinutes={store.state.settings.tokenExpiryMinutes}
          onClose={() => setModalTarget(null)}
          onIssueToken={() =>
            store.issueTokenForRepair(modalTarget.op, modalTarget.target, modalTarget.evidenceIds)
          }
          onExecute={async (token, options) => {
            await store.executeRepair({
              repairOp: modalTarget.op,
              target: modalTarget.target,
              evidenceIds: modalTarget.evidenceIds,
              token,
              overrideTargetDrift: options?.overrideTargetDrift,
              userCancelled: options?.userCancelled,
            });
          }}
          onDecline={() => store.declineRepair(modalTarget.op.id, modalTarget.target)}
        />
      )}
    </div>
  );
}
