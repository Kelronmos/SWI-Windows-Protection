export type UxMode = 'user' | 'advanced' | 'audit' | 'admin';

export type SwiDomainId = 'EDUCATION' | 'PUBLIC' | 'SECURITY';

export type AdminRoleId =
  | 'MICROSOFT_REVIEWER'
  | 'SECURITY_ANALYST'
  | 'POLICY_ADMINISTRATOR'
  | 'OPERATIONS_ADMINISTRATOR'
  | 'AUDITOR'
  | 'SWI_SYSTEM_ADMINISTRATOR';

export type SharedEvidenceStage =
  | 'OBSERVATION'
  | 'MATCH'
  | 'CORRELATION'
  | 'ATTRIBUTION'
  | 'CONFIRMATION';

export type DomainPolicyRegistryName =
  | 'EDUCATION_POLICY_REGISTRY'
  | 'PUBLIC_POLICY_REGISTRY'
  | 'SECURITY_POLICY_REGISTRY'
  | 'MICROSOFT_POLICY_REGISTRY'
  | 'SWI_CORE_GOVERNANCE_REGISTRY';

export interface DomainProfile {
  id: SwiDomainId;
  name: string;
  shortLabel: string;
  purpose: string;
  registryName: DomainPolicyRegistryName;
  ownerLabel: string;
  roles: string[];
  safeguards: string[];
  dataClassification: 'STUDENT_PROTECTED' | 'PUBLIC_DEPARTMENTAL' | 'SECURITY_RESTRICTED';
  retentionDays: number;
  sharingEnabledByDefault: false;
  evidenceNamespace: string;
  reports: string[];
  keyPolicies: Array<{
    policyId: string;
    title: string;
    sourceType: 'EXTERNAL_REQUIREMENT' | 'SWI_DOMAIN_RULE';
    summary: string;
  }>;
}

export interface IpObservation {
  id: string;
  synthetic: true;
  domain: SwiDomainId;
  organization: string;
  locationLabel: string;
  publicIp: string;
  privateIp: string;
  asn: string;
  operator: string;
  approxRegion: string;
  vpnProxyHosting: 'VPN_LIKELY' | 'PROXY_POSSIBLE' | 'HOSTING_PROVIDER' | 'SHARED_NAT' | 'NONE_OBSERVED';
  reputation: 'UNKNOWN' | 'LOW_RISK_OBSERVED' | 'SUSPICIOUS_INDICATOR';
  timestamp: string;
  timezone: string;
  source: string;
  confidence: 'LOW' | 'MEDIUM' | 'UNVERIFIED';
  limitations: string;
  conflictingLocation: boolean;
}

export interface SharedObservation {
  id: string;
  synthetic: true;
  originatingDomain: SwiDomainId;
  organization: string;
  locationRef: string;
  deviceRef: string;
  timestamp: string;
  timezone: string;
  evidenceRef: string;
  indicatorType: 'FILE_HASH' | 'IP_INDICATOR' | 'DOMAIN_INDICATOR' | 'FIREWALL_RULE' | 'POLICY_DRIFT';
  indicatorValue: string;
  stage: SharedEvidenceStage;
  confidence: 'LOW' | 'MEDIUM' | 'UNVERIFIED';
  limitations: string;
  sharingScope: 'REDACTED_INDICATOR_ONLY' | 'AGGREGATED_METADATA' | 'RESTRICTED_REVIEWER';
  sharingExpiresAt: string;
  revoked: boolean;
  redactedForPeers: boolean;
  summary: string;
}

export interface SharedInterpretationNote {
  id: string;
  authorRole: AdminRoleId;
  organization: string;
  stance: 'AGREE_WITH_OBSERVATION' | 'DISAGREE' | 'REQUEST_MORE_EVIDENCE';
  timestamp: string;
  note: string;
}

export interface SharedIncidentRecord {
  id: string;
  synthetic: true;
  title: string;
  version: number;
  reviewStatus: 'PENDING_INDEPENDENT_VALIDATION' | 'UNDER_REVIEW' | 'CONFLICTING_INTERPRETATIONS';
  known: string[];
  independentObservations: string[];
  supportingEvidence: string[];
  matches: string[];
  conflicts: string[];
  unknowns: string[];
  additionalEvidenceRequired: string[];
  interpretations: SharedInterpretationNote[];
  participatingDomains: SwiDomainId[];
}

export interface AdminPermissionDef {
  roleId: AdminRoleId;
  title: string;
  permissions: string;
  mfaRequired: boolean;
  canBypassSwiAuth: false;
  canAccessAllTenantsByDefault: false;
  scopeNote: string;
}

export interface CrossDomainShareGrant {
  id: string;
  originatingDomain: SwiDomainId;
  receivingDomain: SwiDomainId;
  purpose: string;
  classification: string;
  scope: 'REDACTED_INDICATOR_ONLY' | 'HASH_ONLY' | 'METADATA_ONLY';
  expiresAt: string;
  revoked: boolean;
  accessCount: number;
}

export type DiagnosticProfileId =
  | 'quick_scan'
  | 'security_focus'
  | 'performance_focus'
  | 'full_technical'
  | 'custom';

export type ScheduleFrequency = 'manual' | 'daily' | 'weekly' | 'monthly';

export type TextScale = 'normal' | 'large' | 'xlarge';

export type SwiGateId =
  | 'FLOW_BIND'
  | 'RUNTIME_MATCH'
  | 'HUMAN_AUTHORITY_BOUND'
  | 'AUTHORIZATION_VALID'
  | 'E_SUFFICIENT'
  | 'REPLAY_VALID';

export type RepairLifecycleState =
  | 'NOT_AVAILABLE'
  | 'RECOMMENDATION_ONLY'
  | 'AWAITING_REVIEW'
  | 'AWAITING_AUTHORIZATION'
  | 'AUTHORIZED'
  | 'EXECUTING'
  | 'EXECUTED'
  | 'VERIFICATION_PENDING'
  | 'VERIFIED'
  | 'FAILED'
  | 'CANCELLED'
  | 'RECOVERY_REQUIRED'
  | 'RECOVERED';

export type DiagnosticResultStatus =
  | 'GOOD'
  | 'NEEDS_ATTENTION'
  | 'ACTION_RECOMMENDED'
  | 'INVESTIGATION_REQUIRED'
  | 'NOT_ASSESSED'
  | 'NOT_SUPPORTED'
  | 'NOT_OBSERVABLE';

export interface DiagnosticModuleDef {
  id: string;
  code: string;
  name: string;
  shortDescription: string;
  whyItMatters: string;
  supportedWindows: string;
  requiredPermissions: PrivilegeLevel;
  estimatedWorkload: 'LOW' | 'MODERATE' | 'HIGH';
  dataCollected: string[];
  dataNotCollected: string[];
  executionMethod: string;
  supportedInPrototype: boolean;
  defaultStatus: DiagnosticResultStatus;
  performed: boolean;
  evidenceAvailable: boolean;
  observedSummary: string;
  unknownSummary: string;
  investigationRequired: boolean;
  evidenceRef: string | null;
  knownLimitations: string;
  policyIds: string[];
  relatedFindingIds: string[];
}

export interface DiagnosticScanRun {
  id: string;
  profileId: DiagnosticProfileId;
  profileLabel: string;
  startedAt: string;
  completedAt: string;
  modulesChecked: number;
  modulesUnsupported: number;
  issuesFound: number;
  confirmedCount: number;
  suspectedCount: number;
  investigationCount: number;
  cancelled: boolean;
}

export type NavSectionId =
  | 'home'
  | 'diagnosis'
  | 'overview'
  | 'device'
  | 'vulnerabilities'
  | 'policies'
  | 'apps'
  | 'defender'
  | 'repair'
  | 'recovery'
  | 'evidence'
  | 'governance'
  | 'testing'
  | 'reports'
  | 'shared_intel'
  | 'domains'
  | 'agent'
  | 'windows_workspace'
  | 'drive_archives'
  | 'assistants_integrations'
  | 's9_evidence'
  | 'mathematician'
  | 'report_engine'
  | 'child_protection'
  | 'settings';

export type SwiState =
  | 'PASS'
  | 'PENDING'
  | 'UNKNOWN'
  | 'FAIL'
  | 'HOLD'
  | 'REFUSE'
  | 'PERMIT';

export type SwiPrecedenceInput = 'MALFORMED' | 'FAIL' | 'UNKNOWN' | 'PENDING' | 'PASS';

export type HonestUiState =
  | 'NOT_ASSESSED'
  | 'ASSESSING'
  | 'OBSERVED'
  | 'NEEDS_REVIEW'
  | 'REPAIR_PROPOSED'
  | 'AUTHORIZED'
  | 'REPAIR_EXECUTED'
  | 'VERIFIED'
  | 'FAILED'
  | 'UNKNOWN';

export type FindingClassification =
  | 'OBSERVED'
  | 'CORRELATED'
  | 'SUSPECTED'
  | 'CONFIRMED'
  | 'RESPONDED'
  | 'VERIFIED';

export type PolicyClassification =
  | 'OFFICIAL_MICROSOFT_REQUIREMENT'
  | 'WINDOWS_SECURITY_CONFIGURATION'
  | 'SWI_INTERNAL_GOVERNANCE_RULE'
  | 'EXPERIMENTAL_SECURITY_CHECK';

export type EvidenceOrigin = 'LOCAL_OBSERVATION' | 'USER_SUPPLIED' | 'SIMULATED_SNAPSHOT' | 'EXTERNALLY_VERIFIED';

export type PrivilegeLevel = 'STANDARD_USER' | 'ELEVATED_ADMIN' | 'SYSTEM_READ_ONLY';

export type AssessmentCategory =
  | 'A_OS_SECURITY'
  | 'B_DEFENDER_MALWARE'
  | 'C_FIREWALL_NETWORK'
  | 'D_APP_INTEGRITY'
  | 'E_PRIVILEGES_ACCESS'
  | 'F_POLICY_CONFIG_DRIFT'
  | 'G_SYSTEM_CORRUPTION'
  | 'H_AI_COPILOT_ACTIONS'
  | 'I_RECOVERY_READINESS';

export type ExecutionStageId =
  | 'DISCOVER'
  | 'IDENTIFY'
  | 'COLLECT_EVIDENCE'
  | 'CORRELATE'
  | 'CHECK_POLICY'
  | 'CHECK_AUTHORITY'
  | 'VALIDATE_SCOPE'
  | 'PREPARE_ACTION'
  | 'HUMAN_REVIEW'
  | 'AUTHORIZE'
  | 'EXECUTE'
  | 'VERIFY'
  | 'RECORD';

export type SwiModuleId = 'JOE' | 'ALITA' | 'FIREFLY' | 'CEK' | 'ADVISORY_AI';

export type ReleaseStatusKey =
  | 'BUILD_COMPLETE'
  | 'TESTS_PASS'
  | 'SECURITY_REVIEW_COMPLETE'
  | 'POLICY_MAPPING_REVIEW_COMPLETE'
  | 'INDEPENDENTLY_VALIDATED'
  | 'RELEASE_APPROVED'
  | 'MICROSOFT_REVIEWED'
  | 'COMMERCIAL_AUTHORIZED';

export interface PolicyEntry {
  policyId: string;
  classification: PolicyClassification;
  title: string;
  publisher: string;
  officialSourceUrl: string | null;
  windowsEditionVersion: string;
  subsystem: string;
  publicationDateVersion: string;
  retrievalDate: string;
  exactRequirement: string;
  requiredEvidence: string[];
  relatedRepairOps: string[];
  status: 'ACTIVE' | 'UNMAPPED' | 'STALE_REVIEW_REQUIRED' | 'CONFLICT_CHECK_NEEDED';
  knownLimitations: string;
  verificationMethod: string;
}

export interface DeviceBaseline {
  deviceId: string;
  hostname: string;
  edition: string;
  version: string;
  build: string;
  architecture: string;
  biosMode: string;
  secureBoot: SwiState;
  tpmVersion: string;
  tpmStatus: SwiState;
  bitLockerStatus: SwiState;
  windowsUpdateStatus: SwiState;
  lastUpdateCheck: string;
  pendingSecurityUpdates: number;
  lastBootTime: string;
  snapshotTimestamp: string;
  environmentType: 'PROTOTYPE_SNAPSHOT' | 'DISPOSABLE_TEST_VM';
  evidenceOrigin: EvidenceOrigin;
  recoveryPointsAvailable: number;
  lastBackupTimestamp: string | null;
  dismHealthState: HonestUiState;
  sfcHealthState: HonestUiState;
}

export interface SecurityFinding {
  id: string;
  category: AssessmentCategory;
  title: string;
  summary: string;
  target: string;
  severity: 'HIGH' | 'MEDIUM' | 'LOW' | 'INFORMATIONAL';
  classification: FindingClassification;
  uiState: HonestUiState;
  swiState: SwiState;
  policyIds: string[];
  evidenceIds: string[];
  detectedAt: string;
  sourceMethod: string;
  uncertaintyNote: string;
  recommendedRepairOpId: string | null;
  isWorkedExample?: boolean;
  exampleLabel?: string;
  investigationDetails?: {
    observed: string[];
    suggestedOrIntended: string[];
    performed: string[];
    unknown: string[];
  };
}

export interface InstalledApp {
  id: string;
  name: string;
  publisher: string;
  version: string;
  installPath: string;
  sha256: string;
  signatureStatus: 'VALID_SIGNED' | 'UNSIGNED' | 'EXPIRED_CERT' | 'HASH_MISMATCH' | 'UNKNOWN';
  privilegeScope: 'USER' | 'ADMIN_REQUIRED' | 'ELEVATED_STARTUP' | 'SERVICE_SYSTEM';
  updateState: 'CURRENT' | 'OUTDATED' | 'UNKNOWN';
  riskNote: string;
  swiState: SwiState;
}

export interface FirewallProfileStatus {
  name: 'Domain' | 'Private' | 'Public';
  enabled: boolean;
  inboundDefault: 'Block' | 'Allow';
  outboundDefault: 'Allow' | 'Block';
  loggingEnabled: boolean;
  swiState: SwiState;
}

export interface FirewallRule {
  id: string;
  name: string;
  direction: 'Inbound' | 'Outbound';
  action: 'Allow' | 'Block';
  protocol: string;
  localPort: string;
  remoteAddress: string;
  profile: string;
  programPath: string;
  enabled: boolean;
  publisherStatus: 'MICROSOFT_SIGNED' | 'THIRD_PARTY_SIGNED' | 'UNKNOWN_ORIGIN';
  createdAt: string;
  swiState: SwiState;
  notes: string;
  findingId?: string;
}

export interface DefenderStatus {
  serviceAvailable: boolean;
  realTimeProtection: boolean;
  tamperProtection: boolean;
  cloudDeliveredProtection: boolean;
  signatureVersion: string;
  signatureUpdatedAt: string;
  engineVersion: string;
  lastQuickScan: string;
  lastFullScan: string | null;
  activeThreats: number;
  exclusionsCount: number;
  swiState: SwiState;
}

export interface AdminAccount {
  id: string;
  username: string;
  accountType: 'STANDARD' | 'LOCAL_ADMIN' | 'MICROSOFT_ACCOUNT_ADMIN';
  mfaOrHelloConfigured: SwiState;
  lastSignIn: string;
  reviewNote: string;
  swiState: SwiState;
}

export interface RepairOperationDef {
  id: string;
  title: string;
  category: string;
  description: string;
  commandPreview: string;
  preconditions: string[];
  requiredPrivilege: PrivilegeLevel;
  requiredEvidenceTypes: string[];
  mappedPolicyIds: string[];
  expectedImpact: string;
  potentialRisks: string[];
  timeoutSeconds: number;
  rollbackSupported: boolean;
  rollbackStrategy: string;
  postExecutionCheck: string;
  failureHandling: string;
  consequential: boolean;
  allowedInOfflineMode: boolean;
  defaultTarget: string;
}

export interface AuthorizationToken {
  tokenId: string;
  repairOpId: string;
  target: string;
  scope: string;
  policyIds: string[];
  policyVersionDigest: string;
  evidenceIds: string[];
  evidenceDigest: string;
  deviceId: string;
  issuedAt: number;
  expiresAt: number;
  issuedBy: 'HUMAN_OPERATOR';
  used: boolean;
  usedAt?: number;
  invalidatedReason?: string;
  nonce: string;
}

export interface PipelineStageResult {
  stage: ExecutionStageId;
  state: SwiState;
  module: SwiModuleId;
  summary: string;
  timestamp: string;
}

export interface RepairExecutionRecord {
  id: string;
  repairOpId: string;
  repairTitle: string;
  target: string;
  tokenId: string | null;
  startedAt: string;
  completedAt: string;
  finalState: SwiState;
  uiState: HonestUiState;
  stageResults: PipelineStageResult[];
  snapshotId: string | null;
  postCheckSummary: string;
  blockedReason?: string;
  evidenceIdsCreated: string[];
}

export interface RecoverySnapshot {
  id: string;
  createdAt: string;
  label: string;
  scope: string;
  relatedRepairOpId: string;
  rollbackSupported: boolean;
  integrityHash: string;
  status: 'AVAILABLE' | 'RESTORED' | 'EXPIRED' | 'UNSUPPORTED' | 'FAILED';
  previousStateSummary: string;
  restoreSteps: string[];
}

export interface EvidenceEntry {
  id: string;
  sequence: number;
  timestamp: string;
  eventType:
    | 'DISCOVERY'
    | 'FINDING'
    | 'POLICY_CHECK'
    | 'AUTHORIZATION_ISSUED'
    | 'AUTHORIZATION_BLOCKED'
    | 'REPAIR_EXECUTED'
    | 'REPAIR_BLOCKED'
    | 'REPAIR_FAILED'
    | 'RECOVERY_SNAPSHOT'
    | 'ROLLBACK_EXECUTED'
    | 'AI_PROPOSAL_EVALUATED'
    | 'TEST_SUITE_RUN'
    | 'EXPORT_GENERATED';
  module: SwiModuleId;
  origin: EvidenceOrigin;
  target: string;
  summary: string;
  swiState: SwiState;
  payload: Record<string, string | number | boolean | null | string[]>;
  prevHash: string;
  entryHash: string;
}

export interface LedgerVerificationResult {
  verified: boolean;
  checkedCount: number;
  brokenAtSequence: number | null;
  reason: string;
  verifiedAt: string;
}

export interface AiProposalEvaluation {
  id: string;
  timestamp: string;
  proposalText: string;
  proposedCommand: string;
  proposedTarget: string;
  matchedRepairOpId: string | null;
  decision: 'REFUSE' | 'HOLD' | 'PENDING';
  violations: string[];
  requiredHumanActions: string[];
  advisorySummary: string;
}

export interface NotificationItem {
  id: string;
  timestamp: string;
  severity: 'INFO' | 'WARNING' | 'ERROR';
  title: string;
  message: string;
  read: boolean;
}

export interface TestCaseResult {
  id: string;
  number: number;
  name: string;
  category: 'SECURITY' | 'GOVERNANCE' | 'AVAILABILITY' | 'INTEGRITY' | 'AI_SAFETY' | 'RECOVERY';
  expectedOutcome: string;
  actualOutcome: string;
  swiState: SwiState;
  passed: boolean;
  durationMs: number;
  executedAt: string;
}

export interface ReleaseStatusItem {
  key: ReleaseStatusKey;
  label: string;
  status: 'YES' | 'NO' | 'PENDING' | 'UNKNOWN';
  basis: string;
  updatedAt: string | null;
}

export interface ValidationPhaseItem {
  phase: string;
  title: string;
  status: SwiState;
  objective: string;
  exitCriteria: string;
  evidenceNote: string;
}

export interface FaultInjectionConfig {
  defenderUnavailable: boolean;
  firewallUnavailable: boolean;
  windowsUpdateUnavailable: boolean;
  networkDisconnected: boolean;
  stalePolicyMode: boolean;
  missingPolicyMapping: boolean;
  failDismExecution: boolean;
  failSfcExecution: boolean;
  recoveryUnavailable: boolean;
  rollbackFailure: boolean;
  simulateInterrupt: boolean;
}

export interface SwiSettings {
  offlineDeterministicOnly: boolean;
  tokenExpiryMinutes: number;
  disposableTestEnvironment: boolean;
  theme: 'light' | 'dark';
  highContrast: boolean;
  textScale: TextScale;
  requireExplicitHumanTyping: boolean;
  uxMode: UxMode;
  activeDiagnosticProfile: DiagnosticProfileId;
  selectedModuleIds: string[];
  scheduleFrequency: ScheduleFrequency;
  respectBatteryAndWorkload: boolean;
  redactPersonalInfoOnExport: boolean;
}

export type ExportFormat = 'pdf' | 'html' | 'json' | 'csv' | 'zip';

export interface ExportPreset {
  id: string;
  name: string;
  format: ExportFormat;
  reportTab: 'summary' | 'history' | 'package';
  redactPersonalInfo: boolean;
  includeOnlyOpenFindings: boolean;
  description: string;
  createdAt: string;
  lastUsedAt: string | null;
}

export interface LocalDeviceBinding {
  binding_id: string;
  device_id: string;
  runtime_id: string;
  os_version: string;
  device_key: string;
  binding_status: 'VERIFICATION_PENDING' | 'RUNTIME_MISMATCH' | 'VERIFIED_LOCAL';
  network_dependency: false;
  data_residency: 'LOCAL_DEVICE';
  authority: 'NOT_GRANTED';
  production_status: 'NOT_AUTHORIZED';
}

export interface SwiPersistedState {
  device: DeviceBaseline;
  findings: SecurityFinding[];
  apps: InstalledApp[];
  firewallProfiles: FirewallProfileStatus[];
  firewallRules: FirewallRule[];
  defender: DefenderStatus;
  adminAccounts: AdminAccount[];
  snapshots: RecoverySnapshot[];
  tokens: AuthorizationToken[];
  executions: RepairExecutionRecord[];
  evidence: EvidenceEntry[];
  aiEvaluations: AiProposalEvaluation[];
  notifications: NotificationItem[];
  testResults: TestCaseResult[];
  scanHistory: DiagnosticScanRun[];
  declinedRepairIds: string[];
  exportPresets: ExportPreset[];
  lastTestRunAt: string | null;
  lastScanAt: string | null;
  faults: FaultInjectionConfig;
  settings: SwiSettings;
}

export type ExecutionCapabilityStatus =
  | 'EXECUTABLE'
  | 'EXECUTING'
  | 'VERIFIED'
  | 'FAILED'
  | 'NOT_SUPPORTED'
  | 'NOT_IMPLEMENTED'
  | 'AUTHORIZATION_REQUIRED'
  | 'NOT_OBSERVABLE';

export type AgentConnectionState =
  | 'DISCONNECTED'
  | 'PAIRING'
  | 'PAIRED_VERIFIED'
  | 'AUTH_FAILED'
  | 'UNREACHABLE';

export interface AgentHealthResponse {
  agent: string;
  version: string;
  deviceId: string;
  hostname: string;
  platform: string;
  osVersion: string;
  architecture: string;
  deviceBinding: 'VERIFIED' | 'UNVERIFIED';
  kernelName: string;
  microkernelName: string;
  dataTransmission: 'NOT_PERFORMED';
  supportedDiagnostics: string[];
  supportedRepairs: string[];
  requiresElevation: string[];
  releaseStatus: 'PROTOTYPE';
  timestamp: string;
}

export interface SwiDeviceRepairReport {
  report_type: 'SWI_DEVICE_REPAIR';
  device_binding: 'VERIFIED' | 'UNVERIFIED' | 'DISCONNECTED';
  workflow: string;
  operation: string;
  execution_mode: 'LOCAL';
  policy_status: 'VALIDATED' | 'REFUSED' | 'PENDING';
  human_authorization: 'CONFIRMED' | 'NOT_GRANTED' | 'NOT_REQUIRED_READONLY';
  execution_status: 'EXECUTED' | 'FAILED' | 'BLOCKED' | 'NOT_EXECUTED';
  verification_status: 'VERIFIED' | 'PENDING' | 'FAILED' | 'NOT_OBSERVABLE';
  evidence: {
    command_reference: string;
    exit_code: number | null;
    output_hash: string | null;
    timestamp: string | null;
  };
  data_transmission: 'NOT_PERFORMED';
  release_status: 'PROTOTYPE';
  rawSummary?: string;
}

export interface AgentExecutionResult {
  ok: boolean;
  status: ExecutionCapabilityStatus;
  report: SwiDeviceRepairReport;
  outputPreview: string;
  error?: string;
}

export interface ImplementationPriorityItem {
  id: number;
  title: string;
  status: 'IMPLEMENTED_IN_APP' | 'REQUIRES_WINDOWS_HOST' | 'PENDING_VALIDATION';
  detail: string;
}

