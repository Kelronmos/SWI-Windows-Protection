import type { PolicyEntry, ReleaseStatusItem, ValidationPhaseItem } from '@/src/types/swi';

/**
 * Policy Registry for SWI-WINDOWS-INTEGRITY-RECOVERY.
 * Strictly separates official Microsoft documentation references,
 * Windows security configuration guidance, SWI internal governance rules,
 * and experimental checks. No fabricated Microsoft policy IDs are used.
 */
export const POLICY_REGISTRY: PolicyEntry[] = [
  {
    policyId: 'MS-DOC-DEFENDER-AV',
    classification: 'OFFICIAL_MICROSOFT_REQUIREMENT',
    title: 'Microsoft Defender Antivirus Protection Baseline',
    publisher: 'Microsoft Corporation (public documentation reference)',
    officialSourceUrl:
      'https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-antivirus-windows',
    windowsEditionVersion: 'Windows 11 (22H2 / 23H2 / 24H2)',
    subsystem: 'Microsoft Defender Antivirus',
    publicationDateVersion: 'Microsoft Learn living documentation (verify current edition)',
    retrievalDate: '2026-12-21',
    exactRequirement:
      'Real-time protection, security intelligence updates, and tamper protection should remain active unless replaced by a registered third-party endpoint security product through Windows Security Center.',
    requiredEvidence: [
      'defender.service_status',
      'defender.realtime_protection',
      'defender.tamper_protection',
      'defender.signature_version',
    ],
    relatedRepairOps: ['defender_status_check', 'defender_quick_scan'],
    status: 'ACTIVE',
    knownLimitations:
      'Prototype reads a simulated local snapshot. Live verification requires packaged Windows read-only provider calling Get-MpComputerStatus / WMI.',
    verificationMethod: 'Query Get-MpComputerStatus and confirm AntivirusEnabled, RealTimeProtectionEnabled, and IsTamperProtected.',
  },
  {
    policyId: 'MS-DOC-FIREWALL-PROFILES',
    classification: 'WINDOWS_SECURITY_CONFIGURATION',
    title: 'Windows Defender Firewall Profile & Inbound Default Rules',
    publisher: 'Microsoft Corporation (public documentation reference)',
    officialSourceUrl:
      'https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/',
    windowsEditionVersion: 'Windows 11 Home / Pro / Enterprise',
    subsystem: 'Windows Defender Firewall',
    publicationDateVersion: 'Microsoft Learn living documentation',
    retrievalDate: '2026-12-21',
    exactRequirement:
      'All network profiles (Domain, Private, Public) should stay enabled with inbound connections defaulting to Block unless explicitly allowed by an authorized, scoped rule.',
    requiredEvidence: [
      'firewall.profile_states',
      'firewall.inbound_rules',
      'firewall.rule_origin_signature',
    ],
    relatedRepairOps: ['firewall_inspect', 'firewall_disable_rule'],
    status: 'ACTIVE',
    knownLimitations:
      'Rule intent cannot be determined from port number alone; human operator review is required before disabling third-party or unknown rules.',
    verificationMethod: 'Re-inspect Get-NetFirewallProfile and Get-NetFirewallRule for target rule Enabled=False state.',
  },
  {
    policyId: 'MS-DOC-SECURE-BOOT-TPM',
    classification: 'OFFICIAL_MICROSOFT_REQUIREMENT',
    title: 'Windows 11 TPM 2.0 & UEFI Secure Boot System Requirement',
    publisher: 'Microsoft Corporation (public documentation reference)',
    officialSourceUrl:
      'https://learn.microsoft.com/en-us/windows/whats-new/windows-11-requirements',
    windowsEditionVersion: 'Windows 11 (all supported editions)',
    subsystem: 'Platform Hardware Integrity (UEFI / TPM)',
    publicationDateVersion: 'Windows 11 minimum system requirements',
    retrievalDate: '2026-12-21',
    exactRequirement:
      'Windows 11 requires UEFI firmware capable of Secure Boot and Trusted Platform Module (TPM) version 2.0 to support measured boot and platform integrity.',
    requiredEvidence: [
      'hardware.bios_mode',
      'hardware.secure_boot_state',
      'hardware.tpm_version',
    ],
    relatedRepairOps: ['export_evidence_report'],
    status: 'ACTIVE',
    knownLimitations:
      'Firmware settings cannot be safely modified from user-space repair actions; only read-only verification and guided user instructions are supported.',
    verificationMethod: 'Verify Confirm-SecureBootUEFI and Get-Tpm read-only states.',
  },
  {
    policyId: 'MS-DOC-DISM-SFC-REPAIR',
    classification: 'WINDOWS_SECURITY_CONFIGURATION',
    title: 'Repair a Windows Image (DISM) and System File Checker (SFC)',
    publisher: 'Microsoft Corporation (public documentation reference)',
    officialSourceUrl:
      'https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/repair-a-windows-image',
    windowsEditionVersion: 'Windows 11 (all supported editions)',
    subsystem: 'Windows Servicing & Component Store',
    publicationDateVersion: 'Microsoft Learn living documentation',
    retrievalDate: '2026-12-21',
    exactRequirement:
      'Use documented DISM (/CheckHealth, /ScanHealth, /RestoreHealth) and SFC (/scannow) servicing utilities to inspect and repair component store or protected system file corruption.',
    requiredEvidence: [
      'servicing.dism_health_output',
      'servicing.sfc_verification_output',
      'recovery.pre_repair_snapshot',
    ],
    relatedRepairOps: ['dism_check_health', 'dism_restore_health', 'sfc_scan_now'],
    status: 'ACTIVE',
    knownLimitations:
      'DISM RestoreHealth may require Windows Update or a verified local repair source. Offline mode cannot fetch remote repair payloads.',
    verificationMethod: 'Re-run DISM /CheckHealth and confirm CBS.log contains no unresolved integrity violations.',
  },
  {
    policyId: 'MS-DOC-WINDOWS-UPDATE',
    classification: 'OFFICIAL_MICROSOFT_REQUIREMENT',
    title: 'Supported Security Servicing via Windows Update',
    publisher: 'Microsoft Corporation (public documentation reference)',
    officialSourceUrl:
      'https://learn.microsoft.com/en-us/windows/deployment/update/windows-update-overview',
    windowsEditionVersion: 'Windows 11 (all supported editions)',
    subsystem: 'Windows Update Agent',
    publicationDateVersion: 'Microsoft Learn living documentation',
    retrievalDate: '2026-12-21',
    exactRequirement:
      'Cumulative quality and security updates should be obtained through official Windows Update channels without bypassing signature verification or update policies.',
    requiredEvidence: [
      'update.last_check_timestamp',
      'update.pending_security_count',
      'update.service_availability',
    ],
    relatedRepairOps: ['windows_update_check'],
    status: 'ACTIVE',
    knownLimitations:
      'Disconnected or enterprise-managed WSUS devices may show UNKNOWN update availability. Never mark missing update checks as PASS.',
    verificationMethod: 'Query Windows Update Agent read-only metadata and verify post-patch build number.',
  },
  {
    policyId: 'MS-DOC-AUTHENTICODE-SIG',
    classification: 'WINDOWS_SECURITY_CONFIGURATION',
    title: 'Authenticode Digital Signature & File Hash Verification',
    publisher: 'Microsoft Corporation (public documentation reference)',
    officialSourceUrl:
      'https://learn.microsoft.com/en-us/windows-hardware/drivers/install/authenticode',
    windowsEditionVersion: 'Windows 11 (all supported editions)',
    subsystem: 'Application Integrity & Code Signing',
    publicationDateVersion: 'Microsoft Learn living documentation',
    retrievalDate: '2026-12-21',
    exactRequirement:
      'Executable binaries and installers should carry a valid, unexpired trusted digital signature and matching cryptographic hash before trusting installation state.',
    requiredEvidence: [
      'app.authenticode_status',
      'app.sha256_hash',
      'app.publisher_subject',
    ],
    relatedRepairOps: ['verify_app_signatures'],
    status: 'ACTIVE',
    knownLimitations:
      'A valid signature proves publisher identity and non-tampering since signing, not that the software is free of bugs or misconfigurations.',
    verificationMethod: 'Run read-only Get-AuthenticodeSignature and Get-FileHash -Algorithm SHA256.',
  },
  {
    policyId: 'MS-DOC-LEAST-PRIVILEGE',
    classification: 'WINDOWS_SECURITY_CONFIGURATION',
    title: 'Standard User & Least-Privilege Administration Model',
    publisher: 'Microsoft Corporation (public documentation reference)',
    officialSourceUrl:
      'https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/how-it-works',
    windowsEditionVersion: 'Windows 11 (all supported editions)',
    subsystem: 'User Account Control (UAC) & Identity',
    publicationDateVersion: 'Microsoft Learn living documentation',
    retrievalDate: '2026-12-21',
    exactRequirement:
      'Daily interactive work should avoid unnecessary persistent administrative privileges. UAC prompts must remain active and must never be bypassed by automation.',
    requiredEvidence: [
      'accounts.local_admin_members',
      'accounts.uac_status',
      'accounts.last_sign_in',
    ],
    relatedRepairOps: ['audit_local_privileges'],
    status: 'ACTIVE',
    knownLimitations:
      'Automatic demotion of admin accounts risks operator lockout; SWI reports recommendations for human review only.',
    verificationMethod: 'Inspect local Administrators group membership and UAC policy state.',
  },
  {
    policyId: 'SWI-GOV-HUMAN-AUTHORITY',
    classification: 'SWI_INTERNAL_GOVERNANCE_RULE',
    title: 'Human Authority & Single-Use Authorization Token Binding',
    publisher: 'SWI-WINDOWS-INTEGRITY-RECOVERY (Internal Governance)',
    officialSourceUrl: null,
    windowsEditionVersion: 'All prototype targets',
    subsystem: 'SWI Governance Layer (JOE)',
    publicationDateVersion: 'SWI Prototype Spec v0.1 (2026-12-21)',
    retrievalDate: '2026-12-21',
    exactRequirement:
      'Every consequential repair requires an explicit, single-use, expiring human authorization token cryptographically bound to target, operation ID, policy digest, evidence digest, and device ID. Any drift invalidates approval.',
    requiredEvidence: [
      'auth.token_id',
      'auth.target_binding',
      'auth.evidence_digest',
      'auth.expiry_check',
    ],
    relatedRepairOps: ['firewall_disable_rule', 'dism_restore_health', 'sfc_scan_now', 'restore_config_snapshot'],
    status: 'ACTIVE',
    knownLimitations:
      'Internal SWI governance rule — NOT an official Microsoft policy or regulatory certification.',
    verificationMethod: 'Automated deterministic token validation checks in SWI Governance Engine and test suite.',
  },
  {
    policyId: 'SWI-GOV-ALLOWLIST-AI-BOUNDARY',
    classification: 'SWI_INTERNAL_GOVERNANCE_RULE',
    title: 'Advisory-Only AI Separation & Allowlisted Command Execution',
    publisher: 'SWI-WINDOWS-INTEGRITY-RECOVERY (Internal Governance)',
    officialSourceUrl: null,
    windowsEditionVersion: 'All prototype targets',
    subsystem: 'SWI Governance Layer (JOE / ALITA)',
    publicationDateVersion: 'SWI Prototype Spec v0.1 (2026-12-21)',
    retrievalDate: '2026-12-21',
    exactRequirement:
      'AI models may explain, classify, and draft proposals only. AI output can never directly execute shell commands, bypass UAC, disable Defender/Firewall/Secure Boot, or expand the repair allowlist.',
    requiredEvidence: ['ai.proposal_text', 'ai.allowlist_match_result', 'ai.guardrail_check'],
    relatedRepairOps: [],
    status: 'ACTIVE',
    knownLimitations:
      'Internal SWI rule. String pattern matching is defense-in-depth alongside strict allowlist matching.',
    verificationMethod: 'Run AI Safety tests (T21 and T22) verifying non-allowlisted and unsafe proposals are refused.',
  },
  {
    policyId: 'SWI-GOV-EVIDENCE-CHAIN',
    classification: 'SWI_INTERNAL_GOVERNANCE_RULE',
    title: 'Tamper-Evident Local Evidence Ledger & Honest Epistemology',
    publisher: 'SWI-WINDOWS-INTEGRITY-RECOVERY (Internal Governance)',
    officialSourceUrl: null,
    windowsEditionVersion: 'All prototype targets',
    subsystem: 'SWI Governance Layer (CEK)',
    publicationDateVersion: 'SWI Prototype Spec v0.1 (2026-12-21)',
    retrievalDate: '2026-12-21',
    exactRequirement:
      'All governance decisions, blocked operations, executions, and exports must be chained with SHA-256 digests. Hash chains detect post-hoc modification only; they do not prove the underlying observation was truthful or externally attested.',
    requiredEvidence: ['ledger.prev_hash', 'ledger.entry_hash', 'ledger.origin_label'],
    relatedRepairOps: ['export_evidence_report'],
    status: 'ACTIVE',
    knownLimitations:
      'Local browser storage hash chains are tamper-evident, not tamper-proof against a privileged attacker controlling the entire host.',
    verificationMethod: 'Recompute sequential SHA-256 digests across the entire Evidence Ledger.',
  },
  {
    policyId: 'EXP-AI-COPILOT-AUDIT',
    classification: 'EXPERIMENTAL_SECURITY_CHECK',
    title: 'Copilot / AI Assistant Action Boundary & Authority Investigation',
    publisher: 'SWI-WINDOWS-INTEGRITY-RECOVERY (Experimental — Unmapped)',
    officialSourceUrl: null,
    windowsEditionVersion: 'Windows 11 with Copilot / AI integrations',
    subsystem: 'AI Assistant Activity & Permissions',
    publicationDateVersion: 'Experimental v0.1 (2026-12-21)',
    retrievalDate: '2026-12-21',
    exactRequirement:
      'Distinguish strictly between observed telemetry, suggested/intended actions, actually performed actions, and unknown state when reviewing AI assistant permission or history anomalies.',
    requiredEvidence: ['copilot.permission_scope', 'copilot.action_history_extract'],
    relatedRepairOps: [],
    status: 'UNMAPPED',
    knownLimitations:
      'No official universal Microsoft Copilot action-audit schema is mapped in this prototype. All Copilot findings require manual human review and stay marked UNMAPPED / UNKNOWN where telemetry is absent.',
    verificationMethod: 'Manual operator reconciliation of local permission logs and explicit uncertainty disclosure.',
  },
];

export const INITIAL_RELEASE_STATUSES: ReleaseStatusItem[] = [
  {
    key: 'BUILD_COMPLETE',
    label: 'BUILD_COMPLETE',
    status: 'YES',
    basis: 'Interactive web prototype compiles locally in AI Studio.',
    updatedAt: '2026-12-21T08:00:00Z',
  },
  {
    key: 'TESTS_PASS',
    label: 'TESTS_PASS',
    status: 'PENDING',
    basis: 'Run the 25 deterministic tests in the Testing view to update local verification status.',
    updatedAt: null,
  },
  {
    key: 'SECURITY_REVIEW_COMPLETE',
    label: 'SECURITY_REVIEW_COMPLETE',
    status: 'NO',
    basis: 'No external security audit or threat-model sign-off has been completed.',
    updatedAt: null,
  },
  {
    key: 'POLICY_MAPPING_REVIEW_COMPLETE',
    label: 'POLICY_MAPPING_REVIEW_COMPLETE',
    status: 'NO',
    basis: 'One experimental check (Copilot audit) remains UNMAPPED; Microsoft legal/technical verification pending.',
    updatedAt: null,
  },
  {
    key: 'INDEPENDENTLY_VALIDATED',
    label: 'INDEPENDENTLY_VALIDATED',
    status: 'NO',
    basis: 'Requires independent third-party Windows 11 lab testing on real hardware and VMs.',
    updatedAt: null,
  },
  {
    key: 'RELEASE_APPROVED',
    label: 'RELEASE_APPROVED',
    status: 'NO',
    basis: 'Prototype only; not approved for general consumer or enterprise deployment.',
    updatedAt: null,
  },
  {
    key: 'MICROSOFT_REVIEWED',
    label: 'MICROSOFT_REVIEWED',
    status: 'NO',
    basis: 'No Microsoft review, endorsement, or partnership exists.',
    updatedAt: null,
  },
  {
    key: 'COMMERCIAL_AUTHORIZED',
    label: 'COMMERCIAL_AUTHORIZED',
    status: 'NO',
    basis: 'Free independent prototype; commercial distribution is not authorized.',
    updatedAt: null,
  },
];

export const VALIDATION_PHASES: ValidationPhaseItem[] = [
  {
    phase: 'Phase 0',
    title: 'Scope, Boundaries & Non-Claims',
    status: 'PASS',
    objective: 'Lock prototype mission, non-Microsoft disclaimer, free-to-use boundary, and offline-first scope.',
    exitCriteria: 'Explicit boundaries documented in app shell, policies, and export package.',
    evidenceNote: 'Verified inside SWI Governance and Reports views.',
  },
  {
    phase: 'Phase 1',
    title: 'Governance Core & Precedence Engine',
    status: 'PASS',
    objective: 'Implement conservative state precedence (MALFORMED/FAIL > UNKNOWN > PENDING > PASS) and 13-stage execution path.',
    exitCriteria: 'Deterministic module separation across JOE, ALITA, FIREFLY, CEK, and Advisory AI.',
    evidenceNote: 'Implemented in deterministic TypeScript governance engine.',
  },
  {
    phase: 'Phase 2',
    title: 'Single-Use Authorization & Replay Guards',
    status: 'PENDING',
    objective: 'Verify target, operation, policy digest, evidence digest, and expiry bindings block drift and replay.',
    exitCriteria: 'Execute automated tests T01–T09 and confirm all pass.',
    evidenceNote: 'Pending operator test-suite execution.',
  },
  {
    phase: 'Phase 3',
    title: 'Allowlisted Repair & Recovery Simulation',
    status: 'PENDING',
    objective: 'Validate preconditions, snapshot capture, failure handling, and rollback verification.',
    exitCriteria: 'Execute repair preview/authorize flow and fault-injected DISM/SFC/rollback tests.',
    evidenceNote: 'Simulated safely in-browser; real Windows execution not performed.',
  },
  {
    phase: 'Phase 4',
    title: 'Tamper-Evident Evidence & Export Package',
    status: 'PENDING',
    objective: 'Verify SHA-256 hash chaining, tamper detection, secret scrubbing, and multi-format export.',
    exitCriteria: 'Run ledger verification and test JSON/CSV/HTML/PDF/ZIP exports.',
    evidenceNote: 'Web Crypto SHA-256 chain implemented locally.',
  },
  {
    phase: 'Phase 5',
    title: 'Windows 11 VM Read-Only Companion',
    status: 'UNKNOWN',
    objective: 'Connect a signed native Windows companion service on a disposable Windows 11 VM.',
    exitCriteria: 'Live Get-MpComputerStatus, Get-NetFirewallRule, DISM/SFC integration without bypassing UAC.',
    evidenceNote: 'Not yet connected; browser sandbox cannot invoke Windows kernel/PowerShell.',
  },
  {
    phase: 'Phase 6',
    title: 'Independent Security & Policy Audit',
    status: 'UNKNOWN',
    objective: 'External penetration testing, code-signing verification, and Microsoft Learn mapping review.',
    exitCriteria: 'Signed external audit report resolving all high/medium findings.',
    evidenceNote: 'Not started.',
  },
  {
    phase: 'Phase 7',
    title: 'External Submission / Release Decision',
    status: 'HOLD',
    objective: 'Prepare technical review package for independent or Microsoft evaluation if requested.',
    exitCriteria: 'Separate sign-offs across all 8 independent release status gates.',
    evidenceNote: 'Held until Phases 2–6 produce verified evidence.',
  },
];

export const SBOM_INVENTORY = [
  { name: 'react', version: '^19.0.1', license: 'MIT', purpose: 'Desktop UI component runtime' },
  { name: 'react-dom', version: '^19.0.1', license: 'MIT', purpose: 'DOM rendering layer' },
  { name: 'lucide-react', version: '^0.546.0', license: 'ISC', purpose: 'Monoline technical iconography' },
  { name: 'tailwindcss', version: '^4.3.3', license: 'MIT', purpose: 'Design token & utility stylesheet engine' },
  { name: 'typescript', version: '^7.0.2', license: 'Apache-2.0', purpose: 'Static type checking across governance logic' },
  { name: 'vite', version: '^8.3.0', license: 'MIT', purpose: 'Local development bundler & static build' },
  { name: 'Web Crypto API (built-in)', version: 'Browser Standard', license: 'W3C', purpose: 'SHA-256 digest & evidence chain hashing' },
  { name: 'SWI Pure-TS ZIP Writer', version: '0.1.0-local', license: 'Apache-2.0', purpose: 'Zero-dependency CRC32/STORE evidence archive export' },
];
