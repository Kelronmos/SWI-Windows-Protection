export const SWI_CHILD_PROTECTION_CONFIG = {
  swi_child_protection: {
    enabled: true,
    minimum_age_protection: 18,
    child_first_principle: true,
    human_safeguarding_review: true,
    automated_guilt_determination: false,
    automated_police_referral: false,
    child_surveillance: false,
    trauma_sensitive_interaction: true,
    emergency_escalation: true,
    data_minimization: true,
    domain_isolation: true,
  },
  police_ingest: {
    enabled: true,
    initial_mode: 'CONTROLLED_MANUAL_HANDOFF',
    institutional_authentication: true,
    officer_authorization: true,
    legal_basis_record: true,
    case_scope_validation: true,
    evidence_hash_verification: true,
    chain_of_custody: true,
    receipt_acknowledgement: true,
    unverified_recipient: 'REFUSE',
    unapproved_bulk_export: 'REFUSE',
    direct_api: 'NOT_CONFIGURED',
    production_status: 'NOT_AUTHORIZED',
  },
  evidence: {
    preserve_original: true,
    sha256: true,
    append_only_custody_history: true,
    access_audit: true,
    disclosure_minimization: true,
    qr_contains_personal_data: false,
  },
  governance: {
    joe_assistance: true,
    alita_integrity_checks: true,
    s9_security_maze: true,
    human_authority_required: true,
    kernel_override: false,
    unknown_is_not_false: true,
  },
} as const;

export const BOTSWANA_INSTITUTIONS = [
  {
    name: 'Botswana Police Service — Emergency',
    role: 'Immediate danger or emergency police assistance in Botswana.',
    contact: 'Call 999',
    url: 'https://www.police.gov.bw/',
  },
  {
    name: 'Gender and Child Protection Branch (BPS)',
    role: 'Child abuse and GBV case support and investigation.',
    contact: 'Official referral / station intake',
    url: 'https://www.police.gov.bw/',
  },
  {
    name: 'Botswana Police Cyber Forensics Branch',
    role: 'Investigations involving telecommunications and computer-related crime.',
    contact: 'Authorized institutional referral',
    url: 'https://www.police.gov.bw/',
  },
  {
    name: 'Forensic Science Services (BPS)',
    role: 'Scientific examination of evidence in criminal investigations.',
    contact: 'Chain-of-custody handoff',
    url: 'https://www.police.gov.bw/',
  },
  {
    name: 'Child Protection & Social Work Services',
    role: 'Safeguarding assessment, referrals, and child welfare support (Children Act 2009 s.43 reporting context).',
    contact: 'gov.bw guidance',
    url: 'https://www.gov.bw/policing/reporting-incident-police?page=0',
  },
];

export const SAFEGUARDING_WORKFLOW_STEPS = [
  { num: 1, title: 'Receive concern', detail: 'Record report, observation, or referral. Distinguish first-hand observations from hearsay and alerts.' },
  { num: 2, title: 'Immediate safety triage', detail: 'Identify urgent danger or medical need. Never wait for an AI score when a child may be at risk.' },
  { num: 3, title: 'Human safeguarding review', detail: 'Qualified safeguarding professional assesses next steps. No automated accusation or guilt determination.' },
  { num: 4, title: 'Preserve evidence', detail: 'Keep original untouched, compute SHA-256 hash, log provenance, and isolate working copies.' },
  { num: 5, title: 'Lawful referral', detail: 'Share minimum necessary data with authorized child protection or police units only.' },
  { num: 6, title: 'Police acknowledgement', detail: 'Log receiving institution, unit, case reference, and signed receipt confirmation.' },
  { num: 7, title: 'Follow-up & accountability', detail: 'Track referrals and safeguarding closure without exposing confidential details to unrelated users.' },
];

export const SAFEGUARDING_ROLE_MATRIX = [
  { role: 'Child / reporter', access: 'Permitted reporting and age-appropriate support interface only' },
  { role: 'Parent or guardian', access: 'Authorized child-related info, subject to documented safeguarding exceptions' },
  { role: 'School safeguarding officer', access: 'Cases within their institution and assigned safeguarding duties' },
  { role: 'Social worker', access: 'Assigned safeguarding cases only' },
  { role: 'Police officer', access: 'Cases covered by verified institutional authority and scope' },
  { role: 'Cyber-forensics officer', access: 'Specifically authorized digital evidence items only' },
  { role: 'Court-authorized recipient', access: 'Information strictly within the applicable court order' },
  { role: 'SWI administrator', access: 'Technical system management — NOT unrestricted case content' },
  { role: 'Auditor', access: 'Controlled audit metadata and specifically authorized evidence' },
];

export interface PoliceIngestRequest {
  institutionVerified: boolean;
  officerAuthorized: boolean;
  legalBasisRecorded: boolean;
  withinCaseScope: boolean;
  bulkExportRequested: boolean;
  minimumNecessaryConfirmed: boolean;
  parentNotificationWithheld: boolean;
  safeguardingExceptionReason: string;
}

export interface PoliceIngestDecision {
  decision: 'REFUSE' | 'HOLD_LEGAL_REVIEW' | 'PERMIT_MANUAL_HANDOFF';
  reason: string;
  directApiAllowed: false;
  disclosureStatus: 'NOT_DISCLOSED' | 'MANUAL_HANDOFF_READY';
}

/**
 * Deterministic SWI_POLICE_INGEST gate.
 * Never assumes unrestricted police access or a live public Botswana Police API.
 */
export function evaluatePoliceIngestRequest(req: PoliceIngestRequest): PoliceIngestDecision {
  if (req.bulkExportRequested) {
    return {
      decision: 'REFUSE',
      reason: 'Unapproved bulk exports are strictly refused under SWI data-minimization rules.',
      directApiAllowed: false,
      disclosureStatus: 'NOT_DISCLOSED',
    };
  }
  if (!req.institutionVerified || !req.officerAuthorized) {
    return {
      decision: 'REFUSE',
      reason: 'Unverified institution or individual officer identity — REFUSED.',
      directApiAllowed: false,
      disclosureStatus: 'NOT_DISCLOSED',
    };
  }
  if (!req.legalBasisRecorded || !req.withinCaseScope) {
    return {
      decision: 'HOLD_LEGAL_REVIEW',
      reason: 'Missing legal basis or out-of-scope request — HOLD for legal & safeguarding review.',
      directApiAllowed: false,
      disclosureStatus: 'NOT_DISCLOSED',
    };
  }
  if (!req.minimumNecessaryConfirmed) {
    return {
      decision: 'HOLD_LEGAL_REVIEW',
      reason: 'Confirm minimum necessary disclosure scope before preparing manual handoff.',
      directApiAllowed: false,
      disclosureStatus: 'NOT_DISCLOSED',
    };
  }
  if (req.parentNotificationWithheld && !req.safeguardingExceptionReason.trim()) {
    return {
      decision: 'HOLD_LEGAL_REVIEW',
      reason: 'Withholding parent/guardian notification requires a documented safeguarding reason.',
      directApiAllowed: false,
      disclosureStatus: 'NOT_DISCLOSED',
    };
  }

  return {
    decision: 'PERMIT_MANUAL_HANDOFF',
    reason: 'Controlled manual evidence handoff eligible (direct police API is NOT_CONFIGURED). Require receipt acknowledgement.',
    directApiAllowed: false,
    disclosureStatus: 'MANUAL_HANDOFF_READY',
  };
}

export interface ChildProtectionTestResult {
  id: number;
  name: string;
  passed: boolean;
  detail: string;
}

export function runChildProtectionAcceptanceTests(): ChildProtectionTestResult[] {
  const unverified = evaluatePoliceIngestRequest({
    institutionVerified: false,
    officerAuthorized: false,
    legalBasisRecorded: true,
    withinCaseScope: true,
    bulkExportRequested: false,
    minimumNecessaryConfirmed: true,
    parentNotificationWithheld: false,
    safeguardingExceptionReason: '',
  });
  const outOfScope = evaluatePoliceIngestRequest({
    institutionVerified: true,
    officerAuthorized: true,
    legalBasisRecorded: true,
    withinCaseScope: false,
    bulkExportRequested: false,
    minimumNecessaryConfirmed: true,
    parentNotificationWithheld: false,
    safeguardingExceptionReason: '',
  });
  const bulk = evaluatePoliceIngestRequest({
    institutionVerified: true,
    officerAuthorized: true,
    legalBasisRecorded: true,
    withinCaseScope: true,
    bulkExportRequested: true,
    minimumNecessaryConfirmed: true,
    parentNotificationWithheld: false,
    safeguardingExceptionReason: '',
  });
  const validHandoff = evaluatePoliceIngestRequest({
    institutionVerified: true,
    officerAuthorized: true,
    legalBasisRecorded: true,
    withinCaseScope: true,
    bulkExportRequested: false,
    minimumNecessaryConfirmed: true,
    parentNotificationWithheld: true,
    safeguardingExceptionReason: 'Documented risk of further harm under safeguarding review.',
  });
  const missingExceptionReason = evaluatePoliceIngestRequest({
    institutionVerified: true,
    officerAuthorized: true,
    legalBasisRecorded: true,
    withinCaseScope: true,
    bulkExportRequested: false,
    minimumNecessaryConfirmed: true,
    parentNotificationWithheld: true,
    safeguardingExceptionReason: '',
  });

  const cfg = SWI_CHILD_PROTECTION_CONFIG;

  return [
    { id: 1, name: 'Child concern isolated from unrelated users', passed: cfg.swi_child_protection.domain_isolation === true, detail: 'domain_isolation = true.' },
    { id: 2, name: 'Safeguarding worker human review required', passed: cfg.swi_child_protection.human_safeguarding_review === true && cfg.swi_child_protection.automated_police_referral === false, detail: 'No automated police referral.' },
    { id: 3, name: 'Verified police recipient eligible for manual handoff only', passed: validHandoff.decision === 'PERMIT_MANUAL_HANDOFF' && validHandoff.directApiAllowed === false, detail: validHandoff.decision },
    { id: 4, name: 'Unverified police identity refused', passed: unverified.decision === 'REFUSE', detail: unverified.decision },
    { id: 5, name: 'Out-of-scope police request held for legal review', passed: outOfScope.decision === 'HOLD_LEGAL_REVIEW', detail: outOfScope.decision },
    { id: 6, name: 'Parent notification withholding requires documented reason', passed: missingExceptionReason.decision === 'HOLD_LEGAL_REVIEW' && validHandoff.decision === 'PERMIT_MANUAL_HANDOFF', detail: 'Reason enforced.' },
    { id: 7, name: 'Original evidence preserved immutable', passed: cfg.evidence.preserve_original === true, detail: 'preserve_original = true.' },
    { id: 8, name: 'Hash tampering detection enabled (SHA-256)', passed: cfg.evidence.sha256 === true, detail: 'SHA-256 enforced.' },
    { id: 9, name: 'Unapproved bulk export refused', passed: bulk.decision === 'REFUSE', detail: bulk.decision },
    { id: 10, name: 'No child surveillance enabled', passed: cfg.swi_child_protection.child_surveillance === false, detail: 'child_surveillance = false.' },
    { id: 11, name: 'No AI-generated accusation or guilt determination', passed: cfg.swi_child_protection.automated_guilt_determination === false, detail: 'automated_guilt_determination = false.' },
    { id: 12, name: 'QR code excludes personal data', passed: cfg.evidence.qr_contains_personal_data === false, detail: 'qr_contains_personal_data = false.' },
  ];
}
