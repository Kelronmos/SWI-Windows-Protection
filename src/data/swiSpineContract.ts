import type { AgentConnectionState, AgentHealthResponse } from '@/src/types/swi';

export const SWI_SPINE_INTEGRATION_CONTRACT = {
  swi_assistance: {
    joe: {
      enabled: true,
      role: 'HUMAN_AUTHORITY_ASSISTANT',
      device_binding_required: true,
      may_recommend: true,
      may_explain: true,
      may_authorize: false,
      may_execute_directly: false,
    },
    alita: {
      enabled: true,
      role: 'DEVICE_INTEGRITY_ASSISTANT',
      device_binding_required: true,
      may_monitor: true,
      may_assess: true,
      may_recommend: true,
      may_override_kernel: false,
      may_execute_directly: false,
    },
  },
  integrations: {
    hostinger: {
      enabled: true,
      authentication: 'SECURE_SERVER_SIDE',
      deployment_authority: 'EXPLICIT_APPROVAL',
      secret_storage: 'EXTERNAL_SECRET_STORE',
      access_default: 'ADMIN_ONLY',
      exposed_to_device_agent: false,
    },
    github: {
      enabled: true,
      authentication: 'OAUTH_OR_SCOPED_TOKEN',
      repository_scope: 'EXPLICITLY_SELECTED',
      push_authority: 'EXPLICIT_APPROVAL',
      secret_storage: 'EXTERNAL_SECRET_STORE',
      access_default: 'ADMIN_ONLY',
      exposed_to_device_agent: false,
    },
  },
  swi_governance: {
    flow_bind: true,
    runtime_match: true,
    human_authority_bound: true,
    authorization_valid: true,
    evidence_sufficient: true,
    replay_valid: true,
  },
  execution: {
    unapproved_deployment: 'REFUSE',
    unapproved_git_push: 'REFUSE',
    unapproved_device_repair: 'REFUSE',
    diagnostic_data_cloud_upload: 'REFUSE',
  },
} as const;

export interface CollaborationSituation {
  id: string;
  situation: string;
  joeAction: string;
  alitaAction: string;
  kernelBoundary: string;
}

export const JOE_ALITA_SITUATIONS: CollaborationSituation[] = [
  {
    id: 'device_instability',
    situation: 'Device instability',
    joeAction: 'Explains user-facing impact, downtime trade-offs, and safe diagnostic options in plain language.',
    alitaAction: 'Collects real hardware, OS build, memory, service, and storage evidence via the paired agent.',
    kernelBoundary: 'Read-only evidence collection only; no repair executes without explicit human approval.',
  },
  {
    id: 'suspicious_config',
    situation: 'Suspicious configuration',
    joeAction: 'Advises the owner on what the setting means and flags potential false positives before any change.',
    alitaAction: 'Checks configuration integrity against documented Windows Defender and Firewall policies.',
    kernelBoundary: 'Unknown files, processes, or settings are never auto-deleted, terminated, or disabled.',
  },
  {
    id: 'repair_request',
    situation: 'Repair request',
    joeAction: 'Explains consequences, elevation requirements, and rollback limits before the user types AUTHORIZE.',
    alitaAction: 'Validates runtime binding, policy mapping, nonce freshness, and execution safety.',
    kernelBoundary: 'Kernel refuses execution unless all 6 SWI gates and explicit human confirmation pass.',
  },
  {
    id: 'repair_failure',
    situation: 'Repair failure',
    joeAction: 'Summarizes why the command exited with an error and recommends conservative next steps.',
    alitaAction: 'Inspects recovery state and records the failed exit code and output hash locally.',
    kernelBoundary: 'Marks status FAILED — never retries blindly or reports false success.',
  },
  {
    id: 'unknown_operation',
    situation: 'Unknown operation',
    joeAction: 'States clearly what is unknown or unmapped and requests human review or more evidence.',
    alitaAction: 'Blocks execution at the microkernel capability boundary.',
    kernelBoundary: 'Unmapped operations strictly return REFUSE (POLICY_NOT_MAPPED).',
  },
  {
    id: 'successful_repair',
    situation: 'Successful repair',
    joeAction: 'Explains the verified outcome clearly and summarizes what changed on the device.',
    alitaAction: 'Repeats the relevant read-only check to confirm the post-repair device state.',
    kernelBoundary: 'Reports VERIFIED only after post-operation verification passes with a recorded hash.',
  },
];

export function validateSpineContractInvariants(): {
  valid: boolean;
  violations: string[];
} {
  const c = SWI_SPINE_INTEGRATION_CONTRACT;
  const violations: string[] = [];

  if (c.swi_assistance.joe.may_authorize !== false) violations.push('JOE must not authorize operations.');
  if (c.swi_assistance.joe.may_execute_directly !== false) violations.push('JOE must not execute directly.');
  if (c.swi_assistance.alita.may_override_kernel !== false) violations.push('ALITA must not override SWI kernel.');
  if (c.swi_assistance.alita.may_execute_directly !== false) violations.push('ALITA must not execute directly.');
  if (c.integrations.hostinger.exposed_to_device_agent !== false) violations.push('Hostinger credentials must never reach the device agent.');
  if (c.integrations.github.exposed_to_device_agent !== false) violations.push('GitHub credentials must never reach the device agent.');
  if (c.execution.unapproved_deployment !== 'REFUSE') violations.push('Unapproved deployment must be REFUSE.');
  if (c.execution.unapproved_git_push !== 'REFUSE') violations.push('Unapproved git push must be REFUSE.');
  if (c.execution.diagnostic_data_cloud_upload !== 'REFUSE') violations.push('Cloud diagnostic upload must be REFUSE.');

  return { valid: violations.length === 0, violations };
}

export function buildLiveAssistantAssessment(
  agentState: AgentConnectionState,
  agentHealth: AgentHealthResponse | null,
  liveRecordCount: number,
): {
  joeBrief: string;
  alitaBrief: string;
  bindingStatus: 'VERIFIED' | 'NOT_OBSERVABLE';
} {
  if (agentState !== 'PAIRED_VERIFIED' || !agentHealth) {
    return {
      bindingStatus: 'NOT_OBSERVABLE',
      joeBrief:
        'No Windows device agent is paired right now. I can explain SWI rules, review reports, and prepare you before authorizing repairs—but I will not pretend to diagnose your computer until the local agent connects.',
      alitaBrief:
        'Runtime binding is UNBOUND (NOT_OBSERVABLE). All direct device execution requests remain blocked until a local Windows agent pairs on 127.0.0.1 and passes SWI microkernel checks.',
    };
  }

  return {
    bindingStatus: 'VERIFIED',
    joeBrief: `Bound to ${agentHealth.hostname} (${agentHealth.deviceId}). You have ${liveRecordCount} local execution record(s) in this session. Consequential repairs require your explicit confirmation—I can explain consequences but cannot click authorize for you.`,
    alitaBrief: `Local runtime verified (${agentHealth.platform} ${agentHealth.osVersion}, ${agentHealth.architecture}). Data transmission is ${agentHealth.dataTransmission}. ${agentHealth.supportedDiagnostics.length} read-only diagnostic(s) and ${agentHealth.supportedRepairs.length} allowlisted repair(s) registered under SWI kernel enforcement.`,
  };
}
