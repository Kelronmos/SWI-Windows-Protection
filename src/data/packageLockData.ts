import { sha256Hex } from '@/src/engine/crypto';

export const SWI_PACKAGE_LOCK = {
  package: 'SWI-WINDOWS-INTEGRITY-RECOVERY',
  version: '0.1.0',
  release_channel: 'PROTOTYPE',
  target: 'WINDOWS_11',
  architecture: 'LOCAL_FIRST',
  network_dependency: false,
  data_residency: 'LOCAL_DEVICE',
  kernel: {
    name: 'SWI_KERNEL',
    version: '0.1.0',
    execution_authority: 'GOVERNANCE_ONLY',
  },
  microkernel: {
    name: 'SWI_MICROKERNEL',
    version: '0.1.0',
    trusted_core: true,
    privilege_escalation: false,
    untrusted_modules_isolated: true,
  },
  windows_integration: {
    modify_windows_kernel: false,
    unsigned_driver_loading: false,
    bypass_security_controls: false,
    documented_interfaces_only: true,
  },
  governance: {
    flow_bind: true,
    runtime_match: true,
    human_authority_bound: true,
    authorization_valid: true,
    evidence_sufficient: true,
    replay_valid: true,
  },
  execution: {
    automatic_repair: false,
    human_confirmation_required: true,
    rollback_required_where_supported: true,
    unmapped_operations: 'REFUSE',
  },
  integrity: {
    manifest_signature_required: true,
    sha256_inventory_required: true,
    dependency_lock_required: true,
    tamper_detection_required: true,
  },
  release: {
    tested: false,
    proven: false,
    sealed: false,
    production_authorized: false,
    microsoft_endorsed: false,
  },
} as const;

export const SWI_JSON_SCHEMAS: Record<string, object> = {
  'device-binding.schema.json': {
    $schema: 'https://json-schema.org/draft/2020-12/schema',
    title: 'SWI Local Device Binding',
    type: 'object',
    required: ['binding_id', 'device_id', 'runtime_id', 'os_version', 'device_key', 'binding_status', 'network_dependency', 'data_residency', 'authority', 'production_status'],
    properties: {
      network_dependency: { const: false },
      data_residency: { const: 'LOCAL_DEVICE' },
      authority: { enum: ['NOT_GRANTED', 'SCOPED_ONLY'] },
      production_status: { const: 'NOT_AUTHORIZED' },
    },
  },
  'operation-request.schema.json': {
    $schema: 'https://json-schema.org/draft/2020-12/schema',
    title: 'SWI Operation Request Tuple R=(D,W,A,S,E,P,H,N,T,Q)',
    type: 'object',
    required: ['D_deviceId', 'W_workflowId', 'A_actionId', 'S_scope', 'E_evidenceIds', 'P_policyId', 'N_nonce', 'T_expiresAtMs', 'Q_recoverable'],
  },
  'governance-decision.schema.json': {
    $schema: 'https://json-schema.org/draft/2020-12/schema',
    title: 'SWI Kernel Governance Decision',
    type: 'object',
    required: ['decisionId', 'requestDigest', 'executePermitted', 'finalState', 'gates', 'decidedAt'],
    properties: {
      finalState: { enum: ['PASS', 'PENDING', 'UNKNOWN', 'FAIL', 'HOLD', 'REFUSE', 'PERMIT'] },
    },
  },
  'evidence-record.schema.json': {
    $schema: 'https://json-schema.org/draft/2020-12/schema',
    title: 'SWI Tamper-Evident Evidence Record',
    type: 'object',
    required: ['id', 'sequence', 'timestamp', 'eventType', 'module', 'origin', 'prevHash', 'entryHash'],
  },
  'repair-plan.schema.json': {
    $schema: 'https://json-schema.org/draft/2020-12/schema',
    title: 'SWI Allowlisted Repair Plan',
    type: 'object',
    required: ['id', 'title', 'requiredPrivilege', 'mappedPolicyIds', 'rollbackSupported', 'consequential'],
  },
  'package-lock.schema.json': {
    $schema: 'https://json-schema.org/draft/2020-12/schema',
    title: 'SWI Package Lock Manifest',
    type: 'object',
    required: ['package', 'version', 'kernel', 'microkernel', 'windows_integration', 'governance', 'execution', 'integrity', 'release'],
    properties: {
      windows_integration: {
        type: 'object',
        properties: {
          modify_windows_kernel: { const: false },
          unsigned_driver_loading: { const: false },
          bypass_security_controls: { const: false },
        },
      },
    },
  },
};

export async function generateSha256SumsManifest(): Promise<string> {
  const artifacts: Array<[string, string]> = [
    ['swi-package.lock.json', JSON.stringify(SWI_PACKAGE_LOCK, null, 2)],
    ...Object.entries(SWI_JSON_SCHEMAS).map(([name, schema]): [string, string] => [
      `schemas/${name}`,
      JSON.stringify(schema, null, 2),
    ]),
  ];
  const lines: string[] = [];
  for (const [path, content] of artifacts) {
    const hash = await sha256Hex(content);
    lines.push(`${hash}  ${path}`);
  }
  return `${lines.join('\n')}\n`;
}

export function validatePackageLockInvariants(lock: typeof SWI_PACKAGE_LOCK | Record<string, unknown>): {
  valid: boolean;
  violations: string[];
} {
  const violations: string[] = [];
  const l = lock as typeof SWI_PACKAGE_LOCK;
  if (l.windows_integration?.modify_windows_kernel !== false) {
    violations.push('windows_integration.modify_windows_kernel must be false.');
  }
  if (l.windows_integration?.unsigned_driver_loading !== false) {
    violations.push('windows_integration.unsigned_driver_loading must be false.');
  }
  if (l.windows_integration?.bypass_security_controls !== false) {
    violations.push('windows_integration.bypass_security_controls must be false.');
  }
  if (l.microkernel?.privilege_escalation !== false) {
    violations.push('microkernel.privilege_escalation must be false.');
  }
  if (l.execution?.automatic_repair !== false) {
    violations.push('execution.automatic_repair must be false.');
  }
  if (l.execution?.unmapped_operations !== 'REFUSE') {
    violations.push('execution.unmapped_operations must be REFUSE.');
  }
  return { valid: violations.length === 0, violations };
}
