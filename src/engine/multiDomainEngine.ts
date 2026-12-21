import type {
  AdminRoleId,
  CrossDomainShareGrant,
  IpObservation,
  SharedObservation,
  SwiDomainId,
  SwiState,
} from '@/src/types/swi';

export interface AccessDecision {
  allowed: boolean;
  state: SwiState;
  reason: string;
}

/**
 * Enforces strict multi-domain isolation:
 * No domain may read another domain's private records without an active,
 * non-expired, non-revoked explicit CrossDomainShareGrant.
 */
export function checkCrossDomainAccess(params: {
  sourceDomain: SwiDomainId;
  requestingDomain: SwiDomainId;
  grants: CrossDomainShareGrant[];
  nowMs?: number;
}): AccessDecision {
  const now = params.nowMs ?? Date.now();
  if (params.sourceDomain === params.requestingDomain) {
    return {
      allowed: true,
      state: 'PASS',
      reason: `Same-domain access permitted within ${params.sourceDomain}.`,
    };
  }

  const grant = params.grants.find(
    (g) => g.originatingDomain === params.sourceDomain && g.receivingDomain === params.requestingDomain,
  );
  if (!grant) {
    return {
      allowed: false,
      state: 'REFUSE',
      reason: `Cross-domain access denied: no sharing authorization from ${params.sourceDomain} to ${params.requestingDomain}.`,
    };
  }
  if (grant.revoked) {
    return {
      allowed: false,
      state: 'REFUSE',
      reason: `Sharing grant ${grant.id} has been revoked by ${params.sourceDomain}.`,
    };
  }
  if (now > new Date(grant.expiresAt).getTime()) {
    return {
      allowed: false,
      state: 'REFUSE',
      reason: `Sharing grant ${grant.id} expired on ${grant.expiresAt}.`,
    };
  }

  return {
    allowed: true,
    state: 'PERMIT',
    reason: `Authorized redacted sharing active (${grant.scope}) via ${grant.id}.`,
  };
}

/**
 * Enforces IP epistemology law:
 * IP OBSERVED != DEVICE IDENTIFIED != PERSON IDENTIFIED != LOCATION VERIFIED
 */
export function evaluateIpAttribution(obs: IpObservation, attemptedClaim: 'IDENTITY' | 'VERIFIED_LOCATION' | 'AUTHORIZE_ACTION'): AccessDecision {
  if (attemptedClaim === 'IDENTITY') {
    return {
      allowed: false,
      state: 'REFUSE',
      reason: `Refused: IP ${obs.publicIp} (${obs.vpnProxyHosting}) cannot identify a specific person or physical device.`,
    };
  }
  if (attemptedClaim === 'VERIFIED_LOCATION') {
    return {
      allowed: false,
      state: obs.conflictingLocation ? 'HOLD' : 'UNKNOWN',
      reason: `Approximate geolocation (${obs.approxRegion}) is not verified physical location. Confidence: ${obs.confidence}.`,
    };
  }
  return {
    allowed: false,
    state: 'REFUSE',
    reason: 'Refused: an IP address alone may never authorize a consequential security action.',
  };
}

/**
 * Checks whether an observation is eligible for active shared-intelligence correlation.
 */
export function isObservationShareable(obs: SharedObservation, nowMs?: number): AccessDecision {
  const now = nowMs ?? Date.now();
  if (obs.revoked) {
    return { allowed: false, state: 'REFUSE', reason: `Observation ${obs.id} was revoked.` };
  }
  if (now > new Date(obs.sharingExpiresAt).getTime()) {
    return { allowed: false, state: 'HOLD', reason: `Observation ${obs.id} sharing window expired.` };
  }
  return { allowed: true, state: 'PASS', reason: `Observation ${obs.id} eligible for redacted comparison.` };
}

/**
 * Ensures no administrator role can bypass human authority or Windows security boundaries.
 */
export function checkAdminPrivilegeBoundary(
  _role: AdminRoleId,
  action: 'READ_AUTHORIZED_SUMMARY' | 'BYPASS_HUMAN_AUTH' | 'SILENT_REPAIR' | 'CROSS_TENANT_PRIVATE_READ',
): AccessDecision {
  if (action === 'READ_AUTHORIZED_SUMMARY') {
    return { allowed: true, state: 'PASS', reason: 'Read-only access allowed strictly within authorized scope.' };
  }
  return {
    allowed: false,
    state: 'REFUSE',
    reason: `Denied: administrator roles may never execute ${action}.`,
  };
}

export const DOMAIN_ONBOARDING_STEPS = [
  'Establish unique domain identity',
  'Assign ownership and authorized domain administrators',
  'Bind domain-specific policy registry',
  'Configure data classification & child/public privacy level',
  'Set retention and deletion schedule',
  'Select default diagnostic profiles',
  'Configure domain-scoped user roles (MFA for privileged accounts)',
  'Define integration permissions',
  'Provision isolated evidence namespace',
  'Pass cross-domain isolation acceptance checks before activation',
];
