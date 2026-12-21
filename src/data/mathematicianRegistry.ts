export interface EquationRecord {
  id: string;
  domain: 'SWI_STATE' | 'AUTHORIZATION' | 'EVIDENCE' | 'LEDGER' | 'S9' | 'GEOMETRY' | 'PHYSICS';
  name: string;
  formula: string;
  variables: string;
  assumptions: string;
  limitations: string;
}

export const EQUATION_REGISTRY: EquationRecord[] = [
  {
    id: 'EQ-SWI-001',
    domain: 'SWI_STATE',
    name: 'System State Tuple',
    formula: 'B = (L, G, S, H)',
    variables: 'L: local device state, G: governance state, S: security posture, H: human authority state',
    assumptions: 'Each component is recorded separately without collapsing uncertainty.',
    limitations: 'Representation tuple only; does not collect OS telemetry by itself.',
  },
  {
    id: 'EQ-SWI-002',
    domain: 'AUTHORIZATION',
    name: 'Operation Request & Authorization Conjunction',
    formula: 'A(R) = F_bind ∧ F_runtime ∧ F_authority ∧ F_authorization ∧ F_evidence ∧ F_replay',
    variables: 'R = (D, W, A, S, E, P, H, N, T, Q)',
    assumptions: 'All 6 Boolean predicates are independently evaluated by SWI_KERNEL.',
    limitations: 'Fails closed on any missing, stale, or UNKNOWN predicate.',
  },
  {
    id: 'EQ-LEDGER-001',
    domain: 'LEDGER',
    name: 'Append-Only Hash Chain',
    formula: 'H_n = SHA256(H_{n-1} || E_n)',
    variables: 'H_{n-1}: previous record SHA-256 hex digest, E_n: serialized current event',
    assumptions: 'Records are strictly append-only; corrections are written as new linked records.',
    limitations: 'Proves integrity relative to the chain, not truthfulness of an external input.',
  },
  {
    id: 'EQ-EV-001',
    domain: 'EVIDENCE',
    name: 'Modelled Evidence Freshness Decay',
    formula: 'F(t) = exp(-λ (t - t_0))',
    variables: 'λ >= 0: configured decay coefficient (1/h), t - t_0 >= 0: evidence age (h)',
    assumptions: 'Monotonic exponential decay model with fixed λ.',
    limitations: 'Illustrative model only; cannot serve as probability of truth or authorization.',
  },
  {
    id: 'EQ-GEO-001',
    domain: 'GEOMETRY',
    name: 'Permitted Governance State Region',
    formula: 'Ω = { x ∈ [0,1]^6 | g_i(x) ≤ 0, i = 1..n }, x = (d, r, a, e, p, q)',
    variables: 'd: binding, r: runtime, a: authority, e: evidence, p: policy, q: recovery',
    assumptions: 'Explicit threshold constraints define eligibility boundaries.',
    limitations: 'Geometric proximity to Ω never grants permission to execute.',
  },
  {
    id: 'EQ-S9-008',
    domain: 'S9',
    name: 'S8 Execution Safety Predicate',
    formula: 'SAFE(A) = AUTH(A) ∧ SCOPE(A) ∧ REVERSIBLE(A) ∧ RISK_BOUNDED(A)',
    variables: 'A: requested operation',
    assumptions: 'Each predicate requires a defined implementation and evidence source.',
    limitations: 'Some OS repairs cannot guarantee full automatic rollback.',
  },
  {
    id: 'EQ-S9-009',
    domain: 'S9',
    name: 'S9 Verification Predicate',
    formula: 'VERIFIED(A) = EXECUTED(A) ∧ POSTCONDITION(A) ∧ EVIDENCE_VALID(A)',
    variables: 'A: executed operation',
    assumptions: 'Post-condition is measured after execution, not inferred from exit code 0 alone.',
    limitations: 'Covers only the specific post-conditions actually re-tested.',
  },
  {
    id: 'EQ-PHY-001',
    domain: 'PHYSICS',
    name: 'Electrical Power',
    formula: 'P = V · I',
    variables: 'V: voltage (V), I: current (A), P: power (W)',
    assumptions: 'DC or RMS resistive-equivalent measurement.',
    limitations: 'Requires real sensor telemetry; otherwise estimated/theoretical only.',
  },
  {
    id: 'EQ-PHY-002',
    domain: 'PHYSICS',
    name: 'Energy Over Time',
    formula: 'E = P · t',
    variables: 'P: power (W), t: duration (h or s), E: energy (Wh or J)',
    assumptions: 'Constant average power over interval t.',
    limitations: 'Dynamic CPU/GPU loads vary rapidly across time.',
  },
  {
    id: 'EQ-PHY-003',
    domain: 'PHYSICS',
    name: 'Thermal Resistance',
    formula: 'R_θ = ΔT / P',
    variables: 'ΔT: temperature rise (°C), P: dissipated power (W), R_θ: thermal resistance (°C/W)',
    assumptions: 'Steady-state heat transfer.',
    limitations: 'Transient thermal spikes and fan curves violate steady-state assumptions.',
  },
  {
    id: 'EQ-PHY-004',
    domain: 'PHYSICS',
    name: 'Constant-Hazard Reliability',
    formula: 'R(t) = exp(-λ t)',
    variables: 'λ: failure rate (1/h), t: operating time (h), R(t): survival probability',
    assumptions: 'Memoryless exponential life distribution (constant failure rate).',
    limitations: 'Does not model wear-out or infant-mortality failure phases.',
  },
];

export const GEOMETRY_MODELS = {
  version: '1.0.0',
  state_space: {
    vector: ['d_device_binding', 'r_runtime_integrity', 'a_human_authority', 'e_evidence_sufficiency', 'p_policy_compliance', 'q_recovery_readiness'],
    domain: '[0, 1]^6',
    permitted_region: 'Ω = { x | g_i(x) <= 0 }',
    non_implication: 'PROXIMITY_TO_OMEGA != PERMIT',
  },
  topics: [
    'Cartesian coordinates and multidimensional state spaces',
    'Vectors, matrices and linear transformations',
    'Graph theory and dependency/network relationships',
    'Topology and connected components',
    'Geometric boundaries and permissible regions',
    'Distance, proximity and spatial uncertainty',
    'State-space trajectories and decision boundaries',
  ],
};

export const PHYSICS_MODELS = {
  version: '1.0.0',
  measurement_discipline: 'MEASURED != ESTIMATED != THEORETICAL',
  models: [
    { id: 'power', name: 'Electrical Power', formula: 'P = V * I', units: 'W' },
    { id: 'energy', name: 'Energy', formula: 'E = P * t', units: 'Wh' },
    { id: 'thermal_resistance', name: 'Thermal Resistance', formula: 'R_theta = delta_T / P', units: '°C/W' },
    { id: 'reliability', name: 'Reliability (Constant Hazard)', formula: 'R(t) = exp(-lambda * t)', units: 'unitless [0,1]' },
  ],
};

export const MATHEMATICIAN_PERMISSIONS = [
  { capability: 'View all SWI equations', permission: 'Yes' },
  { capability: 'Inspect mathematical assumptions', permission: 'Yes' },
  { capability: 'Run simulations', permission: 'Yes, isolated' },
  { capability: 'Generate test vectors', permission: 'Yes' },
  { capability: 'Inspect device evidence', permission: 'Scoped, read-only' },
  { capability: 'Verify hashes and ledger calculations', permission: 'Yes' },
  { capability: 'Propose mathematical changes', permission: 'Yes' },
  { capability: 'Change kernel mathematics', permission: 'Requires reviewed release' },
  { capability: 'Authorize device repairs', permission: 'No' },
  { capability: 'Override S9', permission: 'No' },
];

export const MATHEMATICAL_MODELS_SCHEMA = {
  $schema: 'https://json-schema.org/draft/2020-12/schema',
  title: 'SWI Mathematical Models Registry',
  type: 'object',
  required: ['version', 'provenance', 'equations', 'invariants', 'permissions'],
  properties: {
    version: { type: 'string' },
    provenance: { type: 'string' },
    invariants: {
      type: 'array',
      items: { type: 'string' },
    },
    permissions: {
      type: 'object',
      properties: {
        authorize_device_repairs: { const: false },
        override_s9: { const: false },
      },
    },
  },
};
