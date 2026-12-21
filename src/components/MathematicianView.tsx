import { useState } from 'react';
import {
  Activity,
  Box,
  Calculator,
  Download,
  Lock,
  RotateCcw,
  Shield,
} from 'lucide-react';
import {
  EQUATION_REGISTRY,
  GEOMETRY_MODELS,
  MATHEMATICAL_MODELS_SCHEMA,
  MATHEMATICIAN_PERMISSIONS,
  PHYSICS_MODELS,
} from '@/src/data/mathematicianRegistry';
import { buildZipBlob, triggerBlobDownload } from '@/src/engine/crypto';

type MathTab = 'foundations' | 'geometry' | 'physics' | 's9' | 'registry' | 'permissions';

export function MathematicianView() {
  const [tab, setTab] = useState<MathTab>('foundations');

  // Evidence Freshness Explorer: F(t) = exp(-lambda * t)
  const [ageHours, setAgeHours] = useState(10);
  const [decayLambda, setDecayLambda] = useState(0.05);
  const freshnessPct = Math.exp(-decayLambda * ageHours) * 100;

  // Geometry State-Space Explorer: x = (d, r, a, e, p, q) in [0,1]^6
  const [vec, setVec] = useState({ d: 1, r: 1, a: 0, e: 0.7, p: 1, q: 0.8 });
  const threshold = 0.8;
  const insideOmega =
    vec.d >= threshold &&
    vec.r >= threshold &&
    vec.a >= threshold &&
    vec.e >= threshold &&
    vec.p >= threshold &&
    vec.q >= threshold;
  const euclideanDistToGoal = Math.sqrt(
    (1 - vec.d) ** 2 +
      (1 - vec.r) ** 2 +
      (1 - vec.a) ** 2 +
      (1 - vec.e) ** 2 +
      (1 - vec.p) ** 2 +
      (1 - vec.q) ** 2,
  );

  // Physics Lab Calculators
  const [volts, setVolts] = useState(19.5);
  const [amps, setAmps] = useState(2.3);
  const [durationH, setDurationH] = useState(2);
  const [deltaT, setDeltaT] = useState(35);
  const [hazardLambda, setHazardLambda] = useState(0.0005);
  const [opHours, setOpHours] = useState(1000);

  const powerW = volts * amps;
  const energyWh = powerW * durationH;
  const thermalR = powerW > 0 ? deltaT / powerW : 0;
  const reliabilityPct = Math.exp(-hazardLambda * opHours) * 100;

  const handleExportZip = () => {
    const csvRows = [
      'id,domain,name,formula,assumptions,limitations',
      ...EQUATION_REGISTRY.map(
        (e) =>
          `"${e.id}","${e.domain}","${e.name}","${e.formula.replace(/"/g, '""')}","${e.assumptions.replace(/"/g, '""')}","${e.limitations.replace(/"/g, '""')}"`,
      ),
    ].join('\n');

    const mdBrief = `# SWI Mathematician Account — Export Brief\n\nAccount Role: READ-ONLY / ISOLATED ANALYSIS (authorize_device_repairs = false, override_s9 = false).\n\n## Core Equations\n${EQUATION_REGISTRY.map((e) => `- **${e.id} (${e.name}):** \`${e.formula}\` — ${e.limitations}`).join('\n')}\n`;

    const zip = buildZipBlob([
      { filename: 'mathematical-models.schema.json', content: JSON.stringify(MATHEMATICAL_MODELS_SCHEMA, null, 2) },
      { filename: 'equation-registry.json', content: JSON.stringify(EQUATION_REGISTRY, null, 2) },
      { filename: 'geometry-models.json', content: JSON.stringify(GEOMETRY_MODELS, null, 2) },
      { filename: 'physics-models.json', content: JSON.stringify(PHYSICS_MODELS, null, 2) },
      { filename: 'equations.csv', content: csvRows },
      { filename: 'MATHEMATICIAN-BRIEF.md', content: mdBrief },
    ]);
    triggerBlobDownload(zip, 'swi-mathematician-models-v1.0.0.zip');
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-slate-900 dark:text-slate-100">
            SWI Mathematician Account
          </h1>
          <p className="mt-1 max-w-2xl text-sm text-slate-600 dark:text-slate-400">
            Technical read-only analysis workspace exposing the equations, geometry, physics, and formal S9 predicates of SWI. Cannot authorize device repairs or override S9.
          </p>
        </div>
        <button
          type="button"
          onClick={handleExportZip}
          className="inline-flex items-center gap-1.5 rounded-md bg-[#0F4C81] px-4 py-2 text-xs font-semibold text-white hover:bg-[#0c3d68] whitespace-nowrap"
        >
          <Download className="h-3.5 w-3.5" aria-hidden="true" />
          Export Models ZIP
        </button>
      </div>

      {/* Strict Permission Notice */}
      <div className="flex flex-wrap items-center gap-2 rounded-lg border border-slate-200 bg-white px-4 py-2.5 font-mono text-[11px] text-slate-600 dark:border-slate-800 dark:bg-slate-900 dark:text-slate-400">
        <Lock className="h-3.5 w-3.5 text-[#0F4C81] dark:text-sky-400" aria-hidden="true" />
        <span>ROLE: MATHEMATICIAN_READONLY</span>
        <span>·</span>
        <span>AUTHORIZE_REPAIRS: NO</span>
        <span>·</span>
        <span>OVERRIDE_S9: NO</span>
        <span>·</span>
        <span>SIMULATIONS: ISOLATED</span>
      </div>

      {/* Tabs */}
      <div className="flex flex-wrap gap-1.5 border-b border-slate-200 pb-2 dark:border-slate-800" role="tablist">
        {([
          ['foundations', '1 · Foundations', Calculator],
          ['geometry', '2 · Geometry Lab', Box],
          ['physics', '3 · Physics Lab', Activity],
          ['s9', '4 · S9 Math Lab', Shield],
          ['registry', '5 · Equation Registry', Calculator],
          ['permissions', '6 · Permissions & Exports', Lock],
        ] as Array<[MathTab, string, typeof Calculator]>).map(([id, label, Icon]) => (
          <button
            key={id}
            type="button"
            role="tab"
            aria-selected={tab === id}
            onClick={() => setTab(id)}
            className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-semibold transition-colors whitespace-nowrap ${
              tab === id
                ? 'bg-[#0F4C81] text-white'
                : 'text-slate-600 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800'
            }`}
          >
            <Icon className="h-3.5 w-3.5" aria-hidden="true" />
            <span>{label}</span>
          </button>
        ))}
      </div>

      {/* 1. Foundations & Evidence Freshness Explorer */}
      {tab === 'foundations' && (
        <div className="grid gap-6 lg:grid-cols-2">
          <section className="rounded-lg border border-slate-200 bg-white p-5 text-xs dark:border-slate-800 dark:bg-slate-900">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Core SWI Decision Equations</h2>
            <div className="mt-3 space-y-2.5 font-mono text-[11px] text-slate-800 dark:text-slate-200">
              <div className="rounded border border-slate-200 bg-slate-50 p-3 dark:border-slate-800 dark:bg-slate-950">
                <div className="text-[10px] text-slate-500">System State</div>
                B = (L, G, S, H)
              </div>
              <div className="rounded border border-slate-200 bg-slate-50 p-3 dark:border-slate-800 dark:bg-slate-950">
                <div className="text-[10px] text-slate-500">Operation Tuple</div>
                R = (D, W, A, S, E, P, H, N, T, Q)
              </div>
              <div className="rounded border border-slate-200 bg-slate-50 p-3 dark:border-slate-800 dark:bg-slate-950">
                <div className="text-[10px] text-slate-500">Authorization Conjunction</div>
                A(R) = F_bind ∧ F_runtime ∧ F_authority ∧ F_authorization ∧ F_evidence ∧ F_replay
              </div>
              <div className="rounded border border-slate-200 bg-slate-50 p-3 text-amber-900 dark:border-slate-800 dark:bg-slate-950 dark:text-amber-300">
                UNKNOWN ≠ FALSE · MATCH ≠ PERMIT ≠ EXECUTE · TESTED ≠ PROVEN ≠ SEALED
              </div>
            </div>
          </section>

          <section className="rounded-lg border border-slate-200 bg-white p-5 text-xs dark:border-slate-800 dark:bg-slate-900">
            <div className="flex items-center justify-between gap-2">
              <div>
                <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">SWI Evidence Freshness Explorer</h2>
                <p className="text-slate-500">Illustrative exponential decay model; time unit is hours.</p>
              </div>
              <button
                type="button"
                onClick={() => {
                  setAgeHours(10);
                  setDecayLambda(0.05);
                }}
                className="inline-flex items-center gap-1 rounded border border-slate-300 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200"
              >
                <RotateCcw className="h-3 w-3" aria-hidden="true" />
                Reset
              </button>
            </div>

            <div className="mt-4 space-y-4">
              <div>
                <div className="flex justify-between font-medium text-slate-700 dark:text-slate-300">
                  <label htmlFor="ev-age">Evidence age (t)</label>
                  <span className="font-mono tabular-nums">{ageHours} h</span>
                </div>
                <input
                  id="ev-age"
                  type="range"
                  min={0}
                  max={72}
                  step={1}
                  value={ageHours}
                  onChange={(e) => setAgeHours(Number(e.target.value))}
                  className="mt-1 w-full accent-[#0F4C81]"
                />
              </div>

              <div>
                <div className="flex justify-between font-medium text-slate-700 dark:text-slate-300">
                  <label htmlFor="ev-lambda">Decay coefficient (λ)</label>
                  <span className="font-mono tabular-nums">{decayLambda.toFixed(2)}</span>
                </div>
                <input
                  id="ev-lambda"
                  type="range"
                  min={0.01}
                  max={0.5}
                  step={0.01}
                  value={decayLambda}
                  onChange={(e) => setDecayLambda(Number(e.target.value))}
                  className="mt-1 w-full accent-[#0F4C81]"
                />
              </div>

              <div className="rounded-md border border-slate-200 bg-slate-50 p-4 text-center dark:border-slate-800 dark:bg-slate-950">
                <div className="font-mono text-3xl font-bold tabular-nums text-[#0F4C81] dark:text-sky-400">
                  {freshnessPct.toFixed(2)}%
                </div>
                <div className="mt-1 font-medium text-slate-700 dark:text-slate-300">Modelled freshness</div>
                <p className="mt-2 text-[11px] text-slate-500">
                  Formula: F(t) = exp(−λt). This is NOT a measured probability that evidence is correct and cannot authorize an operation.
                </p>
              </div>
            </div>
          </section>
        </div>
      )}

      {/* 2. Geometry Lab */}
      {tab === 'geometry' && (
        <section className="rounded-lg border border-slate-200 bg-white p-5 text-xs dark:border-slate-800 dark:bg-slate-900">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            6D Governance State-Space Constraint Explorer — Ω = &#123; x | g_i(x) ≤ 0 &#125;
          </h2>
          <p className="mt-1 text-slate-500">
            Adjust vector x = (d, r, a, e, p, q) in [0, 1]^6. Proximity to Ω NEVER equals permission.
          </p>

          <div className="mt-4 grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
            {([
              ['d', 'd · Device binding'],
              ['r', 'r · Runtime integrity'],
              ['a', 'a · Human authority'],
              ['e', 'e · Evidence sufficiency'],
              ['p', 'p · Policy compliance'],
              ['q', 'q · Recovery readiness'],
            ] as Array<[keyof typeof vec, string]>).map(([k, label]) => (
              <div key={k}>
                <div className="flex justify-between font-medium text-slate-700 dark:text-slate-300">
                  <span>{label}</span>
                  <span className="font-mono tabular-nums">{vec[k].toFixed(2)}</span>
                </div>
                <input
                  type="range"
                  min={0}
                  max={1}
                  step={0.05}
                  value={vec[k]}
                  onChange={(e) => setVec((prev) => ({ ...prev, [k]: Number(e.target.value) }))}
                  className="mt-1 w-full accent-[#0F4C81]"
                />
              </div>
            ))}
          </div>

          <div className="mt-5 flex flex-wrap items-center justify-between gap-4 rounded-md border border-slate-200 bg-slate-50 p-4 dark:border-slate-800 dark:bg-slate-950">
            <div>
              <div className="text-slate-500">Euclidean distance to ideal state (1,1,1,1,1,1)</div>
              <div className="font-mono text-xl font-bold tabular-nums text-slate-900 dark:text-slate-100">
                {euclideanDistToGoal.toFixed(3)}
              </div>
            </div>
            <div className="text-right">
              <div className="text-slate-500">All constraints ≥ {threshold.toFixed(1)}?</div>
              <span
                className={`mt-1 inline-block rounded border px-2.5 py-0.5 font-mono text-[11px] font-bold ${
                  insideOmega
                    ? 'border-emerald-300 bg-emerald-50 text-emerald-900 dark:border-emerald-800 dark:bg-emerald-950/40 dark:text-emerald-200'
                    : 'border-amber-300 bg-amber-50 text-amber-900 dark:border-amber-800 dark:bg-amber-950/40 dark:text-amber-200'
                }`}
              >
                {insideOmega ? 'ELIGIBLE (STILL NOT PERMIT)' : 'OUTSIDE Ω (BLOCKED)'}
              </span>
            </div>
          </div>
        </section>
      )}

      {/* 3. Physics Lab */}
      {tab === 'physics' && (
        <section className="space-y-4 rounded-lg border border-slate-200 bg-white p-5 text-xs dark:border-slate-800 dark:bg-slate-900">
          <div>
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Hardware Physics &amp; Reliability Lab (Theoretical Model — Not Live Sensor Data)
            </h2>
            <p className="mt-0.5 text-slate-500">
              Strictly separates MEASURED values from ESTIMATES and THEORETICAL predictions.
            </p>
          </div>
          <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-4">
            <div className="rounded-md border border-slate-200 bg-slate-50 p-3.5 dark:border-slate-800 dark:bg-slate-950">
              <div className="font-semibold text-slate-900 dark:text-slate-100">Power (P = V·I)</div>
              <div className="mt-2 space-y-1.5">
                <input type="number" step="0.1" value={volts} onChange={(e) => setVolts(Number(e.target.value))} aria-label="Voltage" className="w-full rounded border border-slate-300 bg-white px-2 py-1 font-mono dark:border-slate-700 dark:bg-slate-900" />
                <input type="number" step="0.1" value={amps} onChange={(e) => setAmps(Number(e.target.value))} aria-label="Current" className="w-full rounded border border-slate-300 bg-white px-2 py-1 font-mono dark:border-slate-700 dark:bg-slate-900" />
              </div>
              <div className="mt-2 font-mono text-lg font-bold tabular-nums text-[#0F4C81] dark:text-sky-400">{powerW.toFixed(2)} W</div>
            </div>

            <div className="rounded-md border border-slate-200 bg-slate-50 p-3.5 dark:border-slate-800 dark:bg-slate-950">
              <div className="font-semibold text-slate-900 dark:text-slate-100">Energy (E = P·t)</div>
              <div className="mt-2">
                <input type="number" step="0.5" value={durationH} onChange={(e) => setDurationH(Number(e.target.value))} aria-label="Duration hours" className="w-full rounded border border-slate-300 bg-white px-2 py-1 font-mono dark:border-slate-700 dark:bg-slate-900" />
              </div>
              <div className="mt-2 font-mono text-lg font-bold tabular-nums text-[#0F4C81] dark:text-sky-400">{energyWh.toFixed(2)} Wh</div>
            </div>

            <div className="rounded-md border border-slate-200 bg-slate-50 p-3.5 dark:border-slate-800 dark:bg-slate-950">
              <div className="font-semibold text-slate-900 dark:text-slate-100">Thermal Resistance (ΔT / P)</div>
              <div className="mt-2">
                <input type="number" step="1" value={deltaT} onChange={(e) => setDeltaT(Number(e.target.value))} aria-label="Delta T Celsius" className="w-full rounded border border-slate-300 bg-white px-2 py-1 font-mono dark:border-slate-700 dark:bg-slate-900" />
              </div>
              <div className="mt-2 font-mono text-lg font-bold tabular-nums text-[#0F4C81] dark:text-sky-400">{thermalR.toFixed(3)} °C/W</div>
            </div>

            <div className="rounded-md border border-slate-200 bg-slate-50 p-3.5 dark:border-slate-800 dark:bg-slate-950">
              <div className="font-semibold text-slate-900 dark:text-slate-100">Reliability R(t)=e^(−λt)</div>
              <div className="mt-2 space-y-1.5">
                <input type="number" step="0.0001" value={hazardLambda} onChange={(e) => setHazardLambda(Number(e.target.value))} aria-label="Failure rate lambda" className="w-full rounded border border-slate-300 bg-white px-2 py-1 font-mono dark:border-slate-700 dark:bg-slate-900" />
                <input type="number" step="100" value={opHours} onChange={(e) => setOpHours(Number(e.target.value))} aria-label="Operating hours" className="w-full rounded border border-slate-300 bg-white px-2 py-1 font-mono dark:border-slate-700 dark:bg-slate-900" />
              </div>
              <div className="mt-2 font-mono text-lg font-bold tabular-nums text-[#0F4C81] dark:text-sky-400">{reliabilityPct.toFixed(2)}%</div>
            </div>
          </div>
        </section>
      )}

      {/* 4. S9 Math Lab */}
      {tab === 's9' && (
        <section className="space-y-4 rounded-lg border border-slate-200 bg-white p-5 text-xs dark:border-slate-800 dark:bg-slate-900">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">S9 Formal Safety &amp; Verification Predicates</h2>
          <div className="grid gap-4 md:grid-cols-2">
            <div className="rounded-md border border-slate-200 bg-slate-50 p-4 dark:border-slate-800 dark:bg-slate-950">
              <div className="font-mono font-bold text-[#0F4C81] dark:text-sky-400">S8 — Execution Safety</div>
              <div className="mt-2 font-mono text-[11px]">
                SAFE(A) = AUTH(A) ∧ SCOPE(A) ∧ REVERSIBLE(A) ∧ RISK_BOUNDED(A)
              </div>
              <p className="mt-2 text-slate-600 dark:text-slate-400">
                Illustrative formalization. Each predicate requires a concrete implementation and evidence source.
              </p>
            </div>
            <div className="rounded-md border border-slate-200 bg-slate-50 p-4 dark:border-slate-800 dark:bg-slate-950">
              <div className="font-mono font-bold text-[#0F4C81] dark:text-sky-400">S9 — Post-Execution Verification</div>
              <div className="mt-2 font-mono text-[11px]">
                VERIFIED(A) = EXECUTED(A) ∧ POSTCONDITION(A) ∧ EVIDENCE_VALID(A)
              </div>
              <p className="mt-2 text-slate-600 dark:text-slate-400">
                A successful command exit code alone is NOT sufficient proof of successful repair.
              </p>
            </div>
          </div>
        </section>
      )}

      {/* 5. Equation Registry */}
      {tab === 'registry' && (
        <section className="rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-200 text-slate-500 dark:border-slate-800 dark:text-slate-400">
                <tr>
                  <th className="px-4 py-2.5 font-medium">ID</th>
                  <th className="px-4 py-2.5 font-medium">Name</th>
                  <th className="px-4 py-2.5 font-medium">Formula</th>
                  <th className="px-4 py-2.5 font-medium">Assumptions / Limitations</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {EQUATION_REGISTRY.map((eq) => (
                  <tr key={eq.id}>
                    <td className="px-4 py-2.5 font-mono font-semibold text-[#0F4C81] dark:text-sky-400 whitespace-nowrap">{eq.id}</td>
                    <td className="px-4 py-2.5 font-semibold text-slate-900 dark:text-slate-100">{eq.name}</td>
                    <td className="px-4 py-2.5 font-mono text-[11px] text-slate-700 dark:text-slate-300">{eq.formula}</td>
                    <td className="px-4 py-2.5 text-slate-500">{eq.assumptions} · Limit: {eq.limitations}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {/* 6. Permissions */}
      {tab === 'permissions' && (
        <section className="rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
          <div className="border-b border-slate-200 px-5 py-3.5 dark:border-slate-800">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">SWI Mathematician Account Permissions</h2>
          </div>
          <div className="divide-y divide-slate-200 text-xs dark:divide-slate-800">
            {MATHEMATICIAN_PERMISSIONS.map((row) => (
              <div key={row.capability} className="flex items-center justify-between gap-3 px-5 py-2.5">
                <span className="text-slate-700 dark:text-slate-300">{row.capability}</span>
                <span
                  className={`font-mono font-semibold ${
                    row.permission === 'No'
                      ? 'text-red-700 dark:text-red-400'
                      : row.permission === 'Yes'
                      ? 'text-emerald-700 dark:text-emerald-400'
                      : 'text-amber-700 dark:text-amber-400'
                  }`}
                >
                  {row.permission}
                </span>
              </div>
            ))}
          </div>
        </section>
      )}
    </div>
  );
}
