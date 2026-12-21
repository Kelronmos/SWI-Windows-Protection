import { useState } from 'react';
import { Download, ShieldCheck } from 'lucide-react';
import { StatusLabel } from '@/src/components/StatusLabel';
import {
  generateSha256SumsManifest,
  SWI_JSON_SCHEMAS,
  SWI_PACKAGE_LOCK,
  validatePackageLockInvariants,
} from '@/src/data/packageLockData';
import { buildZipBlob, triggerBlobDownload } from '@/src/engine/crypto';
import { aggregatePrecedence, SWI_GATES } from '@/src/engine/governance';
import { evaluateKernelOperation, type GovernanceDecision } from '@/src/swi/kernel';
import { validateIpcMessage, type MicrokernelDecision } from '@/src/swi/microkernel';
import type {
  AuthorizationToken,
  DeviceBaseline,
  LocalDeviceBinding,
  RepairExecutionRecord,
  SwiPrecedenceInput,
} from '@/src/types/swi';

interface SwiGovernanceViewProps {
  device: DeviceBaseline;
  tokens: AuthorizationToken[];
  executions: RepairExecutionRecord[];
}

export function SwiGovernanceView({ device, tokens, executions }: SwiGovernanceViewProps) {
  const [inputs, setInputs] = useState<SwiPrecedenceInput[]>(['PASS', 'PENDING', 'UNKNOWN']);
  const [ipcResult, setIpcResult] = useState<MicrokernelDecision | null>(null);
  const [kernelResult, setKernelResult] = useState<GovernanceDecision | null>(null);
  const [lockCheckMsg, setLockCheckMsg] = useState<string | null>(null);
  const aggregated = aggregatePrecedence(inputs);
  const blocked = executions.filter((e) => e.finalState !== 'PASS');

  const bindingRecord: LocalDeviceBinding = {
    binding_id: 'LOCAL-DEVICE-BINDING',
    device_id: device.deviceId,
    runtime_id: 'SWI-WEB-PROTOTYPE-RUNTIME-V01',
    os_version: `${device.edition} ${device.version} (${device.build})`,
    device_key: 'TPM-2.0-PROTECTED-KEY-REF (simulated; native Windows service required)',
    binding_status: 'VERIFICATION_PENDING',
    network_dependency: false,
    data_residency: 'LOCAL_DEVICE',
    authority: 'NOT_GRANTED',
    production_status: 'NOT_AUTHORIZED',
  };

  const toggleInput = (idx: number, value: SwiPrecedenceInput) => {
    setInputs((prev) => prev.map((v, i) => (i === idx ? value : v)));
  };

  const handleDownloadLockBundle = async () => {
    const sha256sums = await generateSha256SumsManifest();
    const zipEntries = [
      { filename: 'swi-package.lock.json', content: JSON.stringify(SWI_PACKAGE_LOCK, null, 2) },
      { filename: 'SHA256SUMS', content: sha256sums },
      ...Object.entries(SWI_JSON_SCHEMAS).map(([name, schema]) => ({
        filename: `schemas/${name}`,
        content: JSON.stringify(schema, null, 2),
      })),
    ];
    triggerBlobDownload(buildZipBlob(zipEntries), 'swi-lock-and-schemas.zip');
    const check = validatePackageLockInvariants(SWI_PACKAGE_LOCK);
    setLockCheckMsg(
      check.valid
        ? 'Lock manifest invariants verified (modify_windows_kernel=false, privilege_escalation=false, unmapped=REFUSE). Downloaded bundle with SHA256SUMS.'
        : `Lock check failed: ${check.violations.join('; ')}`,
    );
  };

  const runIpcDemo = (sender: 'FIREFLY' | 'ADVISORY_AI' | 'JOE' | 'ALITA', capability: 'CAP_EXEC_ADAPTER' | 'CAP_EVAL_POLICY') => {
    const res = validateIpcMessage({
      messageId: `DEMO-${Date.now()}`,
      sender,
      recipient: 'SWI_KERNEL',
      capability,
      nonce: `n-${Date.now()}`,
      timestamp: new Date().toISOString(),
      payload: { demo: true },
    });
    setIpcResult(res);
  };

  const runKernelDemo = (mode: 'valid' | 'runtime_mismatch' | 'unmapped') => {
    const res = evaluateKernelOperation({
      D_deviceId: device.deviceId,
      W_workflowId: 'WF-FW-REVIEW',
      A_actionId: 'firewall_disable_rule',
      S_scope: 'FW-IN-UNKNOWN-4489',
      S_withinScope: true,
      E_evidenceIds: ['EV-SEED-002'],
      P_policyId: mode === 'unmapped' ? 'POLICY_NOT_MAPPED' : 'MS-DOC-FIREWALL-PROFILES',
      H_humanAuthorityTokenId: 'AUTH-DEMO-01',
      H_confirmedByHuman: true,
      N_nonce: `kn-${Date.now()}`,
      T_expiresAtMs: Date.now() + 60_000,
      Q_recoverable: true,
      runtimeId: mode === 'runtime_mismatch' ? 'UNBOUND-RUNTIME' : 'SWI-WEB-PROTOTYPE-RUNTIME-V01',
      expectedRuntimeId: 'SWI-WEB-PROTOTYPE-RUNTIME-V01',
      replayedNonce: false,
    });
    setKernelResult(res);
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold text-slate-900 dark:text-slate-100">SWI Kernel, Microkernel &amp; Local Service Binding</h1>
        <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
          SWI runs its own protected governance layers strictly above Windows — never modifying, patching, or replacing the Microsoft Windows NT kernel.
        </p>
      </div>

      {/* Layered Architecture Stack */}
      <section className="rounded-lg border border-slate-200 bg-white p-5 text-xs dark:border-slate-800 dark:bg-slate-900">
        <div className="border-b border-slate-200 pb-3 dark:border-slate-800">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">SWI Layered Architecture</h2>
        </div>
        <div className="mt-3 grid gap-2 sm:grid-cols-5">
          {[
            { layer: '1 · UI Layer', desc: 'User, Advanced, Audit & Admin modes; zero direct OS authority.' },
            { layer: '2 · SWI Kernel', desc: 'Governance orchestration, policy registry, R=(D..Q) decision engine.' },
            { layer: '3 · SWI Microkernel', desc: 'Isolated trusted core: IPC validation, capabilities, nonce replay guard.' },
            { layer: '4 · Service Broker', desc: 'Least-privilege allowlisted local Windows adapters & rollback.' },
            { layer: '5 · Windows OS', desc: 'Documented user-mode APIs & Windows NT kernel (UNMODIFIED).' },
          ].map((item) => (
            <div key={item.layer} className="rounded-md border border-slate-200 bg-slate-50 p-3 dark:border-slate-800 dark:bg-slate-950">
              <div className="font-mono text-[11px] font-bold text-[#0F4C81] dark:text-sky-400">{item.layer}</div>
              <p className="mt-1 text-[11px] text-slate-600 dark:text-slate-400">{item.desc}</p>
            </div>
          ))}
        </div>
      </section>

      {/* Interactive Microkernel & Kernel Live Checks */}
      <div className="grid gap-6 lg:grid-cols-2">
        <section className="rounded-lg border border-slate-200 bg-white p-5 text-xs dark:border-slate-800 dark:bg-slate-900">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">SWI Microkernel IPC &amp; Capability Tester</h2>
          <p className="mt-1 text-slate-500">
            Prove live isolation: FIREFLY and ADVISORY_AI cannot claim adapter execution capability.
          </p>
          <div className="mt-3 flex flex-wrap gap-2">
            <button
              type="button"
              onClick={() => runIpcDemo('FIREFLY', 'CAP_EXEC_ADAPTER')}
              className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 font-semibold text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200"
            >
              Test FIREFLY Exec
            </button>
            <button
              type="button"
              onClick={() => runIpcDemo('ADVISORY_AI', 'CAP_EXEC_ADAPTER')}
              className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 font-semibold text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200"
            >
              Test AI Exec
            </button>
            <button
              type="button"
              onClick={() => runIpcDemo('JOE', 'CAP_EVAL_POLICY')}
              className="rounded-md bg-[#0F4C81] px-2.5 py-1.5 font-semibold text-white hover:bg-[#0c3d68]"
            >
              Test Valid JOE IPC
            </button>
          </div>
          {ipcResult && (
            <div className="mt-3 rounded-md border border-slate-200 bg-slate-50 p-3 dark:border-slate-800 dark:bg-slate-950">
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono font-semibold text-slate-900 dark:text-slate-100">{ipcResult.code}</span>
                <StatusLabel state={ipcResult.state} />
              </div>
              <p className="mt-1 text-slate-600 dark:text-slate-400">{ipcResult.reason}</p>
            </div>
          )}
        </section>

        <section className="rounded-lg border border-slate-200 bg-white p-5 text-xs dark:border-slate-800 dark:bg-slate-900">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">SWI Kernel Tuple R=(D,W,A,S,E,P,H,N,T,Q) Evaluator</h2>
          <p className="mt-1 text-slate-500">
            Run deterministic governance decisions through all 6 gates and microkernel validation.
          </p>
          <div className="mt-3 flex flex-wrap gap-2">
            <button
              type="button"
              onClick={() => runKernelDemo('valid')}
              className="rounded-md bg-[#0F4C81] px-2.5 py-1.5 font-semibold text-white hover:bg-[#0c3d68]"
            >
              Evaluate Valid R
            </button>
            <button
              type="button"
              onClick={() => runKernelDemo('runtime_mismatch')}
              className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 font-semibold text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200"
            >
              Runtime Mismatch
            </button>
            <button
              type="button"
              onClick={() => runKernelDemo('unmapped')}
              className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 font-semibold text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200"
            >
              POLICY_NOT_MAPPED
            </button>
          </div>
          {kernelResult && (
            <div className="mt-3 rounded-md border border-slate-200 bg-slate-50 p-3 dark:border-slate-800 dark:bg-slate-950">
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono font-semibold text-slate-900 dark:text-slate-100">{kernelResult.decisionId}</span>
                <StatusLabel state={kernelResult.finalState} />
              </div>
              <div className="mt-1 font-mono text-[11px] text-slate-600 dark:text-slate-400">
                {kernelResult.formulaSummary}
              </div>
            </div>
          )}
        </section>
      </div>

      {/* Machine-Readable Lock Manifest & JSON Schemas */}
      <section className="rounded-lg border border-slate-200 bg-white p-5 text-xs dark:border-slate-800 dark:bg-slate-900">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 pb-3 dark:border-slate-800">
          <div className="flex items-center gap-2">
            <ShieldCheck className="h-4 w-4 text-[#0F4C81] dark:text-sky-400" aria-hidden="true" />
            <div>
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Package Lock Manifest (`swi-package.lock.json`) &amp; 6 JSON Schemas
              </h2>
              <p className="text-slate-500">
                Includes SHA256SUMS generated via Web Crypto. Release flags remain honestly false until independently validated.
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={() => void handleDownloadLockBundle()}
            className="inline-flex items-center gap-1.5 rounded-md bg-[#0F4C81] px-3.5 py-2 text-xs font-semibold text-white hover:bg-[#0c3d68] whitespace-nowrap"
          >
            <Download className="h-3.5 w-3.5" aria-hidden="true" />
            Download Lock + Schemas ZIP
          </button>
        </div>

        {lockCheckMsg && (
          <div className="mt-3 rounded-md border border-emerald-200 bg-emerald-50/60 px-3 py-2 text-emerald-900 dark:border-emerald-900/60 dark:bg-emerald-950/30 dark:text-emerald-200">
            {lockCheckMsg}
          </div>
        )}

        <pre className="mt-3 max-h-64 overflow-auto rounded-md border border-slate-200 bg-slate-50 p-3.5 font-mono text-[11px] text-slate-800 dark:border-slate-800 dark:bg-slate-950 dark:text-slate-200">
          {JSON.stringify(SWI_PACKAGE_LOCK, null, 2)}
        </pre>
      </section>

      {/* Local Device Binding Record */}
      <section className="rounded-lg border border-slate-200 bg-white p-5 text-xs dark:border-slate-800 dark:bg-slate-900">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 pb-3 dark:border-slate-800">
          <div>
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Local Device Binding Record</h2>
            <p className="mt-0.5 text-slate-500">
              Device binding identifies which local runtime requests an operation — it does not grant authorization or prove human identity.
            </p>
          </div>
          <StatusLabel state="PENDING" />
        </div>
        <pre className="mt-3 overflow-x-auto rounded-md border border-slate-200 bg-slate-50 p-3.5 font-mono text-[11px] text-slate-800 dark:border-slate-800 dark:bg-slate-950 dark:text-slate-200">
          {JSON.stringify(bindingRecord, null, 2)}
        </pre>
      </section>

      <section className="rounded-lg border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
        <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Non-Negotiable Invariants</h2>
        <div className="mt-3 grid gap-2 font-mono text-xs text-slate-700 sm:grid-cols-2 dark:text-slate-300">
          <div>DATA != EVIDENCE != ADMISSION != AUTHORIZATION != ACTION</div>
          <div>UNKNOWN != FALSE</div>
          <div>MATCH != PERMIT != EXECUTE</div>
          <div>TESTED != PROVEN != SEALED != PRODUCTION_AUTHORIZED</div>
          <div>AVAILABLE != IDENTIFIED != VERIFIED != CONNECTED != AUTHORIZED</div>
          <div>UNMAPPED OPERATION = POLICY_NOT_MAPPED (NO INHERITED PERMISSION)</div>
        </div>
      </section>

      <div className="grid gap-6 lg:grid-cols-2">
        <section className="rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
          <div className="border-b border-slate-200 px-5 py-3.5 dark:border-slate-800">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">6 Required SWI Gates</h2>
          </div>
          <div className="divide-y divide-slate-200 dark:divide-slate-800">
            {SWI_GATES.map((g) => (
              <div key={g.id} className="px-5 py-3 text-xs">
                <div className="font-mono font-semibold text-[#0F4C81] dark:text-sky-400">{g.label}</div>
                <p className="mt-0.5 text-slate-600 dark:text-slate-400">{g.description}</p>
              </div>
            ))}
          </div>
        </section>

        <section className="rounded-lg border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Interactive Precedence Calculator</h2>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            Verify conservative aggregation: any stricter failure or uncertainty overrides weaker PASS results.
          </p>
          <div className="mt-4 space-y-3">
            {inputs.map((val, idx) => (
              <div key={idx} className="flex items-center justify-between gap-3 text-xs">
                <span className="font-medium text-slate-700 dark:text-slate-300">Check #{idx + 1}</span>
                <select
                  value={val}
                  onChange={(e) => toggleInput(idx, e.target.value as SwiPrecedenceInput)}
                  aria-label={`Precedence check ${idx + 1}`}
                  className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs dark:border-slate-700 dark:bg-slate-950"
                >
                  <option value="PASS">PASS</option>
                  <option value="PENDING">PENDING</option>
                  <option value="UNKNOWN">UNKNOWN</option>
                  <option value="FAIL">FAIL</option>
                  <option value="MALFORMED">MALFORMED</option>
                </select>
              </div>
            ))}
          </div>
          <div className="mt-5 flex items-center justify-between border-t border-slate-200 pt-4 dark:border-slate-800">
            <span className="text-xs font-semibold text-slate-700 dark:text-slate-300">Aggregate Result</span>
            <StatusLabel state={aggregated} />
          </div>
        </section>
      </div>

      {/* 5 Local Service Binding Milestones */}
      <section className="rounded-lg border border-slate-200 bg-white p-5 text-xs dark:border-slate-800 dark:bg-slate-900">
        <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">SWI Local Service Binding Milestones</h2>
        <div className="mt-3 grid gap-2.5 sm:grid-cols-2 lg:grid-cols-5">
          {[
            { num: 'M1', title: 'Local Device Binding', status: 'PENDING' as const, desc: 'Native Windows service, TPM key ref, runtime verification.' },
            { num: 'M2', title: 'SWI Governance Runtime', status: 'PASS' as const, desc: '6 gates, nonce, expiry, replay guard implemented locally.' },
            { num: 'M3', title: 'Read-Only Diagnostics', status: 'PENDING' as const, desc: 'PS1 collector ready; live host hook pending.' },
            { num: 'M4', title: 'Controlled Repair', status: 'HOLD' as const, desc: 'Simulated allowlist & rollback ready; live execution gated.' },
            { num: 'M5', title: 'Domains & Shared Intel', status: 'PASS' as const, desc: 'Education/Public/Security isolation & synthetic demo ready.' },
          ].map((m) => (
            <div key={m.num} className="rounded-md border border-slate-200 bg-slate-50 p-3 dark:border-slate-800 dark:bg-slate-950">
              <div className="flex items-center justify-between">
                <span className="font-mono font-bold text-[#0F4C81] dark:text-sky-400">{m.num}</span>
                <StatusLabel state={m.status} className="!text-[10px]" />
              </div>
              <div className="mt-1.5 font-semibold text-slate-900 dark:text-slate-100">{m.title}</div>
              <p className="mt-0.5 text-[11px] text-slate-500">{m.desc}</p>
            </div>
          ))}
        </div>
      </section>

      <section className="rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
        <div className="border-b border-slate-200 px-5 py-3.5 dark:border-slate-800">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Authorization Token &amp; Replay History ({tokens.length})
          </h2>
        </div>
        {tokens.length === 0 ? (
          <div className="px-5 py-6 text-xs text-slate-500">
            No human authorization tokens issued yet. Approve a consequential repair to inspect single-use token binding.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-200 text-slate-500 dark:border-slate-800 dark:text-slate-400">
                <tr>
                  <th className="px-5 py-2.5 font-medium">Token ID</th>
                  <th className="px-5 py-2.5 font-medium">Operation &amp; Target</th>
                  <th className="px-5 py-2.5 font-medium">Expires</th>
                  <th className="px-5 py-2.5 font-medium">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {tokens.map((t) => {
                  const expired = Date.now() > t.expiresAt;
                  return (
                    <tr key={t.tokenId}>
                      <td className="px-5 py-2.5 font-mono font-semibold text-slate-900 dark:text-slate-100">{t.tokenId}</td>
                      <td className="px-5 py-2.5 font-mono text-[11px] text-slate-700 dark:text-slate-300">
                        {t.repairOpId} → {t.target}
                      </td>
                      <td className="px-5 py-2.5 font-mono tabular-nums text-slate-500">
                        {new Date(t.expiresAt).toLocaleTimeString()}
                      </td>
                      <td className="px-5 py-2.5 font-mono font-semibold">
                        {t.used ? 'CONSUMED (SINGLE-USE)' : expired ? 'EXPIRED' : 'ACTIVE'}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
        <div className="border-b border-slate-200 px-5 py-3.5 dark:border-slate-800">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Blocked / Failed Action Audit Log ({blocked.length})</h2>
        </div>
        {blocked.length === 0 ? (
          <div className="px-5 py-6 text-xs text-slate-500">No blocked operations recorded yet in this session.</div>
        ) : (
          <div className="divide-y divide-slate-200 dark:divide-slate-800">
            {blocked.map((b) => (
              <div key={b.id} className="flex flex-wrap items-center justify-between gap-3 px-5 py-3 text-xs">
                <div>
                  <div className="font-semibold text-slate-900 dark:text-slate-100">{b.repairTitle}</div>
                  <div className="text-slate-500">{b.blockedReason}</div>
                </div>
                <StatusLabel state={b.finalState} />
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
