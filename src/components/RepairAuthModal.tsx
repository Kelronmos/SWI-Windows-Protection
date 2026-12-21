import { useEffect, useState } from 'react';
import { AlertTriangle, CheckCircle2, Lock, RotateCcw, ShieldAlert, X } from 'lucide-react';
import { StatusLabel } from '@/src/components/StatusLabel';
import { SWI_GATES } from '@/src/engine/governance';
import type { AuthorizationToken, PolicyEntry, RepairOperationDef, UxMode } from '@/src/types/swi';

interface RepairAuthModalProps {
  repairOp: RepairOperationDef;
  target: string;
  evidenceIds: string[];
  policies: PolicyEntry[];
  deviceId: string;
  uxMode: UxMode;
  requireTyping: boolean;
  expiryMinutes: number;
  onClose: () => void;
  onIssueToken: () => AuthorizationToken;
  onExecute: (token: AuthorizationToken | null, options?: { overrideTargetDrift?: string; userCancelled?: boolean }) => Promise<void>;
  onDecline: () => void;
}

export function RepairAuthModal({
  repairOp,
  target,
  evidenceIds,
  policies,
  deviceId,
  uxMode,
  requireTyping,
  expiryMinutes,
  onClose,
  onIssueToken,
  onExecute,
  onDecline,
}: RepairAuthModalProps) {
  const [issuedToken, setIssuedToken] = useState<AuthorizationToken | null>(null);
  const [humanChecked, setHumanChecked] = useState(false);
  const [typedConfirm, setTypedConfirm] = useState('');
  const [showTechnical, setShowTechnical] = useState(uxMode !== 'user');
  const [remainingSeconds, setRemainingSeconds] = useState<number>(expiryMinutes * 60);
  const [busy, setBusy] = useState(false);
  const [simulateDrift, setSimulateDrift] = useState(false);

  useEffect(() => {
    if (!issuedToken) return;
    const interval = window.setInterval(() => {
      setRemainingSeconds(Math.max(0, Math.floor((issuedToken.expiresAt - Date.now()) / 1000)));
    }, 1000);
    return () => window.clearInterval(interval);
  }, [issuedToken]);

  const linkedPolicies = policies.filter((p) => repairOp.mappedPolicyIds.includes(p.policyId));
  const canAuthorize =
    humanChecked && (!requireTyping || typedConfirm.trim().toUpperCase() === 'AUTHORIZE');

  const handleApprove = () => {
    if (!canAuthorize) return;
    const token = onIssueToken();
    setIssuedToken(token);
    setRemainingSeconds(Math.max(0, Math.floor((token.expiresAt - Date.now()) / 1000)));
  };

  const handleRun = async () => {
    setBusy(true);
    try {
      await onExecute(issuedToken, {
        overrideTargetDrift: simulateDrift ? `${target}-MODIFIED` : undefined,
      });
      onClose();
    } finally {
      setBusy(false);
    }
  };

  const handleCancelRun = async () => {
    setBusy(true);
    try {
      await onExecute(issuedToken, { userCancelled: true });
      onDecline();
      onClose();
    } finally {
      setBusy(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/50 p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="repair-modal-title"
    >
      <div className="flex max-h-[90vh] w-full max-w-2xl flex-col overflow-hidden rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
        <div className="flex items-start justify-between gap-4 border-b border-slate-200 px-6 py-4 dark:border-slate-800">
          <div>
            <p className="text-xs font-medium text-[#0F4C81] dark:text-sky-400">
              {repairOp.consequential ? 'Human Approval Required' : 'Read-Only Inspection'}
            </p>
            <h2 id="repair-modal-title" className="mt-1 text-lg font-semibold text-slate-900 dark:text-slate-100">
              {repairOp.title}
            </h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-md p-1.5 text-slate-500 hover:bg-slate-100 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-slate-800 dark:hover:text-slate-100"
            aria-label="Close review dialog"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <div className="flex-1 space-y-5 overflow-y-auto px-6 py-5 text-sm">
          <p className="text-slate-700 dark:text-slate-300">{repairOp.description}</p>

          <div className="grid gap-4 border-y border-slate-200 py-4 sm:grid-cols-2 dark:border-slate-800">
            <div>
              <div className="text-xs font-medium text-slate-500 dark:text-slate-400">What will be affected</div>
              <div className="mt-1 font-mono text-xs font-medium text-slate-900 dark:text-slate-100">{target}</div>
            </div>
            <div>
              <div className="text-xs font-medium text-slate-500 dark:text-slate-400">Can this be undone?</div>
              <div className="mt-1 flex items-center gap-1.5 text-xs font-medium text-slate-800 dark:text-slate-200">
                <RotateCcw className="h-3.5 w-3.5 shrink-0 text-slate-500" aria-hidden="true" />
                {repairOp.rollbackSupported ? 'Yes — saved snapshot rollback supported' : 'No automatic one-click rollback'}
              </div>
            </div>
            <div>
              <div className="text-xs font-medium text-slate-500 dark:text-slate-400">Expected impact</div>
              <div className="mt-1 text-xs text-slate-700 dark:text-slate-300">{repairOp.expectedImpact}</div>
            </div>
            <div>
              <div className="text-xs font-medium text-slate-500 dark:text-slate-400">Permission level</div>
              <div className="mt-1 font-mono text-xs text-slate-700 dark:text-slate-300">{repairOp.requiredPrivilege}</div>
            </div>
          </div>

          <div className="rounded-md border border-amber-200 bg-amber-50/70 p-3.5 text-xs text-amber-900 dark:border-amber-900/60 dark:bg-amber-950/30 dark:text-amber-200">
            <div className="flex items-center gap-2 font-semibold">
              <AlertTriangle className="h-4 w-4 shrink-0" aria-hidden="true" />
              Important notice
            </div>
            <ul className="mt-1.5 list-disc space-y-1 pl-5">
              {repairOp.potentialRisks.map((risk) => (
                <li key={risk}>{risk}</li>
              ))}
              <li>This web prototype simulates execution safely without modifying your actual Windows computer.</li>
            </ul>
          </div>

          <div>
            <button
              type="button"
              onClick={() => setShowTechnical((v) => !v)}
              className="text-xs font-semibold text-[#0F4C81] underline-offset-4 hover:underline dark:text-sky-400"
            >
              {showTechnical ? 'Hide technical details' : 'Show technical details'}
            </button>

            {showTechnical && (
              <div className="mt-3 space-y-3 rounded-md border border-slate-200 bg-slate-50 p-4 text-xs dark:border-slate-800 dark:bg-slate-950">
                <div>
                  <div className="font-medium text-slate-500 dark:text-slate-400">Command / Operation Preview</div>
                  <pre className="mt-1 overflow-x-auto font-mono text-[11px] text-slate-800 dark:text-slate-200">
                    {repairOp.commandPreview}
                  </pre>
                </div>
                <div className="grid gap-3 sm:grid-cols-2">
                  <div>
                    <div className="font-medium text-slate-500 dark:text-slate-400">Bound Device ID</div>
                    <div className="mt-0.5 font-mono text-slate-800 dark:text-slate-200">{deviceId}</div>
                  </div>
                  <div>
                    <div className="font-medium text-slate-500 dark:text-slate-400">Evidence References</div>
                    <div className="mt-0.5 font-mono text-slate-800 dark:text-slate-200">
                      {evidenceIds.length > 0 ? evidenceIds.join(', ') : 'NONE'}
                    </div>
                  </div>
                </div>
                <div>
                  <div className="font-medium text-slate-500 dark:text-slate-400">Linked Policy References</div>
                  <div className="mt-1 space-y-1">
                    {linkedPolicies.map((p) => (
                      <div key={p.policyId} className="flex items-center justify-between gap-2 font-mono text-[11px]">
                        <span className="text-slate-800 dark:text-slate-200">{p.policyId}</span>
                        <span className="text-slate-500 dark:text-slate-400">{p.classification}</span>
                      </div>
                    ))}
                  </div>
                </div>
                <div>
                  <div className="font-medium text-slate-500 dark:text-slate-400">Rollback Strategy</div>
                  <div className="mt-0.5 text-slate-700 dark:text-slate-300">{repairOp.rollbackStrategy}</div>
                </div>
                <div>
                  <div className="font-medium text-slate-500 dark:text-slate-400">SWI Governance Gates</div>
                  <div className="mt-1.5 grid grid-cols-2 gap-1.5 sm:grid-cols-3">
                    {SWI_GATES.map((g) => (
                      <div key={g.id} className="flex items-center gap-1.5 font-mono text-[11px] text-slate-700 dark:text-slate-300">
                        <Lock className="h-3 w-3 text-[#0F4C81] dark:text-sky-400" aria-hidden="true" />
                        <span>{g.label}</span>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            )}
          </div>

          {repairOp.consequential && !issuedToken && (
            <div className="space-y-3 border-t border-slate-200 pt-4 dark:border-slate-800">
              <label className="flex cursor-pointer items-start gap-2.5 text-xs text-slate-800 dark:text-slate-200">
                <input
                  type="checkbox"
                  checked={humanChecked}
                  onChange={(e) => setHumanChecked(e.target.checked)}
                  className="mt-0.5 h-4 w-4 rounded border-slate-300 text-[#0F4C81] focus:ring-[#0F4C81]"
                />
                <span>
                  I have reviewed this exact target (<strong className="font-mono">{target}</strong>) and approve a single-use, expiring authorization token for this one action.
                </span>
              </label>

              {requireTyping && (
                <div>
                  <label htmlFor="auth-type-confirm" className="block text-xs font-medium text-slate-600 dark:text-slate-400">
                    Type <span className="font-mono font-semibold">AUTHORIZE</span> to confirm
                  </label>
                  <input
                    id="auth-type-confirm"
                    type="text"
                    value={typedConfirm}
                    onChange={(e) => setTypedConfirm(e.target.value)}
                    placeholder="AUTHORIZE"
                    className="mt-1 w-full rounded-md border border-slate-300 bg-white px-3 py-2 font-mono text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
                  />
                </div>
              )}
            </div>
          )}

          {issuedToken && (
            <div className="space-y-3 rounded-md border border-emerald-200 bg-emerald-50/60 p-4 text-xs dark:border-emerald-900/60 dark:bg-emerald-950/30">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-1.5 font-semibold text-emerald-800 dark:text-emerald-300">
                  <CheckCircle2 className="h-4 w-4 shrink-0" aria-hidden="true" />
                  Single-use approval issued: <span className="font-mono">{issuedToken.tokenId}</span>
                </div>
                <span className="font-mono tabular-nums text-emerald-800 dark:text-emerald-300">
                  Expires in {Math.floor(remainingSeconds / 60)}:{String(remainingSeconds % 60).padStart(2, '0')}
                </span>
              </div>
              <div className="flex items-center justify-between gap-2">
                <StatusLabel state="PERMIT" />
                <label className="flex cursor-pointer items-center gap-2 text-slate-700 dark:text-slate-300">
                  <input
                    type="checkbox"
                    checked={simulateDrift}
                    onChange={(e) => setSimulateDrift(e.target.checked)}
                    className="h-3.5 w-3.5 rounded border-slate-300"
                  />
                  <span>Simulate target drift after approval (tests SWI block)</span>
                </label>
              </div>
            </div>
          )}
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-slate-200 bg-slate-50 px-6 py-3.5 dark:border-slate-800 dark:bg-slate-950">
          <button
            type="button"
            onClick={handleCancelRun}
            disabled={busy}
            className="rounded-md border border-slate-300 bg-white px-3.5 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-100 whitespace-nowrap shrink-0 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
          >
            Decline &amp; cancel
          </button>

          <div className="flex items-center gap-2">
            {repairOp.consequential && !issuedToken && (
              <button
                type="button"
                onClick={handleApprove}
                disabled={!canAuthorize || busy}
                className="inline-flex items-center gap-1.5 rounded-md bg-[#0F4C81] px-4 py-2 text-xs font-semibold text-white hover:bg-[#0c3d68] disabled:cursor-not-allowed disabled:opacity-50 whitespace-nowrap shrink-0"
              >
                <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
                Approve Exact Action
              </button>
            )}
            {(!repairOp.consequential || issuedToken) && (
              <button
                type="button"
                onClick={handleRun}
                disabled={busy}
                className="rounded-md bg-[#0F4C81] px-4 py-2 text-xs font-semibold text-white hover:bg-[#0c3d68] disabled:opacity-50 whitespace-nowrap shrink-0"
              >
                {busy ? 'Running...' : repairOp.consequential ? 'Run Authorized Action' : 'Run Read-Only Check'}
              </button>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
