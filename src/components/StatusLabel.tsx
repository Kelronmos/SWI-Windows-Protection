import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  HelpCircle,
  PauseCircle,
  ShieldCheck,
  XCircle,
} from 'lucide-react';
import type { DiagnosticResultStatus, HonestUiState, SwiState } from '@/src/types/swi';

interface StatusLabelProps {
  state: SwiState | HonestUiState | DiagnosticResultStatus;
  plainLanguage?: boolean;
  className?: string;
}

const PLAIN_MAP: Record<string, { label: string; colorClass: string; Icon: typeof CheckCircle2 }> = {
  PASS: { label: 'Good', colorClass: 'text-emerald-700 dark:text-emerald-400', Icon: CheckCircle2 },
  GOOD: { label: 'Good', colorClass: 'text-emerald-700 dark:text-emerald-400', Icon: CheckCircle2 },
  VERIFIED: { label: 'Repair completed', colorClass: 'text-emerald-700 dark:text-emerald-400', Icon: CheckCircle2 },
  PERMIT: { label: 'Approved', colorClass: 'text-[#0F4C81] dark:text-sky-400', Icon: ShieldCheck },
  AUTHORIZED: { label: 'Approved', colorClass: 'text-[#0F4C81] dark:text-sky-400', Icon: ShieldCheck },
  PENDING: { label: 'Needs attention', colorClass: 'text-amber-700 dark:text-amber-400', Icon: Clock },
  NEEDS_ATTENTION: { label: 'Needs attention', colorClass: 'text-amber-700 dark:text-amber-400', Icon: AlertTriangle },
  NEEDS_REVIEW: { label: 'Needs attention', colorClass: 'text-amber-700 dark:text-amber-400', Icon: AlertTriangle },
  OBSERVED: { label: 'Observed', colorClass: 'text-slate-700 dark:text-slate-300', Icon: HelpCircle },
  HOLD: { label: 'Action recommended', colorClass: 'text-amber-700 dark:text-amber-400', Icon: PauseCircle },
  ACTION_RECOMMENDED: { label: 'Action recommended', colorClass: 'text-amber-700 dark:text-amber-400', Icon: PauseCircle },
  REPAIR_PROPOSED: { label: 'Action recommended', colorClass: 'text-amber-700 dark:text-amber-400', Icon: PauseCircle },
  REPAIR_EXECUTED: { label: 'Repair in progress', colorClass: 'text-[#0F4C81] dark:text-sky-400', Icon: Clock },
  ASSESSING: { label: 'Checking...', colorClass: 'text-[#0F4C81] dark:text-sky-400', Icon: Clock },
  UNKNOWN: { label: 'Investigation required', colorClass: 'text-slate-600 dark:text-slate-400', Icon: HelpCircle },
  INVESTIGATION_REQUIRED: { label: 'Investigation required', colorClass: 'text-slate-600 dark:text-slate-400', Icon: HelpCircle },
  NOT_ASSESSED: { label: 'Not assessed', colorClass: 'text-slate-500 dark:text-slate-400', Icon: HelpCircle },
  NOT_SUPPORTED: { label: 'Not supported here', colorClass: 'text-slate-500 dark:text-slate-400', Icon: HelpCircle },
  NOT_OBSERVABLE: { label: 'Not observable', colorClass: 'text-slate-500 dark:text-slate-400', Icon: HelpCircle },
  FAIL: { label: 'Verification failed', colorClass: 'text-red-700 dark:text-red-400', Icon: XCircle },
  FAILED: { label: 'Verification failed', colorClass: 'text-red-700 dark:text-red-400', Icon: XCircle },
  REFUSE: { label: 'Blocked', colorClass: 'text-red-700 dark:text-red-400', Icon: XCircle },
};

export function StatusLabel({ state, plainLanguage = false, className = '' }: StatusLabelProps) {
  const entry = PLAIN_MAP[state] ?? PLAIN_MAP.UNKNOWN;
  const Icon = entry.Icon;
  const display = plainLanguage ? entry.label : state;

  return (
    <span
      className={`inline-flex items-center gap-1.5 text-xs font-semibold tracking-wide whitespace-nowrap ${
        plainLanguage ? '' : 'font-mono'
      } ${entry.colorClass} ${className}`}
    >
      <Icon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
      <span>{display}</span>
    </span>
  );
}
