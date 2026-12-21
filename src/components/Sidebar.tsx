import {
  Activity,
  BookOpen,
  Calculator,
  ClipboardList,
  FileArchive,
  FileSearch,
  FlaskConical,
  Globe,
  HeartHandshake,
  Home,
  Laptop,
  Layers,
  Link2,
  Lock,
  Monitor,
  Package,
  RotateCcw,
  Scale,
  Settings,
  Shield,
  ShieldAlert,
  UserCheck,
  Wrench,
  X,
} from 'lucide-react';
import type { NavSectionId, UxMode } from '@/src/types/swi';

interface SidebarProps {
  uxMode: UxMode;
  activeSection: NavSectionId;
  mobileOpen: boolean;
  onSelect: (id: NavSectionId) => void;
  onCloseMobile: () => void;
  onChangeMode: (mode: UxMode) => void;
}

interface NavItem {
  id: NavSectionId;
  label: string;
  Icon: typeof Home;
}

const USER_ITEMS: NavItem[] = [
  { id: 'home', label: 'Home', Icon: Home },
  { id: 'agent', label: 'Device Agent', Icon: Link2 },
  { id: 'windows_workspace', label: 'Windows Workspace', Icon: Monitor },
  { id: 'assistants_integrations', label: 'JOE & ALITA', Icon: UserCheck },
  { id: 's9_evidence', label: 'S9 Security Maze', Icon: Shield },
  { id: 'mathematician', label: 'Mathematician', Icon: Calculator },
  { id: 'diagnosis', label: 'Diagnosis', Icon: Activity },
  { id: 'reports', label: 'Reports', Icon: FileSearch },
  { id: 'report_engine', label: 'Desktop Report (QR/PDF)', Icon: Package },
  { id: 'child_protection', label: 'Child Protection', Icon: HeartHandshake },
  { id: 'drive_archives', label: 'Drive Archives', Icon: FileArchive },
  { id: 'settings', label: 'Settings', Icon: Settings },
];

const ADVANCED_GROUPS: Array<{ title: string; items: NavItem[] }> = [
  {
    title: 'Assessment',
    items: [
      { id: 'overview', label: 'Security Overview', Icon: Shield },
      { id: 'diagnosis', label: 'Diagnosis & Config', Icon: Activity },
      { id: 'device', label: 'Device Integrity', Icon: Laptop },
      { id: 'vulnerabilities', label: 'Vulnerabilities', Icon: ShieldAlert },
      { id: 'apps', label: 'Application Integrity', Icon: ClipboardList },
      { id: 'defender', label: 'Defender & Firewall', Icon: Lock },
    ],
  },
  {
    title: 'Governance & Repair',
    items: [
      { id: 'policies', label: 'Policy Registry', Icon: BookOpen },
      { id: 'repair', label: 'Windows Repair', Icon: Wrench },
      { id: 'recovery', label: 'Recovery', Icon: RotateCcw },
      { id: 'governance', label: 'SWI Governance', Icon: Scale },
    ],
  },
  {
    title: 'Verification & Output',
    items: [
      { id: 'evidence', label: 'Evidence Ledger', Icon: FileSearch },
      { id: 'agent', label: 'Device Agent (Live)', Icon: Link2 },
      { id: 'windows_workspace', label: 'Windows Workspace', Icon: Monitor },
      { id: 'assistants_integrations', label: 'JOE, ALITA & Integrations', Icon: UserCheck },
      { id: 's9_evidence', label: 'S9 & Evidence Layer', Icon: Shield },
      { id: 'mathematician', label: 'Mathematician Account', Icon: Calculator },
      { id: 'drive_archives', label: 'Drive Archives', Icon: FileArchive },
      { id: 'testing', label: 'Testing Suite', Icon: FlaskConical },
      { id: 'reports', label: 'Reports & Export', Icon: ClipboardList },
      { id: 'report_engine', label: 'Desktop Report (QR/PDF)', Icon: Package },
      { id: 'child_protection', label: 'Child Protection', Icon: HeartHandshake },
      { id: 'shared_intel', label: 'Shared Intelligence', Icon: Globe },
      { id: 'domains', label: 'Domains (Edu/Pub/Sec)', Icon: Layers },
      { id: 'settings', label: 'Settings', Icon: Settings },
    ],
  },
];

const AUDIT_ITEMS: NavItem[] = [
  { id: 'evidence', label: 'Evidence Ledger', Icon: FileSearch },
  { id: 'agent', label: 'Device Agent (Live)', Icon: Link2 },
  { id: 'windows_workspace', label: 'Windows Workspace', Icon: Monitor },
  { id: 'assistants_integrations', label: 'JOE, ALITA & Integrations', Icon: UserCheck },
  { id: 's9_evidence', label: 'S9 & Evidence Layer', Icon: Shield },
  { id: 'mathematician', label: 'Mathematician Account', Icon: Calculator },
  { id: 'drive_archives', label: 'Drive Archives', Icon: FileArchive },
  { id: 'governance', label: 'SWI Governance', Icon: Scale },
  { id: 'policies', label: 'Policy Registry', Icon: BookOpen },
  { id: 'vulnerabilities', label: 'Findings (A–I)', Icon: ShieldAlert },
  { id: 'device', label: 'Device & Events', Icon: Laptop },
  { id: 'recovery', label: 'Recovery History', Icon: RotateCcw },
  { id: 'testing', label: 'Security Tests', Icon: FlaskConical },
  { id: 'reports', label: 'Audit Package Export', Icon: ClipboardList },
  { id: 'report_engine', label: 'Desktop Report (QR/PDF)', Icon: Package },
  { id: 'child_protection', label: 'Child Protection', Icon: HeartHandshake },
  { id: 'settings', label: 'Settings & Privacy', Icon: Settings },
];

const ADMIN_ITEMS: NavItem[] = [
  { id: 'shared_intel', label: 'Shared Intelligence', Icon: Globe },
  { id: 'agent', label: 'Device Agent (Live)', Icon: Link2 },
  { id: 'windows_workspace', label: 'Windows Workspace', Icon: Monitor },
  { id: 'assistants_integrations', label: 'JOE, ALITA & Integrations', Icon: UserCheck },
  { id: 's9_evidence', label: 'S9 & Evidence Layer', Icon: Shield },
  { id: 'mathematician', label: 'Mathematician Account', Icon: Calculator },
  { id: 'drive_archives', label: 'Drive Archives', Icon: FileArchive },
  { id: 'domains', label: 'Domains (Edu/Pub/Sec)', Icon: Layers },
  { id: 'overview', label: 'Operational Overview', Icon: Shield },
  { id: 'policies', label: 'Policy Governance', Icon: BookOpen },
  { id: 'evidence', label: 'Audit Evidence Ledger', Icon: FileSearch },
  { id: 'governance', label: 'Governance & Roles', Icon: Scale },
  { id: 'testing', label: 'Acceptance Tests', Icon: FlaskConical },
  { id: 'reports', label: 'Review Exports', Icon: ClipboardList },
  { id: 'report_engine', label: 'Desktop Report (QR/PDF)', Icon: Package },
  { id: 'child_protection', label: 'Child Protection', Icon: HeartHandshake },
  { id: 'settings', label: 'Settings & Privacy', Icon: Settings },
];

export function Sidebar({
  uxMode,
  activeSection,
  mobileOpen,
  onSelect,
  onCloseMobile,
  onChangeMode,
}: SidebarProps) {
  const renderNavButton = ({ id, label, Icon }: NavItem) => {
    const active = activeSection === id;
    return (
      <button
        key={id}
        type="button"
        onClick={() => {
          onSelect(id);
          onCloseMobile();
        }}
        className={`flex w-full items-center gap-2.5 rounded-md px-3 py-2 text-left text-xs font-medium transition-colors whitespace-nowrap ${
          active
            ? 'bg-[#0F4C81] text-white'
            : 'text-slate-700 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800'
        }`}
        aria-current={active ? 'page' : undefined}
      >
        <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
        <span className="truncate">{label}</span>
      </button>
    );
  };

  return (
    <>
      {mobileOpen && (
        <div
          className="fixed inset-0 z-30 bg-slate-950/40 lg:hidden"
          onClick={onCloseMobile}
          aria-hidden="true"
        />
      )}

      <aside
        className={`no-print fixed inset-y-0 left-0 z-40 flex w-64 flex-col border-r border-slate-200 bg-white transition-transform lg:static lg:translate-x-0 dark:border-slate-800 dark:bg-slate-900 ${
          mobileOpen ? 'translate-x-0' : '-translate-x-full'
        }`}
        aria-label="Primary navigation"
      >
        <div className="flex h-14 items-center justify-between border-b border-slate-200 px-4 dark:border-slate-800">
          <div className="flex items-center gap-2.5 min-w-0">
            <div className="flex h-7 w-7 shrink-0 items-center justify-center rounded-md bg-[#0F4C81] text-white">
              <Shield className="h-4 w-4" aria-hidden="true" />
            </div>
            <div className="min-w-0">
              <div className="truncate text-xs font-bold text-slate-900 dark:text-slate-100">
                {uxMode === 'user' ? 'SWI Windows Protection' : 'SWI-WIN-RECOVERY'}
              </div>
              <div className="truncate text-[10px] text-slate-500 dark:text-slate-400">
                {uxMode === 'user'
                  ? 'Simple protection & repair'
                  : uxMode === 'audit'
                  ? 'Technician / Audit Mode'
                  : uxMode === 'admin'
                  ? 'Governance Admin Mode'
                  : 'Advanced Mode'}
              </div>
            </div>
          </div>

          <button
            type="button"
            onClick={onCloseMobile}
            className="rounded-md p-1 text-slate-500 hover:bg-slate-100 lg:hidden dark:text-slate-400"
            aria-label="Close navigation menu"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <nav className="flex-1 overflow-y-auto px-3 py-4">
          {uxMode === 'user' && (
            <div className="space-y-1">
              {USER_ITEMS.map(renderNavButton)}
              <div className="mt-6 border-t border-slate-200 pt-4 dark:border-slate-800">
                <button
                  type="button"
                  onClick={() => {
                    onChangeMode('advanced');
                    onCloseMobile();
                  }}
                  className="w-full rounded-md px-3 py-2 text-left text-xs font-medium text-slate-500 hover:bg-slate-100 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-slate-800 dark:hover:text-slate-100"
                >
                  Advanced tools (optional)
                </button>
              </div>
            </div>
          )}

          {uxMode === 'advanced' && (
            <div className="space-y-5">
              {ADVANCED_GROUPS.map((group) => (
                <div key={group.title}>
                  <div className="mb-1.5 px-3 text-[10px] font-semibold tracking-wider text-slate-400 uppercase">
                    {group.title}
                  </div>
                  <div className="space-y-0.5">{group.items.map(renderNavButton)}</div>
                </div>
              ))}
            </div>
          )}

          {uxMode === 'audit' && (
            <div className="space-y-0.5">
              <div className="mb-1.5 px-3 text-[10px] font-semibold tracking-wider text-slate-400 uppercase">
                Evidence &amp; Review
              </div>
              {AUDIT_ITEMS.map(renderNavButton)}
            </div>
          )}

          {uxMode === 'admin' && (
            <div className="space-y-0.5">
              <div className="mb-1.5 px-3 text-[10px] font-semibold tracking-wider text-slate-400 uppercase">
                Oversight &amp; Domains
              </div>
              {ADMIN_ITEMS.map(renderNavButton)}
            </div>
          )}
        </nav>

        <div className="border-t border-slate-200 px-4 py-3 text-[10px] leading-relaxed text-slate-500 dark:border-slate-800 dark:text-slate-400">
          Independent free prototype. Not affiliated with or approved by Microsoft.
        </div>
      </aside>
    </>
  );
}
