import {
  INITIAL_DEFENDER_STATUS,
  INITIAL_DEVICE_BASELINE,
  INITIAL_FIREWALL_PROFILES,
  INITIAL_FIREWALL_RULES,
} from '@/src/data/discoveryData';
import type {
  DefenderStatus,
  DeviceBaseline,
  EvidenceOrigin,
  FirewallProfileStatus,
  FirewallRule,
  SwiState,
} from '@/src/types/swi';

/**
 * Read-only Windows Security Event Record.
 * Never includes passwords, tokens, session secrets, or private document content.
 */
export interface SecurityEventRecord {
  recordId: number;
  eventId: number;
  channel: 'Security' | 'Microsoft-Windows-Windows Defender/Operational' | 'Microsoft-Windows-Windows Firewall With Advanced Security/Firewall';
  level: 'Information' | 'Warning' | 'Error';
  timestamp: string;
  provider: string;
  summary: string;
  relatedTarget: string;
  swiState: SwiState;
  observedOnly: boolean;
}

export interface ReadOnlyDiscoveryReport {
  collectorVersion: string;
  collectedAt: string;
  origin: EvidenceOrigin;
  readOnlyVerified: true;
  credentialsStored: false;
  systemChangesMade: false;
  os: Pick<
    DeviceBaseline,
    'deviceId' | 'hostname' | 'edition' | 'version' | 'build' | 'architecture' | 'biosMode' | 'secureBoot' | 'tpmVersion' | 'tpmStatus' | 'lastBootTime'
  >;
  defender: DefenderStatus;
  firewallProfiles: FirewallProfileStatus[];
  firewallRules: FirewallRule[];
  securityEvents: SecurityEventRecord[];
  unavailableSubsystems: string[];
  limitationsNote: string;
}

export const INITIAL_SECURITY_EVENTS: SecurityEventRecord[] = [
  {
    recordId: 10481,
    eventId: 2004,
    channel: 'Microsoft-Windows-Windows Firewall With Advanced Security/Firewall',
    level: 'Warning',
    timestamp: '2026-12-17T21:14:09Z',
    provider: 'Windows Firewall With Advanced Security',
    summary: 'Inbound Allow rule FW-IN-UNKNOWN-4489 added for TCP 4489 (RemoteAddress: Any) targeting C:\\ProgramData\\QuickSyncUtil\\syncd.exe.',
    relatedTarget: 'FW-IN-UNKNOWN-4489',
    swiState: 'HOLD',
    observedOnly: true,
  },
  {
    recordId: 10489,
    eventId: 1150,
    channel: 'Microsoft-Windows-Windows Defender/Operational',
    level: 'Information',
    timestamp: '2026-12-21T06:43:12Z',
    provider: 'Microsoft-Windows-Windows Defender',
    summary: 'Endpoint protection client service running with real-time protection and tamper protection active.',
    relatedTarget: 'Microsoft Defender Antivirus',
    swiState: 'PASS',
    observedOnly: true,
  },
  {
    recordId: 10492,
    eventId: 5007,
    channel: 'Microsoft-Windows-Windows Defender/Operational',
    level: 'Warning',
    timestamp: '2026-12-19T13:08:44Z',
    provider: 'Microsoft-Windows-Windows Defender',
    summary: 'Microsoft Defender configuration changed (1 exclusion count present; excluded path string omitted for privacy).',
    relatedTarget: 'Microsoft Defender Exclusions',
    swiState: 'PENDING',
    observedOnly: true,
  },
  {
    recordId: 10504,
    eventId: 4625,
    channel: 'Security',
    level: 'Warning',
    timestamp: '2026-12-20T22:41:18Z',
    provider: 'Microsoft-Windows-Security-Auditing',
    summary: '3 failed local sign-in attempts observed within 2 minutes (credentials/passwords never collected).',
    relatedTarget: 'Local Accounts',
    swiState: 'PENDING',
    observedOnly: true,
  },
  {
    recordId: 10511,
    eventId: 4672,
    channel: 'Security',
    level: 'Information',
    timestamp: '2026-12-21T06:45:01Z',
    provider: 'Microsoft-Windows-Security-Auditing',
    summary: 'Special privileges assigned to new logon for daily administrative account local-operator.',
    relatedTarget: 'local-operator',
    swiState: 'PENDING',
    observedOnly: true,
  },
  {
    recordId: 10518,
    eventId: 4688,
    channel: 'Security',
    level: 'Information',
    timestamp: '2026-12-21T09:12:30Z',
    provider: 'Microsoft-Windows-Security-Auditing',
    summary: 'Process creation event logged (command-line secrets scrubbing enabled; Copilot host boundary review pending).',
    relatedTarget: 'Copilot / AI Assistant Integration Boundary',
    swiState: 'UNKNOWN',
    observedOnly: true,
  },
];

/**
 * Executes the read-only discovery engine deterministically against either
 * the local prototype snapshot or fault-injected unavailable subsystems.
 */
export function collectReadOnlyDiscovery(options?: {
  defenderUnavailable?: boolean;
  firewallUnavailable?: boolean;
  deviceOverride?: DeviceBaseline;
  defenderOverride?: DefenderStatus;
  profilesOverride?: FirewallProfileStatus[];
  rulesOverride?: FirewallRule[];
}): ReadOnlyDiscoveryReport {
  const device = options?.deviceOverride ?? INITIAL_DEVICE_BASELINE;
  const defender = options?.defenderOverride ?? INITIAL_DEFENDER_STATUS;
  const profiles = options?.profilesOverride ?? INITIAL_FIREWALL_PROFILES;
  const rules = options?.rulesOverride ?? INITIAL_FIREWALL_RULES;
  const unavailableSubsystems: string[] = [];

  if (options?.defenderUnavailable) unavailableSubsystems.push('Microsoft Defender Antivirus');
  if (options?.firewallUnavailable) unavailableSubsystems.push('Windows Defender Firewall');

  return {
    collectorVersion: 'swi-readonly-discovery/0.1.0-prototype',
    collectedAt: new Date().toISOString(),
    origin: 'SIMULATED_SNAPSHOT',
    readOnlyVerified: true,
    credentialsStored: false,
    systemChangesMade: false,
    os: {
      deviceId: device.deviceId,
      hostname: device.hostname,
      edition: device.edition,
      version: device.version,
      build: device.build,
      architecture: device.architecture,
      biosMode: device.biosMode,
      secureBoot: device.secureBoot,
      tpmVersion: device.tpmVersion,
      tpmStatus: device.tpmStatus,
      lastBootTime: device.lastBootTime,
    },
    defender: options?.defenderUnavailable
      ? {
          ...defender,
          serviceAvailable: false,
          swiState: 'UNKNOWN',
        }
      : defender,
    firewallProfiles: options?.firewallUnavailable
      ? profiles.map((p) => ({ ...p, swiState: 'UNKNOWN' }))
      : profiles,
    firewallRules: options?.firewallUnavailable ? [] : rules,
    securityEvents: INITIAL_SECURITY_EVENTS,
    unavailableSubsystems,
    limitationsNote:
      'Browser prototype returns a read-only SIMULATED_SNAPSHOT. To collect live data on Windows 11, run the inspectable read-only PowerShell companion script locally (no system changes, no credentials stored).',
  };
}

/**
 * Generates an inspectable, strictly read-only Windows 11 PowerShell script
 * for technicians running SWI-WINDOWS-INTEGRITY-RECOVERY on a disposable Windows 11 host.
 * Contains zero write commands, zero credential capture, and zero network uploads.
 */
export function generateReadOnlyCollectorScript(): string {
  return `<#
.SYNOPSIS
  SWI-WINDOWS-INTEGRITY-RECOVERY Read-Only Discovery Collector (Prototype v0.1)
.DESCRIPTION
  Strictly read-only Windows 11 discovery script.
  - Collects OS version, Defender status, Firewall profiles, and selected security event IDs.
  - Makes ZERO system modifications.
  - Stores ZERO passwords, tokens, keys, or credentials.
  - Performs ZERO network uploads. Output stays on local disk for human inspection.
#>
[CmdletBinding()]
param(
  [string]$OutputPath = "$PSScriptRoot\\swi-discovery-snapshot.json"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'SilentlyContinue'

$osInfo = Get-CimInstance -ClassName Win32_OperatingSystem | Select-Object Caption, Version, BuildNumber, OSArchitecture, LastBootUpTime
$defender = Get-MpComputerStatus | Select-Object AntivirusEnabled, RealTimeProtectionEnabled, IsTamperProtected, IoavProtectionEnabled, AntivirusSignatureVersion, AntivirusSignatureLastUpdated, QuickScanEndTime
$fwProfiles = Get-NetFirewallProfile | Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction, LogBlocked
$fwInboundRules = Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True | Select-Object -First 100 Name, DisplayName, Profile, Enabled
$secEvents = Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4625, 4672; StartTime = (Get-Date).AddDays(-7) } -MaxEvents 50 |
  Select-Object RecordId, Id, LevelDisplayName, TimeCreated, ProviderName
$defEvents = Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Windows Defender/Operational'; Id = 1150, 5007; StartTime = (Get-Date).AddDays(-7) } -MaxEvents 50 |
  Select-Object RecordId, Id, LevelDisplayName, TimeCreated, ProviderName

$snapshot = [ordered]@{
  collectorVersion   = 'swi-readonly-ps/0.1.0'
  collectedAt        = (Get-Date).ToUniversalTime().ToString('o')
  origin             = 'LOCAL_OBSERVATION'
  readOnlyVerified   = $true
  credentialsStored  = $false
  systemChangesMade  = $false
  os                 = $osInfo
  defender           = $defender
  firewallProfiles   = $fwProfiles
  firewallRulesCount = @($fwInboundRules).Count
  securityEvents     = @($secEvents)
  defenderEvents     = @($defEvents)
}

$snapshot | ConvertTo-Json -Depth 6 | Set-Content -Path $OutputPath -Encoding UTF8
Write-Output "SWI read-only snapshot written locally to: $OutputPath"
`;
}
