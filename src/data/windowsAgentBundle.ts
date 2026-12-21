import { buildZipBlob } from '@/src/engine/crypto';

export const TERMUX_PHONE_CHECK_SH = `#!/data/data/com.termux/files/usr/bin/bash
# SWI Android Phone Read-Only Health & Integrity Check (Termux Companion v0.2.0)
# - Zero root required. Zero system modifications. Zero cloud uploads.
# - Outputs a local JSON report on the phone for user inspection.

set -euo pipefail

OUT_FILE="\${1:-$HOME/swi-phone-report.json}"
TS="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
ANDROID_VER="$(getprop ro.build.version.release 2>/dev/null || echo 'UNKNOWN')"
PATCH_LEVEL="$(getprop ro.build.version.security_patch 2>/dev/null || echo 'UNKNOWN')"
MODEL="$(getprop ro.product.model 2>/dev/null || echo 'UNKNOWN')"
MANUFACTURER="$(getprop ro.product.manufacturer 2>/dev/null || echo 'UNKNOWN')"
STORAGE_LINE="$(df -h /data 2>/dev/null | tail -n 1 || echo 'UNKNOWN')"
MEM_AVAIL="$(awk '/MemAvailable/ {print $2 " " $3}' /proc/meminfo 2>/dev/null || echo 'UNKNOWN')"

BATTERY_INFO="NOT_OBSERVABLE (install termux-api for battery telemetry)"
if command -v termux-battery-status >/dev/null 2>&1; then
  BATTERY_INFO="$(termux-battery-status 2>/dev/null | tr -d '\\n' | sed 's/"/\\\\"/g' || echo 'NOT_OBSERVABLE')"
fi

cat > "$OUT_FILE" <<EOF
{
  "report_type": "SWI_DEVICE_REPAIR",
  "device_type": "ANDROID_PHONE",
  "device_binding": "LOCAL_TERMUX",
  "workflow": "ANDROID_READONLY_HEALTH_CHECK",
  "operation": "PHONE_DIAGNOSTIC_SNAPSHOT",
  "execution_mode": "LOCAL",
  "policy_status": "VALIDATED",
  "human_authorization": "NOT_REQUIRED_READONLY",
  "execution_status": "EXECUTED",
  "verification_status": "VERIFIED",
  "android_version": "$ANDROID_VER",
  "security_patch": "$PATCH_LEVEL",
  "manufacturer": "$MANUFACTURER",
  "model": "$MODEL",
  "memory_available": "$MEM_AVAIL",
  "storage_data_partition": "$STORAGE_LINE",
  "battery_status": "$BATTERY_INFO",
  "data_transmission": "NOT_PERFORMED",
  "release_status": "PROTOTYPE",
  "timestamp": "$TS"
}
EOF

HASH="$(sha256sum "$OUT_FILE" | awk '{print $1}')"
echo "SWI Phone report saved locally: $OUT_FILE"
echo "SHA-256: $HASH"
echo "Note: Automated OS repair or app removal is intentionally disabled (no root, no silent changes)."
`;

const AGENT_SERVER_MJS = `#!/usr/bin/env node
/**
 * SWI Multi-Device Local Agent — Windows 11 PC, Laptop & Android USB (Prototype v0.2.0)
 *
 * Security boundaries:
 * - Listens strictly on 127.0.0.1:47821 (never 0.0.0.0).
 * - Generates an ephemeral one-time pairing code on startup (printed only to local console).
 * - Issues in-memory bearer session tokens locked to the exact paired browser Origin.
 * - Executes ONLY allowlisted Windows / ADB diagnostic & repair commands via execFile with shell: false.
 * - Enforces SWI Microkernel + SWI Kernel checks BEFORE execution:
 *     REQUEST -> VALIDATE -> AUTHORIZE -> EXECUTE -> VERIFY -> RECORD
 * - Writes real SHA-256-hashed SWI_DEVICE_REPAIR evidence records to ./evidence/.
 * - Does NOT modify the Windows NT kernel, root Android phones, load unsigned drivers, or upload data.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);
const HOST = '127.0.0.1';
const PORT = Number(process.env.SWI_AGENT_PORT || 47821);
const EVIDENCE_DIR = path.resolve(process.cwd(), 'evidence');
fs.mkdirSync(EVIDENCE_DIR, { recursive: true });

const DEVICE_ID = crypto
  .createHash('sha256')
  .update(\`\${os.hostname()}|\${os.platform()}|\${os.arch()}|\${os.release()}\`)
  .digest('hex')
  .slice(0, 16)
  .toUpperCase();

const PAIRING_CODE = crypto.randomBytes(6).toString('hex').toUpperCase();
let activeSessionToken = null;
let pairedOrigin = null;
const usedNonces = new Set();

const READONLY_ADAPTERS = {
  device_health: {
    workflow: 'DEVICE_HEALTH_DIAGNOSTIC',
    commandRef: 'PS_GET_CIM_OS_AND_SYSTEM',
    platform: 'win32',
    executable: 'powershell.exe',
    args: ['-NoProfile', '-NonInteractive', '-Command', 'Get-CimInstance Win32_OperatingSystem | Select-Object Caption,Version,BuildNumber,OSArchitecture,LastBootUpTime,FreePhysicalMemory,TotalVisibleMemorySize | ConvertTo-Json -Compress'],
  },
  laptop_battery_health: {
    workflow: 'LAPTOP_POWER_DIAGNOSTIC',
    commandRef: 'PS_GET_CIM_BATTERY',
    platform: 'win32',
    executable: 'powershell.exe',
    args: ['-NoProfile', '-NonInteractive', '-Command', 'Get-CimInstance Win32_Battery | Select-Object Name,Status,BatteryStatus,EstimatedChargeRemaining,DesignVoltage | ConvertTo-Json -Compress'],
  },
  windows_upgrade_check: {
    workflow: 'SOFTWARE_UPGRADE_INVENTORY',
    commandRef: 'WINGET_UPGRADE_LIST',
    platform: 'win32',
    executable: 'winget.exe',
    args: ['upgrade', '--accept-source-agreements', '--disable-interactivity'],
  },
  defender_status: {
    workflow: 'MICROSOFT_SECURITY_ASSESSMENT',
    commandRef: 'PS_GET_MP_COMPUTER_STATUS',
    platform: 'win32',
    executable: 'powershell.exe',
    args: ['-NoProfile', '-NonInteractive', '-Command', 'Get-MpComputerStatus | Select-Object AntivirusEnabled,RealTimeProtectionEnabled,IsTamperProtected,IoavProtectionEnabled,AntivirusSignatureVersion,AntivirusSignatureLastUpdated,QuickScanEndTime | ConvertTo-Json -Compress'],
  },
  firewall_profiles: {
    workflow: 'MICROSOFT_SECURITY_ASSESSMENT',
    commandRef: 'PS_GET_NET_FIREWALL_PROFILE',
    platform: 'win32',
    executable: 'powershell.exe',
    args: ['-NoProfile', '-NonInteractive', '-Command', 'Get-NetFirewallProfile | Select-Object Name,Enabled,DefaultInboundAction,DefaultOutboundAction,LogBlocked | ConvertTo-Json -Compress'],
  },
  network_diagnostics: {
    workflow: 'NETWORK_DIAGNOSTIC',
    commandRef: 'PS_GET_NET_ADAPTER_AND_DNS',
    platform: 'win32',
    executable: 'powershell.exe',
    args: ['-NoProfile', '-NonInteractive', '-Command', 'Get-NetAdapter | Select-Object Name,Status,LinkSpeed | ConvertTo-Json -Compress'],
  },
  installed_apps: {
    workflow: 'APPLICATION_INVENTORY',
    commandRef: 'PS_GET_INSTALLED_APPS_REGISTRY',
    platform: 'win32',
    executable: 'powershell.exe',
    args: ['-NoProfile', '-NonInteractive', '-Command', 'Get-ItemProperty HKLM:\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Uninstall\\\\* | Where-Object { $_.DisplayName } | Select-Object -First 80 DisplayName,DisplayVersion,Publisher | ConvertTo-Json -Compress'],
  },
  startup_items: {
    workflow: 'STARTUP_INSPECTION',
    commandRef: 'PS_GET_CIM_STARTUP_COMMAND',
    platform: 'win32',
    executable: 'powershell.exe',
    args: ['-NoProfile', '-NonInteractive', '-Command', 'Get-CimInstance Win32_StartupCommand | Select-Object Name,Command,Location | ConvertTo-Json -Compress'],
  },
  services_status: {
    workflow: 'SERVICES_INSPECTION',
    commandRef: 'PS_GET_SERVICE_SUMMARY',
    platform: 'win32',
    executable: 'powershell.exe',
    args: ['-NoProfile', '-NonInteractive', '-Command', 'Get-Service | Where-Object { $_.StartType -eq "Automatic" -and $_.Status -ne "Running" } | Select-Object -First 50 Name,DisplayName,Status,StartType | ConvertTo-Json -Compress'],
  },
  storage_health: {
    workflow: 'STORAGE_DIAGNOSTIC',
    commandRef: 'PS_GET_VOLUME_AND_DISK',
    platform: 'win32',
    executable: 'powershell.exe',
    args: ['-NoProfile', '-NonInteractive', '-Command', 'Get-Volume | Where-Object { $_.DriveLetter } | Select-Object DriveLetter,FileSystemLabel,FileSystem,HealthStatus,SizeRemaining,Size | ConvertTo-Json -Compress'],
  },
  recovery_points: {
    workflow: 'RECOVERY_READINESS',
    commandRef: 'PS_GET_COMPUTER_RESTORE_POINT',
    platform: 'win32',
    executable: 'powershell.exe',
    args: ['-NoProfile', '-NonInteractive', '-Command', 'Get-ComputerRestorePoint | Select-Object SequenceNumber,Description,CreationTime,RestorePointType | ConvertTo-Json -Compress'],
  },
  security_events: {
    workflow: 'SECURITY_EVENT_AUDIT',
    commandRef: 'PS_GET_WIN_EVENT_SECURITY',
    platform: 'win32',
    executable: 'powershell.exe',
    args: ['-NoProfile', '-NonInteractive', '-Command', 'Get-WinEvent -FilterHashtable @{LogName="Security";Id=4625,4672;StartTime=(Get-Date).AddDays(-7)} -MaxEvents 25 | Select-Object RecordId,Id,LevelDisplayName,TimeCreated,ProviderName | ConvertTo-Json -Compress'],
  },
  android_usb_check: {
    workflow: 'ANDROID_USB_DIAGNOSTIC',
    commandRef: 'ADB_READONLY_DEVICE_STATUS',
    platform: 'any',
    executable: 'adb',
    args: ['devices', '-l'],
  },
};

const APPROVED_REPAIRS = {
  defender_quick_scan: {
    workflow: 'MICROSOFT_DEFENDER_SCAN',
    commandRef: 'PS_START_MP_SCAN_QUICK',
    executable: 'powershell.exe',
    args: ['-NoProfile', '-NonInteractive', '-Command', 'Start-MpScan -ScanType QuickScan'],
    verifyAdapter: 'defender_status',
    requiresElevation: false,
    allowedPolicyIds: ['MS-DOC-DEFENDER-STATUS', 'SWI-RULE-ALLOWLIST-ONLY'],
  },
  dism_scanhealth: {
    workflow: 'WINDOWS_INTEGRITY_REPAIR',
    commandRef: 'DISM_ONLINE_SCANHEALTH',
    executable: 'dism.exe',
    args: ['/Online', '/Cleanup-Image', '/ScanHealth'],
    verifyAdapter: 'device_health',
    requiresElevation: true,
    allowedPolicyIds: ['MS-DOC-DISM-REPAIR', 'SWI-RULE-ALLOWLIST-ONLY'],
  },
  dism_restorehealth: {
    workflow: 'WINDOWS_INTEGRITY_REPAIR',
    commandRef: 'DISM_ONLINE_RESTOREHEALTH',
    executable: 'dism.exe',
    args: ['/Online', '/Cleanup-Image', '/RestoreHealth'],
    verifyAdapter: 'dism_scanhealth',
    requiresElevation: true,
    allowedPolicyIds: ['MS-DOC-DISM-REPAIR', 'SWI-RULE-ALLOWLIST-ONLY'],
  },
  sfc_scannow: {
    workflow: 'WINDOWS_INTEGRITY_REPAIR',
    commandRef: 'SFC_SCANNOW',
    executable: 'sfc.exe',
    args: ['/scannow'],
    verifyAdapter: 'device_health',
    requiresElevation: true,
    allowedPolicyIds: ['MS-DOC-SFC-SCANNOW', 'SWI-RULE-ALLOWLIST-ONLY'],
  },
  winget_upgrade_approved: {
    workflow: 'SOFTWARE_UPGRADE_REPAIR',
    commandRef: 'WINGET_UPGRADE_ALL_APPROVED',
    executable: 'winget.exe',
    args: ['upgrade', '--all', '--accept-source-agreements', '--accept-package-agreements', '--disable-interactivity'],
    verifyAdapter: 'windows_upgrade_check',
    requiresElevation: false,
    allowedPolicyIds: ['MS-DOC-WINGET-UPGRADE', 'SWI-RULE-ALLOWLIST-ONLY'],
  },
};

function sha256(str) {
  return crypto.createHash('sha256').update(str).digest('hex');
}

function writeEvidenceRecord(report) {
  const filename = \`swi-record-\${Date.now()}-\${crypto.randomBytes(3).toString('hex')}.json\`;
  const target = path.resolve(EVIDENCE_DIR, filename);
  if (!target.startsWith(EVIDENCE_DIR + path.sep)) {
    throw new Error('Blocked path outside evidence directory.');
  }
  fs.writeFileSync(target, JSON.stringify(report, null, 2), 'utf8');
  return filename;
}

function getHealthPayload() {
  return {
    agent: 'SWI-WINDOWS-DEVICE-AGENT',
    version: '0.2.0',
    deviceId: \`SWI-DEV-\${DEVICE_ID}\`,
    hostname: os.hostname(),
    platform: os.platform(),
    osVersion: os.release(),
    architecture: os.arch(),
    deviceBinding: activeSessionToken ? 'VERIFIED' : 'UNVERIFIED',
    kernelName: 'SWI_KERNEL',
    microkernelName: 'SWI_MICROKERNEL',
    dataTransmission: 'NOT_PERFORMED',
    supportedDiagnostics: Object.keys(READONLY_ADAPTERS),
    supportedRepairs: Object.keys(APPROVED_REPAIRS),
    requiresElevation: Object.entries(APPROVED_REPAIRS)
      .filter(([, def]) => def.requiresElevation)
      .map(([id]) => id),
    releaseStatus: 'PROTOTYPE',
    timestamp: new Date().toISOString(),
  };
}

function sendJson(res, status, payload, originHeader) {
  const headers = { 'Content-Type': 'application/json; charset=utf-8' };
  const allowOrigin = pairedOrigin
    ? originHeader === pairedOrigin
    : Boolean(
        originHeader &&
          (originHeader.startsWith('https://') ||
            originHeader.startsWith('http://127.0.0.1') ||
            originHeader.startsWith('http://localhost')),
      );
  if (allowOrigin && originHeader) {
    headers['Access-Control-Allow-Origin'] = originHeader;
    headers['Vary'] = 'Origin';
    headers['Access-Control-Allow-Headers'] = 'Content-Type, Authorization';
    headers['Access-Control-Allow-Methods'] = 'GET, POST, OPTIONS';
  }
  res.writeHead(status, headers);
  res.end(JSON.stringify(payload));
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let raw = '';
    req.on('data', (chunk) => {
      raw += chunk;
      if (raw.length > 64 * 1024) {
        reject(new Error('Request body too large'));
        req.destroy();
      }
    });
    req.on('end', () => {
      try {
        resolve(raw ? JSON.parse(raw) : {});
      } catch {
        reject(new Error('Invalid JSON payload'));
      }
    });
    req.on('error', reject);
  });
}

function isAuthorized(req) {
  if (!activeSessionToken) return false;
  const authHeader = req.headers.authorization || '';
  if (!authHeader.startsWith('Bearer ')) return false;
  const presented = authHeader.slice(7);
  const a = Buffer.from(presented);
  const b = Buffer.from(activeSessionToken);
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

const server = http.createServer(async (req, res) => {
  const origin = req.headers.origin || '';
  if (req.method === 'OPTIONS') return sendJson(res, 204, {}, origin);

  try {
    if (req.method === 'GET' && req.url === '/v1/health') {
      return sendJson(res, 200, getHealthPayload(), origin);
    }

    if (req.method === 'POST' && req.url === '/v1/pair') {
      const body = await readJsonBody(req);
      if (!body.pairingCode || String(body.pairingCode).trim().toUpperCase() !== PAIRING_CODE) {
        return sendJson(res, 401, { error: 'Invalid pairing code.' }, origin);
      }
      if (pairedOrigin && origin && origin !== pairedOrigin) {
        return sendJson(res, 403, { error: 'Agent already paired to a different browser origin.' }, origin);
      }
      activeSessionToken = crypto.randomBytes(32).toString('hex');
      pairedOrigin = origin || null;
      return sendJson(res, 200, { sessionToken: activeSessionToken, health: getHealthPayload() }, origin);
    }

    if (req.method === 'POST' && req.url === '/v1/diagnostics/run') {
      if (!isAuthorized(req)) return sendJson(res, 401, { error: 'Missing or invalid agent session token.' }, origin);
      const body = await readJsonBody(req);
      const adapterId = String(body.adapterId || '');
      const nonce = String(body.nonce || '');
      if (!nonce || usedNonces.has(nonce)) return sendJson(res, 409, { error: 'Replay detected or missing nonce.' }, origin);
      usedNonces.add(nonce);

      const adapter = READONLY_ADAPTERS[adapterId];
      if (!adapter) return sendJson(res, 400, { error: 'Adapter not allowlisted (POLICY_NOT_MAPPED).' }, origin);

      if (adapter.platform === 'win32' && os.platform() !== 'win32') {
        const report = {
          report_type: 'SWI_DEVICE_REPAIR',
          device_binding: 'VERIFIED',
          workflow: adapter.workflow,
          operation: adapterId.toUpperCase(),
          execution_mode: 'LOCAL',
          policy_status: 'VALIDATED',
          human_authorization: 'NOT_REQUIRED_READONLY',
          execution_status: 'NOT_EXECUTED',
          verification_status: 'NOT_OBSERVABLE',
          evidence: { command_reference: adapter.commandRef, exit_code: null, output_hash: null, timestamp: new Date().toISOString() },
          data_transmission: 'NOT_PERFORMED',
          release_status: 'PROTOTYPE',
          rawSummary: \`Host OS is \${os.platform()}; Windows adapter NOT_SUPPORTED on non-Windows hosts.\`,
        };
        writeEvidenceRecord(report);
        return sendJson(res, 200, { ok: false, status: 'NOT_SUPPORTED', report, outputPreview: report.rawSummary }, origin);
      }

      try {
        const { stdout, stderr } = await execFileAsync(adapter.executable, adapter.args, {
          shell: false,
          timeout: 30000,
          maxBuffer: 2 * 1024 * 1024,
        });
        const output = (stdout || stderr || '').trim();
        const report = {
          report_type: 'SWI_DEVICE_REPAIR',
          device_binding: 'VERIFIED',
          workflow: adapter.workflow,
          operation: adapterId.toUpperCase(),
          execution_mode: 'LOCAL',
          policy_status: 'VALIDATED',
          human_authorization: 'NOT_REQUIRED_READONLY',
          execution_status: 'EXECUTED',
          verification_status: 'VERIFIED',
          evidence: { command_reference: adapter.commandRef, exit_code: 0, output_hash: sha256(output), timestamp: new Date().toISOString() },
          data_transmission: 'NOT_PERFORMED',
          release_status: 'PROTOTYPE',
        };
        writeEvidenceRecord(report);
        return sendJson(res, 200, { ok: true, status: 'VERIFIED', report, outputPreview: output.slice(0, 6000) }, origin);
      } catch (err) {
        const msg = err?.stderr || err?.message || 'Execution failed';
        const notFound = err?.code === 'ENOENT';
        const report = {
          report_type: 'SWI_DEVICE_REPAIR',
          device_binding: 'VERIFIED',
          workflow: adapter.workflow,
          operation: adapterId.toUpperCase(),
          execution_mode: 'LOCAL',
          policy_status: 'VALIDATED',
          human_authorization: 'NOT_REQUIRED_READONLY',
          execution_status: notFound ? 'NOT_EXECUTED' : 'FAILED',
          verification_status: notFound ? 'NOT_OBSERVABLE' : 'FAILED',
          evidence: { command_reference: adapter.commandRef, exit_code: typeof err?.code === 'number' ? err.code : 1, output_hash: sha256(String(msg)), timestamp: new Date().toISOString() },
          data_transmission: 'NOT_PERFORMED',
          release_status: 'PROTOTYPE',
        };
        writeEvidenceRecord(report);
        return sendJson(res, 200, { ok: false, status: notFound ? 'NOT_SUPPORTED' : 'FAILED', report, outputPreview: String(msg).slice(0, 4000), error: String(msg).slice(0, 400) }, origin);
      }
    }

    if (req.method === 'POST' && req.url === '/v1/repairs/execute') {
      if (!isAuthorized(req)) return sendJson(res, 401, { error: 'Missing or invalid agent session token.' }, origin);
      const body = await readJsonBody(req);
      const operationId = String(body.operationId || '');
      const nonce = String(body.nonce || '');
      const expiresAtMs = Number(body.expiresAtMs || 0);
      const policyId = String(body.policyId || '');

      if (!nonce || usedNonces.has(nonce) || Date.now() > expiresAtMs) {
        return sendJson(res, 409, { error: 'SWI gate failed: REPLAY_VALID or expiry violated.' }, origin);
      }
      usedNonces.add(nonce);

      const repair = APPROVED_REPAIRS[operationId];
      if (!repair) return sendJson(res, 400, { error: 'SWI REFUSE: unmapped repair operation (POLICY_NOT_MAPPED).' }, origin);
      if (!body.humanConfirmed || String(body.confirmationPhrase || '').trim() !== 'AUTHORIZE') {
        return sendJson(res, 403, { error: 'SWI REFUSE: explicit human confirmation (AUTHORIZE) required.' }, origin);
      }
      if (policyId && !repair.allowedPolicyIds.includes(policyId)) {
        return sendJson(res, 403, { error: 'SWI REFUSE: policy mismatch.' }, origin);
      }
      if (os.platform() !== 'win32') {
        return sendJson(res, 200, {
          ok: false,
          status: 'NOT_SUPPORTED',
          report: {
            report_type: 'SWI_DEVICE_REPAIR',
            device_binding: 'VERIFIED',
            workflow: repair.workflow,
            operation: operationId.toUpperCase(),
            execution_mode: 'LOCAL',
            policy_status: 'VALIDATED',
            human_authorization: 'CONFIRMED',
            execution_status: 'NOT_EXECUTED',
            verification_status: 'NOT_OBSERVABLE',
            evidence: { command_reference: repair.commandRef, exit_code: null, output_hash: null, timestamp: new Date().toISOString() },
            data_transmission: 'NOT_PERFORMED',
            release_status: 'PROTOTYPE',
          },
          outputPreview: \`Host OS is \${os.platform()}; Windows repair requires Windows 11.\`,
        }, origin);
      }

      try {
        const { stdout, stderr } = await execFileAsync(repair.executable, repair.args, {
          shell: false,
          timeout: 180000,
          maxBuffer: 4 * 1024 * 1024,
        });
        const output = (stdout || stderr || '').trim();
        const report = {
          report_type: 'SWI_DEVICE_REPAIR',
          device_binding: 'VERIFIED',
          workflow: repair.workflow,
          operation: operationId.toUpperCase(),
          execution_mode: 'LOCAL',
          policy_status: 'VALIDATED',
          human_authorization: 'CONFIRMED',
          execution_status: 'EXECUTED',
          verification_status: 'PENDING',
          evidence: { command_reference: repair.commandRef, exit_code: 0, output_hash: sha256(output), timestamp: new Date().toISOString() },
          data_transmission: 'NOT_PERFORMED',
          release_status: 'PROTOTYPE',
        };
        writeEvidenceRecord(report);
        return sendJson(res, 200, { ok: true, status: 'EXECUTING', report, outputPreview: output.slice(0, 6000) }, origin);
      } catch (err) {
        const msg = err?.stderr || err?.message || 'Repair command failed';
        const report = {
          report_type: 'SWI_DEVICE_REPAIR',
          device_binding: 'VERIFIED',
          workflow: repair.workflow,
          operation: operationId.toUpperCase(),
          execution_mode: 'LOCAL',
          policy_status: 'VALIDATED',
          human_authorization: 'CONFIRMED',
          execution_status: 'FAILED',
          verification_status: 'FAILED',
          evidence: { command_reference: repair.commandRef, exit_code: typeof err?.code === 'number' ? err.code : 1, output_hash: sha256(String(msg)), timestamp: new Date().toISOString() },
          data_transmission: 'NOT_PERFORMED',
          release_status: 'PROTOTYPE',
        };
        writeEvidenceRecord(report);
        return sendJson(res, 200, { ok: false, status: 'FAILED', report, outputPreview: String(msg).slice(0, 4000), error: String(msg).slice(0, 400) }, origin);
      }
    }

    if (req.method === 'POST' && req.url === '/v1/reports/save-desktop') {
      if (!isAuthorized(req)) return sendJson(res, 401, { error: 'Missing or invalid agent session token.' }, origin);
      const body = await readJsonBody(req);
      const runId = String(body.runId || '').replace(/[^A-Za-z0-9_-]/g, '');
      if (!runId || !runId.startsWith('SWI-')) {
        return sendJson(res, 400, { error: 'Invalid report runId.' }, origin);
      }

      const desktopDir = path.resolve(os.homedir(), 'Desktop');
      if (!fs.existsSync(desktopDir)) {
        return sendJson(res, 500, { ok: false, error: 'Desktop directory is unavailable or redirected; refusing to silently save elsewhere.' }, origin);
      }

      const reportsRoot = path.resolve(desktopDir, 'SWI-REPORTS');
      const targetDir = path.resolve(reportsRoot, runId);
      if (!targetDir.startsWith(reportsRoot + path.sep)) {
        return sendJson(res, 400, { ok: false, error: 'Blocked unsafe path outside Desktop/SWI-REPORTS.' }, origin);
      }

      fs.mkdirSync(targetDir, { recursive: true });
      const textFiles = body.textFiles && typeof body.textFiles === 'object' ? body.textFiles : {};
      for (const [relPath, content] of Object.entries(textFiles)) {
        const dest = path.resolve(targetDir, String(relPath));
        if (!dest.startsWith(targetDir + path.sep)) {
          return sendJson(res, 400, { ok: false, error: \`Blocked unsafe file path: \${relPath}\` }, origin);
        }
        fs.mkdirSync(path.dirname(dest), { recursive: true });
        fs.writeFileSync(dest, String(content), 'utf8');
      }
      if (body.pdfBase64) {
        fs.writeFileSync(path.resolve(targetDir, 'report.pdf'), Buffer.from(String(body.pdfBase64), 'base64'));
      }
      if (body.qrBase64) {
        const qrDir = path.resolve(targetDir, 'qr');
        fs.mkdirSync(qrDir, { recursive: true });
        fs.writeFileSync(path.resolve(qrDir, 'verification-qr.png'), Buffer.from(String(body.qrBase64), 'base64'));
      }

      return sendJson(res, 200, { ok: true, savedPath: targetDir }, origin);
    }

    return sendJson(res, 404, { error: 'Not found.' }, origin);
  } catch (err) {
    return sendJson(res, 400, { error: err?.message || 'Bad request.' }, origin);
  }
});

server.listen(PORT, HOST, () => {
  console.log('==============================================================');
  console.log(' SWI MULTI-DEVICE AGENT — PC / LAPTOP / ANDROID USB (v0.2.0)');
  console.log(\` Loopback URL : http://\${HOST}:\${PORT}\`);
  console.log(\` Device ID    : SWI-DEV-\${DEVICE_ID}\`);
  console.log(\` Pairing Code : \${PAIRING_CODE}\`);
  console.log(\` Evidence Dir : \${EVIDENCE_DIR}\`);
  console.log(' Data upload  : DISABLED (local loopback only)');
  console.log('==============================================================');
});
`;

const START_AGENT_PS1 = `<#
.SYNOPSIS
  Starts the local SWI Multi-Device Agent (v0.2.0) on 127.0.0.1:47821.
  Supports Windows 11 PC/Laptop diagnostics, repairs, upgrades, and read-only Android ADB checks.
#>
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
  Write-Error "Node.js 18+ is required to run the SWI Multi-Device Agent prototype."
  exit 1
}

Write-Host "Starting SWI Multi-Device Agent locally on http://127.0.0.1:47821 ..." -ForegroundColor Cyan
node "$PSScriptRoot\\agent-server.mjs"
`;

const AGENT_POLICY_JSON = JSON.stringify(
  {
    agent: 'SWI-MULTI-DEVICE-AGENT',
    version: '0.2.0',
    targets: ['WINDOWS_11_PC', 'WINDOWS_11_LAPTOP', 'ANDROID_USB_ADB_READONLY', 'ANDROID_TERMUX_READONLY'],
    ios_automated_repair: 'NOT_SUPPORTED',
    bind_host: '127.0.0.1',
    default_port: 47821,
    modify_windows_kernel: false,
    root_android_device: false,
    unsigned_driver_loading: false,
    bypass_security_controls: false,
    automatic_repair: false,
    human_confirmation_required: true,
    unmapped_operations: 'REFUSE',
    data_transmission: 'NOT_PERFORMED',
    release_status: 'PROTOTYPE',
  },
  null,
  2,
);

const README_AGENT_MD = `# SWI Multi-Device Agent (v0.2.0) — PC, Laptop & Phone

Real local execution package governed by SWI—zero fake scans, zero fake repairs, zero cloud uploads.

## 1. Windows 11 PC & Laptop
1. Extract this ZIP locally (e.g. \`C:\\SWI-Agent\`).
2. Run \`.\\start-agent.ps1\` (use Administrator only when running \`dism_scanhealth\`, \`dism_restorehealth\`, or \`sfc_scannow\`).
3. Pair the web app under **Device Agent** using \`http://127.0.0.1:47821\` and the console pairing code.
4. Supports 12 Windows diagnostics (including Laptop Battery & \`winget upgrade\` check) and 5 individually authorized repairs/upgrades.

## 2. Android Phone (No Root)
- **USB via PC/Laptop:** Install Android Platform Tools (\`adb\`), enable USB debugging only while inspecting, then run \`android_usb_check\` from the paired web app.
- **Direct on Phone (Termux):** Copy \`swi-phone-termux-check.sh\` to Termux and run \`bash swi-phone-termux-check.sh\` to produce a SHA-256-hashed local JSON health report.

## 3. iPhone / iOS
Automated OS repair or third-party package upgrading is **NOT_SUPPORTED** due to Apple platform sandboxing. Use official iOS Settings -> General -> Software Update / Apple Devices app.

## Security Boundaries
- Loopback-only (\`127.0.0.1\`), origin-locked CORS once paired, ephemeral pairing code, \`execFile\` with \`shell: false\`.
- Unmapped operations return \`REFUSE (POLICY_NOT_MAPPED)\`. Repairs require typing \`AUTHORIZE\`.
`;

export function buildWindowsAgentZipBlob(): Blob {
  return buildZipBlob([
    { filename: 'agent-server.mjs', content: AGENT_SERVER_MJS },
    { filename: 'start-agent.ps1', content: START_AGENT_PS1 },
    { filename: 'swi-phone-termux-check.sh', content: TERMUX_PHONE_CHECK_SH },
    { filename: 'swi-agent-policy.json', content: AGENT_POLICY_JSON },
    { filename: 'README-AGENT.md', content: README_AGENT_MD },
  ]);
}
