import { buildZipBlob, sha256Hex, type ZipFileEntry } from '@/src/engine/crypto';

export interface HostingerStarterFile {
  path: string;
  group: 'root' | 'public_html' | 'private' | 'database' | 'scripts' | 'windows-agent-optional' | 'docs';
  description: string;
  content: string;
}

export interface HostingerStarterInvariantResult {
  valid: boolean;
  checks: Array<{ id: string; label: string; passed: boolean; detail: string }>;
}

export interface BuiltHostingerPackage {
  zipBlob: Blob;
  filename: string;
  fileCount: number;
  totalBytes: number;
  packageDigestSha256: string;
  manifestEntries: Array<{ path: string; bytes: number; sha256: string }>;
}

export const HOSTINGER_PACKAGE_FILENAME = 'swi-hostinger-starter-v1.0.0.zip';
export const HOSTINGER_PACKAGE_VERSION = '1.0.0';

const ROOT_README = `# SWI Hostinger Starter Package (v${HOSTINGER_PACKAGE_VERSION})

Independent, security-bounded starter package for deploying the SWI public website entry point on Hostinger with separate JOE and ALITA MySQL database connections, strict disabled gates for sensitive modules, cross-platform build/verification scripts, and an optional Windows detection-only script.

## Critical Security & Honesty Boundaries

- **Website != Device Binding**: Visiting or pinging this website does NOT prove that a Windows device is cryptographically bound, trusted, or authorized.
- **Detected vs Verified**: Browser/script detection produces \`DETECTED_ONLY\`. Cryptographic device binding and explicit human authorization are NOT implemented in this starter package.
- **Windows Agent Mode**: \`DETECTION_ONLY\` — read-only local snapshot only. No repairs, no registry modifications, no kernel hooks, no Windows service auto-install, no cloud uploads.
- **Child-Protection Module**: \`DISABLED\` — \`public_html/api/child-protection.php\` strictly returns HTTP \`403\`. No child-protection tables exist in the public or starter schemas.
- **Police Integration**: \`DISABLED_NOT_CONFIGURED\` — \`public_html/api/police-ingest.php\` strictly returns HTTP \`503\` until an authorized institutional interface exists.
- **Database Separation**: JOE and ALITA use **two separate MySQL databases** and **two separate least-privilege users** configured outside \`public_html/\`.
- **No Microsoft Affiliation**: Independent prototype. Not affiliated with, endorsed by, or approved by Microsoft.

## Directory Layout

\`\`\`
swi-hostinger-starter-v1.0.0/
├── README.md
├── MANIFEST.json                     # Real SHA-256 digests + byte sizes
├── SHA256SUMS                        # Standard sha256sum -c verification file
├── public_html/                      # Upload CONTENTS into Hostinger public_html/
│   ├── .htaccess
│   ├── index.html
│   └── api/
│       ├── status.php
│       ├── device-check.php
│       ├── child-protection.php      # Always HTTP 403 DISABLED
│       └── police-ingest.php         # Always HTTP 503 DISABLED_NOT_CONFIGURED
├── private/                          # Upload ABOVE public_html/ (NOT web-accessible)
│   ├── .htaccess                     # Defense-in-depth deny all
│   ├── config.env.example            # Copy to config.env on server; NEVER commit real secrets
│   ├── swi-config.php
│   └── db-connections.php            # Separate JOE & ALITA PDO factories
├── database/
│   ├── joe_schema.sql                # Import into dedicated JOE database
│   ├── alita_schema.sql              # Import into dedicated ALITA database
│   └── README-DATABASE.md
├── scripts/
│   ├── build-and-verify.sh           # Linux / macOS / Git Bash
│   ├── build-and-verify.bat          # Windows CMD
│   └── build-and-verify.cmd          # Windows CMD launcher wrapper
├── windows-agent-optional/
│   ├── README-DETECTION-ONLY.md
│   ├── swi-detect-only.ps1           # Read-only local snapshot (no admin/service/repair)
│   └── install-detection-only.cmd    # Optional user-scoped copy to %LOCALAPPDATA%
└── docs/
    ├── HOSTINGER-DEPLOYMENT-GUIDE.md
    └── SECURITY-AND-LEGAL-BOUNDARIES.md
\`\`\`

## Quick Verify

- Linux/macOS/Git Bash: \`sha256sum -c SHA256SUMS\` or \`bash scripts/build-and-verify.sh\`
- Windows: \`scripts\\build-and-verify.cmd\`
`;

const PUBLIC_HTACCESS = `# SWI Hostinger Starter — Apache Security Configuration (public_html/.htaccess)
Options -Indexes -MultiViews
ServerSignature Off

# Block direct access to dotfiles, backups, configs, schemas, and scripts
<FilesMatch "(^\\.|\\.(env|sql|log|md|sh|bat|cmd|ps1|bak|ini|yml|yaml)$)">
  <IfModule mod_authz_core.c>
    Require all denied
  </IfModule>
  <IfModule !mod_authz_core.c>
    Order allow,deny
    Deny from all
  </IfModule>
</FilesMatch>

# Security Headers
<IfModule mod_headers.c>
  Header always set X-Content-Type-Options "nosniff"
  Header always set X-Frame-Options "DENY"
  Header always set Referrer-Policy "strict-origin-when-cross-origin"
  Header always set Permissions-Policy "geolocation=(), microphone=(), camera=(), usb=()"
  Header always set Content-Security-Policy "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
  # Enable HSTS only after confirming HTTPS works across your entire domain:
  # Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"
</IfModule>

# Optional HTTPS redirect (uncomment in production on Hostinger once SSL is active)
# <IfModule mod_rewrite.c>
#   RewriteEngine On
#   RewriteCond %{HTTPS} !=on
#   RewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI} [L,R=301]
# </IfModule>
`;

const PUBLIC_INDEX_HTML = `<!doctype html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>SWI Governance Portal — Public Entry Point</title>
    <meta name="description" content="Independent SWI public entry point. Device detection is not cryptographic device binding. Child protection and police ingestion are disabled." />
    <style>
      :root { color-scheme: light; }
      * { box-sizing: border-box; }
      body {
        margin: 0;
        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
        background: #f8fafc;
        color: #0f172a;
        line-height: 1.55;
      }
      header {
        background: #0f4c81;
        color: #fff;
        padding: 1.5rem 1.25rem;
      }
      main {
        max-width: 920px;
        margin: 1.5rem auto;
        padding: 0 1.25rem 3rem;
      }
      .card {
        background: #fff;
        border: 1px solid #e2e8f0;
        border-radius: 8px;
        padding: 1.25rem;
        margin-bottom: 1rem;
      }
      .grid {
        display: grid;
        gap: 1rem;
        grid-template-columns: repeat(auto-fit, minmax(240px, 1fr));
      }
      .badge {
        display: inline-block;
        font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
        font-size: 0.72rem;
        font-weight: 700;
        padding: 0.2rem 0.5rem;
        border-radius: 4px;
        border: 1px solid #cbd5e1;
        background: #f1f5f9;
        color: #334155;
      }
      .badge-warn { border-color: #fcd34d; background: #fffbeb; color: #78350f; }
      .badge-lock { border-color: #fca5a5; background: #fef2f2; color: #7f1d1d; }
      h1 { margin: 0; font-size: 1.35rem; }
      h2 { margin: 0 0 0.5rem; font-size: 1rem; }
      p { margin: 0.4rem 0; font-size: 0.9rem; color: #334155; }
      header p { color: #dbeafe; margin-top: 0.35rem; font-size: 0.85rem; }
      code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.82rem; }
      footer { max-width: 920px; margin: 0 auto 2rem; padding: 0 1.25rem; font-size: 0.78rem; color: #64748b; }
    </style>
  </head>
  <body>
    <header>
      <h1>Structured Workflow Intelligence (SWI) — Public Portal</h1>
      <p>Hostinger Starter Package v${HOSTINGER_PACKAGE_VERSION} · Independent prototype · Not affiliated with Microsoft</p>
    </header>
    <main>
      <section class="card">
        <h2>Important Trust Boundary</h2>
        <p>
          <strong>This public website is NOT proof that a Windows device is securely bound, verified, or authorized.</strong>
          Seeing a device in a browser or detection script only indicates <code>DETECTED_ONLY</code> status—not cryptographic verification or human authorization.
        </p>
      </section>

      <div class="grid">
        <section class="card">
          <span class="badge badge-warn">DETECTION_ONLY</span>
          <h2 style="margin-top:0.6rem;">Windows Device Verification</h2>
          <p>Cryptographic device binding and human-authorized local repairs are disabled in this starter package.</p>
          <p><a href="./api/device-check.php">Check honest binding boundary JSON</a></p>
        </section>

        <section class="card">
          <span class="badge badge-lock">DISABLED (HTTP 403)</span>
          <h2 style="margin-top:0.6rem;">Child-Protection Records</h2>
          <p>Child-protection intake and records are strictly disabled and must never be exposed on this public website.</p>
          <p><a href="./api/child-protection.php">Verify disabled gate</a></p>
        </section>

        <section class="card">
          <span class="badge badge-lock">NOT_CONFIGURED (HTTP 503)</span>
          <h2 style="margin-top:0.6rem;">Police Institutional Interface</h2>
          <p>Police ingestion remains disabled until a lawful, authorized institutional interface is established.</p>
          <p><a href="./api/police-ingest.php">Verify disabled gate</a></p>
        </section>
      </div>

      <section class="card">
        <h2>Service Status &amp; Database Separation</h2>
        <p>
          JOE (Human Authority Assistant) and ALITA (Device Integrity Assistant) use separate MySQL databases configured outside <code>public_html/</code>.
          No credentials are embedded in this page.
        </p>
        <p><a href="./api/status.php">View safe boolean-only status JSON</a></p>
      </section>
    </main>
    <footer>
      SWI Hostinger Starter Package v${HOSTINGER_PACKAGE_VERSION}. Independent free prototype. Windows remains the operating-system authority.
    </footer>
  </body>
</html>
`;

const PUBLIC_API_STATUS_PHP = `<?php
declare(strict_types=1);

header('Content-Type: application/json; charset=utf-8');
header('X-Content-Type-Options: nosniff');
header('Cache-Control: no-store');

// Private config lives ABOVE public_html/ (never inside webroot).
$configPath = dirname(__DIR__, 2) . '/private/swi-config.php';
$configLoaded = is_file($configPath);
$joeConfigured = false;
$alitaConfigured = false;
$agentMode = 'DETECTION_ONLY';

if ($configLoaded) {
    /** @var array<string, mixed> $cfg */
    $cfg = require $configPath;
    $joeConfigured = !empty($cfg['joe_db']['host']) && !empty($cfg['joe_db']['name']) && !empty($cfg['joe_db']['user']);
    $alitaConfigured = !empty($cfg['alita_db']['host']) && !empty($cfg['alita_db']['name']) && !empty($cfg['alita_db']['user']);
    // Fail-closed: only allow DETECTION_ONLY in starter package.
    $agentMode = ($cfg['agent_mode'] ?? 'DETECTION_ONLY') === 'DETECTION_ONLY' ? 'DETECTION_ONLY' : 'DETECTION_ONLY';
}

echo json_encode([
    'service' => 'SWI_HOSTINGER_STARTER',
    'version' => '${HOSTINGER_PACKAGE_VERSION}',
    'private_config_present' => $configLoaded,
    'databases' => [
        'joe_configured' => $joeConfigured,
        'alita_configured' => $alitaConfigured,
        'separate_credentials_enforced' => true,
    ],
    'device_binding' => [
        'website_is_device_binding_proof' => false,
        'agent_mode' => $agentMode,
        'cryptographic_binding_implemented' => false,
    ],
    'disabled_modules' => [
        'child_protection_public_intake' => 'DISABLED',
        'police_ingest' => 'DISABLED_NOT_CONFIGURED',
    ],
    'microsoft_affiliation' => false,
    'timestamp_utc' => gmdate('c'),
], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
`;

const PUBLIC_API_DEVICE_CHECK_PHP = `<?php
declare(strict_types=1);

header('Content-Type: application/json; charset=utf-8');
header('X-Content-Type-Options: nosniff');
header('Cache-Control: no-store');

// Always refuses to treat a web request as cryptographic device proof.
echo json_encode([
    'request_origin' => 'PUBLIC_WEBSITE',
    'detection_state' => 'DETECTED_ONLY',
    'cryptographically_verified' => false,
    'human_authorized' => false,
    'may_execute_windows_repair' => false,
    'explanation' => 'A web visit or HTTP request cannot prove cryptographic binding to a Windows device. Local cryptographic challenge-response binding and explicit human authorization are required before enabling repairs.',
    'timestamp_utc' => gmdate('c'),
], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
`;

const PUBLIC_API_CHILD_PROTECTION_PHP = `<?php
declare(strict_types=1);

http_response_code(403);
header('Content-Type: application/json; charset=utf-8');
header('X-Content-Type-Options: nosniff');
header('Cache-Control: no-store');

// Hard fail-closed gate: child-protection intake and records are strictly disabled on the public website.
echo json_encode([
    'module' => 'SWI_CHILD_PROTECTION',
    'status' => 'DISABLED',
    'public_access' => 'REFUSE',
    'records_exposed' => false,
    'reason' => 'Child-protection intake and records must never be exposed on the public website and remain disabled until required legal, safeguarding, and institutional controls are established.',
    'timestamp_utc' => gmdate('c'),
], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
`;

const PUBLIC_API_POLICE_INGEST_PHP = `<?php
declare(strict_types=1);

http_response_code(503);
header('Content-Type: application/json; charset=utf-8');
header('X-Content-Type-Options: nosniff');
header('Cache-Control: no-store');

// Hard fail-closed gate: no direct police API exists in this starter package.
echo json_encode([
    'module' => 'SWI_POLICE_INGEST',
    'status' => 'DISABLED_NOT_CONFIGURED',
    'direct_api' => 'NOT_CONFIGURED',
    'reason' => 'Police integration remains disabled until an actual, legally authorized institutional interface exists.',
    'timestamp_utc' => gmdate('c'),
], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
`;

const PRIVATE_HTACCESS = `# Defense-in-depth: deny all web access if private/ is ever placed inside webroot
<IfModule mod_authz_core.c>
  Require all denied
</IfModule>
<IfModule !mod_authz_core.c>
  Order allow,deny
  Deny from all
</IfModule>
`;

const PRIVATE_CONFIG_ENV_EXAMPLE = `# SWI Hostinger Private Environment Configuration
# Copy this file to private/config.env on your Hostinger server (ABOVE public_html/).
# NEVER commit private/config.env to Git or upload it inside public_html/.

# Separate MySQL database & least-privilege user for JOE (Human Authority Assistant)
JOE_DB_HOST=127.0.0.1
JOE_DB_PORT=3306
JOE_DB_NAME=uXXXXXXXXX_swi_joe
JOE_DB_USER=uXXXXXXXXX_joe_usr
JOE_DB_PASS=REPLACE_WITH_UNIQUE_STRONG_PASSWORD_FOR_JOE

# Separate MySQL database & least-privilege user for ALITA (Device Integrity Assistant)
ALITA_DB_HOST=127.0.0.1
ALITA_DB_PORT=3306
ALITA_DB_NAME=uXXXXXXXXX_swi_alita
ALITA_DB_USER=uXXXXXXXXX_alita_usr
ALITA_DB_PASS=REPLACE_WITH_UNIQUE_STRONG_PASSWORD_FOR_ALITA

# Mandatory starter-package safety locks (do not weaken without legal/security review)
SWI_AGENT_MODE=DETECTION_ONLY
SWI_CHILD_PROTECTION_PUBLIC=DISABLED
SWI_POLICE_INGEST_ENABLED=false
`;

const PRIVATE_SWI_CONFIG_PHP = `<?php
declare(strict_types=1);

/**
 * Loads private/config.env without exposing credentials to public_html/.
 * Fails closed with empty strings when config.env is absent.
 *
 * @return array<string, mixed>
 */
$envFile = __DIR__ . '/config.env';
$vars = [];

if (is_file($envFile) && is_readable($envFile)) {
    $lines = file($envFile, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
    if ($lines !== false) {
        foreach ($lines as $line) {
            $trimmed = trim($line);
            if ($trimmed === '' || str_starts_with($trimmed, '#')) {
                continue;
            }
            $eq = strpos($trimmed, '=');
            if ($eq === false) {
                continue;
            }
            $key = trim(substr($trimmed, 0, $eq));
            $val = trim(substr($trimmed, $eq + 1));
            $val = trim($val, "\\"'");
            $vars[$key] = $val;
        }
    }
}

$get = static function (string $key, string $default = '') use ($vars): string {
    if (array_key_exists($key, $vars)) {
        return $vars[$key];
    }
    $envVal = getenv($key);
    return $envVal !== false ? (string) $envVal : $default;
};

return [
    'joe_db' => [
        'host' => $get('JOE_DB_HOST'),
        'port' => (int) ($get('JOE_DB_PORT', '3306') ?: '3306'),
        'name' => $get('JOE_DB_NAME'),
        'user' => $get('JOE_DB_USER'),
        'pass' => $get('JOE_DB_PASS'),
        'charset' => 'utf8mb4',
    ],
    'alita_db' => [
        'host' => $get('ALITA_DB_HOST'),
        'port' => (int) ($get('ALITA_DB_PORT', '3306') ?: '3306'),
        'name' => $get('ALITA_DB_NAME'),
        'user' => $get('ALITA_DB_USER'),
        'pass' => $get('ALITA_DB_PASS'),
        'charset' => 'utf8mb4',
    ],
    // Starter-package locks remain fail-closed:
    'agent_mode' => 'DETECTION_ONLY',
    'child_protection_public' => 'DISABLED',
    'police_ingest_enabled' => false,
];
`;

const PRIVATE_DB_CONNECTIONS_PHP = `<?php
declare(strict_types=1);

/**
 * Separate PDO connection factories for JOE and ALITA databases.
 * Never shares credentials or falls back from one database to the other.
 */
function swi_create_pdo(array $dbConfig, string $label): PDO
{
    foreach (['host', 'name', 'user', 'pass'] as $req) {
        if (empty($dbConfig[$req]) || str_starts_with((string) $dbConfig[$req], 'REPLACE_WITH_')) {
            throw new RuntimeException($label . ' database credential missing or placeholder: ' . $req);
        }
    }

    $port = (int) ($dbConfig['port'] ?? 3306);
    $charset = (string) ($dbConfig['charset'] ?? 'utf8mb4');
    $dsn = sprintf(
        'mysql:host=%s;port=%d;dbname=%s;charset=%s',
        $dbConfig['host'],
        $port,
        $dbConfig['name'],
        $charset
    );

    return new PDO($dsn, (string) $dbConfig['user'], (string) $dbConfig['pass'], [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES => false,
    ]);
}

function swi_get_joe_pdo(): PDO
{
    /** @var array<string, mixed> $cfg */
    $cfg = require __DIR__ . '/swi-config.php';
    return swi_create_pdo($cfg['joe_db'], 'JOE');
}

function swi_get_alita_pdo(): PDO
{
    /** @var array<string, mixed> $cfg */
    $cfg = require __DIR__ . '/swi-config.php';
    return swi_create_pdo($cfg['alita_db'], 'ALITA');
}
`;

const JOE_SCHEMA_SQL = `-- SWI JOE Database Schema (Human Authority Assistant) — MySQL 8 / MariaDB 10.6+
-- Import ONLY into the dedicated JOE database (separate user & credentials from ALITA).
-- BOUNDARY: Do NOT store child-protection case records, police evidence, or raw passwords/tokens here.

SET NAMES utf8mb4;
SET time_zone = '+00:00';

CREATE TABLE IF NOT EXISTS joe_guidance_logs (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  session_ref CHAR(36) NOT NULL,
  device_ref VARCHAR(64) DEFAULT NULL,
  binding_state ENUM('DETECTED_ONLY', 'PENDING_VERIFICATION', 'VERIFIED_BOUND', 'REVOKED') NOT NULL DEFAULT 'DETECTED_ONLY',
  topic VARCHAR(120) NOT NULL,
  advisory_summary TEXT NOT NULL,
  may_authorize TINYINT(1) NOT NULL DEFAULT 0,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  INDEX idx_joe_guidance_session (session_ref),
  INDEX idx_joe_guidance_created (created_at),
  CONSTRAINT chk_joe_no_auto_auth CHECK (may_authorize = 0)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS joe_authority_requests (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  request_uid CHAR(36) NOT NULL UNIQUE,
  operation_code VARCHAR(80) NOT NULL,
  requested_by_role VARCHAR(48) NOT NULL,
  binding_state ENUM('DETECTED_ONLY', 'PENDING_VERIFICATION', 'VERIFIED_BOUND', 'REVOKED') NOT NULL DEFAULT 'DETECTED_ONLY',
  decision ENUM('PENDING', 'APPROVED_BY_HUMAN', 'REFUSED', 'EXPIRED') NOT NULL DEFAULT 'PENDING',
  decision_reason VARCHAR(500) NOT NULL DEFAULT 'Pending explicit human review',
  payload_sha256 CHAR(64) NOT NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  decided_at TIMESTAMP NULL DEFAULT NULL,
  INDEX idx_joe_auth_decision (decision),
  INDEX idx_joe_auth_op (operation_code)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS joe_policy_snapshots (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  policy_id VARCHAR(64) NOT NULL,
  policy_version VARCHAR(32) NOT NULL,
  policy_sha256 CHAR(64) NOT NULL,
  status ENUM('ACTIVE', 'DISABLED', 'SUPERSEDED') NOT NULL DEFAULT 'ACTIVE',
  recorded_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY uq_joe_policy_ver (policy_id, policy_version)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS joe_audit_events (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  event_type VARCHAR(64) NOT NULL,
  actor_label VARCHAR(80) NOT NULL,
  summary VARCHAR(500) NOT NULL,
  prev_hash CHAR(64) NOT NULL,
  entry_hash CHAR(64) NOT NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  INDEX idx_joe_audit_type (event_type),
  INDEX idx_joe_audit_created (created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
`;

const ALITA_SCHEMA_SQL = `-- SWI ALITA Database Schema (Device Integrity Assistant) — MySQL 8 / MariaDB 10.6+
-- Import ONLY into the dedicated ALITA database (separate user & credentials from JOE).
-- BOUNDARY: Tracks device DETECTION separately from cryptographic verification. No child-protection or police records.

SET NAMES utf8mb4;
SET time_zone = '+00:00';

CREATE TABLE IF NOT EXISTS alita_device_detections (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  device_fingerprint_sha256 CHAR(64) NOT NULL,
  platform VARCHAR(48) NOT NULL,
  os_version VARCHAR(64) DEFAULT NULL,
  binding_state ENUM('DETECTED_ONLY', 'PENDING_VERIFICATION', 'VERIFIED_BOUND', 'REVOKED') NOT NULL DEFAULT 'DETECTED_ONLY',
  cryptographically_verified TINYINT(1) NOT NULL DEFAULT 0,
  human_authorized TINYINT(1) NOT NULL DEFAULT 0,
  source_channel ENUM('LOCAL_DETECTION_SCRIPT', 'WEB_VISIT_UNTRUSTED', 'FUTURE_CRYPTO_AGENT') NOT NULL DEFAULT 'LOCAL_DETECTION_SCRIPT',
  first_seen_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  last_seen_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  UNIQUE KEY uq_alita_fp (device_fingerprint_sha256),
  INDEX idx_alita_binding (binding_state)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS alita_integrity_snapshots (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  detection_id BIGINT UNSIGNED NOT NULL,
  snapshot_sha256 CHAR(64) NOT NULL,
  check_scope VARCHAR(80) NOT NULL,
  result_status ENUM('OBSERVED', 'WARNING', 'NOT_OBSERVABLE', 'REFUSED') NOT NULL DEFAULT 'OBSERVED',
  summary VARCHAR(500) NOT NULL,
  recorded_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_alita_snap_detection FOREIGN KEY (detection_id) REFERENCES alita_device_detections(id) ON DELETE CASCADE,
  INDEX idx_alita_snap_status (result_status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS alita_security_checks (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  detection_id BIGINT UNSIGNED DEFAULT NULL,
  gate_code VARCHAR(16) NOT NULL,
  outcome ENUM('PASS', 'HOLD', 'REFUSE', 'NOT_OBSERVABLE') NOT NULL DEFAULT 'NOT_OBSERVABLE',
  detail VARCHAR(500) NOT NULL,
  checked_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_alita_sec_detection FOREIGN KEY (detection_id) REFERENCES alita_device_detections(id) ON DELETE SET NULL,
  INDEX idx_alita_sec_gate (gate_code, outcome)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS alita_hash_ledger (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  sequence_no BIGINT UNSIGNED NOT NULL UNIQUE,
  event_code VARCHAR(64) NOT NULL,
  payload_sha256 CHAR(64) NOT NULL,
  prev_hash CHAR(64) NOT NULL,
  entry_hash CHAR(64) NOT NULL,
  recorded_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  INDEX idx_alita_ledger_event (event_code)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
`;

const DATABASE_README = `# Separate JOE & ALITA MySQL Databases (Hostinger)

## Why Two Separate Databases?

- **JOE** tracks human-authority explanations, policy snapshots, and approval audit records.
- **ALITA** tracks device detections, integrity snapshots, S1–S9 gate evaluations, and tamper-evident hashes.
- Using **two separate databases and two separate MySQL users** ensures a compromise or misconfiguration in one assistant's connection cannot access or modify the other's records.

## Hostinger hPanel Setup

1. Open **Databases → Management** in Hostinger hPanel.
2. Create database #1 for JOE (e.g. \`u123456_swi_joe\`) with a unique user (e.g. \`u123456_joe_usr\`) and strong random password.
3. Create database #2 for ALITA (e.g. \`u123456_swi_alita\`) with a unique user (e.g. \`u123456_alita_usr\`) and a **different** strong random password.
4. Import \`database/joe_schema.sql\` into **only** the JOE database via phpMyAdmin.
5. Import \`database/alita_schema.sql\` into **only** the ALITA database via phpMyAdmin.
6. Put both sets of credentials into \`private/config.env\` **above \`public_html/\`**.

## What Must NOT Be Stored Here

- Child-protection intake forms, minor PII, abuse reports, or safeguarding case files.
- Police evidentiary submissions or institutional case numbers.
- GitHub tokens, Hostinger API tokens, or raw user passwords.
`;

const BUILD_VERIFY_SH = `#!/usr/bin/env bash
set -euo pipefail

echo "=== SWI Hostinger Starter Build & Verify (sh) ==="
ROOT_DIR="$(cd "$(dirname "\${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

# 1. Verify required files exist
REQUIRED_FILES=(
  "public_html/index.html"
  "public_html/.htaccess"
  "public_html/api/status.php"
  "public_html/api/device-check.php"
  "public_html/api/child-protection.php"
  "public_html/api/police-ingest.php"
  "private/.htaccess"
  "private/config.env.example"
  "private/swi-config.php"
  "private/db-connections.php"
  "database/joe_schema.sql"
  "database/alita_schema.sql"
)
for f in "\${REQUIRED_FILES[@]}"; do
  if [[ ! -f "$f" ]]; then
    echo "FAIL: Missing required file: $f" >&2
    exit 1
  fi
done
echo "OK: Required file layout verified."

# 2. Ensure live secrets file is not present in distribution package
if [[ -f "private/config.env" ]]; then
  echo "WARNING: private/config.env exists. Do NOT redistribute or commit it." >&2
fi

# 3. PHP syntax check (only if php CLI is installed locally)
if command -v php >/dev/null 2>&1; then
  find public_html private -name '*.php' -print0 | xargs -0 -n1 php -l
  echo "OK: PHP syntax verified."
else
  echo "SKIP: php CLI not installed locally (syntax check not executed)."
fi

# 4. Verify checksums
if [[ -f "SHA256SUMS" ]] && command -v sha256sum >/dev/null 2>&1; then
  sha256sum -c SHA256SUMS
  echo "OK: SHA-256 checksums verified."
else
  echo "SKIP: SHA256SUMS or sha256sum unavailable."
fi

echo "Done. Review docs/HOSTINGER-DEPLOYMENT-GUIDE.md before uploading."
`;

const BUILD_VERIFY_BAT = `@echo off
setlocal enabledelayedexpansion

echo === SWI Hostinger Starter Build and Verify (Windows) ===
pushd "%~dp0\\.." || exit /b 1

set MISSING=0
for %%F in (
  "public_html\\index.html"
  "public_html\\.htaccess"
  "public_html\\api\\status.php"
  "public_html\\api\\device-check.php"
  "public_html\\api\\child-protection.php"
  "public_html\\api\\police-ingest.php"
  "private\\.htaccess"
  "private\\config.env.example"
  "private\\swi-config.php"
  "private\\db-connections.php"
  "database\\joe_schema.sql"
  "database\\alita_schema.sql"
) do (
  if not exist "%%~F" (
    echo FAIL: Missing required file: %%~F
    set MISSING=1
  )
)

if "!MISSING!"=="1" (
  popd
  exit /b 1
)
echo OK: Required file layout verified.

if exist "private\\config.env" (
  echo WARNING: private\\config.env exists. Do NOT redistribute or commit it.
)

where php >nul 2>&1
if %errorlevel%==0 (
  for /r "public_html" %%P in (*.php) do php -l "%%P" || (popd & exit /b 1)
  for /r "private" %%P in (*.php) do php -l "%%P" || (popd & exit /b 1)
  echo OK: PHP syntax verified.
) else (
  echo SKIP: php CLI not installed locally.
)

echo Generating live SHA-256 file inventory via PowerShell...
powershell -NoProfile -NonInteractive -Command "Get-ChildItem -Recurse -File | Where-Object { $_.Name -ne 'SHA256SUMS' -and $_.FullName -notmatch 'config\\.env$' } | ForEach-Object { $h=(Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLower(); '{0}  {1}' -f $h, ($_.FullName.Substring((Get-Location).Path.Length+1).Replace('\\','/')) }"
popd
exit /b 0
`;

const BUILD_VERIFY_CMD = `@echo off
call "%~dp0build-and-verify.bat"
exit /b %ERRORLEVEL%
`;

const WINDOWS_AGENT_README = `# Optional Windows Detection-Only Script

**IMPORTANT: DETECTION_ONLY — NO REPAIRS, NO SERVICE, NO KERNEL ACCESS**

- This starter script only collects basic read-only system facts (Windows version, build, architecture, host label hash) and saves a local JSON snapshot marked:
  - \`binding_state: "DETECTED_ONLY"\`
  - \`cryptographically_verified: false\`
  - \`human_authorized: false\`
  - \`repairs_enabled: false\`
- It does **NOT** install a Windows service, request Administrator elevation, modify the registry, touch the Windows NT kernel, or transmit anything to Hostinger or the internet.
- Do **NOT** enable automated repairs until cryptographic device binding and explicit human authorization are implemented, audited, and tested.
- To uninstall after running \`install-detection-only.cmd\`, simply delete \`%LOCALAPPDATA%\\SWI-DetectionOnly\`.
`;

const WINDOWS_DETECT_ONLY_PS1 = `<#
SWI Windows Detection-Only Snapshot (v${HOSTINGER_PACKAGE_VERSION})
- Read-only. No elevation required. No network calls. No repairs.
- Output explicitly marks device as DETECTED_ONLY (NOT cryptographically verified or authorized).
#>
$ErrorActionPreference = 'Stop'

$outDir = Join-Path $env:LOCALAPPDATA 'SWI-DetectionOnly'
New-Item -ItemType Directory -Force -Path $outDir | Out-Null

$os = Get-CimInstance Win32_OperatingSystem
$rawLabel = "$($env:COMPUTERNAME)|$($os.Version)|$($os.OSArchitecture)"
$sha = [System.Security.Cryptography.SHA256]::Create()
$bytes = [System.Text.Encoding]::UTF8.GetBytes($rawLabel)
$hashHex = -join ($sha.ComputeHash($bytes) | ForEach-Object { $_.ToString('x2') })

$snapshot = [ordered]@{
  report_type = 'SWI_WINDOWS_DETECTION_ONLY'
  version = '${HOSTINGER_PACKAGE_VERSION}'
  device_fingerprint_sha256 = $hashHex
  os_caption = $os.Caption
  os_version = $os.Version
  build_number = $os.BuildNumber
  architecture = $os.OSArchitecture
  binding_state = 'DETECTED_ONLY'
  cryptographically_verified = $false
  human_authorized = $false
  repairs_enabled = $false
  child_protection_enabled = $false
  police_ingest_enabled = $false
  data_transmission = 'NOT_PERFORMED'
  timestamp_utc = (Get-Date).ToUniversalTime().ToString('o')
}

$outFile = Join-Path $outDir 'swi-detection-snapshot.json'
$snapshot | ConvertTo-Json -Depth 4 | Set-Content -Path $outFile -Encoding UTF8
$fileHash = (Get-FileHash -Path $outFile -Algorithm SHA256).Hash.ToLower()

Write-Host "Saved detection-only snapshot: $outFile"
Write-Host "SHA-256: $fileHash"
Write-Host "State: DETECTED_ONLY (NOT cryptographically verified; repairs remain disabled)."
`;

const WINDOWS_INSTALL_CMD = `@echo off
setlocal
echo === SWI Optional Windows Detection-Only Setup (User-Scoped) ===
echo This copies a read-only PowerShell script into %%LOCALAPPDATA%%\\SWI-DetectionOnly.
echo No Windows service is installed. No Administrator rights or repairs are enabled.
echo.

set "TARGET=%LOCALAPPDATA%\\SWI-DetectionOnly"
if not exist "%TARGET%" mkdir "%TARGET%"
copy /Y "%~dp0swi-detect-only.ps1" "%TARGET%\\swi-detect-only.ps1" >nul || exit /b 1

echo Copied to: %TARGET%\\swi-detect-only.ps1
echo Run manually with:
echo   powershell -NoProfile -ExecutionPolicy Bypass -File "%TARGET%\\swi-detect-only.ps1"
echo Uninstall anytime by deleting: %TARGET%
exit /b 0
`;

const DEPLOYMENT_GUIDE = `# Hostinger Deployment Guide (SWI Starter v${HOSTINGER_PACKAGE_VERSION})

## Step 1 — Verify the Package Locally

- Linux/macOS/Git Bash: \`bash scripts/build-and-verify.sh\`
- Windows: \`scripts\\build-and-verify.cmd\`

## Step 2 — Upload Files to Hostinger (Preserve Directory Separation)

Use Hostinger File Manager or SFTP:

1. Upload the **contents** of \`public_html/\` into your domain's \`domains/<yourdomain>/public_html/\`.
2. Upload the \`private/\` folder **one level ABOVE** \`public_html/\` (e.g. \`domains/<yourdomain>/private/\`).
   - Do **NOT** place \`private/\` or \`config.env\` inside \`public_html/\`.
3. Set restrictive file permissions on \`private/config.env\` (\`0600\` if SFTP/SSH supports chmod).

## Step 3 — Create Separate JOE & ALITA MySQL Databases

Follow \`database/README-DATABASE.md\` to create two separate databases and two separate least-privilege users, import \`joe_schema.sql\` and \`alita_schema.sql\`, then copy \`private/config.env.example\` to \`private/config.env\` and fill in your credentials on the server.

## Step 4 — Verify Security Gates After Upload

Open these URLs on your domain (HTTPS):

1. \`/api/status.php\` → Confirm \`website_is_device_binding_proof: false\`, \`child_protection_public_intake: "DISABLED"\`, \`police_ingest: "DISABLED_NOT_CONFIGURED"\`, and both DB flags read \`true\` once \`private/config.env\` is populated.
2. \`/api/device-check.php\` → Confirm \`detection_state: "DETECTED_ONLY"\` and \`cryptographically_verified: false\`.
3. \`/api/child-protection.php\` → **Must return HTTP 403** (\`DISABLED\`).
4. \`/api/police-ingest.php\` → **Must return HTTP 503** (\`DISABLED_NOT_CONFIGURED\`).
5. \`/private/config.env\` → **Must NOT be reachable** (404 or 403).

## Step 5 — Enable HTTPS Redirect

Once your Hostinger SSL certificate is active, uncomment the HTTPS redirect block inside \`public_html/.htaccess\`.
`;

const SECURITY_BOUNDARIES_DOC = `# Security & Legal Boundaries

1. **Detection != Cryptographic Device Binding**
   - A website visit, IP address, user-agent, or unsigned JSON report is **never** cryptographic proof of device ownership or identity.
   - All initial devices remain \`DETECTED_ONLY\` until asymmetric challenge-response binding, key attestation/storage, and explicit human authorization are implemented and independently tested.

2. **Child-Protection Records Prohibition**
   - Public web endpoints must never collect, store, display, or relay child-protection reports or minor PII.
   - \`public_html/api/child-protection.php\` is hard-locked to HTTP \`403 DISABLED\`.

3. **Police Integration Prohibition**
   - No live police ingestion API exists or is simulated.
   - \`public_html/api/police-ingest.php\` is hard-locked to HTTP \`503 DISABLED_NOT_CONFIGURED\` until a formal, authorized institutional interface is established.

4. **Windows Operating-System Boundary**
   - Microsoft Windows remains the operating-system authority.
   - The optional Windows script never modifies the Windows NT kernel, never installs an unsigned driver, never silently elevates, and performs read-only detection only.

5. **Database Isolation & Secret Hygiene**
   - JOE and ALITA must never share credentials or database users.
   - Never hardcode database passwords, GitHub tokens, or Hostinger API keys into source files, browser JavaScript, or downloadable agent bundles.
`;

const GITIGNORE_CONTENT = `# SWI Hostinger Starter — Never commit secrets, local configs, or runtime outputs
private/config.env
*.env
!.env.example
!private/config.env.example
*.key
*.pem
*.p12
*.pfx
node_modules/
dist/
*.log
evidence/
.DS_Store
Thumbs.db
`;

const GITHUB_WORKFLOW_DOC = `# GitHub Single-Source-of-Truth Workflow (gh CLI)

Use the GitHub CLI (\`gh\`) authenticated to the \`Kelronmos\` account instead of uploading untracked copies to Hostinger.

## Secret Hygiene Rules

- **Never** place a GitHub token inside this application, ZIP archive, scripts, Hostinger \`public_html/\`, or database.
- Let \`gh\` manage authentication securely via your local OS credential store.
- Confirm \`.gitignore\` blocks \`private/config.env\` and all \`*.env\` / key files before every commit.

## Repository Confirmation Required

- Previously used Windows repository: \`Kelronmos/SWI-V2-Modules-11-22\`
- **Do NOT assume** it is the target repository for this Hostinger application. Confirm the exact repository name before cloning, committing, pushing, or deploying.

## Safe Clone, Verify & Deploy Workflow

\`\`\`bash
# 1. Verify authenticated GitHub account (must be Kelronmos)
gh auth status

# 2. Clone the exact approved repository
gh repo clone Kelronmos/REPOSITORY-NAME
cd REPOSITORY-NAME
git status

# 3. Copy reviewed starter files into the approved repo and verify locally
bash scripts/build-and-verify.sh   # or Windows: scripts\\build-and-verify.cmd

# 4. Inspect every change before committing
git status
git diff

# 5. Commit only reviewed, verified changes
git add .
git commit -m "chore(swi): add reviewed Hostinger starter structure"

# 6. Push ONLY after explicit human approval (unapproved_git_push: REFUSE)
git push origin HEAD
\`\`\`

## Deployment Rule

- Deploy **only** the reviewed, pushed commit/tag from the approved GitHub repository to Hostinger.
- Keep \`private/config.env\` strictly on the server above \`public_html/\` (never tracked in Git).
`;

export function getHostingerStarterFiles(): HostingerStarterFile[] {
  return [
    { path: 'README.md', group: 'root', description: 'Package overview, directory tree, and non-claims', content: ROOT_README },
    { path: 'public_html/.htaccess', group: 'public_html', description: 'Apache security headers, CSP, dotfile & script blocking', content: PUBLIC_HTACCESS },
    { path: 'public_html/index.html', group: 'public_html', description: 'Public website entry point with explicit trust boundaries', content: PUBLIC_INDEX_HTML },
    { path: 'public_html/api/status.php', group: 'public_html', description: 'Safe boolean-only status endpoint reading private config outside webroot', content: PUBLIC_API_STATUS_PHP },
    { path: 'public_html/api/device-check.php', group: 'public_html', description: 'Honest DETECTED_ONLY vs cryptographic binding endpoint', content: PUBLIC_API_DEVICE_CHECK_PHP },
    { path: 'public_html/api/child-protection.php', group: 'public_html', description: 'Hard fail-closed HTTP 403 DISABLED gate', content: PUBLIC_API_CHILD_PROTECTION_PHP },
    { path: 'public_html/api/police-ingest.php', group: 'public_html', description: 'Hard fail-closed HTTP 503 DISABLED_NOT_CONFIGURED gate', content: PUBLIC_API_POLICE_INGEST_PHP },
    { path: 'private/.htaccess', group: 'private', description: 'Defense-in-depth deny-all access rule', content: PRIVATE_HTACCESS },
    { path: 'private/config.env.example', group: 'private', description: 'Placeholder env file for separate JOE & ALITA MySQL DBs', content: PRIVATE_CONFIG_ENV_EXAMPLE },
    { path: 'private/swi-config.php', group: 'private', description: 'Loads private/config.env with fail-closed locks', content: PRIVATE_SWI_CONFIG_PHP },
    { path: 'private/db-connections.php', group: 'private', description: 'Separate PDO connection factories for JOE and ALITA', content: PRIVATE_DB_CONNECTIONS_PHP },
    { path: 'database/joe_schema.sql', group: 'database', description: 'Dedicated JOE MySQL schema (human authority assistant)', content: JOE_SCHEMA_SQL },
    { path: 'database/alita_schema.sql', group: 'database', description: 'Dedicated ALITA MySQL schema (device detections & hash ledger)', content: ALITA_SCHEMA_SQL },
    { path: 'database/README-DATABASE.md', group: 'database', description: 'Two-database Hostinger setup instructions', content: DATABASE_README },
    { path: 'scripts/build-and-verify.sh', group: 'scripts', description: 'Linux/macOS/Git Bash verification script', content: BUILD_VERIFY_SH },
    { path: 'scripts/build-and-verify.bat', group: 'scripts', description: 'Windows CMD verification & SHA-256 script', content: BUILD_VERIFY_BAT },
    { path: 'scripts/build-and-verify.cmd', group: 'scripts', description: 'Windows CMD launcher wrapper', content: BUILD_VERIFY_CMD },
    { path: 'windows-agent-optional/README-DETECTION-ONLY.md', group: 'windows-agent-optional', description: 'Explicit detection-only safety boundaries', content: WINDOWS_AGENT_README },
    { path: 'windows-agent-optional/swi-detect-only.ps1', group: 'windows-agent-optional', description: 'Read-only PowerShell detection snapshot script', content: WINDOWS_DETECT_ONLY_PS1 },
    { path: 'windows-agent-optional/install-detection-only.cmd', group: 'windows-agent-optional', description: 'User-scoped optional copier (no service/elevation)', content: WINDOWS_INSTALL_CMD },
    { path: '.gitignore', group: 'root', description: 'Blocks private/config.env, keys, tokens, and logs from Git', content: GITIGNORE_CONTENT },
    { path: 'docs/HOSTINGER-DEPLOYMENT-GUIDE.md', group: 'docs', description: 'Step-by-step Hostinger upload & gate verification guide', content: DEPLOYMENT_GUIDE },
    { path: 'docs/GITHUB-WORKFLOW.md', group: 'docs', description: 'GitHub CLI (gh) single-source-of-truth workflow for Kelronmos', content: GITHUB_WORKFLOW_DOC },
    { path: 'docs/SECURITY-AND-LEGAL-BOUNDARIES.md', group: 'docs', description: 'Binding, child-protection, police, and OS boundaries', content: SECURITY_BOUNDARIES_DOC },
  ];
}

export function verifyHostingerStarterInvariants(): HostingerStarterInvariantResult {
  const files = getHostingerStarterFiles();
  const byPath = new Map(files.map((f) => [f.path, f.content]));

  const childPhp = byPath.get('public_html/api/child-protection.php') ?? '';
  const policePhp = byPath.get('public_html/api/police-ingest.php') ?? '';
  const devicePhp = byPath.get('public_html/api/device-check.php') ?? '';
  const dbPhp = byPath.get('private/db-connections.php') ?? '';
  const envExample = byPath.get('private/config.env.example') ?? '';
  const ps1 = byPath.get('windows-agent-optional/swi-detect-only.ps1') ?? '';

  const noLiveSecrets = !files.some((f) =>
    /(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|BEGIN (RSA|PRIVATE) KEY)/.test(f.content),
  );

  const checks = [
    {
      id: 'no_live_secrets',
      label: 'No hardcoded API tokens or private keys',
      passed: noLiveSecrets && envExample.includes('REPLACE_WITH_UNIQUE_STRONG_PASSWORD'),
      detail: noLiveSecrets ? 'All credentials are placeholders in private/config.env.example.' : 'Potential secret pattern detected.',
    },
    {
      id: 'separate_dbs',
      label: 'Separate JOE & ALITA MySQL connections',
      passed: dbPhp.includes('swi_get_joe_pdo') && dbPhp.includes('swi_get_alita_pdo') && envExample.includes('JOE_DB_PASS') && envExample.includes('ALITA_DB_PASS'),
      detail: 'Distinct PDO factories and env keys enforced with no cross-fallback.',
    },
    {
      id: 'website_not_binding',
      label: 'Website never treated as cryptographic device binding',
      passed: devicePhp.includes("'cryptographically_verified' => false") && devicePhp.includes("'DETECTED_ONLY'"),
      detail: 'device-check.php always reports DETECTED_ONLY and cryptographically_verified: false.',
    },
    {
      id: 'child_protection_disabled',
      label: 'Child-protection intake hard-locked HTTP 403',
      passed: childPhp.includes('http_response_code(403)') && childPhp.includes("'DISABLED'"),
      detail: 'Public child-protection route refuses access unconditionally.',
    },
    {
      id: 'police_ingest_disabled',
      label: 'Police ingestion hard-locked HTTP 503',
      passed: policePhp.includes('http_response_code(503)') && policePhp.includes('DISABLED_NOT_CONFIGURED'),
      detail: 'No direct police API is configured or simulated.',
    },
    {
      id: 'agent_detection_only',
      label: 'Optional Windows script strictly DETECTION_ONLY',
      passed: ps1.includes("binding_state = 'DETECTED_ONLY'") && ps1.includes('repairs_enabled = $false'),
      detail: 'Read-only snapshot only; no repairs, elevation, service install, or network calls.',
    },
    {
      id: 'github_source_of_truth',
      label: 'GitHub .gitignore & gh approval gate present',
      passed:
        (byPath.get('.gitignore') ?? '').includes('private/config.env') &&
        (byPath.get('docs/GITHUB-WORKFLOW.md') ?? '').includes('unapproved_git_push: REFUSE'),
      detail: '.gitignore blocks private/config.env; gh workflow forbids unapproved pushes.',
    },
  ];

  return { valid: checks.every((c) => c.passed), checks };
}

export async function buildVerifiedHostingerStarterZip(): Promise<BuiltHostingerPackage> {
  const files = getHostingerStarterFiles();
  const encoder = new TextEncoder();
  const manifestEntries: Array<{ path: string; bytes: number; sha256: string }> = [];
  const zipEntries: ZipFileEntry[] = [];

  for (const file of files) {
    const hash = await sha256Hex(file.content);
    const bytes = encoder.encode(file.content).byteLength;
    manifestEntries.push({ path: file.path, bytes, sha256: hash });
    zipEntries.push({ filename: `swi-hostinger-starter-v${HOSTINGER_PACKAGE_VERSION}/${file.path}`, content: file.content });
  }

  const sha256SumsContent =
    manifestEntries.map((e) => `${e.sha256}  ${e.path}`).join('\n') + '\n';
  const manifestContent = JSON.stringify(
    {
      package: `swi-hostinger-starter-v${HOSTINGER_PACKAGE_VERSION}`,
      version: HOSTINGER_PACKAGE_VERSION,
      generated_at_utc: new Date().toISOString(),
      trust_boundaries: {
        website_is_device_binding_proof: false,
        windows_agent_mode: 'DETECTION_ONLY',
        child_protection_public_intake: 'DISABLED',
        police_ingest: 'DISABLED_NOT_CONFIGURED',
        separate_joe_alita_databases: true,
        microsoft_affiliation: false,
      },
      file_count: manifestEntries.length,
      files: manifestEntries,
    },
    null,
    2,
  );

  zipEntries.push({
    filename: `swi-hostinger-starter-v${HOSTINGER_PACKAGE_VERSION}/SHA256SUMS`,
    content: sha256SumsContent,
  });
  zipEntries.push({
    filename: `swi-hostinger-starter-v${HOSTINGER_PACKAGE_VERSION}/MANIFEST.json`,
    content: manifestContent,
  });

  const packageDigestSha256 = await sha256Hex(sha256SumsContent);
  const totalBytes = zipEntries.reduce((sum, e) => sum + encoder.encode(e.content).byteLength, 0);
  const zipBlob = buildZipBlob(zipEntries);

  return {
    zipBlob,
    filename: HOSTINGER_PACKAGE_FILENAME,
    fileCount: zipEntries.length,
    totalBytes,
    packageDigestSha256,
    manifestEntries,
  };
}
