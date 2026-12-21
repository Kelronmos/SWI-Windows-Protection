<?php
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
    'version' => '1.0.0',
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
