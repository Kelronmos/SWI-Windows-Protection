<?php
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
