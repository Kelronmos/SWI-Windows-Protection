<?php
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
