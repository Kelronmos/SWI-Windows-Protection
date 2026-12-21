<?php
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
