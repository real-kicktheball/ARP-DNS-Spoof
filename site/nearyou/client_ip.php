<?php
header('Content-Type: application/json; charset=utf-8');
$ip = $_SERVER['HTTP_X_FORWARDED_FOR'] ?? $_SERVER['REMOTE_ADDR'] ?? '';
$ip = trim(explode(',', $ip)[0]);
if (!filter_var($ip, FILTER_VALIDATE_IP)) {
    $ip = '';
}
echo json_encode(['ip' => $ip]);
