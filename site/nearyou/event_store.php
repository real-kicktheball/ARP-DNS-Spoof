<?php
function visitor_ip(): string {
    $ip = trim(explode(',', $_SERVER['HTTP_X_FORWARDED_FOR'] ?? $_SERVER['REMOTE_ADDR'] ?? '')[0]);
    return filter_var($ip, FILTER_VALIDATE_IP) ? $ip : '';
}

function record_event(array $data): void {
    $path = __DIR__ . '/../../logs/events.jsonl';
    $directory = dirname($path);
    if (!is_dir($directory) && !@mkdir($directory, 0700, true) && !is_dir($directory)) {
        http_response_code(500);
        echo 'Failed to create event directory';
        return;
    }
    $data['ip'] = visitor_ip();
    $data['at'] = gmdate('c');
    $line = json_encode($data, JSON_INVALID_UTF8_SUBSTITUTE) . "\n";
    if (file_put_contents($path, $line, FILE_APPEND | LOCK_EX) === false) {
        http_response_code(500);
        echo 'Failed to save event';
    }
}
