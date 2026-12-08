<?php
require __DIR__ . '/event_store.php';
record_event([
    'kind' => 'location',
    'status' => $_POST['Status'] ?? 'failed',
    'error' => $_POST['Error'] ?? 'Unknown error',
]);
