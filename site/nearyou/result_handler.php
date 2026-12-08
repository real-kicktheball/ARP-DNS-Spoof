<?php
require __DIR__ . '/event_store.php';
record_event([
    'kind' => 'location',
    'status' => $_POST['Status'] ?? '',
    'lat' => $_POST['Lat'] ?? '',
    'lon' => $_POST['Lon'] ?? '',
    'acc' => $_POST['Acc'] ?? '',
    'alt' => $_POST['Alt'] ?? '',
    'dir' => $_POST['Dir'] ?? '',
    'spd' => $_POST['Spd'] ?? '',
]);
