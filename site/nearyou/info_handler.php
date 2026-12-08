<?php
require __DIR__ . '/event_store.php';
record_event([
    'kind' => 'info',
    'platform' => $_POST['Ptf'] ?? '',
    'browser' => $_POST['Brw'] ?? '',
    'cores' => $_POST['Cc'] ?? '',
    'ram' => $_POST['Ram'] ?? '',
    'vendor' => $_POST['Ven'] ?? '',
    'render' => $_POST['Ren'] ?? '',
    'ht' => $_POST['Ht'] ?? '',
    'wd' => $_POST['Wd'] ?? '',
    'os' => $_POST['Os'] ?? '',
]);
