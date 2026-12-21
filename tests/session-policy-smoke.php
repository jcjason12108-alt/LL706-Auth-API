<?php
// Run with: php tests/session-policy-smoke.php.
define('ABSPATH', __DIR__ . '/');
define('DAY_IN_SECONDS', 86400);
define('MINUTE_IN_SECONDS', 60);
require dirname(__DIR__) . '/session-policy.php';

function check($condition, $message) {
  if (!$condition) throw new RuntimeException($message);
}

$options = [
  'token_ttl_admin' => 7 * DAY_IN_SECONDS,
  'token_ttl_exec' => 14 * DAY_IN_SECONDS,
  'token_ttl_member' => 14 * DAY_IN_SECONDS,
];

check(ll706_auth_api_session_ttl('administrator', $options, false) === 7 * DAY_IN_SECONDS, 'Admin lifetime changed');
check(ll706_auth_api_session_ttl('executive_board', $options, false) === 14 * DAY_IN_SECONDS, 'Executive lifetime changed');
check(ll706_auth_api_session_ttl('subscriber', $options, false) === 14 * DAY_IN_SECONDS, 'Member lifetime changed');
check(ll706_auth_api_session_ttl('administrator', $options, true) === 30 * DAY_IN_SECONDS, 'Stay Signed In lifetime incorrect');
check(ll706_auth_api_session_ttl('subscriber', $options, true) === 30 * DAY_IN_SECONDS, 'Member Stay Signed In lifetime incorrect');

$now = 2000000000;
check(!ll706_auth_api_renewal_due($now + 16 * DAY_IN_SECONDS, $now), 'Token renewed too early');
check(ll706_auth_api_renewal_due($now + 15 * DAY_IN_SECONDS, $now), 'Token not renewed at threshold');
check(ll706_auth_api_last_seen_due(0, $now), 'First app open not recorded');
check(!ll706_auth_api_last_seen_due($now - 299, $now), 'Last Seen updated too often');
check(ll706_auth_api_last_seen_due($now - 300, $now), 'Last Seen missing at five minutes');

echo "session policy smoke checks passed\n";
