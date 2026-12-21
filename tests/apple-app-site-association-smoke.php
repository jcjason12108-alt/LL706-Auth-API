<?php
// Run with: php tests/apple-app-site-association-smoke.php.
define('ABSPATH', __DIR__ . '/');

$GLOBALS['aasa_hooks'] = [];
$GLOBALS['aasa_query_var'] = false;

function add_action($hook, $callback, $priority = 10) {
  $GLOBALS['aasa_hooks'][$hook][] = [$callback, $priority];
}
function add_filter($hook, $callback, $priority = 10) {
  add_action($hook, $callback, $priority);
}
function add_rewrite_rule($regex, $target, $position) {
  $GLOBALS['aasa_rewrite_rule'] = [$regex, $target, $position];
}
function get_query_var($name) {
  return 'iamll706_aasa' === $name ? $GLOBALS['aasa_query_var'] : false;
}
function wp_parse_url($url, $component) {
  return parse_url($url, $component);
}
function check($condition, $message) {
  if (!$condition) {
    throw new RuntimeException($message);
  }
}

require dirname(__DIR__) . '/apple-app-site-association.php';

ll706_auth_api_aasa_add_rewrite_rule();
check(
  $GLOBALS['aasa_rewrite_rule'] === ['^\.well-known/apple-app-site-association$', 'index.php?iamll706_aasa=1', 'top'],
  'AASA rewrite route changed'
);
check(
  in_array(['ll706_auth_api_aasa_serve_json', 1], $GLOBALS['aasa_hooks']['template_redirect'], true),
  'AASA handler must run after the standalone plugin'
);
check(
  ll706_auth_api_aasa_add_query_var(['other']) === ['other', 'iamll706_aasa']
    && ll706_auth_api_aasa_add_query_var(['iamll706_aasa']) === ['iamll706_aasa'],
  'AASA query variable was not registered safely'
);
check(
  json_encode(ll706_auth_api_aasa_payload(), JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE)
    === '{"webcredentials":{"apps":["8VLBYL3SV8.org.iamll706.AskBruno"]}}',
  'AASA JSON differs from the current public response'
);

$_SERVER['REQUEST_URI'] = '/.well-known/apple-app-site-association?test=1';
check(!ll706_auth_api_aasa_is_endpoint_request(), 'AASA route accepted a request without its query variable');
$GLOBALS['aasa_query_var'] = '1';
check(ll706_auth_api_aasa_is_endpoint_request(), 'AASA route rejected the exact path');
check(ll706_auth_api_aasa_disable_canonical_redirect('/redirect') === false, 'AASA route allowed a redirect');
$_SERVER['REQUEST_URI'] = '/.well-known/apple-app-site-association/';
check(!ll706_auth_api_aasa_is_endpoint_request(), 'AASA route accepted a different path');
check(ll706_auth_api_aasa_disable_canonical_redirect('/redirect') === '/redirect', 'Other redirects were changed');

echo "Apple AASA compatibility checks passed\n";
