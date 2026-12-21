<?php
/**
 * Serve the AskBruno Apple App Site Association document.
 *
 * Use the standalone IAMLL706 AASA plugin's rewrite target so its existing
 * route continues to work during the transition. Its template_redirect
 * callback runs at priority 0; this one runs at priority 1 and takes over
 * when the standalone plugin is deactivated.
 */

if (!defined('ABSPATH')) {
  exit;
}

function ll706_auth_api_aasa_add_rewrite_rule() {
  add_rewrite_rule('^\.well-known/apple-app-site-association$', 'index.php?iamll706_aasa=1', 'top');
}

function ll706_auth_api_aasa_add_query_var($vars) {
  if (!in_array('iamll706_aasa', $vars, true)) {
    $vars[] = 'iamll706_aasa';
  }
  return $vars;
}

function ll706_auth_api_aasa_is_endpoint_request() {
  $request_uri = isset($_SERVER['REQUEST_URI']) && is_string($_SERVER['REQUEST_URI'])
    ? $_SERVER['REQUEST_URI']
    : '';

  return (bool) get_query_var('iamll706_aasa')
    && '/.well-known/apple-app-site-association' === wp_parse_url($request_uri, PHP_URL_PATH);
}

function ll706_auth_api_aasa_disable_canonical_redirect($redirect_url) {
  return ll706_auth_api_aasa_is_endpoint_request() ? false : $redirect_url;
}

function ll706_auth_api_aasa_payload() {
  return [
    'webcredentials' => [
      'apps' => ['8VLBYL3SV8.org.iamll706.AskBruno'],
    ],
  ];
}

function ll706_auth_api_aasa_serve_json() {
  if (!ll706_auth_api_aasa_is_endpoint_request()) {
    return;
  }

  status_header(200);
  header('Content-Type: application/json; charset=utf-8');
  header('X-Content-Type-Options: nosniff');
  header('Cache-Control: public, max-age=3600');
  echo wp_json_encode(ll706_auth_api_aasa_payload(), JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
  exit;
}

add_action('init', 'll706_auth_api_aasa_add_rewrite_rule');
add_filter('query_vars', 'll706_auth_api_aasa_add_query_var');
add_filter('redirect_canonical', 'll706_auth_api_aasa_disable_canonical_redirect');
add_action('template_redirect', 'll706_auth_api_aasa_serve_json', 1);
