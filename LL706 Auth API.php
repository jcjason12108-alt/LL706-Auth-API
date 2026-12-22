<?php
/**
 * Plugin Name: LL706 Auth API
 * Plugin URI: https://github.com/jcjason12108-alt/LL706-Auth-API/
 * Description: WordPress login + manual approval + JWT auth for LL706 mobile/web apps.
 * Version: 0.9.35
 * Requires at least: 6.0
 * Tested up to: 7.0
 * Requires PHP: 7.4
 * Author: Jason Cox
 * Author URI: https://github.com/jcjason12108-alt
 * License: GPL-2.0-or-later
 * Text Domain: ll706-auth-api
 */

if (!defined('ABSPATH')) exit;

require_once __DIR__ . '/restore-credentials.php';
require_once __DIR__ . '/work-log-weather.php';
require_once __DIR__ . '/work-log-photos.php';
require_once __DIR__ . '/work-log-lineups.php';
require_once __DIR__ . '/work-log-query.php';
require_once __DIR__ . '/apple-app-site-association.php';
require_once __DIR__ . '/session-policy.php';

if (!defined('LL706_AUTH_API_VERSION')) {
  define('LL706_AUTH_API_VERSION', '0.9.35');
}

require_once __DIR__ . '/plugin-update-checker/plugin-update-checker.php';

$ll706_auth_api_update_checker = \YahnisElsts\PluginUpdateChecker\v5\PucFactory::buildUpdateChecker(
  'https://github.com/jcjason12108-alt/LL706-Auth-API/',
  __FILE__,
  'll706-auth-api'
);
$ll706_auth_api_update_checker->setBranch('main');

$ll706_auth_api_github_token = ll706_auth_api_get_github_update_token();

if (!empty($ll706_auth_api_github_token)) {
  $ll706_auth_api_update_checker->setAuthentication($ll706_auth_api_github_token);
}

add_filter(
  $ll706_auth_api_update_checker->getUniqueName('vcs_update_detection_strategies'),
  static function (array $strategies): array {
    return isset($strategies['branch']) ? ['branch' => $strategies['branch']] : $strategies;
  }
);

if (!defined('LL706_WORK_LOG_DB_VERSION')) {
  define('LL706_WORK_LOG_DB_VERSION', '1.0.0');
}

if (!defined('LL706_WORK_LOG_REMINDER_META_KEY')) {
  define('LL706_WORK_LOG_REMINDER_META_KEY', 'll706_work_log_reminder');
}

function ll706_auth_api_get_github_update_token() {
  if (defined('LL706_AUTH_API_GITHUB_TOKEN') && LL706_AUTH_API_GITHUB_TOKEN !== '') {
    return trim((string) LL706_AUTH_API_GITHUB_TOKEN);
  }

  $plugin_token = getenv('LL706_AUTH_API_GITHUB_TOKEN');
  if (is_string($plugin_token) && trim($plugin_token) !== '') {
    return trim($plugin_token);
  }

  if (defined('PLUGIN_UPDATE_GITHUB_TOKEN') && PLUGIN_UPDATE_GITHUB_TOKEN !== '') {
    return trim((string) PLUGIN_UPDATE_GITHUB_TOKEN);
  }

  $shared_token = getenv('PLUGIN_UPDATE_GITHUB_TOKEN');
  return is_string($shared_token) ? trim($shared_token) : '';
}

register_activation_hook(__FILE__, 'll706_auth_api_activate');
register_deactivation_hook(__FILE__, 'll706_auth_api_deactivate');

/**
 * Let Android credential providers share saved iamll706.org passwords with
 * the Play-signed AskBruno app. This public well-known URL must not redirect.
 */
add_action('init', 'll706_auth_api_serve_android_asset_links', 0);

function ll706_auth_api_serve_android_asset_links() {
  $path = parse_url((string) ($_SERVER['REQUEST_URI'] ?? ''), PHP_URL_PATH);
  if ($path !== '/.well-known/assetlinks.json') {
    return;
  }

  $statements = [
    [
      'relation' => ['delegate_permission/common.get_login_creds'],
      'target' => [
        'namespace' => 'web',
        'site' => 'https://www.iamll706.org',
      ],
    ],
    [
      'relation' => ['delegate_permission/common.get_login_creds'],
      'target' => [
        'namespace' => 'android_app',
        'package_name' => 'org.iamll706.askbruno',
        // Google Play app-signing certificate, not the upload certificate.
        'sha256_cert_fingerprints' => [
          'A9:DD:6C:C5:CA:0F:1F:55:14:B1:27:8B:42:93:EB:4E:38:C7:41:D5:DE:7E:1C:14:AF:24:F4:0B:5D:0E:D1:8E',
        ],
      ],
    ],
  ];

  status_header(200);
  header('Content-Type: application/json; charset=utf-8');
  echo wp_json_encode($statements);
  exit;
}

/**
 * =====================================================
 * SETTINGS (Admin UI)
 * =====================================================
 */
add_action('admin_menu', function () {
  add_menu_page(
    'LL706 Auth API',
    'LL706 Auth API',
    'manage_options',
    'll706-auth-api',
    'll706_auth_api_settings_page',
    'dashicons-shield-alt',
    66
  );
});

add_action('admin_init', function () {
  register_setting('ll706_auth_api', 'll706_auth_api_options', [
    'type' => 'array',
    'sanitize_callback' => 'll706_auth_api_sanitize_options',
    'default' => []
  ]);

  register_setting('ll706_dashboard_form', 'll706_dashboard_form_config', [
    'type' => 'array',
    'sanitize_callback' => 'll706_auth_api_sanitize_dashboard_form_config',
    'default' => ll706_auth_api_dashboard_form_defaults(),
  ]);

  register_setting('ll706_login_info_card', 'll706_login_info_card_config', [
    'type' => 'array',
    'sanitize_callback' => 'll706_auth_api_sanitize_login_info_card_config',
    'default' => ll706_auth_api_login_info_card_defaults(),
  ]);
});

add_filter('option_page_capability_ll706_auth_api', function () {
  return 'manage_options';
});

add_filter('option_page_capability_ll706_dashboard_form', function () {
  return 'manage_options';
});

add_filter('option_page_capability_ll706_login_info_card', function () {
  return 'manage_options';
});

add_action('show_user_profile', 'll706_auth_api_render_user_access_controls');
add_action('edit_user_profile', 'll706_auth_api_render_user_access_controls');
add_action('personal_options_update', 'll706_auth_api_save_user_access_controls');
add_action('edit_user_profile_update', 'll706_auth_api_save_user_access_controls');
add_filter('manage_users_columns', 'll706_auth_api_add_users_column');
add_filter('manage_users_custom_column', 'll706_auth_api_render_users_column', 10, 3);
add_action('admin_post_ll706_toggle_access', 'll706_auth_api_handle_toggle_access');
add_action('admin_post_ll706_toggle_stay_signed_in', 'll706_auth_api_handle_toggle_stay_signed_in');
add_action('admin_post_ll706_clear_login_log', 'll706_auth_api_handle_clear_login_log');
add_action('admin_post_ll706_export_login_summary', 'll706_auth_api_handle_export_login_summary');
add_action('admin_post_ll706_auth_api_check_updates', 'll706_auth_api_handle_check_updates');
add_action('admin_notices', 'll706_auth_api_access_notice');
add_action('admin_notices', 'll706_auth_api_stay_signed_in_notice');
add_action('admin_notices', 'll706_auth_api_log_notice');
add_action('plugins_loaded', 'll706_auth_api_maybe_create_log_table');
add_action('plugins_loaded', 'll706_auth_maybe_upgrade_work_log_db');
add_action('plugins_loaded', 'll706_auth_photo_maybe_setup_table');
add_action('plugins_loaded', 'll706_auth_weather_maybe_setup');
add_action('plugins_loaded', 'll706_auth_weather_ensure_daily_schedule');
add_action('plugins_loaded', 'll706_auth_api_ensure_cleanup_schedule');
add_action('plugins_loaded', 'll706_auth_api_start_wordfence_login_buffer', 0);
add_action('ll706_auth_api_daily_cleanup', 'll706_auth_api_run_log_cleanup');
add_action('ll706_auth_weather_daily', 'll706_auth_weather_run_daily');
add_action('ll706_auth_weather_backfill', 'll706_auth_weather_run_backfill');
add_action('ll706_auth_weather_rain_backfill', 'll706_auth_weather_run_rain_backfill');
ll706_auth_api_start_wordfence_login_buffer();

function ll706_auth_api_defaults() {
  return [
    'jwt_secret'        => '',
    'local_value'       => '706',
    'approved_meta_key' => 'll706_approved',
    'token_ttl_admin'   => 12 * HOUR_IN_SECONDS,
    'token_ttl_exec'    => 12 * HOUR_IN_SECONDS,
    'token_ttl_member'  => 24 * HOUR_IN_SECONDS,
    'token_version'     => 1,
    'login_log_retention_days' => 90,
    'supabase_url'      => 'https://cswidzrhxhjjedcmtbmg.supabase.co',
    'supabase_service_role_key' => '',
  ];
}

function ll706_auth_api_get_options() {
  $saved = get_option('ll706_auth_api_options', []);
  return array_merge(ll706_auth_api_defaults(), is_array($saved) ? $saved : []);
}

function ll706_auth_api_dashboard_form_defaults() {
  return [
    'enabled'      => false,
    'title'        => '',
    'subtitle'     => '',
    'button_title' => 'Open Form',
    'url'          => '',
    'audience'     => ['all'],
    'updated_at'   => '',
  ];
}

function ll706_auth_api_dashboard_form_audience_choices() {
  return [
    'all'              => 'All Members',
    'admin'            => 'Admin',
    'executive_board'  => 'Executive Board',
    'general_chairman' => 'General Chairman',
  ];
}

function ll706_auth_api_dashboard_form_allowed_audience_values() {
  return [
    'all',
    'all_members',
    'admin',
    'administrator',
    'executive_board',
    'executive',
    'eboard',
    'e_board',
    'general_chairman',
    'general_chair',
    'chairman',
  ];
}

function ll706_auth_api_sanitize_dashboard_form_audience($audience, $unslash = true) {
  if ($audience === null || $audience === '') {
    return [];
  }

  if (!is_array($audience)) {
    $audience = [$audience];
  }

  $allowed = ll706_auth_api_dashboard_form_allowed_audience_values();
  $out = [];

  foreach ($audience as $value) {
    if (is_array($value) || is_object($value)) {
      continue;
    }

    $text = $unslash ? wp_unslash((string) $value) : (string) $value;
    $normalized = sanitize_key($text);
    if (in_array($normalized, $allowed, true)) {
      $out[] = $normalized;
    }
  }

  return array_values(array_unique($out));
}

function ll706_auth_api_normalize_dashboard_form_config($config, $touch_updated_at = false, $default_audience_when_missing = true, $unslash = false) {
  $defaults = ll706_auth_api_dashboard_form_defaults();
  $out = $defaults;

  if (!is_array($config)) {
    return $out;
  }

  if ($unslash) {
    $config = wp_unslash($config);
  }

  $out['enabled'] = ll706_auth_normalize_bool($config['enabled'] ?? false);
  $out['title'] = sanitize_text_field((string) ($config['title'] ?? ''));
  $out['subtitle'] = sanitize_textarea_field((string) ($config['subtitle'] ?? ''));

  $button_title = sanitize_text_field((string) ($config['button_title'] ?? $defaults['button_title']));
  $out['button_title'] = $button_title !== '' ? $button_title : $defaults['button_title'];

  $out['url'] = esc_url_raw((string) ($config['url'] ?? ''));
  $out['audience'] = array_key_exists('audience', $config)
    ? ll706_auth_api_sanitize_dashboard_form_audience($config['audience'], false)
    : ($default_audience_when_missing ? $defaults['audience'] : []);

  $out['updated_at'] = sanitize_text_field((string) ($config['updated_at'] ?? ''));
  if ($touch_updated_at) {
    $out['updated_at'] = gmdate('Y-m-d\TH:i:s\Z');
  }

  return $out;
}

function ll706_auth_api_sanitize_dashboard_form_config($config) {
  return ll706_auth_api_normalize_dashboard_form_config($config, true, false, true);
}

function ll706_auth_api_get_dashboard_form_config() {
  $saved = get_option('ll706_dashboard_form_config', []);
  return ll706_auth_api_normalize_dashboard_form_config($saved, false, true, false);
}

function ll706_auth_api_is_valid_dashboard_form_url($url) {
  $url = esc_url_raw((string) $url);
  if ($url === '') {
    return false;
  }

  $parts = wp_parse_url($url);
  if (!is_array($parts) || empty($parts['scheme']) || empty($parts['host'])) {
    return false;
  }

  $scheme = strtolower((string) $parts['scheme']);
  if (!in_array($scheme, ['http', 'https'], true)) {
    return false;
  }

  return (bool) filter_var($url, FILTER_VALIDATE_URL);
}

function ll706_auth_api_dashboard_form_disabled_response() {
  return new WP_REST_Response(['enabled' => false], 200);
}

function ll706_auth_api_dashboard_form_response() {
  $config = ll706_auth_api_get_dashboard_form_config();

  if (empty($config['enabled']) || trim((string) $config['title']) === '' || !ll706_auth_api_is_valid_dashboard_form_url($config['url'])) {
    return ll706_auth_api_dashboard_form_disabled_response();
  }

  return new WP_REST_Response([
    'enabled'      => true,
    'title'        => $config['title'],
    'subtitle'     => $config['subtitle'],
    'button_title' => $config['button_title'],
    'url'          => $config['url'],
    'audience'     => array_values($config['audience']),
    'updated_at'   => $config['updated_at'] !== '' ? $config['updated_at'] : gmdate('Y-m-d\TH:i:s\Z'),
  ], 200);
}

function ll706_auth_api_login_info_card_defaults() {
  return [
    'enabled'                => false,
    'content_html'           => '',
    'background_color'       => '#ffffff',
    'background_style'       => 'solid',
    'transparent_background' => false,
    'ticker_enabled'         => false,
    'ticker_speed'           => 'normal',
    'starts_at'              => '',
    'expires_at'             => '',
    'updated_at'             => '',
  ];
}

function ll706_auth_api_login_info_card_background_styles() {
  return [
    'transparent' => 'Transparent',
    'glass'       => 'Glass (Light Tint)',
    'solid'       => 'Solid Color',
  ];
}

function ll706_auth_api_login_info_card_ticker_speeds() {
  return [
    'slow'   => 'Slow',
    'normal' => 'Normal',
    'fast'   => 'Fast',
  ];
}

function ll706_auth_api_login_info_card_message_presets() {
  return [
    'upcoming-maintenance' => [
      'label'        => 'Upcoming Scheduled Maintenance',
      'content_html' => '<h3>Scheduled maintenance</h3><p>AskBruno may be temporarily unavailable on <strong>[date]</strong> from <strong>[start time]</strong> to <strong>[end time]</strong>.</p>',
    ],
    'maintenance-in-progress' => [
      'label'        => 'Maintenance in Progress',
      'content_html' => '<h3>Scheduled maintenance</h3><p>AskBruno is temporarily unavailable while maintenance is completed. Please try again later.</p>',
    ],
    'sign-in-unavailable' => [
      'label'        => 'Sign-In Temporarily Unavailable',
      'content_html' => '<h3>Sign-in temporarily unavailable</h3><p>We can\'t sign you in right now. Please try again later.</p>',
    ],
    'features-unavailable' => [
      'label'        => 'Some Features Temporarily Unavailable',
      'content_html' => '<h3>Some features are temporarily unavailable</h3><p>You may experience temporary problems while using AskBruno. Please try again later.</p>',
    ],
    'service-restored' => [
      'label'        => 'Service Restored',
      'content_html' => '<h3>Service restored</h3><p>AskBruno is available again. Thank you for your patience.</p>',
    ],
    'update-available' => [
      'label'        => 'AskBruno Update Available',
      'content_html' => '<h3>AskBruno update available</h3><p>A newer version of AskBruno is available with improvements and fixes.</p>',
    ],
  ];
}

function ll706_auth_api_login_info_card_ticker_duration($speed) {
  $durations = [
    'slow'   => 30,
    'normal' => 20,
    'fast'   => 12,
  ];

  return $durations[$speed] ?? $durations['normal'];
}

function ll706_auth_api_login_info_card_is_ticker_eligible($html) {
  $html = (string) $html;

  if (preg_match('/<(?:h[2-4]|ul|ol|li|blockquote|br)\b/i', $html)) {
    return false;
  }

  preg_match_all('/<p\b/i', $html, $paragraph_matches);
  if (count($paragraph_matches[0]) > 1) {
    return false;
  }

  $text = wp_strip_all_tags($html, true);
  $text = html_entity_decode($text, ENT_QUOTES | ENT_HTML5, get_bloginfo('charset') ?: 'UTF-8');
  $text = trim((string) preg_replace('/\s+/u', ' ', $text));
  $length = function_exists('mb_strlen') ? mb_strlen($text) : strlen($text);

  return $text !== '' && $length <= 180;
}

function ll706_auth_api_normalize_login_info_card_datetime($value, $from_site_timezone = false) {
  $value = trim(sanitize_text_field((string) $value));
  if ($value === '') {
    return '';
  }

  try {
    if ($from_site_timezone) {
      $datetime = DateTimeImmutable::createFromFormat('!Y-m-d\TH:i', $value, wp_timezone());
      $errors = DateTimeImmutable::getLastErrors();
      if (!$datetime || (is_array($errors) && ($errors['warning_count'] > 0 || $errors['error_count'] > 0))) {
        return '';
      }
    } else {
      $datetime = new DateTimeImmutable($value);
    }

    return $datetime->setTimezone(new DateTimeZone('UTC'))->format('Y-m-d\TH:i:s\Z');
  } catch (Exception $e) {
    return '';
  }
}

function ll706_auth_api_login_info_card_datetime_local_value($value) {
  $normalized = ll706_auth_api_normalize_login_info_card_datetime($value, false);
  if ($normalized === '') {
    return '';
  }

  try {
    return (new DateTimeImmutable($normalized))
      ->setTimezone(wp_timezone())
      ->format('Y-m-d\TH:i');
  } catch (Exception $e) {
    return '';
  }
}

function ll706_auth_api_login_info_card_schedule_is_active($config, $timestamp = null) {
  $timestamp = $timestamp === null ? time() : (int) $timestamp;
  $starts_at = strtotime((string) ($config['starts_at'] ?? ''));
  $expires_at = strtotime((string) ($config['expires_at'] ?? ''));

  if ($starts_at !== false && $timestamp < $starts_at) {
    return false;
  }

  if ($expires_at !== false && $timestamp >= $expires_at) {
    return false;
  }

  return true;
}

function ll706_auth_api_login_info_card_contrast_color($background_color) {
  $background_color = sanitize_hex_color((string) $background_color);
  if (!$background_color) {
    return '#111111';
  }

  $red = hexdec(substr($background_color, 1, 2));
  $green = hexdec(substr($background_color, 3, 2));
  $blue = hexdec(substr($background_color, 5, 2));
  $brightness = (($red * 299) + ($green * 587) + ($blue * 114)) / 1000;

  return $brightness >= 150 ? '#111111' : '#ffffff';
}

function ll706_auth_api_login_info_card_allowed_html() {
  $styled = [
    'style' => true,
  ];

  return [
    'p'          => $styled,
    'br'         => [],
    'strong'     => $styled,
    'b'          => $styled,
    'em'         => $styled,
    'i'          => $styled,
    'u'          => $styled,
    's'          => $styled,
    'span'       => $styled,
    'a'          => [
      'href'  => true,
      'title' => true,
      'style' => true,
    ],
    'ul'         => $styled,
    'ol'         => $styled,
    'li'         => $styled,
    'h2'         => $styled,
    'h3'         => $styled,
    'h4'         => $styled,
    'blockquote' => $styled,
  ];
}

function ll706_auth_api_sanitize_login_info_card_html($html) {
  if (!is_string($html) && !is_numeric($html)) {
    return '';
  }

  return wp_kses(
    (string) $html,
    ll706_auth_api_login_info_card_allowed_html(),
    ['http', 'https', 'mailto', 'tel']
  );
}

function ll706_auth_api_login_info_card_has_visible_content($html) {
  $text = wp_strip_all_tags((string) $html, true);
  $text = html_entity_decode($text, ENT_QUOTES | ENT_HTML5, get_bloginfo('charset') ?: 'UTF-8');
  $text = preg_replace('/\x{00A0}/u', ' ', $text);

  return trim((string) $text) !== '';
}

function ll706_auth_api_normalize_login_info_card_config($config, $touch_updated_at = false, $unslash = false) {
  $out = ll706_auth_api_login_info_card_defaults();

  if (!is_array($config)) {
    return $out;
  }

  if ($unslash) {
    $config = wp_unslash($config);
  }

  $out['enabled'] = ll706_auth_normalize_bool($config['enabled'] ?? false);
  $out['content_html'] = ll706_auth_api_sanitize_login_info_card_html($config['content_html'] ?? '');
  $background_color = sanitize_hex_color((string) ($config['background_color'] ?? ''));
  $out['background_color'] = $background_color ?: $out['background_color'];
  $background_style = sanitize_key((string) ($config['background_style'] ?? ''));
  if (array_key_exists($background_style, ll706_auth_api_login_info_card_background_styles())) {
    $out['background_style'] = $background_style;
  } elseif (ll706_auth_normalize_bool($config['transparent_background'] ?? false)) {
    $out['background_style'] = 'transparent';
  }
  $out['transparent_background'] = $out['background_style'] === 'transparent';
  $out['ticker_enabled'] = ll706_auth_normalize_bool($config['ticker_enabled'] ?? false);
  $ticker_speed = sanitize_key((string) ($config['ticker_speed'] ?? ''));
  if (array_key_exists($ticker_speed, ll706_auth_api_login_info_card_ticker_speeds())) {
    $out['ticker_speed'] = $ticker_speed;
  }
  $out['starts_at'] = ll706_auth_api_normalize_login_info_card_datetime($config['starts_at'] ?? '', $unslash);
  $out['expires_at'] = ll706_auth_api_normalize_login_info_card_datetime($config['expires_at'] ?? '', $unslash);
  $out['updated_at'] = sanitize_text_field((string) ($config['updated_at'] ?? ''));

  if ($touch_updated_at) {
    $starts_timestamp = strtotime($out['starts_at']);
    $expires_timestamp = strtotime($out['expires_at']);
    if ($starts_timestamp !== false && $expires_timestamp !== false && $expires_timestamp <= $starts_timestamp) {
      $saved = get_option('ll706_login_info_card_config', []);
      $out['starts_at'] = ll706_auth_api_normalize_login_info_card_datetime($saved['starts_at'] ?? '', false);
      $out['expires_at'] = ll706_auth_api_normalize_login_info_card_datetime($saved['expires_at'] ?? '', false);
      add_settings_error(
        'll706_login_info_card',
        'll706_login_info_card_invalid_schedule',
        'The Login Information Card end time must be later than its start time. The previous schedule was kept.',
        'error'
      );
    }

    $out['updated_at'] = gmdate('Y-m-d\TH:i:s\Z');
  }

  return $out;
}

function ll706_auth_api_sanitize_login_info_card_config($config) {
  return ll706_auth_api_normalize_login_info_card_config($config, true, true);
}

function ll706_auth_api_get_login_info_card_config() {
  $saved = get_option('ll706_login_info_card_config', []);
  return ll706_auth_api_normalize_login_info_card_config($saved, false, false);
}

function ll706_auth_api_login_info_card_response() {
  $config = ll706_auth_api_get_login_info_card_config();
  $has_visible_content = ll706_auth_api_login_info_card_has_visible_content($config['content_html']);
  $schedule_is_active = ll706_auth_api_login_info_card_schedule_is_active($config);

  if (
    empty($config['enabled'])
    || !$has_visible_content
    || !$schedule_is_active
  ) {
    $disabled_response = [
      'enabled'        => false,
      'schema_version' => 1,
    ];

    $starts_timestamp = strtotime($config['starts_at']);
    if (
      !empty($config['enabled'])
      && $has_visible_content
      && $starts_timestamp !== false
      && time() < $starts_timestamp
    ) {
      $disabled_response['next_refresh_at'] = $config['starts_at'];
    }

    $response = new WP_REST_Response($disabled_response, 200);
  } else {
    $ticker_enabled = !empty($config['ticker_enabled'])
      && ll706_auth_api_login_info_card_is_ticker_eligible($config['content_html']);
    $response = new WP_REST_Response([
      'enabled'                => true,
      'content_html'           => ll706_auth_api_sanitize_login_info_card_html($config['content_html']),
      'background_color'       => $config['background_color'],
      'background_style'       => $config['background_style'],
      'transparent_background' => (bool) $config['transparent_background'],
      'ticker_enabled'         => $ticker_enabled,
      'ticker_speed'           => $config['ticker_speed'],
      'starts_at'              => $config['starts_at'] !== '' ? $config['starts_at'] : null,
      'expires_at'             => $config['expires_at'] !== '' ? $config['expires_at'] : null,
      'updated_at'             => $config['updated_at'] !== '' ? $config['updated_at'] : gmdate('Y-m-d\TH:i:s\Z'),
      'schema_version'         => 1,
    ], 200);
  }

  $response->header('Cache-Control', 'no-store, no-cache, must-revalidate, max-age=0');
  $response->header('Pragma', 'no-cache');

  return $response;
}

function ll706_auth_api_admin_page_url($tab = 'dashboard-form', $args = []) {
  $params = array_merge([
    'page' => 'll706-auth-api',
    'tab'  => $tab,
  ], $args);

  return add_query_arg($params, admin_url('admin.php'));
}

function ll706_auth_api_handle_check_updates() {
  if (!current_user_can('manage_options')) {
    wp_die('You do not have permission to check plugin updates.');
  }

  check_admin_referer('ll706_auth_api_check_updates');

  $return_tab = isset($_POST['return_tab']) ? sanitize_key(wp_unslash($_POST['return_tab'])) : 'dashboard-form';
  if (!in_array($return_tab, ['dashboard-form', 'login-info', 'history', 'photos', 'overview', 'settings'], true)) {
    $return_tab = 'dashboard-form';
  }

  global $ll706_auth_api_update_checker;

  $status = 'error';
  $version = '';

  try {
    if (is_object($ll706_auth_api_update_checker)
      && method_exists($ll706_auth_api_update_checker, 'checkForUpdates')) {
      $update = $ll706_auth_api_update_checker->checkForUpdates();
      $errors = method_exists($ll706_auth_api_update_checker, 'getLastRequestApiErrors')
        ? $ll706_auth_api_update_checker->getLastRequestApiErrors()
        : [];
      $has_critical_error = false;

      foreach ((array) $errors as $item) {
        $error = is_array($item) && isset($item['error']) ? $item['error'] : null;
        if (!is_wp_error($error)) continue;

        if (!in_array($error->get_error_code(), [
          'puc-github-http-error',
          'puc-gitlab-http-error',
          'puc-bitbucket-http-error',
        ], true)) {
          $has_critical_error = true;
          break;
        }
      }

      if ($update !== null) {
        $status = 'available';
        $version = isset($update->version) ? sanitize_text_field((string) $update->version) : '';
      } elseif (!$has_critical_error) {
        $status = 'current';
      }
    }
  } catch (Throwable $error) {
    $status = 'error';
  }

  $args = ['ll706_update_check' => $status];
  if ($version !== '') {
    $args['ll706_update_version'] = $version;
  }

  wp_safe_redirect(ll706_auth_api_admin_page_url($return_tab, $args));
  exit;
}

function ll706_auth_api_get_current_tab() {
  $tab = isset($_GET['tab']) ? sanitize_key(wp_unslash($_GET['tab'])) : 'dashboard-form';

  if (!in_array($tab, ['dashboard-form', 'login-info', 'history', 'photos', 'overview', 'settings'], true)) {
    return 'dashboard-form';
  }

  return $tab;
}

function ll706_auth_api_activate() {
  ll706_auth_api_aasa_add_rewrite_rule();
  flush_rewrite_rules();
  ll706_auth_api_maybe_create_log_table();
  ll706_auth_setup_work_logs_table();
  ll706_auth_photo_setup_table();
  ll706_lineup_setup_tables();
  ll706_auth_weather_setup_table();
  ll706_auth_weather_ensure_daily_schedule();
  ll706_auth_api_ensure_cleanup_schedule();
  ll706_auth_api_run_log_cleanup();
}

function ll706_auth_api_deactivate() {
  ll706_auth_api_clear_cleanup_schedule();
  ll706_auth_weather_deactivate();
}

function ll706_auth_api_log_table_name() {
  global $wpdb;
  return $wpdb->prefix . 'll706_auth_login_log';
}

function ll706_auth_work_logs_table_name() {
  global $wpdb;
  return $wpdb->prefix . 'll706_work_logs';
}

function ll706_auth_api_get_table_count($table_name) {
  global $wpdb;

  $allowed_tables = [
    ll706_auth_api_log_table_name(),
    ll706_auth_work_logs_table_name(),
    ll706_auth_weather_table_name(),
  ];

  if (!in_array($table_name, $allowed_tables, true)) {
    return 0;
  }

  return (int) $wpdb->get_var("SELECT COUNT(*) FROM {$table_name}");
}

function ll706_auth_maybe_upgrade_work_log_db() {
  $current = get_option('ll706_work_log_db_version', '');

  if ($current !== LL706_WORK_LOG_DB_VERSION) {
    ll706_auth_setup_work_logs_table();
  }
}

function ll706_auth_setup_work_logs_table() {
  global $wpdb;

  require_once ABSPATH . 'wp-admin/includes/upgrade.php';

  $table_name = ll706_auth_work_logs_table_name();
  $charset_collate = $wpdb->get_charset_collate();
  $sql = "CREATE TABLE {$table_name} (
    id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
    user_id bigint(20) unsigned NOT NULL,
    entry_uuid char(36) NOT NULL,
    work_date date NOT NULL,
    shift varchar(20) NOT NULL,
    doubled tinyint(1) NOT NULL DEFAULT 0,
    supervisor text NULL,
    worked_with longtext NULL,
    notes longtext NULL,
    work_items longtext NOT NULL,
    created_at datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at datetime NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    deleted_at datetime NULL DEFAULT NULL,
    PRIMARY KEY (id),
    UNIQUE KEY user_entry_uuid (user_id, entry_uuid),
    KEY user_deleted_work_date (user_id, deleted_at, work_date)
  ) {$charset_collate};";

  dbDelta($sql);
  update_option('ll706_work_log_db_version', LL706_WORK_LOG_DB_VERSION, false);
}

function ll706_auth_api_maybe_create_log_table() {
  global $wpdb;

  $table_name = ll706_auth_api_log_table_name();
  $table_exists = $wpdb->get_var($wpdb->prepare('SHOW TABLES LIKE %s', $table_name));

  if ($table_exists === $table_name && get_option('ll706_auth_api_db_version') === '3') {
    return;
  }

  require_once ABSPATH . 'wp-admin/includes/upgrade.php';

  $charset_collate = $wpdb->get_charset_collate();
  $sql = "CREATE TABLE {$table_name} (
    id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
    user_id bigint(20) unsigned NOT NULL,
    username varchar(60) NOT NULL DEFAULT '',
    email varchar(100) NOT NULL DEFAULT '',
    role varchar(100) NOT NULL DEFAULT '',
    ip_address varchar(100) NOT NULL DEFAULT '',
    user_agent text NULL,
    logged_in_at datetime NOT NULL,
    last_seen_at datetime NULL,
    expires_at datetime NULL,
    stay_signed_in tinyint(1) NOT NULL DEFAULT 0,
    token_version bigint(20) unsigned NOT NULL DEFAULT 1,
    PRIMARY KEY (id),
    KEY user_id (user_id),
    KEY logged_in_at (logged_in_at),
    KEY expires_at (expires_at)
  ) {$charset_collate};";

  dbDelta($sql);
  update_option('ll706_auth_api_db_version', '3', false);
}

function ll706_auth_api_get_client_ip() {
  $candidates = [
    'HTTP_CF_CONNECTING_IP',
    'HTTP_X_FORWARDED_FOR',
    'HTTP_X_REAL_IP',
    'HTTP_CLIENT_IP',
    'REMOTE_ADDR',
  ];

  foreach ($candidates as $key) {
    if (empty($_SERVER[$key])) {
      continue;
    }

    $value = sanitize_text_field(wp_unslash($_SERVER[$key]));

    if ($key === 'HTTP_X_FORWARDED_FOR') {
      $parts = array_map('trim', explode(',', $value));
      $value = $parts[0] ?? '';
    }

    if ($value !== '') {
      return substr($value, 0, 100);
    }
  }

  return '';
}

function ll706_auth_api_record_login(WP_User $user, $role, $expires_at, $token_version, $stay_signed_in = false) {
  global $wpdb;

  ll706_auth_api_maybe_create_log_table();

  $expires_at_gmt = gmdate('Y-m-d H:i:s', (int) $expires_at);

  $wpdb->insert(
    ll706_auth_api_log_table_name(),
    [
      'user_id'      => $user->ID,
      'username'     => $user->user_login,
      'email'        => $user->user_email,
      'role'         => (string) $role,
      'ip_address'   => ll706_auth_api_get_client_ip(),
      'user_agent'   => isset($_SERVER['HTTP_USER_AGENT']) ? substr(sanitize_text_field(wp_unslash($_SERVER['HTTP_USER_AGENT'])), 0, 65535) : '',
      'logged_in_at' => current_time('mysql', true),
      'last_seen_at' => current_time('mysql', true),
      'expires_at'   => $expires_at_gmt,
      'stay_signed_in' => $stay_signed_in ? 1 : 0,
      'token_version'=> (int) $token_version,
    ],
    ['%d', '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%d', '%d']
  );
}

/** Record an app-open check, without counting every authenticated API request as activity. */
function ll706_auth_api_record_app_open($user_id, $renewed_expires_at = 0) {
  global $wpdb;

  $table_name = ll706_auth_api_log_table_name();
  $row = $wpdb->get_row(
    $wpdb->prepare(
      "SELECT id, last_seen_at, expires_at FROM {$table_name} WHERE user_id = %d ORDER BY id DESC LIMIT 1",
      (int) $user_id
    ),
    ARRAY_A
  );

  if (!is_array($row)) return;

  $updates = [];
  $formats = [];
  $last_seen = !empty($row['last_seen_at']) ? strtotime($row['last_seen_at'] . ' UTC') : false;
  if (ll706_auth_api_last_seen_due($last_seen)) {
    $updates['last_seen_at'] = current_time('mysql', true);
    $formats[] = '%s';
  }

  $current_expiry = !empty($row['expires_at']) ? strtotime($row['expires_at'] . ' UTC') : false;
  if ($renewed_expires_at > 0 && (!$current_expiry || $renewed_expires_at > $current_expiry)) {
    $updates['expires_at'] = gmdate('Y-m-d H:i:s', (int) $renewed_expires_at);
    $formats[] = '%s';
    $updates['stay_signed_in'] = 1;
    $formats[] = '%d';
  }

  if ($updates) {
    $wpdb->update($table_name, $updates, ['id' => (int) $row['id']], $formats, ['%d']);
  }
}

function ll706_auth_api_get_latest_login_summary($limit = 50, $sort = 'last_login', $order = 'desc') {
  global $wpdb;

  ll706_auth_api_maybe_create_log_table();

  $table_name = ll706_auth_api_log_table_name();
  $limit_sql = '';

  if ((int) $limit > 0) {
    $limit = max(1, min(5000, (int) $limit));
    $limit_sql = $wpdb->prepare(' LIMIT %d', $limit);
  }

  $sort = in_array($sort, ['last_login', 'last_seen'], true) ? $sort : 'last_login';
  $direction = $order === 'asc' ? 'ASC' : 'DESC';
  $order_sql = $sort === 'last_seen'
    ? "CASE WHEN l.last_seen_at IS NULL THEN 1 ELSE 0 END ASC, l.last_seen_at {$direction}, l.logged_in_at DESC, l.id DESC"
    : "l.logged_in_at {$direction}, l.id DESC";

  return $wpdb->get_results(
      "SELECT l.id, l.user_id, l.username, l.email, l.role, l.ip_address, l.user_agent, l.logged_in_at, l.last_seen_at, l.expires_at, l.stay_signed_in, l.token_version
       FROM {$table_name} l
       INNER JOIN (
         SELECT user_id, MAX(id) AS max_id
         FROM {$table_name}
         GROUP BY user_id
       ) latest ON latest.max_id = l.id
       ORDER BY {$order_sql}" . $limit_sql,
    ARRAY_A
  );
}

function ll706_auth_api_get_login_status_label($entry) {
  $opts = ll706_auth_api_get_options();
  $expires_at = empty($entry['expires_at']) ? 0 : strtotime($entry['expires_at'] . ' UTC');

  if ((int) ($entry['token_version'] ?? 0) !== (int) $opts['token_version']) {
    return 'Invalidated';
  }

  if (!empty($entry['stay_signed_in']) && !ll706_auth_api_user_stays_signed_in((int) $entry['user_id'])) {
    return 'Invalidated';
  }

  if ($expires_at && $expires_at > time()) {
    return 'Active';
  }

  return 'Expired';
}

function ll706_auth_api_clear_login_logs() {
  global $wpdb;

  ll706_auth_api_maybe_create_log_table();
  $wpdb->query('DELETE FROM ' . ll706_auth_api_log_table_name());
}

function ll706_auth_api_ensure_cleanup_schedule() {
  if (!wp_next_scheduled('ll706_auth_api_daily_cleanup')) {
    wp_schedule_event(time() + HOUR_IN_SECONDS, 'daily', 'll706_auth_api_daily_cleanup');
  }
}

function ll706_auth_api_clear_cleanup_schedule() {
  $timestamp = wp_next_scheduled('ll706_auth_api_daily_cleanup');

  while ($timestamp) {
    wp_unschedule_event($timestamp, 'll706_auth_api_daily_cleanup');
    $timestamp = wp_next_scheduled('ll706_auth_api_daily_cleanup');
  }
}

function ll706_auth_api_run_log_cleanup() {
  global $wpdb;

  ll706_auth_api_maybe_create_log_table();

  $opts = ll706_auth_api_get_options();
  $days = max(0, (int) ($opts['login_log_retention_days'] ?? 0));

  if ($days < 1) {
    return;
  }

  $cutoff = gmdate('Y-m-d H:i:s', time() - ($days * DAY_IN_SECONDS));
  $table_name = ll706_auth_api_log_table_name();

  $wpdb->query(
    $wpdb->prepare(
      "DELETE FROM {$table_name} WHERE COALESCE(last_seen_at, logged_in_at) < %s",
      $cutoff
    )
  );
}

function ll706_auth_api_get_user_access_status($user_id) {
  $opts = ll706_auth_api_get_options();
  $raw  = get_user_meta($user_id, $opts['approved_meta_key'], true);

  if ($raw === '' || $raw === null) {
    return 'auto';
  }

  $normalized = strtolower((string) $raw);
  if ((int) $raw === 1 || in_array($normalized, ['1', 'true', 'yes', 'approved'], true)) {
    return 'approved';
  }

  return 'pending';
}

function ll706_auth_api_is_user_approved($user_id) {
  return ll706_auth_api_get_user_access_status($user_id) !== 'pending';
}

function ll706_auth_api_update_user_access_status($user_id, $status) {
  $opts = ll706_auth_api_get_options();
  $meta_key = $opts['approved_meta_key'];

  switch ($status) {
    case 'approved':
      update_user_meta($user_id, $meta_key, 1);
      break;
    case 'pending':
      update_user_meta($user_id, $meta_key, 0);
      break;
    case 'auto':
    default:
      delete_user_meta($user_id, $meta_key);
      break;
  }
}

function ll706_auth_api_add_users_column($columns) {
  $columns['ll706_app_access'] = 'LL706 App';
  $columns['ll706_stay_signed_in'] = 'Stay Signed In';
  return $columns;
}

function ll706_auth_api_render_users_column($output, $column_name, $user_id) {
  if ($column_name === 'll706_stay_signed_in') {
    return ll706_auth_api_stay_signed_in_control($user_id);
  }
  if ($column_name !== 'll706_app_access') return $output;

  $status = ll706_auth_api_get_user_access_status($user_id);
  $labels = [
    'approved' => 'Approved',
    'pending'  => 'Blocked',
    'auto'     => 'Auto',
  ];

  $html = '<strong>' . esc_html($labels[$status] ?? ucfirst($status)) . '</strong>';

  if (current_user_can('manage_options')) {
    $links = [];
    if ($status !== 'approved') {
      $links[] = ll706_auth_api_build_access_link($user_id, 'approved', 'Approve');
    }
    if ($status !== 'pending') {
      $links[] = ll706_auth_api_build_access_link($user_id, 'pending', 'Block');
    }
    if ($status !== 'auto') {
      $links[] = ll706_auth_api_build_access_link($user_id, 'auto', 'Auto');
    }

    if (!empty($links)) {
      $html .= '<br /><span class="ll706-access-actions">' . implode(' | ', $links) . '</span>';
    }
  }

  return $html;
}

function ll706_auth_api_user_stays_signed_in($user_id) {
  return (string) get_user_meta($user_id, 'll706_auth_stay_signed_in', true) === '1';
}

function ll706_auth_api_stay_signed_in_control($user_id) {
  $enabled = ll706_auth_api_user_stays_signed_in($user_id);
  $html = '<strong>' . ($enabled ? 'Enabled' : 'Standard') . '</strong>';

  if (current_user_can('manage_options') && current_user_can('edit_user', $user_id)) {
    $url = wp_nonce_url(
      add_query_arg([
        'action' => 'll706_toggle_stay_signed_in',
        'user_id' => $user_id,
        'enabled' => $enabled ? '0' : '1',
      ], admin_url('admin-post.php')),
      'll706_toggle_stay_signed_in_' . $user_id
    );
    $html .= '<br /><a href="' . esc_url($url) . '">' . ($enabled ? 'Use standard session' : 'Keep signed in') . '</a>';
  }

  return $html;
}

function ll706_auth_api_handle_toggle_stay_signed_in() {
  $user_id = isset($_GET['user_id']) ? absint($_GET['user_id']) : 0;
  $enabled = isset($_GET['enabled']) ? sanitize_key(wp_unslash($_GET['enabled'])) : '';

  if (!$user_id || !in_array($enabled, ['0', '1'], true)
      || !current_user_can('manage_options') || !current_user_can('edit_user', $user_id)) {
    wp_die('You do not have permission to perform this action.');
  }

  check_admin_referer('ll706_toggle_stay_signed_in_' . $user_id);

  if ($enabled === '1') {
    update_user_meta($user_id, 'll706_auth_stay_signed_in', 1);
  } else {
    delete_user_meta($user_id, 'll706_auth_stay_signed_in');
  }

  $redirect = wp_get_referer() ?: admin_url('users.php');
  wp_safe_redirect(add_query_arg('ll706_stay_signed_in_updated', $enabled, $redirect));
  exit;
}

function ll706_auth_api_build_access_link($user_id, $state, $label) {
  $url = wp_nonce_url(
    add_query_arg([
      'action'  => 'll706_toggle_access',
      'user_id' => $user_id,
      'state'   => $state,
    ], admin_url('admin-post.php')),
    'll706_toggle_access_' . $user_id
  );

  return '<a href="' . esc_url($url) . '">' . esc_html($label) . '</a>';
}

function ll706_auth_api_handle_toggle_access() {
  if (!current_user_can('manage_options')) {
    wp_die('You do not have permission to perform this action.');
  }

  $user_id = isset($_GET['user_id']) ? absint($_GET['user_id']) : 0;
  $state   = isset($_GET['state']) ? sanitize_text_field(wp_unslash($_GET['state'])) : '';

  if (!$user_id || !in_array($state, ['approved', 'pending', 'auto'], true)) {
    wp_safe_redirect(admin_url('users.php'));
    exit;
  }

  check_admin_referer('ll706_toggle_access_' . $user_id);

  ll706_auth_api_update_user_access_status($user_id, $state);

  $redirect = wp_get_referer();
  if (!$redirect) {
    $redirect = admin_url('users.php');
  }
  $redirect = add_query_arg('ll706_access_updated', $state, $redirect);

  wp_safe_redirect($redirect);
  exit;
}

function ll706_auth_api_access_notice() {
  if (!current_user_can('manage_options')) return;
  if (!isset($_GET['ll706_access_updated'])) return;

  $screen = function_exists('get_current_screen') ? get_current_screen() : null;
  if ($screen && $screen->id !== 'users') return;

  $state = sanitize_text_field(wp_unslash($_GET['ll706_access_updated']));
  $labels = [
    'approved' => 'Approved',
    'pending'  => 'Blocked',
    'auto'     => 'Auto',
  ];

  echo '<div class="notice notice-success is-dismissible"><p>';
  echo esc_html(sprintf('LL706 app access updated: %s.', $labels[$state] ?? $state));
  echo '</p></div>';
}

function ll706_auth_api_stay_signed_in_notice() {
  if (!current_user_can('manage_options') || !isset($_GET['ll706_stay_signed_in_updated'])) return;

  $enabled = sanitize_key(wp_unslash($_GET['ll706_stay_signed_in_updated']));
  if (!in_array($enabled, ['0', '1'], true)) return;

  echo '<div class="notice notice-success is-dismissible"><p>';
  echo esc_html($enabled === '1' ? 'Stay Signed In enabled for this user.' : 'Stay Signed In disabled. This user must sign in again if they had a persistent token.');
  echo '</p></div>';
}

function ll706_auth_api_log_notice() {
  if (!current_user_can('manage_options')) return;
  if (!isset($_GET['ll706_log_cleared'])) return;

  $screen = function_exists('get_current_screen') ? get_current_screen() : null;
  if ($screen && $screen->id !== 'toplevel_page_ll706-auth-api') return;

  echo '<div class="notice notice-success is-dismissible"><p>';
  echo esc_html('LL706 login log cleared.');
  echo '</p></div>';
}

function ll706_auth_api_handle_clear_login_log() {
  if (!current_user_can('manage_options')) {
    wp_die('You do not have permission to perform this action.');
  }

  check_admin_referer('ll706_clear_login_log');
  ll706_auth_api_clear_login_logs();

  wp_safe_redirect(add_query_arg('ll706_log_cleared', '1', ll706_auth_api_admin_page_url('history')));
  exit;
}

function ll706_auth_api_handle_export_login_summary() {
  if (!current_user_can('manage_options')) {
    wp_die('You do not have permission to perform this action.');
  }

  check_admin_referer('ll706_export_login_summary');

  $rows = ll706_auth_api_get_latest_login_summary(0);
  $filename = 'll706-auth-api-last-login-' . gmdate('Y-m-d-His') . '.csv';

  nocache_headers();
  header('Content-Type: text/csv; charset=utf-8');
  header('Content-Disposition: attachment; filename=' . $filename);

  $stream = fopen('php://output', 'w');
  if ($stream === false) {
    wp_die('Unable to export login summary.');
  }

  fputcsv($stream, ['user_id', 'username', 'email', 'role', 'last_login_gmt', 'last_seen_gmt', 'status', 'ip_address', 'user_agent']);

  foreach ($rows as $entry) {
    fputcsv($stream, [
      $entry['user_id'],
      $entry['username'],
      $entry['email'],
      $entry['role'],
      $entry['logged_in_at'],
      $entry['last_seen_at'],
      ll706_auth_api_get_login_status_label($entry),
      $entry['ip_address'],
      $entry['user_agent'],
    ]);
  }

  fclose($stream);
  exit;
}

function ll706_auth_api_sanitize_options($opts) {
  $defaults = ll706_auth_api_defaults();
  $out = $defaults;

  if (!is_array($opts)) return $defaults;

  $opts = wp_unslash($opts);

  $out['jwt_secret']        = trim((string)($opts['jwt_secret'] ?? ''));
  $out['local_value']       = sanitize_text_field((string)($opts['local_value'] ?? '706'));
  $out['approved_meta_key'] = sanitize_key((string)($opts['approved_meta_key'] ?? 'll706_approved'));

  $min = 5 * MINUTE_IN_SECONDS;
  $max = 30 * DAY_IN_SECONDS;

  foreach (['token_ttl_admin','token_ttl_exec','token_ttl_member'] as $k) {
    $val = intval($opts[$k] ?? $defaults[$k]);
    $out[$k] = max($min, min($max, $val));
  }

  $out['token_version'] = max(1, intval($opts['token_version'] ?? 1));
  $out['login_log_retention_days'] = max(0, min(3650, intval($opts['login_log_retention_days'] ?? $defaults['login_log_retention_days'])));

  $out['supabase_url'] = esc_url_raw((string) ($opts['supabase_url'] ?? $defaults['supabase_url']));
  $submitted_service_key = trim((string) ($opts['supabase_service_role_key'] ?? ''));
  $existing_options = get_option('ll706_auth_api_options', []);
  $existing_service_key = is_array($existing_options)
    ? trim((string) ($existing_options['supabase_service_role_key'] ?? ''))
    : '';
  // A blank password field means "keep the saved key" rather than erase it.
  $out['supabase_service_role_key'] = $submitted_service_key !== ''
    ? sanitize_text_field($submitted_service_key)
    : $existing_service_key;

  return $out;
}

function ll706_auth_api_settings_page() {
  if (!current_user_can('manage_options')) return;

  $tab = ll706_auth_api_get_current_tab();
  $opts = ll706_auth_api_get_options();
  $history_sort = isset($_GET['sort']) ? sanitize_key(wp_unslash($_GET['sort'])) : 'last_login';
  $history_sort = in_array($history_sort, ['last_login', 'last_seen'], true) ? $history_sort : 'last_login';
  $history_order = isset($_GET['order']) ? sanitize_key(wp_unslash($_GET['order'])) : 'desc';
  $history_order = in_array($history_order, ['asc', 'desc'], true) ? $history_order : 'desc';
  $login_summaries = ll706_auth_api_get_latest_login_summary(50, $history_sort, $history_order);

  if (isset($_POST['ll706_force_logout']) && check_admin_referer('ll706_force_logout')) {
    $opts['token_version']++;
    update_option('ll706_auth_api_options', $opts);
    echo '<div class="updated"><p><strong>All tokens invalidated.</strong></p></div>';
  }
?>
<div class="wrap">
<h1>LL706 Auth API</h1>

<p>This plugin provides secure login for the LL706 mobile app and API clients.</p>

<?php
$update_check_status = isset($_GET['ll706_update_check'])
  ? sanitize_key(wp_unslash($_GET['ll706_update_check']))
  : '';
$update_version = isset($_GET['ll706_update_version'])
  ? sanitize_text_field(wp_unslash($_GET['ll706_update_version']))
  : '';

if ($update_check_status === 'available') {
  $message = $update_version !== ''
    ? sprintf('Version %s is available. Open Plugins to install it.', $update_version)
    : 'A plugin update is available. Open Plugins to install it.';
  echo '<div class="notice notice-warning is-dismissible"><p>' . esc_html($message) . '</p></div>';
} elseif ($update_check_status === 'current') {
  echo '<div class="notice notice-success is-dismissible"><p>LL706 Auth API is up to date.</p></div>';
} elseif ($update_check_status === 'error') {
  echo '<div class="notice notice-error is-dismissible"><p>The update check could not be completed. Please try again later.</p></div>';
}
?>

<form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>" style="display: flex; align-items: center; gap: 10px; margin: 12px 0 18px;">
  <input type="hidden" name="action" value="ll706_auth_api_check_updates">
  <input type="hidden" name="return_tab" value="<?php echo esc_attr($tab); ?>">
  <?php wp_nonce_field('ll706_auth_api_check_updates'); ?>
  <?php submit_button('Check for Update', 'secondary', 'submit', false); ?>
  <span class="description">Installed version <?php echo esc_html(LL706_AUTH_API_VERSION); ?></span>
</form>

<nav class="nav-tab-wrapper" style="margin-bottom: 20px;">
  <a href="<?php echo esc_url(ll706_auth_api_admin_page_url('dashboard-form')); ?>" class="nav-tab <?php echo $tab === 'dashboard-form' ? 'nav-tab-active' : ''; ?>">Dashboard Form Card</a>
  <a href="<?php echo esc_url(ll706_auth_api_admin_page_url('login-info')); ?>" class="nav-tab <?php echo $tab === 'login-info' ? 'nav-tab-active' : ''; ?>">Login Information Card</a>
  <a href="<?php echo esc_url(ll706_auth_api_admin_page_url('history')); ?>" class="nav-tab <?php echo $tab === 'history' ? 'nav-tab-active' : ''; ?>">Login History</a>
  <a href="<?php echo esc_url(ll706_auth_api_admin_page_url('photos')); ?>" class="nav-tab <?php echo $tab === 'photos' ? 'nav-tab-active' : ''; ?>">Work Log Photos</a>
  <a href="<?php echo esc_url(ll706_auth_api_admin_page_url('overview')); ?>" class="nav-tab <?php echo $tab === 'overview' ? 'nav-tab-active' : ''; ?>">Overview</a>
  <a href="<?php echo esc_url(ll706_auth_api_admin_page_url('settings')); ?>" class="nav-tab <?php echo $tab === 'settings' ? 'nav-tab-active' : ''; ?>">Settings</a>
</nav>

<?php
switch ($tab) {
  case 'dashboard-form':
    ll706_auth_api_render_dashboard_form_tab();
    break;
  case 'login-info':
    ll706_auth_api_render_login_info_card_tab();
    break;
  case 'settings':
    ll706_auth_api_render_settings_tab($opts);
    break;
  case 'history':
    ll706_auth_api_render_history_tab($login_summaries, $history_sort, $history_order);
    break;
  case 'photos':
    ll706_auth_photo_render_admin_tab();
    break;
  case 'overview':
    ll706_auth_api_render_overview_tab($opts);
    break;
  default:
    ll706_auth_api_render_dashboard_form_tab();
    break;
}
?>
</div>
<?php
}

function ll706_auth_api_render_overview_tab($opts) {
  $weather_count = ll706_auth_api_get_table_count(ll706_auth_weather_table_name());
  $weather_cursor = get_option('ll706_auth_weather_backfill_cursor', '');
  $weather_complete = get_option('ll706_auth_weather_backfill_complete', '');
  $weather_status = $weather_cursor ? 'Backfilling from ' . $weather_cursor : ($weather_complete ? 'Backfill complete' : 'Backfill pending');
  $weather_last_run = get_option('ll706_auth_weather_last_run', '');
  $weather_last_status = get_option('ll706_auth_weather_last_status', '');
?>
<h2>How This Plugin Works</h2>
<p>The app logs in through the REST API endpoint <code>/wp-json/ll706/v1/login</code>. Users can log in with either their username or email address, and a successful login returns a signed JWT token for the app to use on later requests.</p>

<table class="widefat striped" style="max-width: 1100px;">
  <tbody>
    <tr>
      <th style="width: 220px;">Approval Flow</th>
      <td>Members can register through <code>/wp-json/ll706/v1/register</code>. New registrations are marked pending, and app login is denied until the configured approval meta key is approved. Administrators are always allowed.</td>
    </tr>
    <tr>
      <th>Token Flow</th>
      <td>After a successful login, the plugin issues a JWT with a role-based expiration. Administrators can enable <strong>Stay Signed In</strong> for individual users to issue a fixed 30-day token at their next sign-in. A future app update can call <code>/wp-json/ll706/v1/session/renew</code> on app open to renew it. Using <strong>Invalidate All Tokens</strong> increases the token version and forces every existing token to become invalid.</td>
    </tr>
    <tr>
      <th>Ultimate Member</th>
      <td>Registration writes profile values into Ultimate Member-compatible user meta. When Ultimate Member approves a user, this plugin automatically marks that account approved for app login too.</td>
    </tr>
    <tr>
      <th>Login Tracking</th>
      <td>Each successful app login records the user, role, IP address, user agent, token expiry, and login time. The <strong>Login History</strong> tab also shows when the app last checked the session through <code>/me</code> as it opened, without treating other API requests as activity. Current apps check on startup; future apps can check again when returning from the background.</td>
    </tr>
    <tr>
      <th>Retention</th>
      <td>Login rows are cleaned up daily by WordPress cron based on the retention period set in the <strong>Settings</strong> tab. Setting retention to <code>0</code> disables automatic cleanup.</td>
    </tr>
    <tr>
      <th>Work Log Weather</th>
      <td>Barstow LMIT weather is shared by work date and sourced from <a href="https://open-meteo.com/" target="_blank" rel="noopener noreferrer">Open-Meteo</a>. Daily rain is stored in inches and older cached days are refreshed in the background. Stored days: <?php echo esc_html(number_format_i18n($weather_count)); ?>. <?php echo esc_html($weather_status); ?>. Last daily refresh (UTC): <?php echo esc_html($weather_last_run ?: 'Pending'); ?>. Refresh status: <?php echo esc_html($weather_last_status ?: 'Pending'); ?>. WP-Cron runs on site traffic.</td>
    </tr>
    <tr>
      <th>Work Log Photo Backup</th>
      <td>Compatible AskBruno apps use the single <strong>Back Up Work Log</strong> setting for saved entries and their photos. Photos remain on the device and sync privately when backup is on. Draft photos stay on the device until the entry is saved. See <a href="<?php echo esc_url(ll706_auth_api_admin_page_url('photos')); ?>">Work Log Photos</a> for storage health and totals.</td>
    </tr>
    <tr>
      <th>Lineup Extraction</th>
      <td>The optional n8n lineup service can inspect backed-up photos and save extracted lineup rows by Work Log date and shift. It is disabled until <code>LL706_LINEUP_SERVICE_KEY</code> is configured. Published lineup records include names written on the sheet; they contain no private Work Log notes or tasks.</td>
    </tr>
    <tr>
      <th>Private Work Log Query</th>
      <td>A separate read-only n8n route can return written Work Logs, active photo references, and shared Barstow LMIT weather for each work date, including rain in inches. It requires <code>LL706_WORK_LOG_QUERY_SERVICE_KEY</code>. The route excludes deleted entries and photo bytes. Missing weather is returned as <code>null</code>. The service key authenticates n8n; the requested user ID identifies records but does not authenticate the chat caller.</td>
    </tr>
  </tbody>
</table>

<h2 style="margin-top: 24px;">How Photo Backup Works</h2>
<p>Turning Work Log backup off stops future syncing; it does not remove entries or photos already backed up. When backup is on, deleting a saved photo or Work Log entry removes its backed-up copy. The app also offers a separate choice to delete both device and backed-up entries and photos.</p>
<p>JPEG files are stored in the private <code>LL706_WORK_LOG_PHOTO_DIR</code> directory outside the web root. The database stores photo ownership and metadata, not the image bytes. The original member photo API remains owner-only. A separately configured n8n service can read photos for lineup extraction, and approved members can view photos whose lineup extraction is published. Other Work Log photos remain private. Administrators can see storage status, counts, bytes, and pending deletions in the <strong>Work Log Photos</strong> tab.</p>
<p>Each JPEG is limited to 5 MiB and 3000 pixels on its longest side. The defaults are 20 photos per entry and 1 GiB per member. Include the private photo directory in the site's backups. The plugin does not encrypt photo files at rest; disk and backup encryption depend on the host.</p>

<h2 style="margin-top: 24px;">Lineup Service</h2>
<p>Configure a separate 32-character-or-longer <code>LL706_LINEUP_SERVICE_KEY</code> in protected server configuration before connecting n8n. The service can list pending photos, download their private bytes, save extracted lineup rows, and search only published lineup records. A missing printed date or shift uses the source Work Log date or shift. Conflicting printed values require review before publication. Exact image and normalized-content duplicates share a lineup key; a changed lineup for the same date and shift remains a separate record.</p>
<p>This service does not expose written Work Logs. Its <code>user_id</code> search filter selects lineups uploaded by that WordPress user; it does not verify the person asking AskBruno. Published lineup photo links open a WordPress login-protected viewer for approved members; app users may have to sign in on the website.</p>

<h2 style="margin-top: 24px;">Private Work Log Query</h2>
<p>The optional <code>/work-log-query/entries</code> route uses a separate service key and a required WordPress <code>user_id</code>. It returns that user's active written Work Logs, active photo metadata, and shared Barstow LMIT weather for each work date, including <code>rain_in</code> and <code>did_rain</code>. A missing weather day returns <code>null</code>; an older cached day awaiting a rain refresh returns unknown rain fields. Optional date, shift, keyword, and <code>has_photos=1</code> filters narrow the results. The photo filter finds entries with active saved photos without paging through written-only entries. The route never returns photo bytes. Keyword matches are substring candidates and must be checked against the returned entry. The service key authenticates n8n, while the supplied user ID selects records without independently verifying the chat caller. The mobile app retrieves any photo bytes through its existing owner-only bearer-token endpoint.</p>

<h2 style="margin-top: 24px;">Quick Reference</h2>
<table class="widefat striped" style="max-width: 1100px;">
  <thead>
    <tr>
      <th>Area</th>
      <th>What It Does</th>
    </tr>
  </thead>
  <tbody>
    <tr>
      <td><code>/login</code></td>
      <td>Authenticates the member and returns the JWT plus hydrated user data.</td>
    </tr>
    <tr>
      <td><code>/session/renew</code></td>
      <td>For future app versions: renews a Stay Signed In token when 15 days or less remain. The current apps do not call this route.</td>
    </tr>
    <tr>
      <td><code>/register</code></td>
      <td>Creates a new pending member and stores profile fields for review.</td>
    </tr>
    <tr>
      <td><code>/dashboard-form</code></td>
      <td>Returns the remotely managed Dashboard Form Card configuration.</td>
    </tr>
    <tr>
      <td><code>/login-info</code></td>
      <td>Returns sanitized rich text for the public AskBruno Login Information Card.</td>
    </tr>
    <tr>
      <td><code>/me</code></td>
      <td>Validates the bearer token and returns the latest app user payload.</td>
    </tr>
    <tr>
      <td><code>/work-log</code></td>
      <td>Creates, lists, updates, and deletes the authenticated member's written Work Log entries.</td>
    </tr>
    <tr>
      <td><code>/work-log-photos</code> and <code>/work-log/{entry_uuid}/photos</code></td>
      <td>List photo metadata and deletion records, and upload JPEGs for the authenticated member's saved entries. Deleted photo UUIDs cannot be uploaded again.</td>
    </tr>
    <tr>
      <td><code>/work-log/{entry_uuid}/photos/{photo_uuid}</code></td>
      <td>Privately download or delete one photo owned by the authenticated member.</td>
    </tr>
    <tr>
      <td><code>/lineup-service/*</code></td>
      <td>Service-key-only photo intake, extraction storage, and published lineup search for a future n8n workflow. No Work Log notes are returned.</td>
    </tr>
    <tr>
      <td><code>/work-log-query/entries</code></td>
      <td>Read-only, separately keyed Work Log, photo-reference, and date-based weather queries for a requested WordPress user ID. The user ID selects records but does not authenticate the chat caller.</td>
    </tr>
    <tr>
      <td>Users screen</td>
      <td>Lets administrators approve, block, or return a user to the legacy auto state.</td>
    </tr>
    <tr>
      <td>Current configuration</td>
      <td>Approval key: <code><?php echo esc_html($opts['approved_meta_key']); ?></code>, Local ID: <code><?php echo esc_html($opts['local_value']); ?></code>, Retention: <code><?php echo esc_html($opts['login_log_retention_days']); ?></code> days.</td>
    </tr>
  </tbody>
</table>
<?php
}

function ll706_auth_api_render_dashboard_form_tab() {
  $dashboard_form = ll706_auth_api_get_dashboard_form_config();
  $dashboard_form_audiences = is_array($dashboard_form['audience']) ? $dashboard_form['audience'] : [];
?>
<h2>Dashboard Form Card</h2>
<form method="post" action="options.php">
<?php settings_fields('ll706_dashboard_form'); ?>
<table class="form-table">

<tr>
<th>Enabled</th>
<td>
<label>
<input type="checkbox" name="ll706_dashboard_form_config[enabled]" value="1" <?php checked(!empty($dashboard_form['enabled'])); ?> />
Show the dashboard form card in the app.
</label>
</td>
</tr>

<tr>
<th>Title</th>
<td>
<input type="text" name="ll706_dashboard_form_config[title]" value="<?php echo esc_attr($dashboard_form['title']); ?>" class="regular-text" />
<p class="description">Required when the form card is enabled.</p>
</td>
</tr>

<tr>
<th>Subtitle</th>
<td>
<textarea name="ll706_dashboard_form_config[subtitle]" rows="3" class="large-text"><?php echo esc_textarea($dashboard_form['subtitle']); ?></textarea>
</td>
</tr>

<tr>
<th>Button Title</th>
<td>
<input type="text" name="ll706_dashboard_form_config[button_title]" value="<?php echo esc_attr($dashboard_form['button_title']); ?>" class="regular-text" />
</td>
</tr>

<tr>
<th>URL</th>
<td>
<input type="url" name="ll706_dashboard_form_config[url]" value="<?php echo esc_attr($dashboard_form['url']); ?>" class="regular-text" />
<p class="description">Required when enabled. HTTP and HTTPS URLs are accepted; HTTPS is preferred.</p>
</td>
</tr>

<tr>
<th>Audience</th>
<td>
<?php foreach (ll706_auth_api_dashboard_form_audience_choices() as $value => $label) : ?>
  <label style="display: block; margin-bottom: 4px;">
    <input type="checkbox" name="ll706_dashboard_form_config[audience][]" value="<?php echo esc_attr($value); ?>" <?php checked(in_array($value, $dashboard_form_audiences, true)); ?> />
    <?php echo esc_html($label); ?>
  </label>
<?php endforeach; ?>
<p class="description">The app also recognizes compatible audience aliases such as all_members, administrator, executive, and chairman.</p>
</td>
</tr>

<?php if (!empty($dashboard_form['updated_at'])) : ?>
<tr>
<th>Last Updated</th>
<td><code><?php echo esc_html($dashboard_form['updated_at']); ?></code></td>
</tr>
<?php endif; ?>

</table>

<?php submit_button(); ?>
</form>
<?php
}

function ll706_auth_api_render_login_info_card_tab() {
  $login_info = ll706_auth_api_get_login_info_card_config();
  $message_presets = ll706_auth_api_login_info_card_message_presets();
  $background_style = $login_info['background_style'];
  $uses_light_text = in_array($background_style, ['transparent', 'glass'], true);
  $default_text_color = $uses_light_text
    ? '#ffffff'
    : ll706_auth_api_login_info_card_contrast_color($login_info['background_color']);
  $default_link_color = $default_text_color === '#ffffff' ? '#d4af37' : '#0066cc';
  $ticker_duration = ll706_auth_api_login_info_card_ticker_duration($login_info['ticker_speed']);
  $ticker_enabled = !empty($login_info['ticker_enabled'])
    && ll706_auth_api_login_info_card_is_ticker_eligible($login_info['content_html']);
  $editor_background = $uses_light_text ? '#242424' : $login_info['background_color'];
  $card_background = $background_style === 'transparent'
    ? 'transparent'
    : ($background_style === 'glass' ? 'rgba(0,0,0,0.14)' : $login_info['background_color']);
  $card_border_color = $uses_light_text ? 'rgba(255,255,255,0.25)' : '#dcdcde';
  $text_shadow = $uses_light_text ? '0 1px 2px rgba(0,0,0,0.9)' : 'none';
  $starts_at_local = ll706_auth_api_login_info_card_datetime_local_value($login_info['starts_at']);
  $expires_at_local = ll706_auth_api_login_info_card_datetime_local_value($login_info['expires_at']);
  $site_timezone = wp_timezone()->getName();
  $editor_content_style = sprintf(
    'body { background: %1$s; color: %2$s; font-family: -apple-system, BlinkMacSystemFont, Arial, sans-serif; padding: 12px; text-shadow: %4$s; } a { color: %3$s; text-decoration: underline; }',
    $editor_background,
    $default_text_color,
    $default_link_color,
    $text_shadow
  );
?>
<h2>Login Information Card</h2>
<p>Publish formatted information on the iOS and Android login screens. Only text formatted as a link will be clickable.</p>

<form method="post" action="options.php">
<?php settings_fields('ll706_login_info_card'); ?>
<table class="form-table" role="presentation">

<tr>
<th>Enabled</th>
<td>
<label>
<input type="checkbox" name="ll706_login_info_card_config[enabled]" value="1" <?php checked(!empty($login_info['enabled'])); ?> />
Show the Login Information Card in supported AskBruno apps.
</label>
</td>
</tr>

<tr>
<th><label for="ll706_login_info_message_preset">Quick Message</label></th>
<td>
<select id="ll706_login_info_message_preset">
  <option value="">Choose a preset message...</option>
  <?php foreach ($message_presets as $preset_key => $preset) : ?>
    <option value="<?php echo esc_attr($preset_key); ?>"><?php echo esc_html($preset['label']); ?></option>
  <?php endforeach; ?>
</select>
<button type="button" class="button" id="ll706_login_info_apply_preset" disabled>Use This Message</button>
<p class="description">Fills the Information editor with ready-to-use wording. You can edit the message before saving. Scheduled maintenance includes placeholders for the date and times.</p>
</td>
</tr>

<tr>
<th><label for="ll706_login_info_background_style">Card Appearance</label></th>
<td>
<select id="ll706_login_info_background_style" name="ll706_login_info_card_config[background_style]">
<?php foreach (ll706_auth_api_login_info_card_background_styles() as $style => $label) : ?>
  <option value="<?php echo esc_attr($style); ?>" <?php selected($background_style, $style); ?>><?php echo esc_html($label); ?></option>
<?php endforeach; ?>
</select>
<p class="description">Transparent removes the fill, Glass adds a light dark tint, and Solid Color uses the selected color below. Transparent and Glass use white text with a subtle shadow.</p>
</td>
</tr>

<tr>
<th><label for="ll706_login_info_background_color">Card Background</label></th>
<td>
<input type="color" id="ll706_login_info_background_color" name="ll706_login_info_card_config[background_color]" value="<?php echo esc_attr($login_info['background_color']); ?>" />
<code style="margin-left: 8px;"><?php echo esc_html($login_info['background_color']); ?></code>
<p class="description">Defaults to white and is used only with the Solid Color appearance. Save changes to update the editor preview and supported apps.</p>
</td>
</tr>

<tr>
<th><label for="ll706_login_info_card_editor">Information</label></th>
<td>
<?php
wp_editor(
  $login_info['content_html'],
  'll706_login_info_card_editor',
  [
    'textarea_name' => 'll706_login_info_card_config[content_html]',
    'textarea_rows' => 10,
    'media_buttons' => false,
    'teeny'         => false,
    'quicktags'     => true,
    'tinymce'       => [
      'toolbar1'        => 'formatselect,fontselect,fontsizeselect,bold,italic,underline,forecolor,backcolor',
      'toolbar2'        => 'alignleft,aligncenter,alignright,bullist,numlist,blockquote,link,unlink,undo,redo,removeformat',
      'block_formats'   => 'Paragraph=p;Heading 2=h2;Heading 3=h3;Heading 4=h4',
      'font_formats'    => 'Arial=Arial,Helvetica,sans-serif;Courier New=Courier New,Courier,monospace;Georgia=Georgia,serif;Helvetica=Helvetica,Arial,sans-serif;Times New Roman=Times New Roman,Times,serif;Verdana=Verdana,Geneva,sans-serif',
      'fontsize_formats' => '12px 14px 16px 18px 20px 24px 28px 32px',
      'content_style'   => $editor_content_style,
    ],
  ]
);
?>
<p class="description">Use the toolbar for headings, font, size, color, alignment, lists, and links. Images, video, forms, scripts, and embedded content are removed for security.</p>
</td>
</tr>

<tr>
<th>Display Schedule</th>
<td>
<label for="ll706_login_info_starts_at" style="display: inline-block; margin: 0 24px 8px 0;">
  <strong>Start:</strong>
  <input type="datetime-local" id="ll706_login_info_starts_at" name="ll706_login_info_card_config[starts_at]" value="<?php echo esc_attr($starts_at_local); ?>" />
</label>
<label for="ll706_login_info_expires_at" style="display: inline-block; margin-bottom: 8px;">
  <strong>End:</strong>
  <input type="datetime-local" id="ll706_login_info_expires_at" name="ll706_login_info_card_config[expires_at]" value="<?php echo esc_attr($expires_at_local); ?>" />
</label>
<p class="description">Both are optional and use the site timezone (<?php echo esc_html($site_timezone); ?>). Before the start and at or after the end, the card hides automatically.</p>
</td>
</tr>

<tr>
<th>News Ticker</th>
<td>
<label>
<input type="checkbox" name="ll706_login_info_card_config[ticker_enabled]" value="1" <?php checked(!empty($login_info['ticker_enabled'])); ?> />
Automatically move the information from right to left across the card.
</label>
<p class="description">Used only for a short single paragraph of 180 characters or fewer. Headings, lists, line breaks, and multi-paragraph messages automatically stay still.</p>
<?php if (!empty($login_info['ticker_enabled']) && !$ticker_enabled) : ?>
<p class="description"><strong>The current message will stay still because it is formatted as a multi-line message or is longer than 180 characters.</strong></p>
<?php endif; ?>
</td>
</tr>

<tr>
<th><label for="ll706_login_info_ticker_speed">Ticker Speed</label></th>
<td>
<select id="ll706_login_info_ticker_speed" name="ll706_login_info_card_config[ticker_speed]">
<?php foreach (ll706_auth_api_login_info_card_ticker_speeds() as $speed => $label) : ?>
  <option value="<?php echo esc_attr($speed); ?>" <?php selected($login_info['ticker_speed'], $speed); ?>><?php echo esc_html($label); ?></option>
<?php endforeach; ?>
</select>
<p class="description">Used only when News Ticker is enabled. Normal is the default.</p>
</td>
</tr>

<?php if (!empty($login_info['updated_at'])) : ?>
<tr>
<th>Last Updated</th>
<td><code><?php echo esc_html($login_info['updated_at']); ?></code></td>
</tr>
<?php endif; ?>

</table>

<?php submit_button(); ?>
</form>

<script>
(function () {
  const presets = <?php echo wp_json_encode($message_presets, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT); ?>;
  const presetSelect = document.getElementById('ll706_login_info_message_preset');
  const applyButton = document.getElementById('ll706_login_info_apply_preset');
  const editorId = 'll706_login_info_card_editor';
  const textarea = document.getElementById(editorId);

  if (!presetSelect || !applyButton || !textarea) {
    return;
  }

  presetSelect.addEventListener('change', function () {
    applyButton.disabled = !presetSelect.value;
  });

  applyButton.addEventListener('click', function () {
    const preset = presets[presetSelect.value];
    if (!preset || typeof preset.content_html !== 'string') {
      return;
    }

    textarea.value = preset.content_html;
    textarea.dispatchEvent(new Event('input', { bubbles: true }));

    const tinyMCE = window.tinymce || window.tinyMCE;
    const visualEditor = tinyMCE ? tinyMCE.get(editorId) : null;
    if (visualEditor) {
      visualEditor.setContent(preset.content_html);
      visualEditor.fire('change');
    }

    textarea.scrollIntoView({ behavior: 'smooth', block: 'center' });
  });
}());
</script>

<?php if (ll706_auth_api_login_info_card_has_visible_content($login_info['content_html'])) : ?>
<h3>Saved Card Preview</h3>
<p class="description">This preview shows the last saved version. The apps add their own card spacing and link handling.</p>
<style>
#ll706-login-info-preview-surface { box-sizing: border-box; max-width: 552px; padding: 16px; border-radius: 18px; background: #242424; }
#ll706-login-info-preview { text-shadow: <?php echo esc_attr($text_shadow); ?>; }
#ll706-login-info-preview a { color: <?php echo esc_attr($default_link_color); ?>; text-decoration: underline; }
#ll706-login-info-preview.ll706-login-info-ticker { overflow: hidden; white-space: nowrap; }
#ll706-login-info-preview .ll706-login-info-ticker-track { display: inline-block; min-width: max-content; padding-left: 100%; animation: ll706-login-info-ticker-preview <?php echo esc_attr($ticker_duration); ?>s linear infinite; }
#ll706-login-info-preview .ll706-login-info-ticker-track > * { display: inline-block; margin: 0 2rem 0 0; }
@keyframes ll706-login-info-ticker-preview { from { transform: translateX(0); } to { transform: translateX(-100%); } }
</style>
<div id="ll706-login-info-preview-surface">
<div id="ll706-login-info-preview" class="<?php echo $ticker_enabled ? 'll706-login-info-ticker' : ''; ?>" style="box-sizing: border-box; max-width: 520px; padding: 16px; border: 1px solid <?php echo esc_attr($card_border_color); ?>; border-radius: 16px; background: <?php echo esc_attr($card_background); ?>; color: <?php echo esc_attr($default_text_color); ?>; overflow-wrap: anywhere;">
  <?php if ($ticker_enabled) : ?><div class="ll706-login-info-ticker-track"><?php endif; ?>
  <?php echo ll706_auth_api_sanitize_login_info_card_html($login_info['content_html']); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Sanitized with a narrow wp_kses allowlist. ?>
  <?php if ($ticker_enabled) : ?></div><?php endif; ?>
</div>
</div>
<?php endif; ?>
<?php
}

function ll706_auth_api_render_settings_tab($opts) {
?>
<h2>Security Settings</h2>
<form method="post" action="options.php">
<?php settings_fields('ll706_auth_api'); ?>
<table class="form-table">

<tr>
<th>JWT Secret</th>
<td>
<input type="text" name="ll706_auth_api_options[jwt_secret]" value="<?php echo esc_attr($opts['jwt_secret']); ?>" class="regular-text" />
<p class="description">
Secret used to sign login tokens. Changing this logs out all users.
Leave blank to use WordPress’s built-in security key.
</p>
</td>
</tr>

<tr>
<th>Approval Meta Key</th>
<td>
<input type="text" name="ll706_auth_api_options[approved_meta_key]" value="<?php echo esc_attr($opts['approved_meta_key']); ?>" class="regular-text" />
<p class="description">
User meta key that must be set to <code>1</code> before login is allowed.
</p>
</td>
</tr>

<tr>
<th>Local Identifier</th>
<td>
<input type="text" name="ll706_auth_api_options[local_value]" value="<?php echo esc_attr($opts['local_value']); ?>" class="regular-text" />
<p class="description">
Identifier embedded in login tokens. Change this if you reuse the plugin for another Local.
</p>
</td>
</tr>

</table>

<h2>Token Lifetime</h2>
<p>Role lifetimes apply to standard sessions. To issue a fixed 30-day token for one user, enable <strong>Stay Signed In</strong> on their WordPress user profile, in Users, or in Login History. They receive it on their next sign-in. Turning the setting off invalidates persistent tokens for that user. Current apps do not renew tokens; the optional renewal route is ready for a future app update.</p>
<table class="form-table">

<tr>
<th>Admin Token TTL (seconds)</th>
<td><input type="number" name="ll706_auth_api_options[token_ttl_admin]" value="<?php echo esc_attr($opts['token_ttl_admin']); ?>" /></td>
</tr>

<tr>
<th>Executive Board / General Chairman TTL</th>
<td><input type="number" name="ll706_auth_api_options[token_ttl_exec]" value="<?php echo esc_attr($opts['token_ttl_exec']); ?>" /></td>
</tr>

<tr>
<th>Member Token TTL</th>
<td><input type="number" name="ll706_auth_api_options[token_ttl_member]" value="<?php echo esc_attr($opts['token_ttl_member']); ?>" /></td>
</tr>

<tr>
<th>Login Log Retention (days)</th>
<td>
<input type="number" min="0" name="ll706_auth_api_options[login_log_retention_days]" value="<?php echo esc_attr($opts['login_log_retention_days']); ?>" />
<p class="description">
How long to keep login log rows after the last recorded app visit. Set to <code>0</code> to disable automatic cleanup.
</p>
</td>
</tr>

</table>

<h2>Seniority Roster</h2>
<p>The roster endpoint reads from Supabase. These credentials stay in WordPress and are never sent to the iOS or Android apps.</p>
<table class="form-table">

<tr>
<th><label for="ll706_supabase_url">Supabase URL</label></th>
<td>
<input type="url" id="ll706_supabase_url" name="ll706_auth_api_options[supabase_url]" value="<?php echo esc_attr($opts['supabase_url']); ?>" class="regular-text" autocomplete="off" />
<p class="description">The Supabase project URL containing the <code>askbruno_seniority_roster</code> table.</p>
</td>
</tr>

<tr>
<th><label for="ll706_supabase_service_role_key">Supabase service-role key</label></th>
<td>
<input type="password" id="ll706_supabase_service_role_key" name="ll706_auth_api_options[supabase_service_role_key]" value="" class="regular-text" autocomplete="new-password" placeholder="<?php echo !empty($opts['supabase_service_role_key']) ? esc_attr__('Saved — leave blank to keep it', 'll706-auth-api') : esc_attr__('Paste service-role key', 'll706-auth-api'); ?>" />
<p class="description">Required for the server-side read. The saved value is never displayed; leave this blank when updating other settings to keep the existing key.</p>
</td>
</tr>

</table>

<?php submit_button(); ?>
</form>

<hr />

<h2>Emergency</h2>
<form method="post">
<?php wp_nonce_field('ll706_force_logout'); ?>
<p>
<button class="button button-secondary" name="ll706_force_logout">
Invalidate All Tokens (Force Logout)
</button>
</p>
<p class="description">
Immediately logs out all users on all devices.
</p>
</form>
<?php
}

function ll706_auth_api_render_history_tab($login_summaries, $sort = 'last_login', $order = 'desc') {
  $work_log_total_count = ll706_auth_api_get_table_count(ll706_auth_work_logs_table_name());
  $login_next_order = $sort === 'last_login' && $order === 'desc' ? 'asc' : 'desc';
  $seen_next_order = $sort === 'last_seen' && $order === 'desc' ? 'asc' : 'desc';
?>
<h2>Login History</h2>
<p>Each user appears once with their most recent successful app login and last app-open session check. "Active" means their latest issued token has not expired or been invalidated. Last Seen updates at most once every five minutes.</p>

<?php if (empty($login_summaries)) : ?>
  <p>No app logins have been recorded yet.</p>
<?php else : ?>
  <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>" style="margin: 0 0 12px;">
    <input type="hidden" name="action" value="ll706_export_login_summary" />
    <?php wp_nonce_field('ll706_export_login_summary'); ?>
    <button class="button button-secondary" type="submit">Export CSV</button>
  </form>

  <table class="widefat striped">
    <thead>
      <tr>
        <th>User</th>
        <th>Email</th>
        <th>Role</th>
        <th scope="col" aria-sort="<?php echo $sort === 'last_login' ? ($order === 'desc' ? 'descending' : 'ascending') : 'none'; ?>"><a href="<?php echo esc_url(ll706_auth_api_admin_page_url('history', ['sort' => 'last_login', 'order' => $login_next_order])); ?>">Last Login<?php if ($sort === 'last_login') : ?><span aria-hidden="true"><?php echo $order === 'desc' ? ' ↓' : ' ↑'; ?></span><?php endif; ?></a></th>
        <th scope="col" aria-sort="<?php echo $sort === 'last_seen' ? ($order === 'desc' ? 'descending' : 'ascending') : 'none'; ?>"><a href="<?php echo esc_url(ll706_auth_api_admin_page_url('history', ['sort' => 'last_seen', 'order' => $seen_next_order])); ?>">Last Seen<?php if ($sort === 'last_seen') : ?><span aria-hidden="true"><?php echo $order === 'desc' ? ' ↓' : ' ↑'; ?></span><?php endif; ?></a></th>
        <th>Stay Signed In</th>
        <th>Status</th>
        <th>IP Address</th>
        <th>User Agent</th>
      </tr>
    </thead>
    <tbody>
      <?php foreach ($login_summaries as $entry) : ?>
        <tr>
          <td>
            <?php echo esc_html($entry['username']); ?>
            <?php if (!empty($entry['user_id'])) : ?>
              <br />
              <span class="description">User ID: <?php echo esc_html($entry['user_id']); ?></span>
            <?php endif; ?>
          </td>
          <td><?php echo esc_html($entry['email']); ?></td>
          <td><?php echo esc_html($entry['role']); ?></td>
          <td><?php echo esc_html(get_date_from_gmt($entry['logged_in_at'], 'Y-m-d H:i:s')); ?></td>
          <td><?php echo !empty($entry['last_seen_at']) ? esc_html(get_date_from_gmt($entry['last_seen_at'], 'Y-m-d H:i:s')) : 'Not recorded'; ?></td>
          <td><?php echo ll706_auth_api_stay_signed_in_control((int) $entry['user_id']); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Helper escapes its URL and uses fixed labels. ?></td>
          <td><?php echo esc_html(ll706_auth_api_get_login_status_label($entry)); ?></td>
          <td><?php echo esc_html($entry['ip_address'] ?: 'Unknown'); ?></td>
          <td><?php echo esc_html($entry['user_agent'] ?: 'Unknown'); ?></td>
        </tr>
      <?php endforeach; ?>
    </tbody>
  </table>

  <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>" style="margin-top: 12px;">
    <input type="hidden" name="action" value="ll706_clear_login_log" />
    <?php wp_nonce_field('ll706_clear_login_log'); ?>
    <button class="button button-secondary" type="submit">Clear Login Log</button>
  </form>
<?php endif; ?>

<table class="widefat striped" style="max-width: 700px; margin-top: 16px;">
  <tbody>
    <tr>
      <th style="width: 240px;">Work Log DB Count</th>
      <td><?php echo esc_html(number_format_i18n($work_log_total_count)); ?></td>
    </tr>
  </tbody>
</table>
<?php
}

function ll706_auth_api_render_user_access_controls($user) {
  if (!current_user_can('manage_options')) return;

  $opts = ll706_auth_api_get_options();
  $meta_key = $opts['approved_meta_key'];
  $status = ll706_auth_api_get_user_access_status($user->ID);
?>
  <h2>LL706 App Access</h2>
  <table class="form-table" role="presentation">
    <tr>
      <th scope="row">Mobile App Access</th>
      <td>
        <label>
          <input type="radio" name="ll706_approved_status" value="approved" <?php checked($status, 'approved'); ?> />
          Approved (allow login)
        </label>
        <br />
        <label>
          <input type="radio" name="ll706_approved_status" value="pending" <?php checked($status, 'pending'); ?> />
          Pending / Blocked (deny login)
        </label>
        <br />
        <label>
          <input type="radio" name="ll706_approved_status" value="auto" <?php checked($status, 'auto'); ?> />
          Auto (legacy default; treated as approved until set)
        </label>
        <p class="description">Stored under user meta key <code><?php echo esc_html($meta_key); ?></code>.</p>
      </td>
    </tr>
    <tr>
      <th scope="row">Stay Signed In</th>
      <td>
        <label>
          <input type="checkbox" name="ll706_stay_signed_in" value="1" <?php checked(ll706_auth_api_user_stays_signed_in($user->ID)); ?> />
          Keep this user signed in on the mobile app
        </label>
        <p class="description">Issues a 30-day app token on the next login. Future app versions can renew it when opened. Only administrators can change this setting. Turning it off invalidates this user's persistent token on its next request.</p>
      </td>
    </tr>
  </table>
<?php
}

function ll706_auth_api_save_user_access_controls($user_id) {
  if (!current_user_can('manage_options')) return;
  if (!current_user_can('edit_user', $user_id)) return;
  check_admin_referer('update-user_' . $user_id);
  if (!isset($_POST['ll706_approved_status'])) return;

  $status = sanitize_text_field(wp_unslash($_POST['ll706_approved_status']));
  if (!in_array($status, ['approved', 'pending', 'auto'], true)) return;

  ll706_auth_api_update_user_access_status($user_id, $status);

  if (!empty($_POST['ll706_stay_signed_in'])) {
    update_user_meta($user_id, 'll706_auth_stay_signed_in', 1);
  } else {
    delete_user_meta($user_id, 'll706_auth_stay_signed_in');
  }
}

/**
 * =====================================================
 * REST ROUTES
 * =====================================================
 */
add_action('rest_api_init', function () {
  register_rest_route('ll706/v1', '/dashboard-form', [
    'methods'  => 'GET',
    'callback' => 'll706_auth_api_dashboard_form_response',
    'permission_callback' => '__return_true',
  ]);

  register_rest_route('ll706/v1', '/login-info', [
    'methods'  => 'GET',
    'callback' => 'll706_auth_api_login_info_card_response',
    'permission_callback' => '__return_true',
  ]);

  register_rest_route('ll706/v1', '/login', [
    'methods'  => 'POST',
    'callback' => 'll706_auth_login',
    'permission_callback' => '__return_true',
  ]);
  register_rest_route('ll706/v1', '/register', [
    'methods'  => 'POST',
    'callback' => 'll706_auth_register',
    'permission_callback' => '__return_true',
  ]);

  register_rest_route('ll706/v1', '/me', [
    'methods'  => 'GET',
    'callback' => 'll706_auth_me',
    'permission_callback' => 'll706_auth_api_require_bearer_token',
  ]);

  register_rest_route('ll706/v1', '/session/renew', [
    'methods'  => 'POST',
    'callback' => 'll706_auth_api_renew_session',
    'permission_callback' => 'll706_auth_api_require_bearer_token',
  ]);

  register_rest_route('ll706/v1', '/seniority-roster', [
    'methods'  => 'GET',
    'callback' => 'll706_auth_seniority_roster_get',
    'permission_callback' => 'll706_auth_api_require_bearer_token',
  ]);

  register_rest_route('ll706/v1', '/work-log', [
    'methods'  => 'GET',
    'callback' => 'll706_auth_work_log_get',
    'permission_callback' => 'll706_auth_api_require_bearer_token',
  ]);

  register_rest_route('ll706/v1', '/work-log', [
    'methods'  => 'POST',
    'callback' => 'll706_auth_work_log_create',
    'permission_callback' => 'll706_auth_api_require_bearer_token',
  ]);

  register_rest_route('ll706/v1', '/work-log/(?P<entry_uuid>[a-zA-Z0-9-]+)', [
    'methods'  => 'PUT',
    'callback' => 'll706_auth_work_log_update',
    'permission_callback' => 'll706_auth_api_require_bearer_token',
  ]);

  register_rest_route('ll706/v1', '/work-log/(?P<entry_uuid>[a-zA-Z0-9-]+)', [
    'methods'  => 'DELETE',
    'callback' => 'll706_auth_work_log_delete',
    'permission_callback' => 'll706_auth_api_require_bearer_token',
  ]);

  register_rest_route('ll706/v1', '/work-log-reminder', [
    'methods'  => 'GET',
    'callback' => 'll706_auth_work_log_reminder_get',
    'permission_callback' => 'll706_auth_api_require_bearer_token',
  ]);

  register_rest_route('ll706/v1', '/work-log-reminder', [
    'methods'  => 'PUT',
    'callback' => 'll706_auth_work_log_reminder_update',
    'permission_callback' => 'll706_auth_api_require_bearer_token',
  ]);

  register_rest_route('ll706/v1', '/work-log-weather', [
    'methods'  => 'GET',
    'callback' => 'll706_auth_weather_rest_get',
    'permission_callback' => 'll706_auth_api_require_bearer_token',
  ]);
});

/**
 * =====================================================
 * JWT HELPERS
 * =====================================================
 */
function ll706_jwt_secret() {
  $opts = ll706_auth_api_get_options();
  return $opts['jwt_secret'] !== '' ? $opts['jwt_secret'] : AUTH_KEY;
}

function ll706_base64url_encode($data) {
  return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
}

function ll706_base64url_decode($data) {
  return base64_decode(strtr($data, '-_', '+/'));
}

function ll706_jwt_encode(array $payload) {
  $header = ['alg' => 'HS256', 'typ' => 'JWT'];
  $segments = [
    ll706_base64url_encode(json_encode($header)),
    ll706_base64url_encode(json_encode($payload))
  ];
  $sig = hash_hmac('sha256', implode('.', $segments), ll706_jwt_secret(), true);
  $segments[] = ll706_base64url_encode($sig);
  return implode('.', $segments);
}

function ll706_jwt_decode($jwt) {
  $parts = explode('.', $jwt);
  if (count($parts) !== 3) throw new Exception('Malformed token');

  [$h, $p, $s] = $parts;
  $check = hash_hmac('sha256', "$h.$p", ll706_jwt_secret(), true);

  if (!hash_equals($check, ll706_base64url_decode($s))) {
    throw new Exception('Invalid signature');
  }

  $payload = json_decode(ll706_base64url_decode($p), true);
  if (!$payload) throw new Exception('Invalid payload');
  if (time() > intval($payload['exp'])) throw new Exception('Token expired');

  return $payload;
}

function ll706_auth_error_response(WP_Error $error) {
  $data = $error->get_error_data();
  $status = is_array($data) && isset($data['status']) ? (int) $data['status'] : 400;

  $payload = [
    'ok' => false,
    'error' => $error->get_error_code(),
    'error_code' => $error->get_error_code(),
    'message' => $error->get_error_message(),
  ];

  if (is_array($data)) {
    foreach (['lockout_minutes', 'lockout_until', 'failed_attempts', 'remaining_attempts', 'max_attempts'] as $key) {
      if (isset($data[$key])) {
        $payload[$key] = $data[$key];
      }
    }
  }

  return new WP_REST_Response($payload, $status);
}

function ll706_auth_api_json_error($error_code, $message, $status = 400, array $extra = []) {
  $payload = array_merge([
    'ok' => false,
    'message' => $message,
    'error_code' => $error_code,
    // Backward-compatible alias for existing clients that read "error".
    'error' => $error_code,
  ], $extra);

  return new WP_REST_Response($payload, $status);
}

function ll706_auth_api_login_max_attempts() {
  return 8;
}

function ll706_auth_api_login_lockout_minutes() {
  return 30;
}

function ll706_auth_api_login_lockout_seconds() {
  return ll706_auth_api_login_lockout_minutes() * MINUTE_IN_SECONDS;
}

function ll706_auth_api_login_attempt_key() {
  $ip = ll706_auth_api_get_request_ip_for_wordfence();
  if ($ip === '') {
    $ip = isset($_SERVER['REMOTE_ADDR']) ? sanitize_text_field(wp_unslash($_SERVER['REMOTE_ADDR'])) : 'unknown';
  }

  return 'll706_login_attempts_' . hash('sha256', $ip);
}

function ll706_auth_api_get_login_attempt_state() {
  $state = get_transient(ll706_auth_api_login_attempt_key());
  if (!is_array($state)) {
    return [
      'failed_attempts' => 0,
      'lockout_until_ts' => 0,
    ];
  }

  $lockout_until = isset($state['lockout_until_ts']) ? (int) $state['lockout_until_ts'] : 0;
  if ($lockout_until > 0 && $lockout_until <= time()) {
    ll706_auth_api_clear_login_attempts();
    return [
      'failed_attempts' => 0,
      'lockout_until_ts' => 0,
    ];
  }

  return [
    'failed_attempts' => max(0, (int) ($state['failed_attempts'] ?? 0)),
    'lockout_until_ts' => $lockout_until,
  ];
}

function ll706_auth_api_login_attempt_counts($state = null, $locked = false) {
  if ($state === null) {
    $state = ll706_auth_api_get_login_attempt_state();
  }
  if (!is_array($state)) {
    $state = [
      'failed_attempts' => 0,
      'lockout_until_ts' => 0,
    ];
  }

  $max_attempts = ll706_auth_api_login_max_attempts();
  $failed_attempts = min($max_attempts, max(0, (int) ($state['failed_attempts'] ?? 0)));

  if ($locked) {
    $failed_attempts = max($failed_attempts, $max_attempts);
  }

  return [
    'failed_attempts' => $failed_attempts,
    'remaining_attempts' => max(0, $max_attempts - $failed_attempts),
    'max_attempts' => $max_attempts,
  ];
}

function ll706_auth_api_record_login_failure() {
  $state = ll706_auth_api_get_login_attempt_state();
  if (!empty($state['lockout_until_ts']) && $state['lockout_until_ts'] > time()) {
    return $state;
  }

  $max_attempts = ll706_auth_api_login_max_attempts();
  $state['failed_attempts'] = min($max_attempts, ((int) $state['failed_attempts']) + 1);

  if ($state['failed_attempts'] >= $max_attempts) {
    $state['lockout_until_ts'] = time() + ll706_auth_api_login_lockout_seconds();
  }

  set_transient(ll706_auth_api_login_attempt_key(), $state, ll706_auth_api_login_lockout_seconds());

  return $state;
}

function ll706_auth_api_clear_login_attempts() {
  delete_transient(ll706_auth_api_login_attempt_key());
}

function ll706_auth_api_get_plugin_lockout() {
  $state = ll706_auth_api_get_login_attempt_state();
  $lockout_until = (int) ($state['lockout_until_ts'] ?? 0);
  if ($lockout_until <= time()) {
    return null;
  }

  return array_merge([
    'lockout_minutes' => max(1, (int) ceil(($lockout_until - time()) / MINUTE_IN_SECONDS)),
    'lockout_until' => gmdate('Y-m-d\TH:i:s\Z', $lockout_until),
  ], ll706_auth_api_login_attempt_counts($state, true));
}

function ll706_auth_api_is_login_request() {
  $method = strtoupper((string) ($_SERVER['REQUEST_METHOD'] ?? ''));
  if ($method !== 'POST') {
    return false;
  }

  $uri = (string) ($_SERVER['REQUEST_URI'] ?? '');
  $path = parse_url($uri, PHP_URL_PATH);
  if (!is_string($path)) {
    return false;
  }

  if ((bool) preg_match('#/wp-json/ll706/v1/login/?$#', $path)) {
    return true;
  }

  $rest_route = isset($_GET['rest_route']) ? trim((string) wp_unslash($_GET['rest_route']), '/') : '';
  return $rest_route === 'll706/v1/login';
}

function ll706_auth_api_start_wordfence_login_buffer() {
  static $started = false;

  if ($started) {
    return;
  }

  if (!ll706_auth_api_is_login_request()) {
    return;
  }

  $started = true;
  ob_start('ll706_auth_api_maybe_convert_wordfence_lockout_html');
}

function ll706_auth_api_maybe_convert_wordfence_lockout_html($body) {
  if (!ll706_auth_api_is_login_request()) {
    return $body;
  }

  $status = (int) http_response_code();
  $looks_like_wordfence_lockout = (
    stripos($body, 'Wordfence') !== false
    && (
      stripos($body, 'temporarily locked out') !== false
      || stripos($body, 'too many failed login attempts') !== false
      || stripos($body, 'access to this site has been limited') !== false
    )
  );

  if (!in_array($status, [403, 503], true) || !$looks_like_wordfence_lockout) {
    return $body;
  }

  $payload = ll706_auth_api_lockout_payload(ll706_auth_api_get_wordfence_lockout());

  if (!headers_sent()) {
    status_header(429);
    header_remove('Content-Type');
    header('Content-Type: application/json; charset=' . get_option('blog_charset'));
    nocache_headers();
  }

  return wp_json_encode($payload);
}

function ll706_auth_api_lockout_payload($lockout = null) {
  $payload = [
    'ok' => false,
    'message' => 'Too many failed login attempts. Please try again later.',
    'error_code' => 'login_locked',
    // Backward-compatible alias for existing clients that read "error".
    'error' => 'login_locked',
  ];

  if (is_array($lockout)) {
    if (!empty($lockout['lockout_minutes'])) {
      $minutes = (int) $lockout['lockout_minutes'];
      $payload['lockout_minutes'] = $minutes;
      $payload['message'] = sprintf(
        'Too many failed login attempts. Try again in %s.',
        ll706_auth_api_format_lockout_duration($minutes)
      );
    }

    if (!empty($lockout['lockout_until'])) {
      $payload['lockout_until'] = $lockout['lockout_until'];
    }

    foreach (['failed_attempts', 'remaining_attempts', 'max_attempts'] as $key) {
      if (isset($lockout[$key])) {
        $payload[$key] = (int) $lockout[$key];
      }
    }
  }

  if (!isset($payload['failed_attempts'], $payload['remaining_attempts'], $payload['max_attempts'])) {
    $payload = array_merge($payload, ll706_auth_api_login_attempt_counts(null, true));
  }

  return $payload;
}

function ll706_auth_api_lockout_response($lockout = null) {
  $payload = ll706_auth_api_lockout_payload($lockout);

  return ll706_auth_api_json_error(
    'login_locked',
    $payload['message'],
    429,
    array_diff_key($payload, array_flip(['ok', 'message', 'error_code', 'error']))
  );
}

function ll706_auth_api_format_lockout_duration($minutes) {
  $minutes = max(1, (int) $minutes);

  if ($minutes >= 60 && $minutes % 60 === 0) {
    $hours = (int) ($minutes / 60);
    return $hours . ' ' . ($hours === 1 ? 'hour' : 'hours');
  }

  return $minutes . ' ' . ($minutes === 1 ? 'minute' : 'minutes');
}

function ll706_auth_api_get_wordfence_lockout() {
  global $wpdb;

  $ip = ll706_auth_api_get_request_ip_for_wordfence();
  if ($ip === '') {
    return null;
  }

  if (class_exists('wfBlock') && method_exists('wfBlock', 'lockoutForIP')) {
    $block = wfBlock::lockoutForIP($ip);
    if ($block) {
      return ll706_auth_api_normalize_wordfence_lockout([
        'reason' => isset($block->reason) ? $block->reason : '',
        'expiration' => isset($block->expiration) ? $block->expiration : 0,
      ]);
    }
  }

  $table = ll706_auth_api_get_wordfence_blocks_table();
  if ($table === '') {
    return null;
  }

  $ip_sql = '';
  if (class_exists('wfDB') && class_exists('wfUtils') && method_exists('wfUtils', 'inet_pton') && method_exists('wfDB', 'binaryValueToSQLHex')) {
    $ip_sql = wfDB::binaryValueToSQLHex(wfUtils::inet_pton($ip));
  }

  if ($ip_sql !== '') {
    $row = $wpdb->get_row(
      $wpdb->prepare(
        "SELECT `reason`, `blockedTime`, `expiration` FROM `{$table}` WHERE `type` = %d AND `IP` = {$ip_sql} AND (`expiration` = 0 OR `expiration` > UNIX_TIMESTAMP()) ORDER BY `id` DESC LIMIT 1",
        7
      ),
      ARRAY_A
    );
  } else {
    $row = $wpdb->get_row(
      $wpdb->prepare(
        "SELECT `reason`, `blockedTime`, `expiration` FROM `{$table}` WHERE `type` = %d AND `IP` = INET6_ATON(%s) AND (`expiration` = 0 OR `expiration` > UNIX_TIMESTAMP()) ORDER BY `id` DESC LIMIT 1",
        7,
        $ip
      ),
      ARRAY_A
    );
  }

  if (!is_array($row)) {
    return null;
  }

  return ll706_auth_api_normalize_wordfence_lockout($row);
}

function ll706_auth_api_normalize_wordfence_lockout(array $row) {
  $lockout = [
    'reason' => sanitize_text_field((string) ($row['reason'] ?? '')),
  ];

  $expiration = isset($row['expiration']) ? (int) $row['expiration'] : 0;
  if ($expiration > time()) {
    $lockout['lockout_minutes'] = max(1, (int) ceil(($expiration - time()) / MINUTE_IN_SECONDS));
    $lockout['lockout_until'] = gmdate('Y-m-d\TH:i:s\Z', $expiration);
  }

  return $lockout;
}

function ll706_auth_api_get_request_ip_for_wordfence() {
  if (class_exists('wfUtils') && method_exists('wfUtils', 'getIP')) {
    $ip = wfUtils::getIP();
    return is_string($ip) ? $ip : '';
  }

  return isset($_SERVER['REMOTE_ADDR']) ? sanitize_text_field(wp_unslash($_SERVER['REMOTE_ADDR'])) : '';
}

function ll706_auth_api_get_wordfence_blocks_table() {
  global $wpdb;

  $candidates = array_unique([
    $wpdb->prefix . 'wfblocks7',
    $wpdb->prefix . 'wfBlocks7',
    $wpdb->base_prefix . 'wfblocks7',
    $wpdb->base_prefix . 'wfBlocks7',
    $wpdb->prefix . 'wfBlocks',
    $wpdb->base_prefix . 'wfBlocks',
  ]);

  foreach ($candidates as $table) {
    $found = $wpdb->get_var($wpdb->prepare('SHOW TABLES LIKE %s', $table));
    if ($found === $table) {
      return $table;
    }
  }

  return '';
}

function ll706_auth_api_require_bearer_token(WP_REST_Request $req) {
  $payload = ll706_auth_get_current_user_from_request($req);
  return is_wp_error($payload) ? $payload : true;
}

function ll706_auth_get_current_user_from_request(WP_REST_Request $req) {
  $auth = $req->get_header('authorization');
  if (!$auth || !preg_match('/Bearer\s(\S+)/', $auth, $matches)) {
    return new WP_Error('missing_token', 'Authorization bearer token is required.', ['status' => 401]);
  }

  try {
    $payload = ll706_jwt_decode($matches[1]);
  } catch (Exception $e) {
    return new WP_Error('invalid_token', 'The provided token is invalid.', ['status' => 401]);
  }

  $opts = ll706_auth_api_get_options();
  if ((int) ($payload['ver'] ?? 0) !== (int) $opts['token_version']) {
    return new WP_Error('invalidated', 'The provided token has been invalidated.', ['status' => 401]);
  }

  $user_id = isset($payload['data']['user_id']) ? (int) $payload['data']['user_id'] : 0;
  if ($user_id < 1 || !get_user_by('id', $user_id)) {
    return new WP_Error('invalid_user', 'The user for this token could not be found.', ['status' => 401]);
  }

  if (!ll706_auth_api_is_user_approved($user_id)) {
    return new WP_Error('access_blocked', 'App access for this user has been blocked.', ['status' => 403]);
  }

  if (!empty($payload['stay_signed_in']) && !ll706_auth_api_user_stays_signed_in($user_id)) {
    return new WP_Error('invalidated', 'Stay Signed In was disabled for this user.', ['status' => 401]);
  }

  return $payload;
}

/**
 * =====================================================
 * LOGIN + ME
 * =====================================================
 */
function ll706_auth_login(WP_REST_Request $req) {
  $opts = ll706_auth_api_get_options();

  $plugin_lockout = ll706_auth_api_get_plugin_lockout();
  if (is_array($plugin_lockout)) {
    return ll706_auth_api_lockout_response($plugin_lockout);
  }

  $wordfence_lockout = ll706_auth_api_get_wordfence_lockout();
  if (is_array($wordfence_lockout)) {
    return ll706_auth_api_lockout_response($wordfence_lockout);
  }

  $raw_username = trim((string) wp_unslash($req->get_param('username')));
  $password     = (string) wp_unslash($req->get_param('password'));

  if ($raw_username === '' || $password === '') {
    return ll706_auth_api_json_error(
      'missing_credentials',
      'Username and password are required.',
      400
    );
  }

  // Allow login by email OR username (hardened)
  $username = $raw_username;
  if (is_email($username)) {
    $user_obj = get_user_by('email', $username);

    if (!$user_obj) {
      $attempt_state = ll706_auth_api_record_login_failure();
      if (!empty($attempt_state['lockout_until_ts']) && $attempt_state['lockout_until_ts'] > time()) {
        return ll706_auth_api_lockout_response(ll706_auth_api_get_plugin_lockout());
      }

      return ll706_auth_api_json_error(
        'invalid_credentials',
        'Invalid username or password.',
        401,
        ll706_auth_api_login_attempt_counts($attempt_state)
      );
    }

    $username = $user_obj->user_login;
  }

  $user = wp_authenticate($username, $password);

  if (is_wp_error($user)) {
    $attempt_state = ll706_auth_api_record_login_failure();

    $wordfence_lockout = ll706_auth_api_get_wordfence_lockout();
    if (is_array($wordfence_lockout)) {
      return ll706_auth_api_lockout_response(array_merge(
        $wordfence_lockout,
        ll706_auth_api_login_attempt_counts($attempt_state, true)
      ));
    }

    if (!empty($attempt_state['lockout_until_ts']) && $attempt_state['lockout_until_ts'] > time()) {
      return ll706_auth_api_lockout_response(ll706_auth_api_get_plugin_lockout());
    }

    return ll706_auth_api_json_error(
      'invalid_credentials',
      'Invalid username or password.',
      401,
      ll706_auth_api_login_attempt_counts($attempt_state)
    );
  }

  ll706_auth_api_clear_login_attempts();

  $approval_meta_key = $opts['approved_meta_key'];

  // Administrators are always approved
  if (in_array('administrator', (array) $user->roles, true)) {
      update_user_meta($user->ID, $approval_meta_key, 1);
  } else {
      if (!ll706_auth_api_is_user_approved($user->ID)) {
          return ll706_auth_api_json_error(
              'not_approved',
              'Your account is pending approval.',
              403
          );
      }
  }

  return ll706_auth_api_issue_token_for_user($user);
}

function ll706_auth_api_issue_token_for_user(WP_User $user, $record_login = true) {
  $opts = ll706_auth_api_get_options();
  $role = $user->roles[0] ?? 'subscriber';
  $stay_signed_in = ll706_auth_api_user_stays_signed_in($user->ID);
  $ttl = ll706_auth_api_session_ttl($role, $opts, $stay_signed_in);

  $now = time();
  $payload = [
    'iss' => get_site_url(),
    'iat' => $now,
    'exp' => $now + $ttl,
    'ver' => $opts['token_version'],
    'stay_signed_in' => $stay_signed_in,
    'data'=>[
      'user_id'=>$user->ID,
      'username'=>$user->user_login,
      'name'=>$user->display_name,
      'email'=>$user->user_email,
      'role'=>$role,
      'local'=>$opts['local_value'],
      'approved'=>true
    ]
  ];

  // Fetch Ultimate Member profile fields (read-only) as in /me
  $meta = get_user_meta($user->ID);

  // Ultimate Member profile fields (READ-ONLY)
  $payload['data']['first_name']   = $meta['first_name'][0] ?? null;
  $payload['data']['last_name']    = $meta['last_name'][0] ?? null;
  $payload['data']['email']        = $user->user_email;
  $payload['data']['username']     = $user->user_login;

  $payload['data']['address']      = $meta['Address'][0] ?? null;
  $payload['data']['city']         = $meta['Address_10'][0] ?? null;
  $payload['data']['state_zip']    = $meta['Address_10_11'][0] ?? null;
  $payload['data']['zip']          = $meta['Address_10_11_16'][0] ?? null;

  $payload['data']['local_number'] = $meta['LodgeNumber'][0] ?? null;

  // Employee number (explicitly excluded from app use)
  // $payload['data']['employee_number'] = $meta['cardNumber_12'][0] ?? null;

  // Contact fields (allowed)
  // Mobile phone
  $payload['data']['phone'] =
    $meta['phone_number_17'][0]
    ?? null;

  // Home phone
  $payload['data']['home_phone'] =
    $meta['phone_number'][0]
    ?? null;

  $payload['data']['card_number']  = $meta['cardNumber'][0] ?? null;
  $payload['data']['email_opt_in'] = !empty($meta['EmailOptin'][0]);
  $payload['data']['seniority_date'] =
    $meta['Seniority_Date'][0]
    ?? ($meta['SeniorityDate'][0] ?? ($meta['seniority_date'][0] ?? null));

  if ($record_login) {
    ll706_auth_api_record_login($user, $role, $payload['exp'], $opts['token_version'], $stay_signed_in);
  }

  return new WP_REST_Response([
    'ok'=>true,
    'token'=>ll706_jwt_encode($payload),
    'expires_at'=>$payload['exp'],
    'user'=>$payload['data']
  ],200);
}

/**
 * =====================================================
 * REGISTER (Pending Approval)
 * =====================================================
 */
function ll706_auth_register(WP_REST_Request $req) {
  $opts = ll706_auth_api_get_options();

  // Validate required fields (matches iOS RegistrationView)
  $required = [
    'username',
    'password',
    'email',
    'first_name',
    'last_name',
    'local_number',
    'email_opt_in',
  ];

  foreach ($required as $field) {
    $val = $req->get_param($field);
    if ($val === null || $val === '') {
      return new WP_REST_Response([
        'ok' => false,
        'error' => 'missing_fields',
        'message' => "Missing required field: {$field}"
      ], 400);
    }
  }

  $username = sanitize_user(wp_unslash((string) $req->get_param('username')), true);
  $email    = sanitize_email(wp_unslash((string) $req->get_param('email')));
  $password = (string) wp_unslash($req->get_param('password'));

  if (username_exists($username) || email_exists($email)) {
    return new WP_REST_Response([
      'ok' => false,
      'error' => 'user_exists',
      'message' => 'An account with this username or email already exists.'
    ], 409);
  }

  $user_id = wp_create_user($username, $password, $email);
  if (is_wp_error($user_id)) {
    return new WP_REST_Response([
      'ok' => false,
      'error' => 'create_failed',
      'message' => $user_id->get_error_message()
    ], 500);
  }

  // Set base role + LL706 approval flag
  $user = get_user_by('id', $user_id);
  $user->set_role('subscriber');
  update_user_meta($user_id, $opts['approved_meta_key'], 0);

  // Core WP profile
  wp_update_user([
    'ID'         => $user_id,
    'first_name' => sanitize_text_field(wp_unslash($req->get_param('first_name'))),
    'last_name'  => sanitize_text_field(wp_unslash($req->get_param('last_name'))),
  ]);

  // Normalize email opt-in
  $email_opt_in = in_array(
    strtolower((string) wp_unslash($req->get_param('email_opt_in'))),
    ['1','true','yes','on'],
    true
  ) ? '1' : '0';

  // Ultimate Member profile meta (REST-safe)
  $meta_map = [
    'Address'          => 'address',
    'Address_10'       => 'city',
    'Address_10_11'    => 'state',
    'Address_10_11_16' => 'zip',
    'LodgeNumber'      => 'local_number',
    'phone_number'     => 'home_phone',
    'phone_number_17'  => 'cellPhone',
    'cardNumber'       => 'cardNumber',
    'cardNumber_12'    => 'employeeNumber',
    'Seniority_Date'   => 'seniority_date',
  ];

  foreach ($meta_map as $meta_key => $param) {
    if ($req->get_param($param) !== null) {
      update_user_meta(
        $user_id,
        $meta_key,
        sanitize_text_field(wp_unslash($req->get_param($param)))
      );
    }
  }

  update_user_meta($user_id, 'EmailOptin', $email_opt_in);

  // Force Ultimate Member Pending Review (UM expects specific status strings)
  // Using UM's canonical value prevents the admin UI from showing "undefined".
  $um_pending = 'awaiting_admin_review';
  update_user_meta($user_id, 'account_status', $um_pending);
  update_user_meta($user_id, 'um_account_status', $um_pending);
  // Extra compatibility keys (harmless if UM ignores them)
  update_user_meta($user_id, 'um_user_account_status', $um_pending);
  update_user_meta($user_id, 'um_account_status_cache', $um_pending);

  /**
   * Registration hook (automation, notifications, roster sync)
   */
  do_action('ll706_user_registered', [
    'user_id'      => $user_id,
    'username'     => $username,
    'email'        => $email,
    'email_opt_in' => $email_opt_in,
  ]);

  // =====================================================
  // Notify Ultimate Member (email + workflows)
  // =====================================================
  if ( function_exists('um_fetch_user') ) {
    um_fetch_user($user_id);

    /**
     * Trigger UM registration flow
     */
    do_action('um_after_user_register', $user_id);

    /**
     * Explicitly notify UM the user is pending admin review
     */
    do_action('um_after_user_is_pending', $user_id);
  }

  return new WP_REST_Response([
    'ok'      => true,
    // Keep app-facing status stable
    'status'  => 'pending',
    // Also return the UM status we set (useful for debugging; app should ignore unknown fields)
    'um_status' => $um_pending,
    'message' => 'Registration submitted. Pending administrator approval.'
  ], 200);
}

/** Optional app-open renewal for future clients; existing clients keep their fixed token. */
function ll706_auth_api_renew_session(WP_REST_Request $req) {
  $payload = ll706_auth_get_current_user_from_request($req);
  if (is_wp_error($payload)) {
    return ll706_auth_error_response($payload);
  }

  $user_id = (int) $payload['data']['user_id'];
  if (!ll706_auth_api_user_stays_signed_in($user_id)) {
    return ll706_auth_api_json_error('stay_signed_in_disabled', 'Stay Signed In is not enabled for this user.', 403);
  }

  if (!ll706_auth_api_renewal_due($payload['exp'])) {
    ll706_auth_api_record_app_open($user_id);
    return new WP_REST_Response([
      'ok' => true,
      'renewed' => false,
      'expires_at' => (int) $payload['exp'],
    ], 200);
  }

  $user = get_user_by('id', $user_id);
  if (!$user instanceof WP_User) {
    return ll706_auth_api_json_error('invalid_user', 'The user for this token could not be found.', 401);
  }
  $issued = ll706_auth_api_issue_token_for_user($user, false)->get_data();
  ll706_auth_api_record_app_open($user_id, (int) $issued['expires_at']);

  return new WP_REST_Response([
    'ok' => true,
    'renewed' => true,
    'token' => $issued['token'],
    'expires_at' => $issued['expires_at'],
  ], 200);
}

function ll706_auth_me(WP_REST_Request $req) {
  $payload = ll706_auth_get_current_user_from_request($req);
  if (is_wp_error($payload)) {
    return ll706_auth_error_response($payload);
  }

  $user_id = intval($payload['data']['user_id']);
  ll706_auth_api_record_app_open($user_id);
  $meta = get_user_meta($user_id);

  // Base identity from token
  $user = $payload['data'];

  // Ultimate Member profile fields (READ-ONLY)
  $user['first_name']   = $meta['first_name'][0] ?? null;
  $user['last_name']    = $meta['last_name'][0] ?? null;
  $user['email']        = $user['email'] ?? null;
  $user['username']     = $user['username'] ?? null;

  $user['address']      = $meta['Address'][0] ?? null;
  $user['city']         = $meta['Address_10'][0] ?? null;
  $user['state_zip']    = $meta['Address_10_11'][0] ?? null;
  $user['zip']          = $meta['Address_10_11_16'][0] ?? null;

  $user['local_number'] = $meta['LodgeNumber'][0] ?? null;

  // Employee number intentionally excluded
  // $user['employee_number'] = $meta['cardNumber_12'][0] ?? null;

  // Contact fields (allowed)
  // Mobile phone
  $user['phone'] =
    $meta['phone_number_17'][0]
    ?? null;

  // Home phone
  $user['home_phone'] =
    $meta['phone_number'][0]
    ?? null;

  $user['card_number']  = $meta['cardNumber'][0] ?? null;
  $user['email_opt_in'] = !empty($meta['EmailOptin'][0]);
  $user['seniority_date'] =
    $meta['Seniority_Date'][0]
    ?? ($meta['SeniorityDate'][0] ?? ($meta['seniority_date'][0] ?? null));

  return new WP_REST_Response([
    'ok' => true,
    'user' => $user,
    'expires_at' => $payload['exp']
  ], 200);
}

/**
 * Read-only roster proxy for authenticated AskBruno clients.
 * Supabase remains the source of truth; the service-role credential stays on
 * the WordPress server and is never shipped to the app.
 */
function ll706_auth_seniority_roster_get(WP_REST_Request $req) {
  $supabase_url = defined('LL706_SUPABASE_URL')
    ? trim((string) LL706_SUPABASE_URL)
    : trim((string) getenv('LL706_SUPABASE_URL'));
  $service_key = defined('LL706_SUPABASE_SERVICE_ROLE_KEY')
    ? trim((string) LL706_SUPABASE_SERVICE_ROLE_KEY)
    : trim((string) getenv('LL706_SUPABASE_SERVICE_ROLE_KEY'));

  if ($supabase_url === '' || $service_key === '') {
    $opts = ll706_auth_api_get_options();
    $supabase_url = $supabase_url !== '' ? $supabase_url : trim((string) ($opts['supabase_url'] ?? ''));
    $service_key = $service_key !== '' ? $service_key : trim((string) ($opts['supabase_service_role_key'] ?? ''));
  }

  if ($supabase_url === '' || $service_key === '') {
    return new WP_Error(
      'roster_backend_not_configured',
      'The seniority roster service is not configured.',
      ['status' => 503]
    );
  }

  $endpoint = rtrim($supabase_url, '/') . '/rest/v1/askbruno_seniority_roster';
  $endpoint = add_query_arg([
    'select' => 'id,list_number,seniority_date,employee,first_name_initial,middle_name_initial,active_number,journeyman_status',
    'list_number' => 'not.is.null',
    'employee' => 'not.is.null',
    'order' => 'id.asc',
  ], $endpoint);

  $response = wp_remote_get($endpoint, [
    'timeout' => 20,
    'headers' => [
      'apikey' => $service_key,
      'Authorization' => 'Bearer ' . $service_key,
      'Accept' => 'application/json',
    ],
  ]);

  if (is_wp_error($response)) {
    return new WP_Error(
      'roster_backend_unavailable',
      'The seniority roster is temporarily unavailable.',
      ['status' => 503]
    );
  }

  $status = (int) wp_remote_retrieve_response_code($response);
  $body = json_decode(wp_remote_retrieve_body($response), true);

  if ($status < 200 || $status >= 300 || !is_array($body)) {
    return new WP_Error(
      'roster_backend_error',
      'The seniority roster could not be loaded.',
      ['status' => 503]
    );
  }

  return new WP_REST_Response([
    'ok' => true,
    'rows' => array_values(array_filter($body, static function ($row) {
      return is_array($row)
        && isset($row['list_number'])
        && isset($row['employee']);
    })),
  ], 200);
}

function ll706_auth_normalize_bool($value) {
  if (is_bool($value)) {
    return $value;
  }

  if (is_numeric($value)) {
    return (int) $value === 1;
  }

  $normalized = strtolower(trim((string) $value));
  return in_array($normalized, ['1', 'true', 'yes', 'on'], true);
}

function ll706_auth_work_log_reminder_default_timezone() {
  $timezone = function_exists('wp_timezone_string') ? wp_timezone_string() : '';
  return is_string($timezone) && $timezone !== '' ? $timezone : 'UTC';
}

function ll706_auth_work_log_reminder_defaults() {
  return [
    'enabled'  => false,
    'days'     => [],
    'time'     => '17:00',
    'timezone' => ll706_auth_work_log_reminder_default_timezone(),
  ];
}

function ll706_auth_work_log_reminder_is_valid_timezone($timezone) {
  if ($timezone === 'UTC' || in_array($timezone, DateTimeZone::listIdentifiers(), true)) {
    return true;
  }

  return (bool) preg_match('/^[+-](?:0\d|1[0-4]):[0-5]\d$/', $timezone);
}

function ll706_auth_work_log_reminder_normalize($settings) {
  $defaults = ll706_auth_work_log_reminder_defaults();
  $settings = is_array($settings) ? $settings : [];
  $days = isset($settings['days']) && is_array($settings['days']) ? $settings['days'] : [];
  $allowed_days = ['sun', 'mon', 'tue', 'wed', 'thu', 'fri', 'sat'];

  $days = array_values(array_unique(array_filter(array_map(
    static function ($day) {
      return sanitize_key((string) $day);
    },
    $days
  ), static function ($day) use ($allowed_days) {
    return in_array($day, $allowed_days, true);
  })));

  $time = isset($settings['time']) ? sanitize_text_field((string) $settings['time']) : $defaults['time'];
  if (!preg_match('/^(?:[01]\d|2[0-3]):[0-5]\d$/', $time)) {
    $time = $defaults['time'];
  }

  $timezone = isset($settings['timezone']) ? sanitize_text_field((string) $settings['timezone']) : $defaults['timezone'];
  if (!ll706_auth_work_log_reminder_is_valid_timezone($timezone)) {
    $timezone = $defaults['timezone'];
  }

  return [
    'enabled'  => !empty($settings['enabled']),
    'days'     => $days,
    'time'     => $time,
    'timezone' => $timezone,
  ];
}

function ll706_auth_work_log_reminder_get_settings($user_id) {
  return ll706_auth_work_log_reminder_normalize(
    get_user_meta((int) $user_id, LL706_WORK_LOG_REMINDER_META_KEY, true)
  );
}

function ll706_auth_work_log_reminder_get(WP_REST_Request $req) {
  $payload = ll706_auth_get_current_user_from_request($req);
  if (is_wp_error($payload)) {
    return ll706_auth_error_response($payload);
  }

  $user_id = (int) $payload['data']['user_id'];
  return new WP_REST_Response([
    'ok' => true,
    'reminder' => ll706_auth_work_log_reminder_get_settings($user_id),
  ], 200);
}

function ll706_auth_work_log_reminder_update(WP_REST_Request $req) {
  $payload = ll706_auth_get_current_user_from_request($req);
  if (is_wp_error($payload)) {
    return ll706_auth_error_response($payload);
  }

  $user_id = (int) $payload['data']['user_id'];
  $settings = ll706_auth_work_log_reminder_get_settings($user_id);

  foreach (['enabled', 'days', 'time', 'timezone'] as $key) {
    if ($req->has_param($key)) {
      $settings[$key] = $req->get_param($key);
    }
  }

  if ($req->has_param('enabled')) {
    $settings['enabled'] = ll706_auth_normalize_bool($settings['enabled']);
  }

  if (!isset($settings['days']) || !is_array($settings['days'])) {
    return ll706_auth_error_response(new WP_Error(
      'invalid_reminder_days',
      'days must be an array containing sun, mon, tue, wed, thu, fri, or sat.',
      ['status' => 400]
    ));
  }

  $allowed_days = ['sun', 'mon', 'tue', 'wed', 'thu', 'fri', 'sat'];
  foreach ($settings['days'] as $day) {
    if (!in_array(sanitize_key((string) $day), $allowed_days, true)) {
      return ll706_auth_error_response(new WP_Error(
        'invalid_reminder_day',
        'Each reminder day must be sun, mon, tue, wed, thu, fri, or sat.',
        ['status' => 400]
      ));
    }
  }

  if ($req->has_param('time') && !preg_match('/^(?:[01]\d|2[0-3]):[0-5]\d$/', (string) $settings['time'])) {
    return ll706_auth_error_response(new WP_Error(
      'invalid_reminder_time',
      'time must use 24-hour HH:MM format.',
      ['status' => 400]
    ));
  }

  if ($req->has_param('timezone') && !ll706_auth_work_log_reminder_is_valid_timezone((string) $settings['timezone'])) {
    return ll706_auth_error_response(new WP_Error(
      'invalid_reminder_timezone',
      'timezone must be a valid IANA timezone or UTC offset.',
      ['status' => 400]
    ));
  }

  $settings = ll706_auth_work_log_reminder_normalize($settings);

  if ($settings['enabled'] && empty($settings['days'])) {
    return ll706_auth_error_response(new WP_Error(
      'invalid_reminder_schedule',
      'At least one day is required when the work-log reminder is enabled.',
      ['status' => 400]
    ));
  }

  update_user_meta($user_id, LL706_WORK_LOG_REMINDER_META_KEY, $settings);

  return new WP_REST_Response([
    'ok' => true,
    'reminder' => $settings,
  ], 200);
}

function ll706_auth_sanitize_text_list($value) {
  if ($value === null || $value === '') {
    return [];
  }

  if (!is_array($value)) {
    $value = [$value];
  }

  $sanitized = [];
  foreach ($value as $item) {
    if (is_array($item) || is_object($item)) {
      continue;
    }

    $text = sanitize_text_field(wp_unslash((string) $item));
    if ($text !== '') {
      $sanitized[] = $text;
    }
  }

  return array_values(array_unique($sanitized));
}

function ll706_auth_allowed_follow_up_colors() {
  return ['red', 'orange', 'yellow', 'green', 'blue', 'purple'];
}

function ll706_auth_sanitize_follow_up_color($value) {
  if ($value === null || is_array($value) || is_object($value)) {
    return null;
  }

  $color = strtolower(sanitize_text_field(wp_unslash((string) $value)));
  return in_array($color, ll706_auth_allowed_follow_up_colors(), true) ? $color : null;
}

function ll706_auth_sanitize_work_log_item($item) {
  if (is_scalar($item)) {
    $label = sanitize_text_field(wp_unslash((string) $item));
    return $label !== '' ? ['label' => $label, 'follow_up_color' => null] : null;
  }

  if (!is_array($item)) {
    return null;
  }

  $normalized_item = [];
  $follow_up_color = null;

  foreach ($item as $key => $value) {
    $clean_key = sanitize_key((string) $key);
    if ($clean_key === '') {
      continue;
    }

    if ($clean_key === 'follow_up_color') {
      $follow_up_color = ll706_auth_sanitize_follow_up_color($value);
      continue;
    }

    if (is_bool($value) || is_numeric($value)) {
      $normalized_item[$clean_key] = $value;
    } elseif (is_string($value)) {
      $normalized_item[$clean_key] = sanitize_text_field(wp_unslash($value));
    } elseif (is_array($value)) {
      $normalized_item[$clean_key] = ll706_auth_sanitize_text_list($value);
    }
  }

  if (empty($normalized_item) && $follow_up_color === null) {
    return null;
  }

  $normalized_item['follow_up_color'] = $follow_up_color;

  return $normalized_item;
}

function ll706_auth_format_work_log_item($item) {
  $normalized_item = ll706_auth_sanitize_work_log_item($item);
  if ($normalized_item === null) {
    return null;
  }

  if (!array_key_exists('follow_up_color', $normalized_item)) {
    $normalized_item['follow_up_color'] = null;
  }

  return $normalized_item;
}

function ll706_auth_normalize_work_log_shift($shift) {
  $shift = sanitize_text_field(wp_unslash((string) $shift));
  if ($shift === '') {
    return '';
  }

  $normalized = strtolower(trim($shift));
  $map = [
    '1' => '1st',
    '1st' => '1st',
    'first' => '1st',
    '2' => '2nd',
    '2nd' => '2nd',
    'second' => '2nd',
    '3' => '3rd',
    '3rd' => '3rd',
    'third' => '3rd',
  ];

  return $map[$normalized] ?? substr($shift, 0, 20);
}

function ll706_auth_validate_work_log_payload(WP_REST_Request $req, $entry_uuid = null) {
  $work_date = sanitize_text_field(wp_unslash((string) $req->get_param('work_date')));
  $shift = ll706_auth_normalize_work_log_shift($req->get_param('shift'));
  $supervisor = $req->get_param('supervisor');
  $notes = $req->get_param('notes');
  $worked_with = $req->get_param('worked_with');
  $work_items = $req->get_param('work_items');

  if ($entry_uuid === null) {
    $entry_uuid = sanitize_text_field(wp_unslash((string) $req->get_param('entry_uuid')));
    if ($entry_uuid === '') {
      $entry_uuid = wp_generate_uuid4();
    }
  }

  if (!preg_match('/^[a-zA-Z0-9-]{1,36}$/', $entry_uuid)) {
    return new WP_Error('invalid_entry_uuid', 'A valid entry UUID is required.', ['status' => 400]);
  }

  if ($work_date === '' || !preg_match('/^\d{4}-\d{2}-\d{2}$/', $work_date)) {
    return new WP_Error('invalid_work_date', 'work_date must use YYYY-MM-DD format.', ['status' => 400]);
  }

  $date = DateTime::createFromFormat('Y-m-d', $work_date);
  if (!$date || $date->format('Y-m-d') !== $work_date) {
    return new WP_Error('invalid_work_date', 'work_date must be a valid calendar date.', ['status' => 400]);
  }

  if ($shift === '') {
    return new WP_Error('invalid_shift', 'shift is required.', ['status' => 400]);
  }

  if (!is_array($work_items) || empty($work_items)) {
    return new WP_Error('invalid_work_items', 'work_items must be a non-empty array.', ['status' => 400]);
  }

  $normalized_work_items = [];
  foreach ($work_items as $item) {
    $normalized_item = ll706_auth_sanitize_work_log_item($item);
    if ($normalized_item !== null) {
      $normalized_work_items[] = $normalized_item;
    }
  }

  if (empty($normalized_work_items)) {
    return new WP_Error('invalid_work_items', 'work_items must include at least one usable item.', ['status' => 400]);
  }

  return [
    'entry_uuid'  => $entry_uuid,
    'work_date'   => $work_date,
    'shift'       => $shift,
    'doubled'     => ll706_auth_normalize_bool($req->get_param('doubled')) ? 1 : 0,
    'supervisor'  => $supervisor !== null ? sanitize_textarea_field(wp_unslash((string) $supervisor)) : null,
    'worked_with' => wp_json_encode(ll706_auth_sanitize_text_list($worked_with)),
    'notes'       => $notes !== null ? sanitize_textarea_field(wp_unslash((string) $notes)) : null,
    'work_items'  => wp_json_encode(array_values($normalized_work_items)),
  ];
}

function ll706_auth_format_work_log_row($row) {
  if (!is_array($row)) {
    return [];
  }

  $worked_with = json_decode($row['worked_with'] ?? '[]', true);
  $work_items = json_decode($row['work_items'] ?? '[]', true);
  $formatted_work_items = [];
  if (is_array($work_items)) {
    foreach ($work_items as $item) {
      $formatted_item = ll706_auth_format_work_log_item($item);
      if ($formatted_item !== null) {
        $formatted_work_items[] = $formatted_item;
      }
    }
  }

  return [
    'entry_uuid'  => (string) ($row['entry_uuid'] ?? ''),
    'work_date'   => (string) ($row['work_date'] ?? ''),
    'shift'       => ll706_auth_normalize_work_log_shift($row['shift'] ?? ''),
    'doubled'     => !empty($row['doubled']),
    'supervisor'  => isset($row['supervisor']) ? (string) $row['supervisor'] : null,
    'worked_with' => is_array($worked_with) ? $worked_with : [],
    'notes'       => isset($row['notes']) ? (string) $row['notes'] : null,
    'work_items'  => $formatted_work_items,
    'created_at'  => $row['created_at'] ?? null,
    'updated_at'  => $row['updated_at'] ?? null,
    'deleted_at'  => $row['deleted_at'] ?? null,
  ];
}

function ll706_auth_get_formatted_work_log_entry($user_id, $entry_uuid) {
  global $wpdb;

  $table = ll706_auth_work_logs_table_name();
  $row = $wpdb->get_row(
    $wpdb->prepare(
      "SELECT * FROM {$table} WHERE user_id = %d AND entry_uuid = %s AND deleted_at IS NULL LIMIT 1",
      (int) $user_id,
      (string) $entry_uuid
    ),
    ARRAY_A
  );

  if (!$row) {
    return null;
  }

  return ll706_auth_format_work_log_row($row);
}

function ll706_auth_work_log_get(WP_REST_Request $req) {
  global $wpdb;

  $payload = ll706_auth_get_current_user_from_request($req);
  if (is_wp_error($payload)) {
    return ll706_auth_error_response($payload);
  }

  $user_id = (int) $payload['data']['user_id'];
  $table = ll706_auth_work_logs_table_name();
  $rows = $wpdb->get_results(
    $wpdb->prepare(
      "SELECT * FROM {$table} WHERE user_id = %d AND deleted_at IS NULL ORDER BY work_date DESC, created_at DESC",
      $user_id
    ),
    ARRAY_A
  );

  return new WP_REST_Response([
    'ok' => true,
    'entries' => array_map('ll706_auth_format_work_log_row', $rows ?: []),
  ], 200);
}

function ll706_auth_work_log_create(WP_REST_Request $req) {
  global $wpdb;

  $payload = ll706_auth_get_current_user_from_request($req);
  if (is_wp_error($payload)) {
    return ll706_auth_error_response($payload);
  }

  $entry = ll706_auth_validate_work_log_payload($req);
  if (is_wp_error($entry)) {
    return ll706_auth_error_response($entry);
  }

  $user_id = (int) $payload['data']['user_id'];
  $inserted = $wpdb->insert(
    ll706_auth_work_logs_table_name(),
    array_merge(['user_id' => $user_id], $entry),
    ['%d', '%s', '%s', '%s', '%d', '%s', '%s', '%s', '%s']
  );

  if ($inserted === false) {
    $status = strpos((string) $wpdb->last_error, 'Duplicate entry') !== false ? 409 : 500;
    $message = $status === 409 ? 'A work-log entry with this UUID already exists.' : 'Unable to create work-log entry.';
    return ll706_auth_error_response(new WP_Error('work_log_create_failed', $message, ['status' => $status]));
  }

  $formatted = ll706_auth_get_formatted_work_log_entry($user_id, $entry['entry_uuid']);
  if ($formatted === null) {
    return ll706_auth_error_response(new WP_Error('work_log_create_failed', 'Work-log entry was created but could not be loaded.', ['status' => 500]));
  }

  return new WP_REST_Response([
    'ok' => true,
    'entry' => $formatted,
  ], 201);
}

function ll706_auth_work_log_update(WP_REST_Request $req) {
  global $wpdb;

  $payload = ll706_auth_get_current_user_from_request($req);
  if (is_wp_error($payload)) {
    return ll706_auth_error_response($payload);
  }

  $entry_uuid = sanitize_text_field(wp_unslash((string) $req['entry_uuid']));
  $entry = ll706_auth_validate_work_log_payload($req, $entry_uuid);
  if (is_wp_error($entry)) {
    return ll706_auth_error_response($entry);
  }

  $user_id = (int) $payload['data']['user_id'];
  $table = ll706_auth_work_logs_table_name();
  $exists = $wpdb->get_var(
    $wpdb->prepare(
      "SELECT id FROM {$table} WHERE user_id = %d AND entry_uuid = %s AND deleted_at IS NULL LIMIT 1",
      $user_id,
      $entry_uuid
    )
  );

  if (!$exists) {
    return ll706_auth_error_response(new WP_Error('work_log_not_found', 'Work-log entry was not found.', ['status' => 404]));
  }

  $updated = $wpdb->update(
    $table,
    $entry,
    ['user_id' => $user_id, 'entry_uuid' => $entry_uuid, 'deleted_at' => null],
    ['%s', '%s', '%d', '%s', '%s', '%s', '%s'],
    ['%d', '%s', '%s']
  );

  if ($updated === false) {
    return ll706_auth_error_response(new WP_Error('work_log_update_failed', 'Unable to update work-log entry.', ['status' => 500]));
  }

  $formatted = ll706_auth_get_formatted_work_log_entry($user_id, $entry_uuid);
  if ($formatted === null) {
    return ll706_auth_error_response(new WP_Error('work_log_not_found', 'Work-log entry was not found after update.', ['status' => 404]));
  }

  return new WP_REST_Response([
    'ok' => true,
    'entry' => $formatted,
  ], 200);
}

function ll706_auth_work_log_delete(WP_REST_Request $req) {
  global $wpdb;

  $payload = ll706_auth_get_current_user_from_request($req);
  if (is_wp_error($payload)) {
    return ll706_auth_error_response($payload);
  }

  $user_id = (int) $payload['data']['user_id'];
  $entry_uuid = sanitize_text_field(wp_unslash((string) $req['entry_uuid']));
  return ll706_auth_photo_with_user_lock($user_id, function () use ($user_id, $entry_uuid) {
    global $wpdb;
    $deleted = $wpdb->update(
      ll706_auth_work_logs_table_name(),
      ['deleted_at' => current_time('mysql')],
      ['user_id' => $user_id, 'entry_uuid' => $entry_uuid, 'deleted_at' => null],
      ['%s'],
      ['%d', '%s', '%s']
    );

    if ($deleted === false) {
      return ll706_auth_error_response(new WP_Error('work_log_delete_failed', 'Unable to delete work-log entry.', ['status' => 500]));
    }

    if ($deleted === 0) {
      return ll706_auth_error_response(new WP_Error('work_log_not_found', 'Work-log entry was not found.', ['status' => 404]));
    }

    ll706_auth_photo_delete_for_entry($user_id, $entry_uuid);

    return new WP_REST_Response(['ok' => true], 200);
  });
}

/**
 * Sync Ultimate Member approval → App approval
 * When a user is approved in Ultimate Member,
 * automatically mark them approved for app login.
 */
add_action('um_after_user_is_approved', function ($user_id) {
    $opts = ll706_auth_api_get_options();

    update_user_meta(
        $user_id,
        $opts['approved_meta_key'],
        1
    );
});
