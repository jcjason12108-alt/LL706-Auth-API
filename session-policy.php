<?php
/** Session lifetime and activity rules shared by login and renewal. */
if (!defined('ABSPATH')) exit;

function ll706_auth_api_session_ttl($role, array $opts, $stay_signed_in) {
  if ($stay_signed_in) return 30 * DAY_IN_SECONDS;

  if ($role === 'administrator') return (int) $opts['token_ttl_admin'];
  if ($role === 'executive_board' || $role === 'general_chairman') return (int) $opts['token_ttl_exec'];
  return (int) $opts['token_ttl_member'];
}

function ll706_auth_api_renewal_due($expires_at, $now = null) {
  $now = $now === null ? time() : (int) $now;
  return (int) $expires_at <= $now + 15 * DAY_IN_SECONDS;
}

function ll706_auth_api_last_seen_due($last_seen_at, $now = null) {
  $now = $now === null ? time() : (int) $now;
  return !$last_seen_at || $now - (int) $last_seen_at >= 5 * MINUTE_IN_SECONDS;
}
