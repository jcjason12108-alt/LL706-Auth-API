=== LL706 Auth API ===
Contributors: Jason Cox
Tags: authentication, jwt, rest api, member approval
Requires at least: 6.0
Tested up to: 7.0
Requires PHP: 7.4
Stable tag: 0.9.35
License: GPL-2.0-or-later

WordPress login, manual approval, JWT auth, work-log, and mobile credential association for LL706 apps.

== Description ==

LL706 Auth API powers LL706 mobile and web app authentication with hardened login, membership approval, JSON Web Token authentication, login history, remote AskBruno dashboard and login information cards, member work-log endpoints, and Android/Apple credential association documents.

Administrators can enable Stay Signed In for individual users from Users, their profile, or Login History. Their next sign-in issues a fixed 30-day app token. A future app version can use the optional /session/renew endpoint to renew that token while it is still valid. Login History and CSV export include Last Seen, updated when the app checks /me on startup, at most once every five minutes. Other API activity does not update Last Seen. Login History can be sorted by Last Login or Last Seen in either direction.

Version 0.9.33 and later serves Apple's App Site Association document. After updating, deactivate the standalone IAMLL706 AASA plugin and confirm that `/.well-known/apple-app-site-association` still returns HTTP 200 and the expected JSON. If it returns 404, save Settings > Permalinks once to refresh rewrite rules. Once verified, the inactive standalone plugin can be deleted; it stores no site data.

== Changelog ==

= 0.9.35 =
* Added clickable Last Login and Last Seen sorting to Login History; users without Last Seen stay at the bottom.

= 0.9.34 =
* Added per-user administrator Stay Signed In control and fixed 30-day tokens on the next sign-in.
* Added an optional authenticated session renewal route for future app versions; current apps keep the fixed token.
* Added Last Seen from app startup session checks to Login History and CSV export.

= 0.9.33 =
* Serve Apple's App Site Association document after the standalone IAMLL706 AASA plugin is deactivated, preserving the same URL and JSON response.

= 0.9.27 =
* Expanded the separately keyed, read-only Work Log query route to accept any requested WordPress user ID and return active photo references. The route excludes deleted entries and photo bytes.

= 0.9.26 =
* Added a separate, read-only Work Log query route limited to one configured test member.

= 0.9.23 =
* Retained small photo deletion records so another device cannot restore a deleted photo.
* Serialized each member's photo uploads to enforce per-entry and per-member limits under simultaneous requests.

= 0.9.22 =
* Explained the single Work Log backup setting, private photo storage, member access, and deletion behavior in the admin Overview tab and GitHub README.
* Clarified that compatible AskBruno builds upload photos while older builds remain entry-only.

= 0.9.21 =
* Moved LL706 Auth API to its own top-level WordPress admin menu.
* Added private Work Log photo backup routes and a storage-health tab. Mobile apps must be updated separately to upload photos.

= 0.9.20 =
* Added authenticated Barstow LMIT weather lookup with a separate cache, historical backfill, and a daily refresh from Open-Meteo.
* Weather lookup uses the work date and fixed worksite; no member GPS or work-log contents are sent to Open-Meteo.

= 0.9.17 =
* Added administrator settings for the Supabase seniority roster connection.

= 0.9.16 =
* Added an authenticated seniority roster endpoint backed by the configured Supabase table.

== Installation ==

1. Upload the `ll706-auth-api` folder to `wp-content/plugins/`.
2. Activate LL706 Auth API from Plugins in the WordPress dashboard.
3. Open LL706 Auth API in the left admin menu to configure the JWT secret, approval meta key, dashboard form card, login information card, token lifetimes, and login log retention.
4. To enable photo uploads, create a private writable directory outside the web root, add `LL706_WORK_LOG_PHOTO_DIR` with its absolute path to protected PHP configuration, and include it in site backups.

== Frequently Asked Questions ==

= How are plugin updates delivered? =

Updates are checked from the `main` branch of `https://github.com/jcjason12108-alt/LL706-Auth-API/` using Plugin Update Checker.

= Does the updater support a GitHub token? =

Yes. Define `LL706_AUTH_API_GITHUB_TOKEN` as a PHP constant or environment variable and the updater will authenticate GitHub requests with it. The generic `PLUGIN_UPDATE_GITHUB_TOKEN` constant or environment variable is also supported as a fallback.

== Changelog ==

= 0.9.14 =
* Added authenticated `/work-log-reminder` GET and PUT endpoints for per-user reminder preferences.
* Store reminder preferences in one user-meta record without adding rows to the work-log table.

= 0.9.13 =
* Added a Check for Update button near the top of the plugin settings page.
* Added optional start and end scheduling for the Login Information Card.
* Added Transparent, Glass, and Solid Color card appearances with improved text contrast.
* Added a subtle text shadow for Transparent and Glass cards.
* Limited the news ticker to short single-paragraph messages; formatted multi-line messages now stay still automatically.

= 0.9.12 =
* Added an optional transparent background for the Login Information Card.
* Added a dark login-surface preview so transparent cards and their default white text can be reviewed before publishing.

= 0.9.11 =
* Added ready-to-use Quick Message presets to the Login Information Card settings.
* Presets fill the existing rich-text editor and remain editable before publishing.

= 0.9.10 =
* Replaced the manually scrollable Login Information Card option with an automatic right-to-left news ticker.
* Added Slow, Normal, and Fast ticker speed choices to the administrator settings and public /login-info response.

= 0.9.9 =
* Changed the Login Information Card background default to white and added an administrator-selectable background color.
* Added an optional scrollable card mode with a configurable 100-500 point/pixel maximum height.
* Added background and scrolling fields to the public /login-info response.

= 0.9.8 =
* Added a separate Login Information Card settings tab with a rich-text editor and saved-card preview.
* Added the public GET /wp-json/ll706/v1/login-info endpoint for supported AskBruno apps.
* Restricted login-card content to sanitized formatting and safe links, with scripts and embedded content removed.

= 0.9.7 =
* Recheck user approval on every authenticated REST request so blocking a user takes effect immediately.
* Updated the bundled Plugin Update Checker library from 5.6 to 5.7.

= 0.9.6 =
* Restored optional GitHub updater token support, preferring `LL706_AUTH_API_GITHUB_TOKEN` and falling back to `PLUGIN_UPDATE_GITHUB_TOKEN`.
* Updated WordPress compatibility metadata to 7.0.
* Tightened login/work-log table count queries to known plugin tables only.

= 0.9.5 =
* Version bump to verify the public GitHub updater path after removing updater authentication.

= 0.9.4 =
* Removed GitHub updater authentication for this public repository to avoid stale server tokens causing GitHub API 403 errors.

= 0.9.3 =
* Moved Dashboard Form Card settings into their own first admin tab.
* Split dashboard form settings into their own settings group so saving that tab cannot reset auth settings.

= 0.9.2 =
* Switched updater authentication to the plugin-specific `LL706_AUTH_API_GITHUB_TOKEN`.
* Stopped using the generic `PLUGIN_UPDATE_GITHUB_TOKEN` value so unrelated tokens cannot trigger GitHub API 403 errors.

= 0.9.1 =
* Added remote-controlled Ask Bruno dashboard form-card settings.
* Added public GET /wp-json/ll706/v1/dashboard-form configuration endpoint.
* Sanitized and validated dashboard form title, subtitle, button title, URL, audience, and update timestamp.

= 0.9.0 =
* Confirmed compatibility with WordPress 7.0 and PHP 7.4.
* Hardened authenticated REST route permission callbacks.
* Hardened admin profile access updates with nonce, capability, and state validation.
* Normalized settings input with wp_unslash before sanitization.

= 0.8.3 =
* Added Plugin Update Checker 5.6 for GitHub-based automatic updates.
* Configured branch-only update detection from the `main` branch.
* Added optional GitHub token support.

= 0.8.2 =
* Added login history retention, CSV export, and per-user work-log API support.
