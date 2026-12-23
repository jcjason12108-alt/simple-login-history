=== Simple Login History ===
Contributors: Jason Cox
Tags: login, history, audit, users
Requires at least: 5.8
Tested up to: 7.2
Requires PHP: 7.4
Stable tag: 1.2.11
License: GPL-2.0-or-later

Tracks WordPress login attempts, successful sessions, logout times, last seen timestamps, browser, OS, IP address, and user agent.

== Description ==

Simple Login History is a small local-only plugin for tracking user login activity without third-party services.

It records:

* User ID
* Username
* Role
* Browser
* Operating system
* IP address
* Timezone and country placeholders
* User agent
* Login time
* Logout time
* Last seen time
* Duration
* Login status
* Login source: WordPress or App
* Source filtering between WordPress and App logins
* App token status: Active, Expired, or Invalidated

The report is available in Login History in the WordPress admin menu.
Click a column heading to sort the stored fields. Blank values appear last, and equal values keep a stable order across pages. Duration is calculated when the report is shown and is not sortable.

Options are available in Login History > Settings:

* Enable or disable WordPress login tracking
* Enable or disable AskBruno app login tracking
* Store or hide IP addresses
* Track only selected roles
* Auto logout idle users after a chosen number of minutes
* Auto delete old records after a chosen number of days
* Send email alerts for successful and failed logins
* Choose comma, semicolon, or tab as the CSV export separator

== Installation ==

1. Upload the `simple-login-history` folder to `wp-content/plugins/`.
2. Activate Simple Login History in WordPress.
3. Open Login History in the WordPress admin menu.

== Notes ==

Country and timezone are intentionally left blank. Filling those fields accurately requires either a third-party GeoIP service or a local GeoIP database, which would add maintenance and privacy considerations.

IP addresses are taken from the connecting address (`REMOTE_ADDR`) by default. If the site uses a reverse proxy, this may show the proxy address. Configure the web server to restore the visitor IP only from authenticated, trusted proxy connections, or explicitly opt in to `CF-Connecting-IP` for a trusted proxy range:

`define( 'SLH_TRUSTED_PROXY_CIDRS', [ '203.0.113.10/32' ] );`

Replace the example range with the actual connecting proxy address or CIDR range. Configure this only after the origin rejects direct public traffic or authenticates its Cloudflare connection. The plugin ignores `X-Real-IP` and `X-Forwarded-For`; invalid or missing `CF-Connecting-IP` values fall back to `REMOTE_ADDR`. See Cloudflare's [visitor IP header trust guidance](https://developers.cloudflare.com/fundamentals/reference/http-headers/#trust-visitor-ip-headers).

== GitHub Updates ==

Automatic updates are powered by Plugin Update Checker and use the GitHub repository at https://github.com/jcjason12108-alt/simple-login-history.

If the repository is private, add a GitHub token with read access to the repository in wp-config.php:

`define( 'SLH_UPDATE_GITHUB_TOKEN', 'your-github-token' );`

`PLUGIN_UPDATE_GITHUB_TOKEN` is also accepted as a fallback when the plugin-specific token is not set.

== Changelog ==

= 1.2.11 =
* Use the connecting IP by default; accept `CF-Connecting-IP` only from explicitly configured trusted proxy ranges.

= 1.2.10 =
* Tested activation, login tracking, and report sorting on WordPress 7.2.
* Made Last Seen and other stored report fields sortable, with blank values last and stable pagination.
* Matched logout and Last Seen updates to both the user ID and session cookie.
* Added shared GitHub updater token fallback and an Update URI.

= 1.2.9 =
* Updated the bundled Plugin Update Checker library from 5.6 to 5.7.
* Hardened request unslashing and pagination output handling in the admin report.

= 1.2.8 =
* Verified WordPress 7.0 compatibility and PHP 7.4 support.

= 1.2.7 =
* Added GitHub update support with Plugin Update Checker.
* Added optional private repository token support.
* Updated WordPress compatibility metadata.
