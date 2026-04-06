=== UltraGuard – Security Suite ===
Contributors: vikas_bhardwaj
Tags: security, firewall, malware scanner, login protection, two-factor authentication
Requires at least: 5.6
Tested up to: 6.9
Requires PHP: 8.1
Stable tag: 6.8.0
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Comprehensive WordPress security plugin with firewall, malware scanner, login protection, and cloud threat intelligence.

== Description ==

**UltraGuard** is a modular WordPress security plugin for site owners, developers, and agencies who want one place to manage site protection, monitoring, and cloud-assisted threat analysis.

The plugin includes local protection layers such as a firewall, malware scanning, login hardening, security headers, audit logging, and traffic monitoring. Some functionality is powered by the **UltraGuard Cloud** service at `ultraguard.net`, where security data is processed remotely and the results are returned to your WordPress dashboard.

= Core Features Included In This Plugin =

**Firewall (WAF)**
Web application firewall with IP and CIDR controls, rate limiting, attack-pattern matching, bot detection, and custom rules.

**Antivirus Scanner**
File scanning, malware signature checks, heuristic detection, WordPress core checksum verification, and quarantine workflows.

**Login Protection**
Brute-force defense, lockouts, secret login path support, and login event monitoring.

**Security Headers**
Configure CSP, HSTS, X-Frame-Options, Referrer-Policy, Permissions-Policy, and related headers from wp-admin.

**Audit Log**
Track logins, plugin changes, role changes, settings changes, and other security-relevant activity in one place.

**Traffic Monitoring**
View live request activity, blocked requests, IP trends, and security events from the admin dashboard.

**Cloud-Assisted Security Services**
Threat intelligence feeds, remote reputation checks, external uptime monitoring, cloud-assisted scan analysis, and related datasets are processed on UltraGuard servers and then synchronized back to the plugin.

= How UltraGuard Cloud Works =

UltraGuard Cloud is a legitimate external security service used to perform processing that happens on UltraGuard servers, not inside the plugin itself. Depending on the feature you enable, the service can:

* Process threat-intelligence feeds and return updated IP reputation, signatures, rules, and templates
* Perform remote reputation and blacklist checks
* Accept site security event telemetry and aggregate it into network intelligence
* Run external uptime and SSL checks
* Process cloud-assisted scan lookups and return verdicts to the plugin
* Build and return service-backed dashboard or reporting data

The plugin remains usable on its own, and cloud-powered features depend on the external service performing this remote work.

= Built for Developers & Agencies =

* PSR-4 autoloader with namespaced modules
* Modular architecture with isolated DB schema, AJAX, assets, and admin pages
* Server-Sent Events for real-time admin updates
* Native multisite/network support
* PHP 8.1+ codebase with typed properties and modern syntax

= Privacy =

UltraGuard does not sell or share user data.

This plugin can connect to external services when specific features are enabled or configured by the site owner.

== External Services ==

This plugin optionally connects to the following third-party external services. Each service is contacted only when the related feature is enabled or used by the site administrator.

= UltraGuard Cloud (`ultraguard.net`) =
Used for: Threat intelligence sync, firewall rule updates, malware signature updates, remote reputation checks, uptime/SSL monitoring, cloud-assisted scan analysis, and service-backed dashboard/reporting data.
Data sent: Site URL, site name, plugin version, WordPress version, PHP version, event telemetry related to enabled features, public IPs being checked or reported, and feature-specific metadata required to return the requested result.
Sync Status: Free sites receive cloud updates with a 1-day delay. Pro sites receive updates in real-time.
Terms of Use: https://ultraguard.net/terms
Privacy Policy: https://ultraguard.net/privacy

= WordPress.org Checksums API (`api.wordpress.org`) =
Used for: Verifying WordPress core file integrity during malware scans.
Data sent: Your WordPress version and locale.
Privacy Policy: https://wordpress.org/about/privacy/

= WPScan / Patchstack =
Used for: Vulnerability intelligence when vulnerability-related checks are enabled.
Data sent: Installed component metadata needed for vulnerability matching.
WPScan Terms: https://wpscan.com/terms-of-service/
WPScan Privacy Policy: https://wpscan.com/privacy-policy/
Patchstack Terms: https://patchstack.com/terms/
Patchstack Privacy Policy: https://patchstack.com/privacy-policy/

= ip-api.com =
Used for: IP geolocation lookups when country detection is enabled.
Data sent: IP address being geolocated.
Terms: https://ip-api.com/docs/legal
Privacy Policy: https://ip-api.com/docs/legal

= Google reCAPTCHA =
Used for: Bot protection on login or authentication screens when reCAPTCHA is enabled.
Data sent: Visitor interaction signals and IP address.
Terms of Use: https://policies.google.com/terms
Privacy Policy: https://policies.google.com/privacy

= Cloudflare Turnstile =
Used for: Bot protection when Turnstile is enabled.
Data sent: Visitor interaction signals required for challenge evaluation.
Terms of Use: https://www.cloudflare.com/terms/
Privacy Policy: https://www.cloudflare.com/privacypolicy/

= Slack / Custom Webhooks =
Used for: Sending notifications when the administrator configures a notification channel.
Data sent: Alert payloads chosen by the site owner, such as event type, timestamp, and site URL.
Slack Privacy Policy: https://slack.com/trust/privacy/privacy-policy

== Installation ==

= Automatic Installation =

1. Log in to your WordPress admin.
2. Navigate to **Plugins → Add New**.
3. Search for **UltraGuard**.
4. Click **Install Now**, then **Activate**.
5. Open **UltraGuard → Dashboard** to finish setup.

= Manual Installation =

1. Download the plugin ZIP from the WordPress Plugin Directory.
2. In your admin, go to **Plugins → Add New → Upload Plugin**.
3. Upload the ZIP file and click **Install Now**.
4. Activate the plugin.
5. Navigate to **UltraGuard → Dashboard**.

= Requirements =

* WordPress 5.6 or higher
* PHP 8.1 or higher
* PHP extensions: `json`, `curl`, `openssl`

== Frequently Asked Questions ==

= Will UltraGuard slow down my site? =

UltraGuard is designed for low overhead. Local protection runs inside WordPress, while cloud-assisted features offload remote processing to UltraGuard servers.

= Which features use the cloud service? =

Threat intelligence synchronization, remote reputation checks, external uptime/SSL monitoring, cloud-assisted scan analysis, and some service-backed reporting and dashboard datasets use UltraGuard Cloud at `ultraguard.net`.

= Is malware scan data stored locally? =

Yes. Local scan results, quarantine records, and plugin settings stay in your WordPress database. Specific cloud-assisted features may send limited feature-related data to UltraGuard Cloud so the remote service can process and return a result.

= Does UltraGuard support WordPress Multisite? =

Yes. UltraGuard supports multisite/network installations and can be network-activated.

= Can I use UltraGuard alongside other security plugins? =

Running multiple firewall-level plugins is usually not recommended because overlapping rules can cause conflicts.

= What PHP version is required? =

PHP 8.1 or higher is required.

== Screenshots ==

1. Security dashboard with module status and cloud sync health
2. Firewall controls and rule management
3. Antivirus scan results and quarantine tools
4. Live traffic monitoring
5. Login protection settings
6. Security headers configuration
7. Server intelligence and cloud sync controls
8. Compliance and reporting screens

== Changelog ==

= 6.7.3 =
* Updated the plugin for WordPress.org compliance by removing stale upgrade-lock messaging and documenting UltraGuard Cloud as an external processing service.
* Expanded the Server Intelligence UI and AJAX layer so newer cloud resources such as database patterns and cloud scan hashes can be fetched and monitored from wp-admin.
* Simplified module activation flows so built-in and uploaded modules no longer depend on legacy upgrade gating.

= 6.7.2 =
* Maintenance and compatibility fixes.

== Upgrade Notice ==

= 6.7.3 =
Improves WordPress.org compliance language and expands the cloud sync management flow.
