=== WP Perf Shield ===
Contributors: menj
Author URI: https://github.com/menj
Tags: security, malware, scanner, hardening, remediation
Requires at least: 5.8
Tested up to: 6.8
Requires PHP: 7.4
Stable tag: 1.4.167
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Blocks wp-perf-analytics traffic-hijacking malware and renamed variants with activation blocking, scheduled scanning, forensics, hardening, and remediation tools.

== Description ==

WP Perf Shield is a focused WordPress security plugin built to detect and disrupt the wp-perf-analytics / session-manager malware family and related ClickFix render-hijacker variants such as native-render-toolkit, total-render-profiler, total-render-toolkit, pro-font-optimizer, site-speed-insights, advanced-asset-insights, page-seo-toolkit, starter-image-guard, auto-content-profiler, pro-cache-scanner, and total-database-optimizer.

It has grown well past that starting point. Detection now covers doorway kits, obfuscated packers, file-operation web shells that contain no executable code at all, PHP configuration files that switch hardening back off, cloaked injectors that hide from administrators and crawlers alike while serving content to ordinary visitors, payloads packaged to survive removal, and the self-propagating worm that re-drops them. Source is normalised before matching, so malware that splits its identifiers across concatenated fragments to defeat scanners is caught anyway.

Beyond scanning, the plugin records what happens on the site - sign-ins, account creation, role elevation, plugin and theme activity, uploads - grouping related activity into incidents with a cumulative risk score.

It combines real-time plugin activation blocking, hourly malware scanning, behavioural monitoring, a tamper-evident event log, one-click remediation actions, forensic reporting, and hardening helpers for common post-compromise cleanup tasks.

= Key features =

* Blocks known malicious plugin slugs and renamed plugin patterns from activation.
* Hard-bans WP File Manager and FileOrganizer: deleted permanently the first time they are found, with no quarantine copy, found by their real main file under any folder name, and their zip downloads refused for anything using the WordPress HTTP API.
* Removes a banned plugin from disk on the next request, quarantined first, and leaves a placeholder file where it was so a plain re-extract fails; counts every return, records who owns the files and emails you when it keeps coming back.
* Enforces a site-policy banned-plugins list, separate from malware blocking, for ordinary plugins you choose not to run (WP File Manager, FileOrganizer, FileBird and Protect Uploads by default): refused on upload and activation, and deactivated if already present.
* Checks plugin file hashes using built-in MD5 indicators and custom MD5/SHA-256 hashes.
* Scrubs blocked plugins from both normal active plugin lists and multisite network-active plugin lists.
* Detects wp-content drop-in persistence loaders that restore `mu-plugins/session-manager.php` from `wp_session_tokens_config`.
* Scans plugins, themes, uploads, cache directories, language directories, MU plugins, wp-login.php, wp-cron.php, wp-config.php, .htaccess, cron hooks, and suspicious database options.
* Runs an hourly scheduled scan and sends rate-limited email alerts for critical findings.
* Provides one-click cleanup actions for known credential harvesters, exfil files, malicious options, tampered wp-cron.php, suspicious users, attachments, plugin folders, and theme files.
* Detects and cleans known removable malware patterns from wp-config.php with a pre-write backup and clean-baseline reset.
* Includes forensic reporting for media uploads, admin accounts, plugin timestamps, theme tampering, option anomalies, PHP backdoors, and WordPress core file integrity.
* Includes hardening actions for wp-config.php constants, .htaccess marker blocks, transient cleanup, session invalidation, and auth salt rotation.
* Stores structured logs in a PHP-guarded file under wp-content/plugins/wp-perf-shield/logs.
* Uses a modern minimalist admin UI with rounded panels, gradient accents, and mobile-friendly layout behavior.
* Groups Settings into sub-tabs inside one form with a single Save button; the sections all display if JavaScript is off.
* Enqueues admin CSS and JavaScript from assets/css/admin.css and assets/js/admin.js.
* Auto-deletes confirmed malware artifacts by default, with a Settings tab control for detect-only operation.
* Auto-blocks IP addresses that attempt to upload known malware ZIPs or renamed ZIPs containing known malicious folders, hashes, or payload markers.
* Protects sign-in against brute-force and low-and-slow subnet rotation: per-address and per-range thresholds with escalating repeat-offender blocks, permanent bans for attempts on non-existent accounts, a manual permanent range ban, XML-RPC multicall stripping, and optional Akismet reputation input (a question only; nothing is reported to Akismet) — all without ever making the sign-in path wait on the network.
* Detects file-operation web shells by capability cluster - browsing, writing, deleting and uploading driven by raw request parameters - which contain no eval or shell_exec and so evade execution-focused scanning.
* Detects php.ini and .user.ini files that re-enable shell execution or remove open_basedir and disable_functions restrictions.
* Detects cloaked injectors that serve content to visitors while hiding from logged-in administrators and from search-engine, SEO and page-speed crawlers.
* Detects eval-free payload loaders: a blob decoded to a temporary file and included, a custom stream wrapper that decodes its own path, and dangerous calls assembled at runtime from named constants - including PHP hidden under a non-code file extension.
* Detects a compressed script printed as inline JavaScript only to visitors who are neither logged-in editors nor known crawlers.
* Detects and removes payloads packaged to survive removal: a plugin-shaped folder with no plugin header carrying an encrypted payload, and the empty suffixed folders left as landing pads for the next drop - each removed together with the wp_options entries it declares.
* Detects and removes the self-propagating worm behind the campaign (WP Link Helper): it re-drops payload folders, reinstalls itself from mu-plugins copies, and spreads to other sites on the same hosting account by creating temporary admins in their databases. Removed together with the wp_options state it uses to re-claim.
* Detects and removes command-execution web shells: a file that takes a command from the request and runs it through a chain of process-execution functions, even when the function names are hex-encoded, removing the whole folder when the shell is the only PHP file in a plugin folder, and only the file when it was planted inside a larger plugin or sits in mu-plugins.
* Detects payload split into chunks and disguised as image files (a .png that is really base64 text), staged payload folders with opaque data files under changing names, an installer endpoint guarded only by a hard-coded token, and plugins that plant bundled folders into mu-plugins.
* The Delete this path button quarantines instead of deleting permanently, clears the stored options of the worm or payload folder it removes and deactivates a removed plugin, so one click does what automatic remediation does.
* Normalises split-literal obfuscation before matching, so identifiers written as glued fragments are found and every existing indicator keeps working.
* Blocks outbound requests carrying WordPress session cookies to external hosts, and quarantines the files responsible.
* Optionally blocks external post creation, editing and deletion through the REST API and XML-RPC (the auto-blogging and doorway-spam injection route), allowing only genuine dashboard publishing; off by default.
* Records behaviour and groups related activity into incidents with cumulative risk scoring.
* Renders its own documentation inside wp-admin.
* Autoloads its classes, so an ordinary front-end page view parses a fraction of the codebase.
* Includes a Diagnostics tab for attack attempts, hostile IPs, clearances, scan outcomes, Source Trace timeline, and operational status.
* Records upload-pathway diagnostics and restricts ZIP uploads to trusted administrator upload routes.


Detection is described by technique rather than by malware name, because names change on every build and techniques do not: obfuscated and self-extracting payloads, identifiers spelled character by character to keep them out of the file, unauthenticated file managers, executable PHP in directories that should hold only data, configuration dropped to weaken the server, and credentials or session cookies being sent off-site. That last one is also blocked at runtime, before the request leaves.

Findings from a kit that plants the same file in many directories collapse into one entry listing every location, so an intrusion reads as one problem rather than a dozen.
== Installation ==

1. Upload the `wp-perf-shield` folder to `/wp-content/plugins/`.
2. Activate WP Perf Shield from the WordPress Plugins screen.
3. Open Tools > WP Perf Shield.
4. Run a manual scan from the Overview tab.
5. Review the Diagnostics, Forensics, Remediation, Hardening, Events, and Settings tabs as needed.

The plugin logs directory, `wp-content/plugins/wp-perf-shield/logs/`, must be writable by WordPress for event logging.

The PHP ZipArchive extension is recommended so WP Perf Shield can inspect inside renamed ZIP uploads before WordPress accepts them.

Additional project documentation is stored in the plugin `doc/` folder. The root `readme.txt` remains in place for WordPress plugin metadata.

== Frequently Asked Questions ==

= Is this a general-purpose antivirus plugin? =

No. WP Perf Shield is intentionally focused on known wp-perf-analytics / session-manager style malware, related backdoors, suspicious persistence options, and common post-compromise cleanup workflows.

= Does deactivating the plugin remove protection? =

Deactivation stops the normal plugin hooks and scheduled scan. The plugin intentionally does not remove protective artifacts that may need to survive deactivation unless removed through the admin UI or full uninstall.

= Where are logs stored? =

Security events are stored in `wp-content/plugins/wp-perf-shield/logs/events.php`. The file is PHP-guarded to prevent direct web exposure, and the log directory includes an `index.php` and `.htaccess` to block direct access.

= Can I add custom indicators? =

Yes. Use the Settings tab to add custom blocked slugs and custom MD5 or SHA-256 file hashes.

= Why does a banned plugin keep coming back? =

The ban stops every route WordPress itself uses: the installer, ZIP uploads, activation and the active-plugins list. A folder written straight onto disk by an FTP or SSH login, a deployment or backup restore, a staging sync, a site-management service or a dropper does not pass through any of them. WP Perf Shield removes a banned folder on the next request, leaves a placeholder file with the same name so a plain extract fails, counts each return and logs who owns the files compared with the web server's account. If the files are owned by a different account, WordPress did not write them. The plugin names the class of cause; finding the cause means checking logins, deployments, restores and syncs.

= What does the Delete this path button do? =

It moves the item into quarantine (restorable from Diagnostics), quarantines the options its own files identify, and deactivates a removed plugin. If quarantine is switched off in Settings it deletes permanently, and the confirmation says so.

= Does this support multisite? =

The blocker checks and scrubs both normal active plugins and network-active plugins. Site-specific behavior should still be tested in your own multisite environment before relying on it broadly.

= Can the plugin repair every infected file automatically? =

No. Some repairs require SSH, WP-CLI, SFTP, or hosting-panel access. The plugin provides manual commands and targeted actions where automatic cleanup would be unsafe.

== Screenshots ==

1. Overview with scan status, issue summary, readiness checks, and recent events.
2. Diagnostics tab with attack, clearance, scan, IP, Source Trace, and operational summaries.
3. Forensics report with trace data and manual SSH commands.
4. Remediation tab with targeted cleanup actions.
5. Hardening checklist for post-compromise security controls.
6. Events tab for the full retained security log.

== Changelog ==

= 1.4.167 =
The plugin's own release zip is no longer refused by its own upload guard, so it can be updated by uploading the zip in wp-admin.

= 1.4.166 =
Finds and removes PHP hidden inside picture files (a JPEG-headed backdoor that created administrators), refuses such uploads, removes blank PHP stubs in uploads, and stops treating a file that only lists malware indicators as malware. A theme signature hit removes the file, not the theme. Theme folders named with a timestamp are reported.

= 1.4.165 =
A theme or plugin that writes the error-page drop-ins can vouch for them by sha256 through the `wps_vouched_drop_ins` filter. The BMK theme does, so its themed 500, 503 and database pages are no longer listed as unknown drop-ins.

= 1.4.164 =
Automatic removal never takes the active theme folder. A signature match inside the active theme is now reported for review, with the single file offered for removal.

= 1.4.163 =
Other code on the site can add findings to the scan through the `wps_external_findings` filter. They are listed for review and never removed automatically.

= 1.4.162 =
A failed Akismet call (rejected key, rate limit) is no longer read as a clean verdict. Checked against Akismet 5.7.2.

= 1.4.161 =
The Akismet comment-check now carries every documented parameter the plugin can supply: blog, referrer, language, charset and the request's own headers, with cookies and credentials removed.

= 1.4.160 =
Stops sending blocked addresses to Akismet's submit-spam, at Akismet's request. The comment-check question that weighs block duration is unchanged.

= 1.4.159 =
Fixes from a third whole-codebase review. A truncated event log is now recorded as a signed break instead of being forgotten at the next event; a quarantine whose manifest cannot be written no longer deletes the only copy when the original path was refilled; the conditional option delete compares bytes and matches strings that look serialized; the bulk action says how many selected items it did not reach; a .git folder whose guard files cannot be written is reported as readable.

= 1.4.158 =
Your own plugins and themes are verified against your GitHub repositories: name your account under Settings, and every installed plugin or theme whose folder is a repository of yours is compared with it file by file (by git blob id). Files identical to the repository are never reported; a changed or added file still is. Themes are verifiable for the first time. Private repositories take an optional token.

= 1.4.157 =
Post provenance: every post and page saved through WordPress records the channel (Dashboard, REST, XML-RPC, WP-Cron, WP-CLI), the sign-in method including the application password's name, the address, the cron hook and the file that asked for the save, shown in a "Written via" column on the Posts and Pages lists. A file that should not be writing posts is named in red and logged. Posts newer than the update with no record were written straight into the database, and the scanner reports them. A checklist for posts you did not write is in the Docs tab.

= 1.4.156 =
Hardening from one site's October server logs. A plugin still being uploaded stays idle instead of crashing, and safe mode clears itself once the upload completes. A failed XML-RPC sign-in claiming to be Jetpack or WordPress.com from outside Automattic's network is a permanent block on the first attempt; a temporarily blocked address is refused on xmlrpc.php. Signed-out visitors no longer get the REST user list, ?author=N redirects, the user sitemap or embed authors. A .git folder uploaded with the plugin is refused on Apache and reported; tests/ is removed from the installed copy even beside .git. A blocked address cannot trigger password-reset mail, and readme.html answers 404 when the version is hidden.

= 1.4.155 =
Fixes from a second whole-codebase review. A held event-store lock no longer hangs a request; the account-takeover guard refuses a suspicious editor save with a visible error instead of trashing the post after "Post updated"; the Application Password check no longer blocks the administrator's own address; and the comment stripper, outbound cookie guard, XML-RPC page methods, Akismet reporting and several diagnostics are corrected.

= 1.4.154 =
Rank Math SEO's Composer libraries are no longer reported as hidden code folders. The development test suite (tests/) is removed from the installed plugin on activation and on the first admin page load after an update. A git checkout keeps it.

= 1.4.153 =
The rest of the whole-code-base review. Spam content the save-boundary strip cannot clean is held as pending instead of being published; the daily spam sweep now walks the whole site instead of re-reading the newest batch; every diagnostic spam term reaches the database prefilter and long posts are judged by their tail; the event store refuses an append rather than fork the chain when its lock is held; the chain self-test gets its own scratch namespace, drops leftovers and reports its own errors; plugin manifests are fetched once per plugin per scan; the signature engine no longer builds a per-gram set (about 70 MB on a 1 MiB file); a bot username from a shared-infrastructure address no longer blocks it permanently; Akismet reporting works with enrichment off and a failed report is retried; a first range block holds for its base duration; and four documentation slips are corrected.

= 1.4.152 =
Fixes from a review of the whole code base. Removals the operator asks for (Delete this path, the bulk action, the policy ban) were refused inside plugin and theme folders because the quarantine's own gate never received the finding type; the findings screen's bulk buttons submitted the wrong form; a signed-in administrator session on a blocked address passed the surface refusals; the account-takeover guard judged the post author rather than the acting session, kept one login record per account, missed a role sent on the query string, and could not stop an XML-RPC write; the scan lock, upgrader attribution, plugin integrity path and uninstall cleanup are corrected.

= 1.4.151 =
Fixes the 1.4.149 release: the attack tools found inside a trojanized plugin were reported but the removal policy refused to remove them. They are now removed; the plugin folder itself is still only reported.

= 1.4.150 =
The upload ban now also reads .htaccess, .txt, HTML and script-like files inside a zip for the trojanized-plugin kit markers, not only PHP files.

= 1.4.149 =
Detects, removes and refuses a trojanized plugin: the miner dropper, mass defacer, wp-config reader, self-copying shell, uploader and PHP-enabling .htaccess planted inside a genuine plugin folder.

= 1.4.148 =
From the October 2026 incident review: a permanent block now also refuses XML-RPC, REST writes and uploads; malicious code in the Code Snippets table and WPCode is found; open registration with an administrator default role is closed; skipped checks run first next time; and the log says how an actor authenticated.

= 1.4.147 =
Detects the casino-spam injector described in a public write-up: a payload that runs only for search crawlers, hidden gambling links added to content, rewrite rules to a PHP script in uploads, and its encoded payload options.

= 1.4.146 =
The scanner can use a ClamAV-format signature database (hash, extended and logical signatures) from wp-content/wps-signatures. Nothing changes until you add one.

= 1.4.145 =
Filester is now banned: refused at install and activation and removed from disk, like WP File Manager and FileOrganizer.

= 1.4.144 =
Detects and removes a command-execution backdoor plugin gated only by a hard-coded key, and widens the kit-marker rule.

= 1.4.143 =
Detects and removes web shells stored as long lists of decimal character codes and run through eval.

= 1.4.142 =
Code Snippets is now banned: refused at install and activation and removed from disk, with its database snippets left in place. Add or remove entries under Settings, Banned plugins.

= 1.4.141 =
Detects and removes the Tiny File Manager program placed inside wp-content, and PHP files stamped with a shell kit's random marker (including look-alike names), found in trojanised copies of Akismet.

= 1.4.140 =
New detection and removal of the Medusa FM kit (crawler-cloaking gate that rewrites index.php and .htaccess and heals itself through a mu-plugin), including its remote content host and file names.

= 1.4.139 =
Independent review of the 1.4.131 to 1.4.138 additions. Automatic removal now works for the new checks (the removal policy denied it before), the XML-RPC 404 can no longer be bypassed, IPv4-mapped IPv6 clients match IPv4 deny rules, and several scan-scope and false-positive fixes.

= 1.4.138 =
Fixes two matching bugs in the optional XML-RPC endpoint and REST exemptions (nested paths and longer namespaces were matched too broadly).

= 1.4.137 =
New optional setting for Site Kit sites: quarantine Search Console verification files and report a physical sitemap.xml. Stubs inside subfolders are always reported.

= 1.4.136 =
Finds large gambling doorway pages (the old size limit skipped them) and removes the Search Console stub and sitemap beside them.

= 1.4.135 =
New detection and removal of plugins that print an encoded script into visitors' pages while hiding from administrators.

= 1.4.134 =
Detects and removes static gambling ("slot gacor") landing pages planted in uploads, wp-content and web-root folders.

= 1.4.133 =
Blocks and removes the deep_check and upload_test write-access probe files left by intruders.

= 1.4.132 =
Four new detections: a base64-embedded PHP dropper plugin, remote administrator-creating endpoints in wp-content, card-harvesting phishing kits that report to Telegram, and phishing redirect pages in uploads.

= 1.4.131 =
New optional XML-RPC and exposure controls in a new Settings tab (pingback removal, per-method disabling, secret endpoint slug, IP allow/deny, hide version, remove discovery links, disable feeds, signed-in-only REST, slower Heartbeat, no emoji scripts, no oEmbed discovery). All off by default. Inspired by Neatma's Disable XML-RPC-API (GPLv2); original code.

= 1.4.130 =
Fixes from a code review. Removal of the WP Link Helper worm, staged payload folders and encoded injectors now really deletes the options it stored (before, it only copied them into quarantine and left them live; check wp_options for leftover wlh_ keys if you removed one under 1.4.114 to 1.4.129). A folder named like this plugin's own folder is no longer skipped by the scanner. The Forensics media-upload trace is restored, the hard ban no longer deletes a plugin whose header merely starts with WP File Manager, and ban tombstones, padded folders and renamed zips are handled correctly. Documentation corrected.

= 1.4.129 =
WP File Manager and FileOrganizer are hard-banned: deleted permanently the first time they are found, with no quarantine copy, and you are emailed at once. WP File Manager is also found by its real main file under any folder name, and the download of a banned plugin's zip is refused for anything that uses WordPress's HTTP API, including WP-CLI and update routines. The loader file written by the mu-plugins installer dropper is now reported and removed on its own.

= 1.4.128 =
Protect Uploads is added to the built-in banned plugins list, with the folder names rcromlb and hvmosjt it was found under. It is refused on install, upload and activation and removed from disk on the next request, including when it sits under an unlisted folder name (found by its main file). A site-policy ban, not a malware label.

= 1.4.127 =
Adds one more staged payload folder name and its file hashes to the lists. The folder and its empty companion were already detected and removed.

= 1.4.126 =
Detects and removes small command-execution web shells (a hex-encoded command taken from a POST field and run through whichever of system, shell_exec, exec, passthru or popen is enabled) that no earlier check reported; reports empty folders ending in a long hex run as re-drop slots; recognises three more staged payload folder names; and fixes a stray pair of hash values in the blocker's SHA-256 list.

= 1.4.125 =
A banned plugin (WP File Manager, FileOrganizer, FileBird or anything you add) is now removed from the plugins folder on the next request, not only at scan time, and a placeholder file is left in its place so it cannot simply be extracted again. Each return is counted and logged with who owns the files, and you are emailed from the second return, so you can find what is writing it. Lifting the ban cleans the placeholder up. Documentation brought up to date.

= 1.4.124 =
The "Delete this path" button now quarantines instead of deleting permanently, clears the stored options of the worm or payload folder it removes, and deactivates a removed plugin, so one click does what automatic remediation does. A removal can be restored from Diagnostics.

= 1.4.123 =
Removing the WP Link Helper worm now also quarantines three more options its newest build stores (hiding flags and crawl counters), when removal runs (automatic remediation, or the Delete this path button), so none of its state is left behind. With auto-remediation off the scan only reports it.

= 1.4.122 =
Fixes a false positive in the externalized-payload loader check. It could report a genuine large plugin (WP File Manager 8.0.5, verified against the published checksums) as a fake one and remove it, because three unrelated files each satisfied one of its three conditions. The loader, its decoding and the obfuscation must now be in one file, and that file must name an opaque blob. Real fake plugins of that shape are still reported.

= 1.4.121 =
Image files that are really encoded text (a payload split into chunks and named .png/.gif) are now treated as hidden data. A header-less plugin folder holding them is reported and quarantined; inside a real plugin, mu-plugins or a theme they are reported for review. A plugin with genuine images is unaffected.

= 1.4.120 =
Adds the Auto Speed Insights (auto-speed-insights-xxxx) disguised-plugin family to the slug, folder-pattern and hash lists. The headless-folder check now covers mu-plugins, a new review-only check reports plugin code that decodes an encrypted data file from its own folder and runs it, a new check reports and removes endpoints that install uploaded code behind a fixed token (together with the loader that requires them), and a review-only check reports plugins that plant bundled folders into mu-plugins. No other detection changes.

= 1.4.119 =
Repair release. Unresolved merge-conflict markers left in three PHP files stopped the plugin from loading; they are resolved, keeping everything from 1.4.118. Inline styles on the admin screens moved into admin.css and now follow the dark colour scheme. No settings or detection changes.

= 1.4.118 =
Error-page drop-ins (maintenance.php, db-error.php, php-error.php). A theme's harmless static copies were being reported as "unknown publisher" on every scan; a page that provably runs nothing (comments and header calls only, no script, form, refresh or external reference) is now recognised on its content. Testing that also showed a publisher label in a comment was enough to hide a backdoor in these files from all 90 checks; for these three files a label no longer excuses executable code, request-header reading or outbound calls, which are now reported as high, review-only. The drop-in baseline guard, which raised a high alert every time a theme wrote or rewrote such a page, uses the same verdict. Other drop-ins are unchanged.

= 1.4.117 =
UI/UX review. Settings is now six panels behind a sub-tab strip (Detection, Sign-in, Posting & accounts, Response, Banned plugins, Appearance) instead of one 5,000-pixel scroll; it is still one form with one Save, and everything shows if JavaScript is off. The help text on the seven settings added in 1.4.100-1.4.101 was rewritten from incident-report prose into short plain descriptions. Fixed a phone-width layout overflow caused by long inline code snippets, and a dark-mode contrast problem in the first draft of the new tab strip. No settings were added, removed or renamed.

= 1.4.116 =
Codebase check. Running every check and the removal policy against every recovered sample found malware recognised but not removed in three places: a disguised plugin index.php shell exempted because it merely mentioned ABSPATH; a planted sso-loader.php in uploads protected by an exemption meant only for the host's copy in mu-plugins; and an unauthenticated file manager in uploads that no check was allowed to remove. All fixed. The "Block unauthenticated sign-in endpoints" setting now actually removes the host loader as documented in 1.4.111, and a leftover option is cleared on uninstall.

= 1.4.115 =
Maintenance release: version bump only, no functional changes from 1.4.114.

= 1.4.114 =
Detects and removes the self-propagating worm ("WP Link Helper") that is the foothold behind the doorway-spam campaign: the file that re-drops the payload folders, reinstalls itself from mu-plugins copies, and spreads to other sites under the same hosting account by creating temporary admins in their databases. Matched on a conjunction of its own request handlers, option family and signed worm operations, with the runtime-assembled markers normalised first so they do not evade the scan. The file and its self-heal options in wp_options are removed together so a surviving copy cannot re-claim. Removing it from this site does not clean sibling sites or revoke admins it created elsewhere - change hosting passwords and check every site on the account.

= 1.4.113 =
A single-file loader of the packed family, carrying its payload compressed inside the PHP and printing it only to visitors who are neither editors nor crawlers, was detected but refused removal because the only matching check was behavioural. A new check reports that conjunction - compressed embedded script, printed inline, hidden from both editors and crawlers - which no legitimate plugin presents, and removes the folder along with the payload copy it saves into wp_options.

= 1.4.112 =
Removes empty folders left as landing slots for the packed payload family: an empty plugin folder at least 15 minutes old, either extending the name of a payload folder already found on the site or matching the family's naming shape, is removed by the hourly scan. Reappearances escalate to a warning that something still has write access to the site.

= 1.4.111 =
Adds detection for function names assembled from defined constants, a technique that defeats both signature matching and the split-string check added in 1.4.79. A 24KB index.php recovered from mu-plugins built file_put_contents, register_shutdown_function and unlink out of nested constants, then wrote a decoded payload to a temporary file, included it and deleted it so nothing persisted between requests. The check resolves the constants and reports a dangerous call whose plain name is absent from the file, requiring all three conditions so that honest use of constants is unaffected. Also corrects the host SSO loader being queued for automatic removal: the recovered copy is byte-identical to the loader managed hosts install for their dashboard login, so it is now reported rather than removed unless the operator has enabled the sign-in endpoint guard, in which case removal is consistent with what was asked for. Other known-bad mu-plugin filenames are unaffected.

= 1.4.110 =
Allows removal of plugins whose findings rest on several malicious behaviours at once, while keeping the protection that prevents a single suspicious behaviour from removing a plugin. A recovered backdoor created a hidden administrator account, concealed it from the Users screen, concealed itself from the Plugins screen and recreated the account after deletion; it was detected correctly and then refused removal by the package-scope rule, so it remained installed. That rule was introduced after this plugin quarantined WP-Optimize on a single behavioural signal and stopped a site from booting, and it had now been applied three times to findings where it made no sense. The distinction is between one suspicious behaviour, which legitimate software can exhibit, and a conjunction no legitimate software presents. The unauthenticated sign-in endpoint is deliberately excluded from the new tier, since managed hosts ship exactly that pattern. Core protection, operator Safe decisions and the circuit breaker all continue to outrank it.

= 1.4.109 =
Closes the gap that let a banned plugin keep reappearing. The site-policy ban covered uploading, activating and listing a banned plugin, and removed one found installed, but did not cover installing one from the WordPress.org directory, so a banned plugin could be installed freely and remained until the next scan removed it. Installation is now refused before the package is unpacked, covering both directory installs and uploaded archives, and banned plugins are labelled in the directory search so the attempt is discouraged beforehand. The plugin roster now records the account and address behind each installation, counts repeat installations and raises a finding at the third, and a refused install names the account in both the log and the administrator notification, since an account able to install banned software should be treated as compromised if the attempt was not the operator's.

= 1.4.108 =
Blocks the infrastructure behind malware rather than only removing the file. When a doorway script or backdoor is confirmed, the scanner recovers the command-and-control hosts it contacts by applying the same reversible decodings the sample uses, including rot13 over URL-encoding, which is how the recovered wp-slgnup sample concealed its four hosts so that no domain appeared anywhere in the file. Recovered hosts are recorded and the outbound guard refuses every request to them, which outlasts deleting any particular file since a replacement dropper calls the same infrastructure. Entries expire after ninety days, and the site's own host and the WordPress ecosystem are never eligible. Also blocks the address attributed to a piece of malware on this site for thirty days, where previously it was reported to Akismet and left unblocked locally.

= 1.4.107 =
Fixes a protection rule that shielded malware. Since 1.4.89 every PHP file in the WordPress root was treated as core and refused automatic removal, which protected core and equally protected anything dropped beside it; a recovered doorway script named wp-slgnup.php, one letter from wp-signup.php, was refused removal even against a confirmed signature match. Core is now the fixed set of files WordPress actually ships, plus wp-config.php, and a non-core PHP file in the root is treated as a location where an unexpected executable does not belong. Also adds detection for search-engine cloaking: the recovered sample identifies crawlers and referrers, fetches content from elsewhere and serves it with forged headers while showing visitors the real site, and it carried neither an eval nor an encoded blob, so the control-flow-flattening check scored one tell short of reporting. Cloaking now counts as evidence of intent and authorises removal, since obfuscated files are otherwise held for review and no obfuscator produces cloaking.

= 1.4.106 =
Completes the headless-folder cleanup introduced in 1.4.105. That release quarantined a plugin-shaped folder containing no plugin, named the options it had declared in wp_options, and asked the operator to delete them by hand; since those entries are precisely the part that survives deletion of the folder, the instruction repeated the problem the finding described. The options are now quarantined alongside the folder using the existing option store, so their values remain recoverable and preserved as evidence. The cleanup respects the auto-delete setting: with automatic removal switched off nothing is touched, and the finding names the options and explains that enabling removal would handle them.

= 1.4.105 =
Adds detection for plugin-shaped folders containing no plugin. A recovered sample was packaged with a readme, a licence and a translation template but no file declaring a Plugin Name, so WordPress could not load it; it existed only to carry two high-entropy data files and to declare two options. Because every other check reads PHP and the folder contained almost none, no existing check detected it. Such a folder indicates either a loader already removed with its payload left behind, or a payload staged ahead of its loader. The check reads the folder's shape rather than its contents and is kept narrow, additionally requiring an opaque data file or an uninstall script declaring options, so library and asset folders are unaffected. The finding names the options, since they survive deletion of the folder. A new policy rule permits removal on the basis that a folder declaring no Plugin Name is not installed software, leaving the protection for real plugin packages unchanged.

= 1.4.104 =
Repairs the site-policy ban, which has reported banned plugins without removing them since 1.4.90. The calibration introduced in that release stops behavioural findings from deleting entire plugin folders, which is correct, but the denylist's own finding type was absent from the confirmed list and so counted as inference; the package-scope rule then refused every ban removal. A ban set by the operator is now treated as an explicit instruction and authorises removal at package scope under its own rule, while remaining subject to everything above it: WordPress core is still never removed automatically, an operator Safe decision still overrides the ban, and the circuit breaker still halts it. Run a scan after upgrading to remove any banned plugin currently installed.

= 1.4.103 =
Merges two separate releases that were both numbered 1.4.102. One fixed a fatal error on live sites, where returning a WP_Error from rest_pre_dispatch for unauthenticated POST /batch/v1 requests caused an uncaught TypeError inside WordPress core's batch handler; that fix terminates the request directly instead. The other restored cryptographic verification, under which a file matching its official wordpress.org release cannot be removed by a behavioural rule, and a PHP file inside a directory plugin that its author's manifest does not list is reported for review. The two touch different files and were merged without conflict, with the site-down fix taken as the base. Install this in preference to either 1.4.102.

= 1.4.102 =
Fixes a site-crashing bug in the previous release: the unauthenticated /batch/v1 block returned a WP_Error through a REST filter chain that WordPress core's own batch handler does not tolerate, producing an uncaught TypeError on every hit to that route. Now terminates the request directly instead, before core's batch handler ever runs. Also extends the optional gambling-spam content scanner with multilingual vocabulary (Polish, Italian, Dutch) and a new rule matching the campaign's actual pitch - "not registered with the national gambling regulator" (AAMS/CRUKS/Oasis) - found after two spam posts using no English gambling vocabulary got through the English-only keyword list.

= 1.4.101 =
Merges the useful parts of a standalone emergency mu-plugin a site operator had already deployed after an earlier incident, whose own log independently confirmed it working against a live attack. Adds outright blocks (no rate-limit threshold to wait for) for REST user creation, REST role changes on existing accounts, and unauthenticated batch-endpoint requests - the fix for a documented privilege-escalation incident where a rate limiter's first-request blind spot let a new admin-capable account get created before any counter engaged. Adds an optional full Application Password kill switch for sites that don't need the feature at all. Adds an optional, off-by-default gambling/casino spam-content scanner as a narrower second layer alongside the behavioural checks from the previous release, with a daily sweep for anything already published.

= 1.4.100 =
Adds an account-takeover guard built from a confirmed incident: an account's real credentials were used from many unrelated IPs, through genuine wp-login.php sessions, to write spam posts and inject content into an existing page via the REST API, and to attempt an Application-Password self-authorization request pointed at an external domain. Because every request carried a completely genuine session, the existing external-post-writing guard could not have stopped it - that guard exists to fail Application Passwords, Basic Auth, JWT and OAuth, not credentials that are simply correct. This release adds a different signal: a post or page written within 90 seconds of that account's login from a device (IP+browser) never associated with the account before is flagged, the write is moved to Trash, the account's other sessions are ended, and the requesting address is blocked for a week - all reversible, all on by default, and none of it able to fire on ordinary publishing. A direct, referer-less hit on the Application Password authorization page requesting an off-site callback is blocked outright. The existing external-post-writing guard is also widened from posts only to posts and pages, closing the gap that let the existing page in this incident be edited.

= 1.4.99 =
Fixes a bypass of the unauthenticated-file-manager check and adds detection for a third eval-avoiding execution technique, both found in one sample: a trojanized copy of the genuine bbPress plugin carrying four unrelated malware tools. The bypass: a full file manager detected WordPress with `defined('ABSPATH') || defined('WPINC')` used only as a feature flag, which the existing check mistook for the legitimate "refuse to run standalone" guard and skipped the file entirely; the guard test is now shape-based (negated and followed by exit/die/return) rather than presence-based, verified against this plugin's own files and a stock bbPress copy to confirm no false positives. The new technique: a custom stream-wrapper protocol whose handler decodes its own path and returns the result as file content, then included through that protocol - avoiding eval(), tmpfile(), and self-reads alike. A plain unauthenticated file manager and a 1MB chr()-obfuscated payload in the same sample were already caught by existing checks; nothing changed for those.

= 1.4.98 =
Adds detection for an eval()-avoiding loader found inside a trojanized copy of a legitimate WordPress.org plugin: a base64 blob decoded and executed by writing it into an anonymous temp file wrapped as PHP and including that file, never calling eval(), assert(), or create_function(), which let it slip past the existing decoder-chain check. Matches on that structural shape (tmpfile + fwrite of a <?php wrapper + stream_get_meta_data + include) rather than any signature string, so re-encoding the payload doesn't evade it. Also closes a second gap the same sample exposed: one copy of the payload was saved with a .txt extension, which every existing check gated on PHP-file-extension filtering skipped outright: this check additionally reads the first bytes of a short list of non-PHP extensions and treats a leading <?php tag as PHP regardless of the filename.

= 1.4.97 =
Adds FileOrganizer (Softaculous) to the site-policy banned-plugins list. It is legitimate software, not malware - the same risk class as WP File Manager: another elFinder-based full-filesystem file manager, just a different vendor. Refused on upload and activation (also catches the fileorganizer-pro add-on via substring match), removed if already installed, and flagged as high-risk even with the banned-plugins feature switched off. Three plugins now ship banned by default: WP File Manager, FileOrganizer, and FileBird.

= 1.4.96 =
Adds detection and automatic removal for four confirmed second-stage samples recovered together as a kit: a standalone file copy of the SSO login-bypass loader (complementing the 1.4.95 runtime guard, which disarms the endpoint but never touches the file), a Basic-Auth-gated unauthenticated file manager ("WordPress Test Shell"), a password-gated arbitrary file-write editor that maintains a whitelist of plausible-sounding filenames to write PHP back into, and an XMRig cryptominer loader that downloads and launches a detached mining binary using a hardcoded wallet address. All four are matched wherever the existing malware-signature scan already runs - plugins, themes, mu-plugins, uploads, language directories, writable cache/fonts/upgrade directories, and the site root - and removed automatically outside the root, the same as other confirmed signature matches. Two of the four are also added to the known-backdoor-filename list so a copy dropped directly at the site root is auto-removed there too; the third (policies.php) is left as a manual-review finding at the root only, since that filename alone is too plausible to safely auto-delete without the location context the other checks already provide.

= 1.4.95 =
Adds detection and blocking for unauthenticated administrator sign-in endpoints, such as the SSO loader managed hosts install in mu-plugins, which grants an administrator session to any caller presenting the right token with no password and no second factor. Detection is structural - a nopriv AJAX action or always-true REST permission callback in the same file as a call establishing a session - so it catches an attacker's copy as readily as the genuine article, and it reports rather than removing, since the file belongs to the host and will be redeployed. Blocking is a runtime guard rather than a deletion for that reason, and because the file is not the bypass: the token in wp_options is a standing administrator credential that survives every password reset. The guard removes the endpoint registration on every request and clears the token. Off by default, since enabling it stops the host's one-click dashboard login.

= 1.4.94 =
Fixes confirmed malware being reported rather than removed. The remediation policy classifies detectors that match known-malicious content as evidence and everything else as inference, but its list named three narrow signature variants and omitted the plain "Malware signature in PHP file" type used by the main signature scan, so the strongest evidence the plugin produces was treated as a guess and left in place. The missing types are added, and a new completeness gate now derives the list mechanically from the types the scanner can actually emit and fails if any signature or known-malware type is unclassified - which immediately found two further omissions. Conservative behaviour elsewhere is unchanged: core is never removed automatically even on a signature match, behavioural findings inside installed software are still reported rather than removed, and operator Safe decisions still override everything.

= 1.4.93 =
Adds bulk actions to the scan findings list, following an audit of every list and control in the plugin for the problem previously fixed in the hostile-IP list. Findings with a file target now carry checkboxes, with select-all and two bulk operations: mark selected Safe, or quarantine selected. Bulk quarantine is not a shortcut past the remediation policy - every selected target passes through the same gate the scanner obeys, so Safe targets, WordPress core files and files inside installed plugins and themes are skipped and counted rather than removed, since an operator clearing a long list is not reviewing each row. The audit found quarantine already had bulk operations and the remaining lists short enough by nature not to need them; those findings are recorded rather than changed speculatively.

= 1.4.92 =
Adds bulk reporting to the hostile-IP block list. The list routinely exceeds forty rows and every row carried its own report button, which made a task the plugin encourages effectively unusable. A single control above the table now reports every unreported address, showing the count and capped at fifty per click. All existing safeguards are preserved - ranges are never submitted, already-reported addresses are skipped, and each submission goes through the same guarded path - and one is tightened: the shared-infrastructure guard, which the per-row button exempts on the grounds that a human clicking one address has reviewed it, is reapplied for bulk submissions, since nobody reviews forty rows individually. Skipped addresses are counted and explained rather than silently dropped.

= 1.4.91 =
Adds the operator control for the remediation veto introduced in 1.4.88, which until now had no interface: the plugin could refuse to remove a target but no one could tell it to. Every finding gains a Mark Safe button with file or folder scope, and Diagnostics gains a panel listing everything protected, with its scope, reason and date, where paths can also be protected directly before they are ever flagged and any decision revoked later. Protection applies to every check including confirmed signature matches, since an operator is a better authority on their own code than any heuristic; findings remain visible and reported, but nothing acts on them automatically. Also adds a control to clear the automatic-removal halt, which previously required database access. This supersedes the 1.4.88 advice to disable automatic deletion.

= 1.4.90 =
Calibrates automatic removal without reducing detection. Behavioural findings about files inside installed plugins, themes and mu-plugins are now reported for operator review rather than removed automatically, which is the rule that would have prevented the earlier outages. Confirmed signature matches are still removed, and behavioural findings in locations where executable PHP has no legitimate reason to exist - uploads, cache directories, plugin temp and log folders - are still removed, since a false positive there costs a stray file rather than a working site. WordPress core is never removed automatically and an operator Safe decision overrides everything. Also fixes the Overview screen, which hid the manual removal button for exactly those findings the policy had declined to act on, leaving them visible but unactionable; they now show a "Needs your review" status alongside a working control.

= 1.4.89 =
Fixes WordPress core files being quarantined. A genuine wp-admin/setup-config.php was reported as critical credential exfiltration because it reads the database password field, which is its purpose as the installer; content heuristics now skip core entirely and leave core judgement to the existing checksum verification against the official WordPress API, which answers the question exactly rather than by inference. Also fixes the core protection introduced in 1.4.88, which only applied to detectors named on a fixed heuristic list and so did not cover this or any detector added later; the list is inverted to name confirmed signature detectors instead, so anything unrecognised is treated as inference and fails safe. Core is now never removed automatically regardless of detector confidence, since deleting a core file breaks a site rather than cleaning it, and the definition of core was widened to include index.php, xmlrpc.php and other files that do not begin with wp-.

= 1.4.88 =
Critical remediation-safety release. Earlier versions could automatically quarantine legitimate software and repeat that action on subsequent scans even after an operator approved the file, because detection authorised removal directly and no operator veto existed. All destructive action now passes through a central remediation policy. Marking a target safe is an absolute veto on automatic removal, stored persistently, keyed by canonical path identity so it cannot be defeated by a different detector, a new finding ID, or an alternative spelling of the path, and checked again immediately before anything is moved. The policy fails closed when trust state cannot be read, refuses to let behavioural findings remove entire plugins or WordPress core files, and records Performance Lab, WP-Optimize, Abstract Box and Auto-justify Content as known-legitimate. If a safe target ever reaches the destructive gate, all automatic removal halts and the administrator is notified. Note: the dashboard control for marking targets safe is not yet included; until it ships, operators who need to protect specific files should disable automatic deletion in Settings.

= 1.4.87 =
Strengthens the database-resident payload check against trivial evasion. Adversarial testing of a known-caught sample showed that two simple mutations - joining the deliberately split identifiers, and moving the encoded payload out of the source into a sibling file - each survived individually but together evaded every check, because the two detections that appeared to confirm one another in fact depended on exactly one precondition each. The check now keys on the mechanism the loader cannot drop: a decoder applied to get_option, the same option written back, and the result placed where it executes. The payload's physical location is no longer relevant. Verified against three legitimate option-decoding plugins, which remain unflagged, and covered by a new adversarial harness that rebuilds the mutations from a real sample on every run.

= 1.4.86 =
Adds detection for plugins that store their executable payload in a WordPress option rather than in their own files, writing it back whenever the option is missing. Three new samples of the random-suffix packed family use this, and while all three were already detected by the split-identifier check, the existing finding did not tell the operator that deleting the plugin folder leaves the payload behind in wp_options for the next loader to find. The new check requires a hardcoded encoded blob, an update_option writing it and a get_option reading it back, names the option in the finding, and quarantines it reversibly alongside the folder. Also fixes a defect in that check found during development, where one throwing file aborted the entire directory walk and caused every later file to go unreported.

= 1.4.85 =
Extends Akismet reporting to two cases that were going unused. Confirmed injected gambling and SEO-spam comments carry the sender's address in comment_author_IP, which is Akismet's canonical case, and those authors are now reported (capped per scan). Separately, when a scan confirms malware, the plugin looks for an address in its own hostile-IP records that was active when that file was written - the file's modification time against the recorded activity window plus a margin - and reports it with the timing stated. This is deliberately narrow: only addresses already blocked for hostile behaviour are considered, the timing must line up, at most one address is blamed per file, ranges are never submitted, and no timing match means no report rather than a guess. Note that Akismet accepts addresses, not file hashes, so malware itself cannot be submitted; what is reported is the address responsible where evidence exists.

= 1.4.84 =
Repairs the control-flow-flattening check, which read a real packed backdoor as clean. The sample used 121 goto jumps across four lines and sent data to a Telegram bot, but wrote every string in hex and octal escapes, so the two tells that would have proven intent - a readable execution sink and a long encoded payload run - both scored zero, leaving it one tell below the reporting floor. The payload and execution tells now run against escape-resolved text, which this plugin has been able to produce since 1.4.34 but this check never used. Adds a sixth tell for a messaging-bot or webhook endpoint that is hidden in the raw file and only appears once escapes are resolved; a plainly visible webhook is ordinary and is not counted.

= 1.4.83 =
Adds a plugin roster that reports any plugin folder appearing without an installation being recorded through the dashboard or WP-CLI, regardless of whether the plugin's own code is clean. This addresses a real gap: an intruder frequently installs a legitimate, working tool such as a file manager because it draws less attention than a web shell and matches no malware signature, so every content-based check correctly returns clean while the site remains compromised. The presence of an uninstalled plugin is evidence that someone other than the owner could place files on the server, and its folder date approximates when. The first scan adopts existing plugins as a baseline and reports nothing, so upgrading does not produce a wall of false alarms; afterwards, anything new is reported once. Detection only, since a plugin may legitimately have been installed by SFTP.

= 1.4.82 =
Fixes a gap where the encoded-payload-loader check reported backdoors without removing them, leaving a live remote-code loader on disk while describing it accurately in the scan report. That check now requests removal like every other check of comparable severity, through the same quarantine-first path so the action stays reversible and the evidence is preserved. It removes only the offending file, never the surrounding directory, because these loaders are typically planted among legitimate files in wp-content/uploads; loaders that are part of a purpose-built malicious plugin continue to be removed folder and all by the plugin-level checks.

= 1.4.81 =
Adds detection for hidden administrator backdoors: code that creates an administrator account and then conceals it from the Users screen and the REST API, typically recreating it after deletion and writing its credentials in escape codes to defeat searching. Both halves are required before anything is reported - creating an administrator is legitimate, hiding one is not - so genuine user-management tools are unaffected. The finding gives the remediation order explicitly, since deleting the account before removing the code simply restores it. Also repairs two evasions in the encoded-payload check found in a live sample: a payload stored as raw bytes after the closing PHP tag rather than in a quoted string, and an execution sink split apart by comments and prefixed with the error-suppression operator.

= 1.4.80 =
Adds detection for two further techniques from the ongoing campaign: code broken apart by junk comments inserted between tokens (which runs normally but defeats searching, and additionally uses random capitalisation against case-sensitive signatures), and tiny typosquat plugins whose only behaviour is injecting a remote script into every page. The comment-obfuscation check strips comments and compares against the raw text, flagging the case where dangerous calls appear only after stripping - an honest file shows no such gap. Because this family plants files inside genuine unmodified plugins, that finding removes the planted file rather than the surrounding plugin and says the rest of the folder should be verified against the official source. Also repairs the opaque-data-payload check, which analysed one file at a time and so missed a variant that named its data blob in one file and read it in another; evidence is now gathered across the whole plugin.

= 1.4.79 =
Adds detection for a packed fake-plugin family that defeated every existing content check (measured, not assumed - the harness asserts the pre-1.4.79 checks find nothing on the samples). These plugins install under plausible names with a random four-hex suffix and keep their behaviour in opaque data files rather than PHP, so code-reading scans see a trivial clean plugin. Two new structural checks: one flags identifiers split across concatenation to defeat search (requiring a mid-word split, a density threshold, and that joining the pieces reveals a real API name), and one flags a plugin that reads an opaque data blob and either writes PHP out of it or hands it to a decoder or executing sink. One recovered variant self-reconstructs its PHP from an XOR-encrypted data file when the PHP is deleted, so removal targets the whole folder. Ordinary concatenation, binary font assets, and binary caches that are read but never executed are all left alone.

= 1.4.78 =
Fixes two defects in the encoded-payload-loader check, found by running a live sample against the shipped code. A planted loader inside a legitimate Filester install - seven directory levels deep in the plugin's own upload area, chaining eval over htmlspecialchars_decode, base64_decode and urldecode - returned zero findings. The directory walk stopped at depth 5, and only one of the loader's four decode layers was on the list the check counts, leaving it under the two-layer floor. The payload scan now walks to depth 10 via a named constant, and transport decoders (urldecode, rawurldecode, html_entity_decode, htmlspecialchars_decode, stripslashes) count as layers. Also confirms two other uploads needed no new work: a repeat of the .htaccess-injected WP File Manager copy already covered in 1.4.76, and an empty directory left behind by a deleted ClickFix-family plugin.

= 1.4.77 =
Adds detection for three malicious artefacts recovered from a compromised site: the VeyronHacklink backlink-injection family (Turkish SEO hacklink kit that pulls links from a master server, injects them into the footer, and self-promotes into mu-plugins to survive plugin deletion), a fake "XDav Tracker" plugin that hides itself from the Plugins list and serves obfuscated script only to non-administrators, and two unauthenticated PHP file managers buried inside a homoglyph typosquat of WPForms Lite. Beyond named signatures, adds a structural check for self-concealing plugins: any plugin that removes its own entry from the Plugins list, or withholds its front-end output from administrators while serving it to visitors. Neither behaviour has a legitimate use, and the check survives a variant rewriting its payload. Verified against the real samples.

= 1.4.76 =
Detects web-shell persistence hidden in .htaccess, a compromise class where no PHP file is modified and code-based scanning returns clean. Flags any .htaccess that denies PHP while allowlisting PHP filenames WordPress does not ship - recovered from a live case of 188 identical files injected through a plugin tree, allowlisting about.php, radio.php, content.php and lock360.php. Detection is structural, so a variant that renames its shells is still caught, and findings are grouped into one incident rather than one per file. Ordinary hardening (plain Deny from all, WordPress-only allowlists, the standard rewrite block) is not affected. Adds lock360.php and radio.php as named signatures under a new family label.

= 1.4.75 =
Completes the site-policy banned-plugins feature: a banned plugin found installed on disk is now quarantined and removed, not merely blocked from upload and activation. Prompted by a live sample of WP File Manager whose own files were byte-identical to the clean release but which carried 188 attacker-written .htaccess files through its folder tree, allowlisting a fixed set of webshell filenames - a persistence mechanism signature scanning alone would miss. Removal is quarantine-first and reversible, honours the auto-delete setting, is gated on the banned-plugins switch, matches by exact folder name so similarly-named plugins are untouched, and is recorded as a site-policy decision rather than a malware detection, since these plugins are legitimate software.

= 1.4.74 =
Adds detection for the "Dark X7ROOT File Manager" web shell, found live this session disguised as the root index.php of a genuine, unmodified plugin folder. Two independent checks: a named signature for immediate identification, and a structural check that catches the disguise technique itself - an oversized, unauthenticated, request-handling index.php at a plugin/theme root sitting beside multiple genuine near-empty stub index.php files, which is how WordPress plugins normally look at every folder level. The structural check is conservative and tested against both a synthetic tree and the actual captured sample; it does not fire on a real plugin bootstrap file, a guarded file, or a large file that takes no request input.

= 1.4.73 =
Adds detection of injected casino/gambling/SEO-spam content in posts and comments - the content side of an auto-blogging/injection compromise, which the file and option checks miss. A shared signature matcher flags SEO-spam tokens (slot gacor, rtp live, maxwin, togel) outright, and ordinary gambling words only in bulk with hidden markup or a link wall, so it does not flag legitimate writing that mentions gambling. A new scanner check finds spam already published (with sample IDs, detection-only - it never deletes), and a real-time save_post hook flags new injections whatever the vector. Includes entry-point-first guidance so removing content does not simply invite republication.

= 1.4.72 =
Extends Akismet reputation-weighted block duration to the other guards. A malware-uploading address that Akismet also knows as bad is now held 30 days instead of 7 (a clean answer never shortens it, since a malware upload is already conclusive). A sustained external-post-injection campaign (10+ blocked writes from one address within an hour) escalates from a per-request refusal to a persistent hostile-IP block, 1 day or 7 when known-bad; the high threshold, an infrastructure-address exemption, and the hostile-IP auto-block switch keep it from misfiring. The reputation lookup is shared and cached; enrichment remains a duration input only, never consulted on the request path. Also generalises the blocked-request message so it is accurate for every block reason.

= 1.4.71 =
Extends Akismet reporting to the other conclusive-abuse guards: an address caught uploading malware or injecting posts through the REST API is now reported to Akismet, alongside failed sign-ins, through one shared safeguarded path (never a CDN/proxy address, never a range, once per address). Governed by the existing Report attackers to Akismet switch. Also a full tightening pass across the merged codebase.

= 1.4.70 =
Merges the standalone Block External Posting plugin as a new module: blocks external post creation, editing and deletion through the REST API (/wp/v2/posts) and the post-writing XML-RPC methods unless the request is a genuine administrator dashboard session, which no Application Password, Basic Auth, JWT, OAuth or unauthenticated client can pass. This is the injection route behind auto-blogging and doorway/SEO-spam posts. Adds logging of blocked attempts (throttled per address), which the standalone lacked. Off by default because it breaks headless, mobile-app and Zapier-style publishing; enable under Settings only if nothing legitimately posts from outside the dashboard. Gutenberg, Classic Editor and scheduled posts are unaffected.

= 1.4.69 =
Documentation sync, no code change. Brought doc/readme.md and the readme.txt Description forward to cover the features added since 1.4.61 (banned-plugins denylist, event-chain self-test, subnet-rotation trigger and range escalation ladder, XML-RPC multicall stripping, manual permanent range ban, report-every-blocked-address); their content had drifted while only the version line moved.

= 1.4.68 =
Adds a one-click permanent range ban (Diagnostics) for permanently denying an address or whole subnet, refused if it holds your own or an admin address or is broader than a /16. Also adds a default-on control to report every blocked address to Akismet, not only conclusive ones, and to report the individual attacking members of a blocked range — never a CDN/proxy address and never a whole range, so innocent neighbours are not flagged; each address is reported at most once, and it has an off switch. The posture panel's blocks-by-rule line now attributes single-address blocks so the totals reconcile.

= 1.4.67 =
Repeat attacking ranges now escalate. A rotating /24 was previously held for a flat six hours and could return the moment it lifted; range blocks now climb a repeat-offender ladder (6 hours, 24 hours, 3 days, 7 days) over a 14-day memory, in a store separate from the per-address one, so a persistent subnet locks itself out for longer each time. It caps at seven days — a permanent ban of a whole range stays a manual decision, since a /24 can hold people who are not the attacker — and the allowlist and remembered admin addresses are never blocked. Also fixes the Security posture panel, which showed only range-rotation blocks and hid the hundreds of single-address blocks; the "blocks by rule" line now attributes all four categories so the totals reconcile.

= 1.4.66 =
Closes the XML-RPC credential-amplification vector without breaking normal XML-RPC sign-in. Failed XML-RPC sign-ins were already counted by the login guard and blocked addresses were already rejected on xmlrpc.php, but system.multicall — which lets one request carry many credential guesses — was only removed when XML-RPC sign-in was disabled wholesale (off by default, to protect Jetpack and the mobile apps). Since those clients use direct methods rather than system.multicall, the plugin now strips system.multicall on its own, on by default, closing the vector while leaving Jetpack and the apps working. Switchable under Settings for the rare tool that batches through system.multicall on purpose.

= 1.4.65 =
Stops low-and-slow subnet brute-force. When an attacker rotates a /24 — one failed sign-in every several minutes from a different address each time — no single address reached the per-address threshold, no short window reached the network threshold, and the old tally reset between attempts. The network guard now treats rotation itself as the trigger: five distinct failing addresses in one /24 within a one-hour rolling window blocks the range, whatever the pacing, and holds it for six hours. Every safeguard is intact — a range holding the allowlist or a remembered administrator address is never blocked, and a single address failing repeatedly (a real user mistyping a password) never causes a range block. On-by-default with its existing off switch.

= 1.4.64 =
Adds an in-plugin Event-chain self-test (Diagnostics) that verifies the CRIT-005 concurrency fix against the live database on the host, with no WP-CLI or shell scripts. It runs the real append path over an isolated scratch table that is dropped afterwards (the real chain is never touched, and isolation is asserted), and opens a second database connection to prove the append advisory lock excludes across connections. Reviewed as third-party code before inclusion: no execution or network primitives, the scratch namespace is validated so it cannot inject SQL, and the teardown can only drop a scratch table, never the real one. Run it once on staging after upgrading.

= 1.4.63 =
Fixes CRIT-005: the tamper-evident event log's append was not concurrency-safe, so two simultaneous requests could fork the hash chain and the verifier would report the fork as tampering — a false alarm from ordinary traffic. The append is now serialised with a database advisory lock (with a transaction fallback), and the chain head is read from the table rather than a cached value, which closes the race and self-heals a previously-forked cached head. Preventive, not retroactive: it stops new forks but does not repair a chain already forked before upgrade; re-run chain verification after upgrading. Build-time logic checks pass; real-database concurrency should be verified on staging before production.

= 1.4.62 =
Adds a site-policy plugin denylist, separate from malware blocking, for refusing ordinary plugins an operator does not want running. Two plugins ship banned by default: WP File Manager, which grants full dashboard filesystem access and carries a history of critical remote-code-execution holes, and FileBird. A banned plugin cannot be uploaded or activated while WP Perf Shield is active, and is deactivated if already running. These are recorded as policy decisions, not malware detections, so the tamper-evident event log stays honest, and a policy refusal never adds the uploader's address to the hostile-IP block list. Manage the list, and add your own slugs, under Settings and then Banned plugins; the whole list has an on/off switch and is on by default.

= 1.4.61 =
Adds a remediation roadmap covering the outstanding security-review work, readable in the Docs tab. It states which of the twenty findings are fixed, which remain, what to do next with acceptance criteria, and the conventions and pitfalls someone resuming the work would otherwise have to rediscover. The roadmap is checked against the code by the test suite: anything it claims is fixed must genuinely be present, and anything it lists as outstanding must genuinely still be absent, so the document cannot drift from reality unnoticed. Two overstatements in the 1.4.60 notes are corrected - per-check execution status was added to one function rather than across the scanner, and a misleading message about manual scans is still present. No functional code changed.

= 1.4.60 =
Phase one of an external security review. Fixes a defect that made the WordPress.org plugin-integrity check dead on arrival - it iterated an undefined variable, so a tampered plugin file and a planted backdoor both reported clean. Every result from that check now states whether it actually ran, because a silent failure and a clean result were previously indistinguishable. Stops automatic remediation deleting a file when quarantine fails: a quarantine failure means the machine is misbehaving, not that destroying the file is safe, so the threat is now left in place and reported instead. Adds a proper single-flight lock so scheduled, manual and post-upgrade scans can no longer run simultaneously and remediate each other's findings. Akismet reporting remains enabled by default as intended; an inaccurate comment describing it as opt-in is corrected, and a second Akismet control that was read but could never be set now has a real settings row. Two further critical findings remain outstanding and are next.

= 1.4.59 =
Documentation only; no code changed. A supplied sample confirmed an existing catalogue entry exactly - both fingerprints already held and both matching the file - so the entry is promoted from recorded to verified. Auditing the hash list to check it turned up that 17 of 34 fingerprinted samples carry an MD5 with no SHA-256 companion, and one carries no fingerprint at all. The variant catalogue now publishes exactly where that coverage is thin, generated from the blocking list and checked against it by the test suite. This is a corroboration gap rather than an evasion hole: altering a file changes both hashes, so a single fingerprint is no easier to evade than a pair.

= 1.4.58 =
Adds file fingerprints for the fourth member of the theme-loader JavaScript injector family, supplied after 1.4.57 identified it as documented in code comments but never catalogued. Its size matches the byte count recorded during the original analysis exactly. Three of the four known members are now verified from files in hand. Blocking and detection are unchanged - this family has been blocked by folder shape rather than by name since 1.4.50, and the sample was already blocked at activation and upload before this release.

= 1.4.57 =
Adds fingerprints for a newly supplied sample of the theme-loader JavaScript injector family, and corrects the bundled variant catalogue, which listed two members of that family where the source knew four. The two missing members were recorded in code comments during the original analysis and never reached the catalogue. Blocking was never affected - since 1.4.50 this family is blocked by its folder shape rather than by name, and the new sample was blocked at activation and upload by a plugin that had never seen it. The completeness check that should have caught the documentation gap only read values from indicator lists, so it could not see a sample named in a comment; it now extracts sample identifiers from the source too, and that change was verified by injecting an undocumented identifier and confirming the check fails.

= 1.4.56 =
Identifies the plugin's founding target. Sekoia's analysis of the ErrTraffic malware-as-a-service framework names a Polygon smart contract that WP Perf Shield has carried in its source since the original wp-perf-analytics work - the same address, confirming that the campaign this plugin was written against is a commercially sold framework rather than an anonymous operation. Adds detection for on-chain command-and-control by technique rather than by endpoint list, which matters because one cluster uses per-customer RPC subdomains and per-affiliate contracts that cannot be enumerated in advance. Also fixes a false positive found while testing it: public blockchain RPC hostnames and the eth_call method name were single-match malware signatures, so any legitimate NFT, wallet or web3 plugin would have been reported as malware and offered for deletion. Detection of real samples is unchanged.

= 1.4.55 =
Fixes two security defects found in an external review. Until now, every wp-config.php edit wrote a backup named wp-config.php.wps.bak beside the original - a file the web server hands out as plain text, exposing database credentials and authentication salts to anyone who requested it. Backups now go to quarantine, and the edit is refused rather than performed unsafely if quarantine is unavailable. Because upgrading cannot remove copies already written, a new critical check reports any readable wp-config backup in the web root, including ones left by editors, hosts and other tools. Separately, saving the Settings tab replaced the whole options record and silently reverted Content-Security-Policy to off; it now merges, so settings owned by other tabs survive. If you have used the Hardening tab before, scan after upgrading and treat any reported backup as a disclosed credential.

= 1.4.54 =
Adds a brand mark. WP Perf Shield had no icon of its own, which blocked the technology-profiler submission prepared in 1.4.52 and left the plugin header unadorned. The mark is a shield containing three ascending bars - the shield for the category, the bars for the plugin's origin in performance tooling that malware impersonates. It is a 442-byte SVG using the interface's existing accent colour, drawn and checked at 16 pixels because that is the size directory listings actually render, and asserted free of scripts, event handlers and external references since browsers fetch it from wp-content. It now appears beside the title on the plugin screen. No detection or blocking behaviour changed.

= 1.4.53 =
Completes the blocking coverage for the auto-asset-helper malware variant. Releases 1.4.49 added its name and folder patterns but deliberately left out its file fingerprints, because the sample was not available to hash and a fingerprint written from memory matches nothing while looking like protection. The sample has now been supplied, so the fingerprints are computed from the file and the variant is covered across all five blocking layers. Detection is unchanged - it was already found by six separate checks - and no other behaviour changed.

= 1.4.52 =
Adds an optional way to let technology profilers such as Wappalyzer recognise WP Perf Shield. Until now the plugin was invisible from outside - its admin assets load only on its own screen - so no profiler could detect it. A new setting emits a single generator meta tag on front-end pages. It is off by default and never includes the version number: releases regularly close specific evasion techniques, so publishing which one you run would tell an attacker which bypasses still work against your site. The tag can be removed with remove_action or filtered away. No detection or blocking behaviour changed.

= 1.4.51 =
Adds a malware variant catalogue for analysts and incident responders. Every family WP Perf Shield recognises is now documented in one place - mechanism, indicators, detection, blocking and remediation - readable in the Docs tab alongside the changelog. Completeness is enforced by the test suite rather than by review: every indicator and hash the plugin carries must appear in the catalogue, which on the first run found fourteen undocumented indicators, thirty-three undocumented hashes and two families that existed only as code comments. It also found a blocklist entry 65 characters long where a SHA-256 is 64, meaning it could never match anything; that entry is removed and hash hygiene is now asserted. No detection or blocking behaviour changed.

= 1.4.50 =
Blocks the theme-loader JavaScript injector family at installation. This malware was already detected at critical severity by five separate checks, but nothing stopped it being uploaded or activated first. It is awkward to block because it has no fixed name - it calls itself "Plugin-" followed by eight random hex digits - so WP Perf Shield now blocks the form rather than a name, plus the file hashes and the distinctive heredoc marker it carries. Because a pattern is a wider net than a name, the edges are tested: seven or nine hex digits, non-hex characters, and ordinary slugs such as plugin-directory are all confirmed unaffected. Genuine plugins that ship JavaScript are unaffected.

= 1.4.49 =
Closes a blocking gap on two known malware variants. Both were catalogued in 1.3.79 and both were detected correctly - six separate checks, four critical - but neither slug was ever added to the activation-blocking, upload-blocking or hash lists, so WP Perf Shield would find them after the fact without preventing either being installed. Both are now wired in across all five layers, including the randomised folder-name patterns that match how they actually arrive. Detection is unchanged; what is new is that they are stopped rather than only reported. No hash was added for the variant whose file was not available for verification, and the shell-company author strings were deliberately kept out of the single-match upload blocklist.

= 1.4.48 =
Makes doorway-kit detection survive renaming. An operator sample was detected correctly, then renamed - folder, payload file names, and one marker key inside its configuration - and two of the three detections went silent while the kit carried on working. The individual web shells were still found, but the finding that says "these files are one kit and here is its root" was lost. Kits are now identified by their cloaking configuration's own vocabulary and by the code that reads it, neither of which can be renamed independently. Two false positives in this release's own first draft were caught by measurement and fixed before release: it named the site's web root as a kit, and it reported one intrusion three times over. Added cost was measured and bounded at roughly fifty milliseconds across seven hundred directories.

= 1.4.47 =
Makes scans finish rather than merely stop safely. Six detections were each normalising every file independently - stripping comments and rejoining split strings, both character-level operations costing around fifty milliseconds on a large file. Each file is now processed once per scan and the result shared, cutting a full pass over a four-hundred-kilobyte file from 0.236s to 0.058s. Detection is unchanged and the cached result is verified identical to computing it fresh. If you saw safe mode or partial scans, upgrade and clear safe mode from the admin notice.

= 1.4.46 =
Fixes scans timing out and putting the plugin into safe mode. The scan's internal time budget was a flat 45 seconds, which is longer than the 30 seconds many hosts allow - so on those hosts the scan could never stop itself before PHP killed it, and every scan ended in a fatal. The budget is now worked out from your host's actual limit, leaving headroom to finish the request, and it is checked inside the long-running file checks rather than only between them. If you have been seeing the safe mode notice, this is the fix.

= 1.4.45 =
Documentation presentation. The detection reference is now laid out as tables rather than prose, with the salt-rotation warning set apart as a callout and the lockout escape hatch as a copyable code block. WP Perf Shield is named throughout instead of "the plugin". The bundled renderer was tested for each markdown feature before use rather than assumed. No code changes.

= 1.4.44 =
Documentation. Nine detections added over the previous eleven releases were missing from the reference document entirely; they are now described by technique, along with what clears a file in each case. Also corrects two claims that had been false since 1.4.15: the plugin no longer protects itself with a must-use guard, that feature having been withdrawn after it caused outages, and saying otherwise invited readers to assume a protection they did not have. No code changes.

= 1.4.43 =
Blocks and removes session-cookie theft. Any outbound request carrying WordPress login sessions to an external host is now refused before it is sent, logged, and raised as critical - so theft stops immediately rather than at the next scan. Files found stealing sessions are moved to quarantine automatically, where they stay recoverable for thirty days. Requests to your own site, and to WordPress.org, Akismet and Gravatar, are never affected, and neither is any request that carries no session data. Note the limitation, which is stated in the plugin as well as here: this covers WordPress's own HTTP functions and cannot see raw cURL or socket calls. Neither blocking nor removal invalidates sessions already stolen - only rotating the authentication salts in wp-config.php does that, and the plugin says so at the moment it blocks.

= 1.4.42 =
Groups duplicate findings. Attack kits plant the same file in many directories under random names so that finding one and deleting it changes nothing; the scanner was reporting each copy separately, which buried everything else and never said they were one intrusion. Copies with identical content flagged by the same check now collapse into a single finding listing every location. One file flagged by two different checks still produces two findings, and nothing is dropped - grouping affects how results are shown, not which are found.

= 1.4.41 =
Detects credentials and session cookies being sent off-site. A file recovered from a live installation waited for an administrator to load a page, collected their WordPress session cookies and posted them to an external host - handing over full account access with no password, and leaving nothing for a login guard to see because no login ever failed. It was clean, readable PHP with a proper security guard, so every other check here passed it. The new check requires both halves: an outbound call to a hardcoded host, and session cookies or credentials in what is sent. Ordinary API calls are unaffected. Findings explain that deleting the file is not sufficient - the authentication salts must be rotated to invalidate sessions already taken.

= 1.4.40 =
Adds two detections from a recovered live implant. Function names built with chr() are now caught alongside those spelled out of a string by position - the same evasion through a different mechanism, and one that scored zero on the previous release's measure. And executable PHP is now reported by where it sits: a .php file in the media library, the fonts directory or the upgrade scratch space is wrong before it is read, which catches back doors that stay silent unless a request carries a secret token. Files that are inert by construction are excluded, so security plugins storing logs as guarded .php files are not reported.

= 1.4.39 =
Detects function names assembled one character at a time out of an ordinary-looking sentence. A recovered sample spelled base64_decode and gzuncompress by position out of the string "I could not have a more welcome visitor 64 group of zain bani", built the call as text and ran it - so those names never appear in the file and searching for them finds nothing. Five earlier checks were each blind to it for a different reason. The detection is the construction itself: spelling a name costs one indexing expression per character, twenty-eight of them in the sample, against a worst case of three in any genuine theme or plugin file measured.

= 1.4.38 =
Improves detection of unauthenticated write endpoints. Two gaps are closed: data taken from the raw request body rather than from a query or form field now counts as request input, and a single filesystem write is now enough on its own where previously two were required. Both were found by measuring against a recovered sixty-three file attacker framework, in which a component its own author had named "backdor" used exactly those two properties to pass unnoticed. Findings are still graded - a file manager with six capabilities is reported as critical, a single write endpoint as high - and files that load WordPress, check authorisation, or take no request input are still ignored.

= 1.4.37 =
Detects PHP files that read themselves and execute whatever follows their own closing tag - a way of carrying a payload that is not in any string or variable, and so invisible to checks that look for encoded text. Also repairs a general evasion: PHP allows a comment between a function name and its bracket, so writing eval with comments around it defeated every pattern in this scanner that looked for a function call. Comments are now removed before matching. Note that this detection is rated high rather than critical and asks you to check with your host first, because commercial security products protect their own code the same way and the technique alone cannot tell the two apart.

= 1.4.36 =
Detects obfuscated JavaScript carried inside PHP files. A sample calling itself a "simple js plugin" had entirely clean, readable PHP and a hundred and eleven thousand bytes of obfuscated script in a heredoc, which it printed into every page - invisible to every check here, because they all reason about PHP and the PHP was honest. The detection is the hexadecimal renaming that automated JavaScript obfuscators leave behind: four thousand nine hundred such names in the sample, none at all across eighty-three files of genuine theme and plugin code, including a legitimate eighty-kilobyte minified bundle. Minified code is not flagged; minifiers shorten names rather than renaming everything to hex.

= 1.4.35 =
Detects malware that hides its own function names. A sample styled as an image optimisation plugin - correct header, security guard, uninstall routine - produced no findings at all: its payload lived in a binary file rather than in any PHP, and it skipped administrators and search engines so nobody who might report it ever saw its behaviour. What it could not hide was that every significant name in it was written in fragments joined at runtime, so that searching the file for them finds nothing. Sixteen names were concealed that way in the sample, against zero across seventy-nine files of genuine theme and plugin code.

= 1.4.34 =
Measured against a recovered attacker toolkit of twelve planted directories, the scanner found four. It now finds eleven of the eleven that contain malware, leaving the twelfth - a genuine plugin planted as a decoy - alone. Fixes two mistakes in the previous release: a file was wrongly cleared for requiring wp-load.php, which is what a standalone shell does rather than evidence of legitimacy, and wrongly cleared for containing a session, which a shell uses to remember its own login. Adds detection for payloads hidden behind chains of decoders with their function names split to defeat searching, and for php.ini files dropped to re-enable shell execution and remove the directory restriction your host set - the latter being a third of the kit and invisible to any scanner that reads only PHP.

= 1.4.33 =
Detects unauthenticated file managers - web shells written in plain, readable PHP. Every content check in this plugin until now looked for concealment: encodings, hex escapes, obfuscated control flow. A shell recovered from an infected site used none of those and was completely invisible, because it did not need to hide. This release looks for the thing itself: a file that does not load WordPress, checks no password or capability of any kind, and can still upload, overwrite, rename and delete files on request. Any one of three properties clears a file, so ordinary plugin and theme code stays quiet.

= 1.4.32 =
The Security posture panel now reports permanently blocked addresses, how many have been reported to Akismet as spam, and which rule decided recent blocks. Four counters had been recorded since earlier releases and shown nowhere, and most of them were being discarded at midnight rather than kept for the seven-day figures; both are fixed. Also removes the permanent "Tamper protection - withdrawn in 1.4.15" row, which reported the absence of a feature withdrawn seventeen releases ago and offered nothing to act on. A row now appears only if a leftover file actually needs deleting.

= 1.4.31 =
An address that tries to sign in as an account that does not exist on your site - admin, root, administrator and similar - is now blocked permanently on the first attempt, and reported to Akismet. These blocks prevent signing in only; the site stays readable to that address. They cannot be triggered by any username that actually exists, so your own account can never put your address on the list, and every entry can be removed from Diagnostics if an address is reassigned.

= 1.4.30 =
Finishes the Settings screen work. Field labels were still picking up a data-table heading treatment - small capitals, letter spacing and a hardcoded grey that ignored dark mode - because an older global rule reached every heading in the plugin. Labels now read as labels, in sentence case, and follow your colour scheme. Also fixes the wp-config.php snippet breaking across two lines mid-expression, and an oversized test button. Stylesheet only; no functional changes.

= 1.4.29 =
Fixes the security event log filling with duplicate diagnostic entries. The scanner notes when it suppresses a batch of files modified at the same moment; that note was being written on every scan rather than once, and because the log is capped, the repetition could push genuine security events out of retention within hours. Each batch is now noted once, and again only if it grows. No change to what the scanner detects or suppresses.

= 1.4.28 =
Rebuilds the Settings screen, which was the only screen still inheriting WordPress's default form styling rather than the plugin's own. The label column now lines up across every section, all checkbox rows use one layout, and descriptions, text boxes and dropdowns follow the plugin's colour scheme including dark mode, which previously they did not at all. Also fixes a real bug: the Akismet reporting checkbox rendered as off while the feature was actually on, so saving any other setting would have silently switched it off.

= 1.4.27 =
Automatic reporting of confirmed attackers to Akismet is now on by default, so every install contributes to the shared spam database out of the box. To keep that safe on sites behind a CDN, automatic reporting stands down when the blocked address is in a known Cloudflare or private range, where it may be the proxy rather than the attacker. A new "Report spam" button on each blocked address in Diagnostics lets you report one by hand; because a person has looked first, the button works even on those proxy-range addresses. Blocked-address expiry times now show in your site timezone.

= 1.4.26 =
Makes the login protection stronger and smarter about duration. The site's own evidence now decides how long a block lasts, and Akismet can only lengthen it, never shorten it below what the local evidence warrants - fixing a case where an address that tried twenty usernames was let go after fifteen minutes because Akismet had not catalogued it yet. Repeat offenders who wait out a block and return now face escalating blocks: fifteen minutes, an hour, six hours, a day, a week. An address trying five or more different usernames is blocked for a day outright. And you can now opt in to reporting confirmed attackers back to Akismet, so every site using it benefits - off by default, and only ever reporting addresses your own site has proven to be attacking.

= 1.4.25 =
Detects search-engine cloaking, also called doorway spam: a file that serves spam pages to search crawlers and the real site to everyone else, so the owner never sees it while their search results fill with pages they did not write. Also detects control-flow-flattened PHP by measuring goto density, which obfuscators cannot escape or rename away. Most importantly, string signatures are now matched after resolving hex and octal escapes - a recovered live sample hid every one of its cloaking strings that way and slipped past every content check in the scanner.

= 1.4.24 =
Rebuilds the server log inspection screen. The repeated log-type column is gone, row actions are links rather than full-weight buttons, and file sizes are right-aligned with tabular figures so a large file stands out. Files over fifty megabytes are now marked as slow to scan, since scanning one can exceed the host's execution limit. The hosting caveat moved beneath the table, where it is useful, instead of above the controls.

= 1.4.23 =
Closes an evasion in the login protection. Attempts spread across many addresses in one range, so that no single address reaches the limit, are now counted together: twelve failures from at least three different addresses in the same range within fifteen minutes blocks sign-ins from that range for thirty minutes. Twelve failures from one address still blocks only that address, because one noisy host is not the same as rotation. Ranges containing an address you have signed in from, or one on your allowlist, are never blocked, and the whole behaviour has its own off switch for sites whose visitors share a mobile carrier or corporate network.

= 1.4.22 =
Timezone headings now use the same wording as the WordPress Settings screen - UTC+8 rather than GMT+8 - so the plugin and the dashboard describe your timezone the same way. Times were already correct; only the label changed.

= 1.4.21 =
Timestamps now display in your site's timezone rather than UTC, with the column heading naming the zone. Events are still stored in UTC, which is deliberate - only the display changed. The events tables were rebuilt again: detail text no longer renders as monospaced terminal output across three lines, repeated steps in an incident collapse to a count rather than repeating the same words across the screen, and the column widths were rebalanced.

= 1.4.20 =
Shows monthly Akismet API usage for the configured key in Diagnostics and Settings: calls used, plan limit, percentage, and a warning if the key is being throttled for exceeding its plan. Cached for an hour so viewing the page does not consume the allowance it reports. Note that most of this figure is Akismet checking comments rather than anything to do with login protection, which adds roughly one call per blocked address.

= 1.4.19 =
Documentation correction. The Akismet integration was documented before its published API specification was to hand, and hedged where the specification is explicit: custom comment types are documented, and comment-check requires only the key, the blog URL and the address. The integration itself is unchanged and was always correct.

= 1.4.18 =
Makes the login protection visible. Diagnostics now shows whether it is active, whether Akismet was detected, how many failed sign-ins have been seen today and this week, and how many addresses were blocked. Blocks record which logic chose their duration, so an Akismet-informed block is no longer indistinguishable from the default. Settings gains a button that tests the Akismet connection on demand, so you get a definite answer without waiting to be attacked.

= 1.4.17 =
Blocks automated sign-in attempts. Five failures from one address within fifteen minutes blocks it temporarily, and bot-favourite usernames such as admin and root are blocked on the first attempt when no such account exists. Optionally disables XML-RPC authentication, which is how one request can carry hundreds of credential guesses. If the Akismet plugin is active and configured, its key is detected automatically and used to set how long a block lasts - never whether to block, so nothing on the sign-in path ever waits on the network. Your own address cannot be blocked, every block expires, and a wp-config.php constant switches the whole thing off if you are ever locked out.

= 1.4.16 =
The security events tables are rebuilt. Severity now drives the display - a rail on the row and a dot beside the label - so a wp-config.php change no longer looks like an admin screen being viewed. Event names read as English instead of raw identifiers. The overview, events and incidents tables share one severity source, replacing two hand-written lists that had drifted from the codebase, and column widths move from inline styles into tokenised CSS with proper dark scheme support. This also fixed a real bug: the severity map named an event type that is never emitted, so the most serious event a site can raise was being classified as routine.

= 1.4.15 =
The must-use tamper protection is withdrawn after causing two outages, and upgrading actively removes it - the files are deleted from wp-content/mu-plugins and the options cleared, because a must-use plugin keeps loading whether or not this plugin installs it. Only its own three files are touched. Where the directory is read-only the file is made inert instead and reported. This does mean malware that deactivates the plugin will now succeed silently; the reasoning for accepting that is documented in the upgrade notes, along with what would have to be true before the feature returns.

= 1.4.14 =
Completes the 1.4.13 fix. A worst-case measurement - 200,000 requests with the guard in its failure state - showed the event spool still growing to 52 MB, because the size check read a cached file size and only one of four recording paths was throttled. The throttle now sits at the single point every record passes through, and the stat cache is cleared before the size check. Re-measured under the same conditions: the 256 KB ceiling holds. Existing installs regenerate the fixed guard automatically on upgrade.

= 1.4.13 =
Fixes a fault in this plugin that could white-screen a site. The must-use guard recorded an event on every request when its signing key was missing - which is what happens after a backup or migration that skips dot-files - and the plugin then tried to import all of them at once, exhausting memory. The record is now throttled, the spool is capped at both ends, and a missing key is regenerated instead of being reported for ever. Existing installs regenerate the fixed guard automatically on upgrade.

= 1.4.12 =
Fail-safe bootstrap. A fatal error anywhere in this plugin can no longer take the site down with it: the crash is recorded, the next request loads a passive core only, and an admin notice reports the file, line and message with a button to clear it. Scanning and admin screens stay off until you do, because a security plugin should never quietly appear to be working when it is not. Crashes in other plugins are never claimed as ours. A missing class file no longer causes a fatal either.

= 1.4.11 =
Two fixes found by reading a real scan report. Cron findings no longer tell you to delete WordPress core scheduled events - that would have stopped update checks without removing anything. And a scheduled job whose handler exists only in eval()'d code is now its own high-severity finding rather than being filed as an ordinary resolution failure, because a handler with no file behind it is how persistence survives a file scan. Also adds a setting for plugins you wrote yourself: they stop being reported as lacking a wordpress.org baseline, and are fingerprinted instead so a change without a version bump is reported.

= 1.4.10 =
Detects the account factory: WordPress settings that let an attacker keep creating accounts without leaving a single file behind. Covers a new-user default role raised to administrator, open registration being switched on when it was off, and roles quietly granted capabilities they do not ship with - the last of which makes the Users screen look perfectly normal. Also records these changes as they happen, so the timeline shows when it was done and who was signed in. Built from an operator report of new accounts appearing while registration was switched off.

= 1.4.9 =
Documentation. The forward notes in the upgrade guide were describing releases that had already shipped; they now cover what is actually next - scanner restructuring, internationalisation, and the remaining EDR phases - plus the decisions still open around geolocation, session fingerprinting and deception, and why the features depending on them stay dormant. No code changed.

= 1.4.8 =
Performance and architecture. Classes are now autoloaded, so an ordinary front-end page view parses about 36 KB of this plugin instead of the entire codebase - roughly 96 percent less work on every request an anonymous visitor makes, which matters most on shared hosting without OPcache. No detection logic changed. The bundled documentation has also been brought up to date, having described an older version of the plugin for several releases.

= 1.4.7 =
First behavioural release. The plugin now watches what happens on the site rather than only what is left on disk: sign-ins, failed sign-ins, account creation, role elevation, plugin activation and installation, theme switches, uploads, and visits to sensitive admin screens. Related activity is grouped into incidents by who did it and when, each carrying a cumulative risk score - so a sign-in followed by the user editor and a new administrator account reads as one high-risk incident rather than three unrelated log lines. An Incidents card in the Events tab shows the sequence. Behavioural findings are observations: nothing is ever removed automatically on the strength of them.

= 1.4.6 =
Tamper protection. Installs a small must-use plugin that keeps WP Perf Shield running: if something removes it from the active plugin list - a backdoor writing straight to the database, for instance - the guard restores it and records the attempt in the tamper-evident log. Must-use plugins load before regular plugins and cannot be deactivated from the dashboard, so the usual ways of disabling a security plugin do not reach them. Deactivating from the Plugins screen still works normally: the guard only restores when the plugin was not turned off deliberately, and that consent is cryptographically signed so it cannot be forged from the database alone.

= 1.4.5 =
Detects cloaked content injectors: malware that hides from logged-in administrators and from search-engine and SEO crawlers while serving injected content to ordinary visitors, so neither you nor an external scanner sees anything wrong. Also defeats identifier-splitting evasion - source is now normalised before matching, so indicators written as glued fragments are found again, which restores every existing detection against that technique. Built from a live sample that passed all sixteen previous checks despite its indicators already being catalogued.

= 1.4.4 =
Detection release built from four live samples. Adds detection of file-operation web shells - shells that contain no eval, no shell_exec and no encoded payload, and instead browse, write, delete and accept uploads directly from request parameters, which made them invisible to execution-focused scanning. Also adds detection of php.ini and .user.ini files that switch PHP hardening back off (disable_functions cleared, open_basedir removed, shell execution re-enabled), a technique with no previous coverage.

= 1.4.3 =
Detects packed, control-flow-obfuscated PHP backdoors that carry no matchable strings, and payloads hidden in directory index.php stubs. Built from a live sample that defeated every existing detector: a genuine GPL plugin used as camouflage with a 19 KB obfuscated loader in its root index.php. Packed loaders in stub position are removed to quarantine; elsewhere they are reported for review, since some commercial plugins ship obfuscated.

= 1.4.2 =
Adds a Docs tab: the readme, upgrade notes, changelog, and reference document are now readable inside WordPress, rendered from the markdown bundled in the release with no internet connection needed. Parsedown 1.8.0 is vendored under a prefixed class name so it cannot collide with the copy other plugins bundle. Documents are chosen from a fixed whitelist, rendered in markdown safe mode, filtered through the WordPress content sanitiser, and cached; doc files also joined the plugin's self-integrity baseline.

= 1.4.1 =
Doorway-kit resilience release, built from a live sample. Kit detection no longer depends on the kit keeping its original folder name - renaming one directory previously defeated it entirely. Adds detection of the kit's cloaking configuration (the allow/deny lists that decide who is shown spam), which survives any amount of renaming, and detection of browser-based file managers used as web shells, which carry no obfuscation and so slipped past the existing web-shell check. Both new checks are review-only.

= 1.4.0 =
Hardening completion release. Destructive actions are rate-limited per user (30s for heavyweight irreversibles, 10s per-item) with refusals recorded; plugin actions carry enriched audit records (who, what, original value or its quarantine snapshot, new value, reason, risk) in the tamper-evident store; the plugin baselines and verifies its own files every scan, flagging modification, deletion, or planted files inside its folder; and diagnostics exports are signed so tampering is provable. Completes the security audit's high-priority list.

= 1.3.99 =
Platform release: tamper-evident event log. Events now live in a dedicated table carrying the full EDR schema, with every record HMAC-chained to its predecessor and the chain head anchored outside the table, so direct edits, deletions, and truncation of the log are detected and named on the Events tab. The old file log is imported once as pre-chain evidence and kept as the no-database fallback; the log_event API is unchanged. No action needed on upgrade.

= 1.3.98 =
Tier-2 detection release. Removal is now verify-then-report (a target that persists after a claimed removal is flagged as a live re-dropper lead, never as a clean remediation); a unified C2 sweep catches any catalogued campaign domain in PHP content regardless of loader shape (review-only); redirect injections in any theme's functions.php are detected when a redirect primitive pairs with a cloaking or obfuscation tell; and scans run on a 45-second wall-clock budget with skipped checks named honestly instead of dying silently on slow hosts. No schema changes.

= 1.3.97 =
Detection and removal release. Closes six gaps: .htaccess referer/UA-cloaked external redirects (previously no coverage, review-only); consistent executable-extension filtering across every walker so .phtml/.phar/.php3-7/.pht payloads can't slip a literal '.php' test; signature scanning now covers inactive themes, not just plugins; malicious wp_options rows are snapshotted into quarantine before deletion so evidence survives and can be restored; pre-clean backups now go into the protected store instead of sitting infected in the webroot; and the re-drop tripwire now watches the web root, not only wp-content. Quarantine manifests also gained sha256, stored-by user, and detection reason. No schema changes.

The full per-version history lives in `doc/changelog.md`. Entries here are condensed, and closely related older releases are grouped.

= 1.3.96 =
Colour restoration release. 1.3.95's tokenisation altered colour values it should only have routed; this release restores the original 1.3.94 appearance exactly - legacy stylesheet byte-identical, component classes re-pinned to the precise original values (verified 56/56), events zebra striping back, warm-yellow callouts back. Appearance now defaults to Light; the dark scheme is opt-in.

= 1.3.95 =
UI and structure release driven by the workspace design preferences. Complete design-token layer with a dark scheme and a new Appearance setting (Auto / Light / Dark, following the OS when set to Auto). Settings reorganised into four sectioned cards: Detection rules, Remediation, Blocking & uploads, Appearance. 95% of inline styles replaced by tokenised component classes (survivors are sizing and JS state only). All inline onclick handlers and the self-block notice inline script replaced by delegated, CSP-friendly listeners using data attributes. Emoji icons replaced with Dashicons; focus-visible outlines and an aria-live status region added. No detection changes.

= 1.3.94 =
* Quarantine: confirmed threats are now moved to a hardened, non-executable store instead of being destroyed. Restorable for 30 days from the Forensics tab; auto-purged after that. Untick "Quarantine removed threats" in Settings to keep hard deletion.
* Fixed: kits planted at the site root (outside wp-content) were flagged for automatic removal but never actually removed, because the delete routine refused paths outside wp-content. Quarantine handles the site root safely, so root-level kits are now neutralised.
* Forensics tab: new Quarantine card lists every stored entry with Restore and Delete actions, plus Empty quarantine.
* Scanners skip the quarantine store, so neutralised evidence is never re-flagged.

= 1.3.93 =
* Re-dropper hunt. Two more drops of the doorway/backdoor kit (trioxide_c0b61d, moulted_fdd902) confirmed the same kit as pacifiers/donation (identical core.php fingerprint); the 1.3.91 recurrence-awareness counts them as re-drops 3 and 4 and escalates correctly. Since the re-dropper is still live and its likely vectors (system crontab, a dropper outside the WordPress install) are not PHP-readable, added a new Forensics "Re-dropper hunt" card with read-only SSH commands: list user+system cron, isolate cron that runs PHP/curl/wget, search the whole account for the kit and its reused stub files (canaryspillsdinky.php, unmadesuerscorker.php), find kit-shaped directories, grep for the re-dropper script, and list account-wide recently-modified PHP. Indicator lists unchanged (`1.3.81-1`).

= 1.3.92 =
* Log-forensics panel moved toward in-plugin. The plugin already greps every readable log in PHP in the Logs tab (no SSH); the "SSH required" panel overstated it. The attack-window file find (pure filesystem, no logs) is now an in-plugin card, "Recently-modified executable files", listing PHP under plugins/mu-plugins/uploads newest-first. The fallback commands' wp_<hex>_cfg pattern is now sourced from the indicator catalogue instead of a hardcoded list that had drifted six variants behind, and the panel is reworded to point at the Logs tab first and frame SSH as the fallback for logs PHP genuinely cannot read (root-owned /var/log, open_basedir, disabled shell). Indicator lists unchanged (`1.3.81-1`).

= 1.3.91 =
* Doorway-kit re-drop awareness. Two fresh root samples (pacifiers_e83dd2, donation_c9385e) are the same annealing/resweep doorway+backdoor kit re-dropped under different random names. The kit was already detected and auto-deleted at webroot, but it kept reappearing because an external re-dropper re-plants it. check_doorway_backdoor_kit() now fingerprints the kit by its byte-stable core.php and, when it returns under a new name, escalates the finding to "RE-DROPPED Nx - active re-dropper present" and redirects guidance from "delete the directory" to "hunt the dropper" (cron, mu-plugins, wp-config/auto_prepend, co-resident shells). Counting is by distinct name, so a lingering single instance does not inflate it. Indicator lists unchanged (`1.3.81-1`).

= 1.3.90 =
* Supply-chain blind-spot awareness: check_plugin_integrity() now lists the installed plugins it cannot checksum-verify (premium/custom plugins .org has no baseline for) as a single low-severity note, so the gap that the June 2026 ShapedPlugin Pro backdoor exploited is visible rather than silent. Low severity, so it never triggers the critical-only scan email. Also fixed a caching bug where a transient .org failure was negative-cached for a week (and could mislabel a plugin as premium); only a definitive 404/410 is now cached, transient failures retry next scan. Indicator lists unchanged (`1.3.81-1`).

= 1.3.89 =
* Second anticipatory measure: plugin file integrity against wordpress.org. check_plugin_integrity() verifies each installed repo plugin against the official plugin-checksums API and flags PHP files that were modified (injection into a real plugin) or planted (extra PHP not in the distribution) - critical, review-only. Catches what the 1.3.87 new-file tripwire cannot (in-place modifications) and works with no clean baseline. sha256 with md5 fallback, hash-whitelist match-any, non-PHP soft changes ignored, premium/custom plugins skipped, checksums cached a week with per-scan fetch cap. Themes out of scope for now. Indicator lists unchanged (`1.3.81-1`).

= 1.3.88 =
* Validated a new externalized-payload fake plugin (ultra-layout-scanner-15c8, author "Net IO", developer.wordpress.org placeholder, app/class-init.php + storage/config.bin). It is caught critical/auto-delete by the 1.3.83 shape detector with no change required - the technique-level detection generalised to the renamed variant. Also extended check_plugin_metadata_camouflage to flag the developer.wordpress.org/plugins placeholder URI as a backstop (it previously matched only example.*), FP-guarded so a legitimate wordpress.org/plugins/<slug>/ link is never flagged. Indicator lists unchanged (`1.3.81-1`).

= 1.3.87 =
* New anticipatory detector: a PHP-inventory drift tripwire. WP Perf Shield now baselines the PHP files in uploads and mu-plugins and, on every scan, flags any PHP file that appeared (critical) or changed (high) since that baseline  family- and payload-agnostic, so a novel strain dropping code into those directories is caught on first appearance, before it is catalogued. Establishes itself on first scan and only reports drift afterwards; anomalies are surfaced for review, never auto-deleted. A "Reset PHP-inventory baseline" button on the Hardening tab re-captures the clean set after cleanup. Indicator lists unchanged (`1.3.81-1`).

= 1.3.86 =
* Known-bad DB options and malicious cron hooks now auto-clean through the existing auto-remediation toggle, like files and the 1.3.85 base64 options. Previously these highest-confidence items were detect-only and removable only via the manual "Delete malicious DB options" button. Also unified the detection and deletion lists onto WPS_Indicators::malware_option_keys() (the scanner had a stale private copy missing several catalogued _cfg variants). The manual button stays as the off-toggle fallback; the wp-config/wp-login/functions/wp-cron repair buttons are unchanged. Indicator lists not edited (`1.3.81-1`).

= 1.3.85 =
* Confirmed base64 payload options (clickfix_js / php_payload) are now handled like every other confirmed artefact. When auto-remediation is enabled (default) the scan auto-cleans them, re-validating each live option before deletion; when it is off, a single "Delete all flagged options" button on the Forensics tab replaces clicking Delete-now dozens of times. One validated delete path across the scanner auto-clean and both buttons; the scan-results dead-end that only pointed to the Forensics tab is gone. Core options are always refused. Indicator lists unchanged (`1.3.81-1`).

= 1.3.84 =
* Bugfix: sequential deletion of suspicious base64-encoded options on the Forensics tab. The first "Delete now" succeeded but discarded the whole cached forensics report, so every subsequent deletion on the same page failed with "not in the current forensics report". The handler now splices only the deleted option out of the cached report instead of discarding it, so batch deletion works and the report stays in sync. Server-side only; safety gates (report membership, core-option refusal) unchanged. Indicator lists unchanged (`1.3.81-1`).

= 1.3.83 =
* Two-threat detection release. Adds `check_external_payload_loader()` for a new ClickFix delivery shape (a thin obfuscated loader that reads + decodes a bundled non-PHP payload blob, e.g. page-image-scanner / storage/state.pkg -> critical/auto-delete), and, by request, brings a co-residing non-ClickFix backdoor family into scope: `check_doorway_backdoor_kit()` detects and removes the annealing/resweep doorway-spam + backdoor panel kit by its `core/` structural tells (misspelled `backdor`, hex-suffixed panel_/filemanager_ files, ipManager/linkManager/settingsManager modules), with a protected-path removal guard. Both verified against the malware and against legitimate plugins (including a gzinflate-of-data plugin). Indicator lists unchanged (`1.3.81-1`).

= 1.3.82 =
* Persistence-layer detection release. Closes a renamed-copy gap: the `rest-api-compat` kit (an obfuscated MU-plugin RAT plus `db.php`/`advanced-cache.php` re-droppers, renamed off the `session-manager` lineage) was only flagged review-only by 1.3.81. Adds a structural re-dropper branch to `check_wp_content_dropins()` (decode + payload-write + `mu-plugins` target -> critical/auto-delete) and a structural obfuscation branch to `check_mu_plugins()` (rolling-XOR deobfuscation-guard shape -> critical/auto-delete), both with false-positive guards and both verified against the malware kit and legitimate drop-in/MU fixtures. Indicator lists unchanged (`1.3.81-1`).

= 1.3.81 =
* Branch-reconciliation release. Merges two divergent `1.3.79` detection branches onto the `1.3.80` safety base. Adds structural admin-cookie-stealer detection (`check_admin_cookie_stealer`, closing the renamed `.wp-config-cache.php` gap) and theme-modifying loader-plugin detection (`check_theme_loader_plugin`, the `Plugin-<hex>` / css.js family) from the parallel branch, alongside the existing RC4 JS-injector detection and every `1.3.80` safety guard. Catalogue: two new ClickFix option keys (`wp_1f20bc3f7f_cfg`, `wp_8447aa87d2_cfg`) and two new shell-company authors (`Cache Solutions`, `WP Solutions`). Indicator version `1.3.81-1`.

= 1.3.80 =
* Safety release for auto-delete and remediation guardrails. Removes broad `addons`/`scr` plugin-folder substring deletion, skips harmless uploads `index.php` stubs, auto-deletes uploads PHP only when a known malware signature is confirmed, blocks generic deletion of active-theme critical files, fixes css.js severity/delete threshold handling, versions core-checksum cache keys by WordPress version and locale, restricts log viewing to log-like files, and creates timestamped backups before core/theme cleaner writes. Indicator version remains `1.3.79-1`.

= 1.3.79 =
* Structural detection for the obfuscated JS injector / theme-css.js dropper family. Scores plugin PHP droppers and planted theme `css.js` payloads by co-occurring structural signals; critical matches can be auto-deleted while lower-confidence matches require review. Indicator version `1.3.79-1`.

= 1.3.78 =
* Structural detection of the XOR+base64 ClickFix loader, from a live sample (rembat.my). `check_obfuscated_loader()` matches the loader by code shape rather than variable names, then base64-decodes and XOR-brute-forces the blob to recover the payload, key, contract, and chain RPC hosts. Proof-by-recovery is critical; structure-only is high. Does not auto-delete (the block may sit inside a legitimate file). Polygon EtherHiding hosts added to `etherhiding_indicators()` and `eth_call` matched regardless of quote style. Indicator version `1.3.78-1`.

= 1.3.77 =
* Bug fix: the wp-config.php hardening toggles (`DISALLOW_FILE_MODS`, `DISALLOW_FILE_EDIT`, `FORCE_SSL_ADMIN`) always reported "not in the allowed list" because the constant name was lowercased before the allowlist check; fixed with `strtoupper()`.

= 1.3.76 =
* Opt-in Content-Security-Policy (`WPS_Csp`), off by default and report-only first. `connect-src` can block the injected ClickFix script from reaching its C2 or on-chain stage; `object-src`/`base-uri`/`frame-ancestors` add low-risk hardening. Three modes (Off / Report-only / Enforce), front-end only, with a hardened public report endpoint and a report viewer in the Hardening tab.

= 1.3.75 =
* Research-driven detection trio (from public GoDaddy / Silent Push reporting): EtherHiding detection for option payloads that fetch their next stage from a Binance Smart Chain contract via `eth_call`; an example.com placeholder-URI camouflage check for fake plugins; and an automated-login signature in the Logs tab that flags IPs posting to wp-login.php with no preceding page load. Indicator version `1.3.75-1`.

= 1.3.74 =
* New `check_writable_dirs_for_php()` flags PHP staged in writable WP-managed directories (wp-content/fonts/, upgrade/, upgrade-temp-backup/), a predicted next staging spot. Signature matches auto-delete; other PHP gets a delete button. Residual gap stated openly: PHP injected inside a legitimate plugin/theme folder still needs per-plugin manifests.

= 1.3.73 =
* New read-only Logs tab surfacing server access/error and debug logs in the admin, with one-click "Scan all logs for campaign indicators" (C2 hosts, the static campaign token, and delivery fingerprints) plus per-log tail and IOC scan.

= 1.3.72 =
* A second clipboard-PowerShell sample (downloading from comicstar.lat) decrypted and verified, confirming a static 64-hex campaign token that survives host and victim rotation; the token and the new C2 host were added to the indicators.

= 1.3.71 =
* Temporal drop-in integrity guard (`WPS_Dropin_Guard`) that baselines the wp-content drop-ins (db.php, object-cache.php, advanced-cache.php, and the rest) and reports any created, modified, or removed since baseline, catching a self-healing drop-in backdoor.

= 1.3.70 =
* "Delete this path" now works on directory findings; `delete_file()` deletes a directory recursively (CHILD_FIRST), reusing the plugin-folder deletion pattern. The single-file path is unchanged.

= 1.3.69 =
* Built on 1.3.68; adds a tenth ClickFix family entry, fixes a heuristic evasion gap, and adds a server-side C2-in-options recovery signal (`check_clickfix_c2_in_options()`).

= 1.3.68 =
* IoC catalogue: added the pro-cache-scanner ClickFix family at every layer (slug, suffix patterns, hashes, ZIP content signature, persistence option key, shell-author list) and closed pre-existing signature-layer gaps for the Auto Content Profiler family.

= 1.3.57 - 1.3.67 =
* Detection, remediation, and UI hardening between formal audit cycles: 1.3.57 first formal security audit; 1.3.58 structural shape heuristic for fake-plugin ClickFix variants; 1.3.59 RAT hash (defence-in-depth); 1.3.60 documentation-only redaction; 1.3.61 inline "Delete this path" button, later fixed in 1.3.65 (a malformed onclick attribute had left it inert); 1.3.62 selective uptake of a third-party code review with JS-escaping fixes; 1.3.63 - 1.3.64 admin header pill redesign (rendered correctly only after the 1.3.64 CSS fix) plus the "Forensic WordPress malware defence" tagline; 1.3.66 tab regrouping into action / observability / configuration bands with hover and active styling; 1.3.67 surgical "Clean injection" buttons for the auto_prepend_file hijack chain (wordfence-waf.php and .user.ini).

= 1.3.1 - 1.3.56 =
* Earlier 1.3.x releases: incremental IoC catalogue growth, scanner and forensics coverage, remediation and hardening actions, hostile-IP blocking, structured logging, and admin-UI improvements. See `doc/changelog.md` for the complete per-version detail.

== Upgrade Notice ==

= 1.4.167 =
Fixes the plugin refusing its own zip on upload. Sites on an older release must still update by SFTP or deactivate first, once.

= 1.4.166 =
Adds detection of PHP hidden in images and stops the scanner targeting a whole theme (including your own) because one file names a malware indicator. Recommended.

= 1.4.165 =
The BMK theme's error pages stop appearing as unknown drop-ins. Nothing to configure.

= 1.4.164 =
Fixes a case where one matched string in the active theme could move the whole theme into quarantine. Update now.

= 1.4.163 =
The BMK theme's malware scan now reports into WP Perf Shield. Nothing to configure.

= 1.4.162 =
Stops an Akismet error being treated as "not known for spam", which could shorten a block for a day.

= 1.4.161 =
Gives Akismet more of the original request when it is asked about a blocked address. Nothing to configure.

= 1.4.160 =
Nothing is reported to Akismet any more. The two reporting settings and the Report buttons are removed; block durations still use Akismet's comment-check.

= 1.4.159 =
Nothing to configure. The Events tab may show a "break in the chain" line if records were removed from the log; that is the new detection working.

= 1.4.158 =
Enter your GitHub account under Settings, "Your GitHub accounts", and findings on your own published code stop. Nothing else to configure.

= 1.4.157 =
Adds a "Written via" column to Posts and Pages. Nothing to configure.

= 1.4.156 =
Two toggles are on by default: forged-Jetpack XML-RPC sign-ins are blocked permanently, and account names are not listed to signed-out visitors. Delete wp-content/plugins/wp-perf-shield/.git from the site if your FTP client uploaded it.

= 1.4.155 =
Fixes a request hang when the event store's lock is held, and makes a refused editor save show its reason. Nothing to configure.

= 1.4.154 =
The Rank Math .helpers finding was a false positive and no longer appears; the tests folder is removed from the site after this update. Nothing to configure.

= 1.4.153 =
Review follow-ups: spam that cannot be stripped is held for review, the spam sweep reaches old posts, scans use less memory, and range blocks start at 30 minutes. Nothing to configure.

= 1.4.152 =
If "Delete this path", the bulk Quarantine button or the policy ban reported a quarantine failure inside a plugin folder, update and try again: the removal now goes through. Nothing to configure.

= 1.4.151 =
The attack-tool files from 1.4.149 are now removed, not only reported. Nothing else changes.

= 1.4.150 =
Closes a gap in the upload ban: kit markers hidden in non-PHP files of a zip are now refused.

= 1.4.149 =
Adds detection and removal of attack tools planted inside a genuine plugin, and refuses uploads that carry them.

= 1.4.148 =
Adds a block on XML-RPC, REST writes and uploads from permanently blocked addresses, a scan of the Code Snippets table, and a rotation so skipped checks run first on the next scan.

= 1.4.147 =
Adds detection of a casino-spam injector that shows spam only to search crawlers.

= 1.4.146 =
Adds support for a ClamAV-format signature database. Off in effect until you put a database in wp-content/wps-signatures.

= 1.4.145 =
Filester (an elFinder file manager) is now on the banned-plugin list and will be removed if present.

= 1.4.144 =
Adds removal of a key-gated command backdoor that existing checks missed.

= 1.4.143 =
Adds removal of a web shell hidden as a list of character codes, found in a trojanised Protect Uploads.

= 1.4.142 =
Code Snippets is now on the banned-plugin list and will be removed if present. Read its snippets in the database before dropping the table.

= 1.4.141 =
Adds removal of file-manager web shells and marker-stamped placeholder files hidden in copies of real plugins.

= 1.4.140 =
Adds detection of the Medusa FM crawler-cloaking kit hidden inside a trojanised Protect Uploads.

= 1.4.139 =
Important: the new detections added since 1.4.131 now remove what they find (the policy denied it before), and the XML-RPC endpoint rename can no longer be bypassed.

= 1.4.138 =
Tightens matching of the custom XML-RPC endpoint and REST namespace exemptions. Only matters if you enabled them.

= 1.4.137 =
Adds detection of planted Search Console ownership stubs and an optional Site Kit setting.

= 1.4.136 =
Fixes a size limit that let a large gambling doorway page go undetected.

= 1.4.135 =
Adds detection and removal of encoded front-end script injectors.

= 1.4.134 =
Adds detection and removal of planted gambling doorway pages.

= 1.4.133 =
Refuses and removes intruder write-access probe files (deep_check and upload_test).

= 1.4.132 =
Adds detection and removal of a remote administrator-creating endpoint and its installer, a card-harvesting phishing kit and phishing redirect pages.

= 1.4.131 =
Adds optional XML-RPC and site-exposure controls, all off by default. Nothing changes until you enable them.

= 1.4.130 =
Important: removal now actually deletes the options a removed worm or payload stored, and a folder named like this plugin is no longer exempt from scanning. Recommended for everyone.

= 1.4.129 =
WP File Manager and FileOrganizer are deleted permanently, with no quarantine copy, and their downloads are refused. Recommended; nothing to restore if you ever lift the ban.

= 1.4.128 =
Protect Uploads is now banned by default and removed if present. If you use it, switch the banned-plugins policy off in Settings before updating.

= 1.4.127 =
Adds one more payload folder name to the recognised lists; no behaviour change.

= 1.4.126 =
Detects and removes small command-execution web shells that earlier versions did not report. Recommended.

= 1.4.125 =
A banned plugin is removed from disk on the next request and a placeholder stops it being re-extracted; returns are counted and emailed. Recommended if a banned plugin keeps reappearing.

= 1.4.124 =
The Delete this path button now quarantines and clears the stored options of what it removes.

= 1.4.123 =
More complete cleanup of the WP Link Helper worm (three more options quarantined with it).

= 1.4.122 =
Fixes a false positive that could remove a genuine large plugin as a fake loader. Recommended.

= 1.4.121 =
Detects payload chunks disguised as image files and more staged payload folders.

= 1.4.120 =
Detects token-gated installer endpoints, mu-plugin droppers and loaders of encrypted payloads; covers mu-plugins for staged payload folders.

= 1.4.47 =
Scans are roughly four times faster, so they complete instead of running out of time. Recommended if you have seen safe mode or partial scan results.

= 1.4.46 =
Important if you have seen the safe mode notice. The scan's time budget exceeded what many hosts allow, so scans could not stop before PHP killed them. Fixed.

= 1.4.45 =
Documentation presentation only. No code changes.

= 1.4.44 =
Documentation only. Adds a full description of what the scanner detects, and corrects a claim about self-protection that had been inaccurate since 1.4.15.

= 1.4.43 =
Blocks outbound requests carrying WordPress session cookies, and quarantines the files responsible. Recommended for everyone.

= 1.4.42 =
Presentation improvement: identical files found in many locations now collapse into one finding listing them all. No detection changes.

= 1.4.41 =
Important. Detects session cookies and credentials being sent to external hosts - a technique that grants full administrator access without any password and defeats login protection entirely. Recommended for everyone.

= 1.4.40 =
Detects executable PHP in directories that should hold only data, and function names built with chr(). Recommended for everyone.

= 1.4.39 =
Detects malware that spells function names character by character to keep them out of the file entirely. Recommended for everyone.

= 1.4.38 =
Detects unauthenticated write endpoints that use the raw request body, or a single write primitive. Measured to add no false positives on ordinary plugin and theme code.

= 1.4.37 =
Detects self-extracting PHP payloads, and closes a general evasion where comments between a function name and its bracket hid calls from every check. Findings of this type ask you to confirm with your host before deleting.

= 1.4.36 =
Detects obfuscated JavaScript hidden inside PHP files and injected into your pages. Minified assets are not affected. Recommended for everyone.

= 1.4.35 =
Detects malware that splits its function names across string joins to defeat scanning - a technique that made a recent sample invisible to every other check. Recommended for everyone.

= 1.4.34 =
Significant detection improvement measured against a real attacker toolkit: coverage went from four of twelve to eleven of eleven. Fixes two exclusions that let shells through. Recommended for everyone.

= 1.4.33 =
Important detection update. Adds detection for plain-text web shells - unauthenticated file managers that earlier obfuscation checks could not see. Recommended for everyone.

= 1.4.32 =
Adds permanent-block and Akismet-report statistics to the Security posture panel, and removes a stale row about a feature withdrawn long ago. No functional changes.

= 1.4.31 =
Bot sign-in attempts on non-existent accounts are now blocked permanently rather than temporarily, and reported to Akismet. Removable from Diagnostics.

= 1.4.30 =
Appearance only. Completes the Settings screen fixes from 1.4.28, including dark-mode label colours. No functional or detection changes.

= 1.4.29 =
Important if you scan often: duplicate diagnostic entries were consuming the event log and could push real security events out of retention. Recommended for everyone.

= 1.4.28 =
Settings screen layout and dark-mode fixes, plus a correction where the Akismet reporting checkbox displayed the wrong state and could be switched off by accident when saving. Recommended if you are on 1.4.27.

= 1.4.27 =
Akismet attacker-reporting is now on by default, with a guard that avoids reporting CDN/proxy addresses automatically, plus a manual report button per blocked address. You can turn automatic reporting off in Settings.

= 1.4.26 =
Stronger login blocking: local evidence outranks Akismet, repeat offenders face escalating blocks, and many-username attacks get a full-day block. Optional opt-in reporting of confirmed attackers to Akismet. Your own address is still protected and the gentle path for a mistyped password is unchanged.

= 1.4.25 =
Important detection update. Closes an evasion where hex-escaped strings bypassed every content signature, and adds detection for search-engine cloaking and control-flow-flattened PHP. Recommended for everyone.

= 1.4.24 =
Readability rebuild of the server log inspection screen, plus a warning on log files large enough that scanning them may time out. No detection changes.

= 1.4.23 =
Blocks attackers who rotate across an address range to stay under the per-address limit. Your own range is protected. Turn it off in Settings if your visitors share one network.

= 1.4.22 =
Cosmetic: timezone column headings now match WordPress's own wording. Safe to skip if you are on 1.4.21 and unbothered by it.

= 1.4.21 =
Timestamps now respect your site timezone instead of showing UTC. Events table readability fixes. No detection changes.

= 1.4.20 =
Adds an Akismet API usage panel. No behaviour changes to login protection or detection.

= 1.4.19 =
Documentation only. No code changes, no behaviour changes. Safe to skip if you are on 1.4.18.

= 1.4.18 =
Adds visibility for the login protection added in 1.4.17: activity counts in Diagnostics, an Akismet connection test in Settings, and block records that say which logic set their duration.

= 1.4.17 =
Adds login protection against automated credential guessing. On by default; your own address is protected and every block expires. Akismet, if active, is used to set block duration automatically.

= 1.4.16 =
Rebuilt security events tables: severity is now visible at a glance, and event names read as English. No detection changes.

= 1.4.15 =
Removes the must-use tamper guard, which caused two outages. Upgrading deletes it from mu-plugins automatically. Recommended for everyone on 1.4.6 or later.

= 1.4.14 =
Completes the 1.4.13 guard fix; a worst-case measurement showed the spool could still grow unbounded. Recommended for everyone on 1.4.6 or later.

= 1.4.13 =
Important fix: the must-use guard could grow an unbounded event spool and white-screen the site when it was imported. Upgrade recommended for everyone. Existing installs regenerate the fixed guard automatically.

= 1.4.12 =
Adds a fail-safe bootstrap so a plugin fatal cannot white-screen your site, and reports the error instead. Recommended for everyone. Upload and activate as usual.

= 1.4.11 =
Fixes cron findings that advised deleting WordPress core scheduled events, and adds high-severity detection for cron handlers that exist only in eval()'d code. Upload and activate as usual.

= 1.4.10 =
Adds detection for registration and role settings that let attackers create accounts with no file left behind. Findings are review-only; no settings are changed for you. Upload and activate as usual.

= 1.4.9 =
Documentation-only release; no code or detection changes. Upload and activate as usual.

= 1.4.8 =
Performance release: classes are autoloaded, cutting per-request PHP loading by about 96 percent on front-end pages. No detection changes. Upload and activate as usual.

= 1.4.7 =
Adds behavioural monitoring: session timelines, incident grouping, and risk scoring. No configuration needed. Upload and activate as usual.

= 1.4.6 =
Adds tamper protection via a must-use guard that restores the plugin if something disables it. Deactivating from the Plugins screen works as normal. Upload and activate as usual.

= 1.4.5 =
Adds cloaked-injector detection and defeats identifier-splitting evasion across all content matching. Indicator version moves to 1.4.5-1. Upload and activate as usual.

= 1.4.4 =
Adds file-operation web shell detection and PHP configuration override detection. Upload and activate as usual.

= 1.4.3 =
New detection for obfuscated PHP packers and backdoors hidden in index.php placeholder files. Upload and activate as usual.

= 1.4.2 =
New Docs tab for reading the bundled documentation inside the admin. No schema changes; upload and activate as usual.

= 1.4.1 =
Stronger doorway-kit detection: no longer defeated by renaming the kit folder, plus new cloaking-config and file-manager web-shell checks. Indicator version moves to 1.4.1-1. Upload and activate as usual.

= 1.4.0 =
Rate limiting on destructive actions, enriched audit records, plugin self-integrity verification, and signed exports. Repeating the same destructive action now has a short cooldown. Upload and activate as usual.

= 1.3.99 =
The event log becomes a tamper-evident, HMAC-chained store with a verification banner on the Events tab. Existing entries are imported as pre-chain evidence. Upload and activate as usual.

= 1.3.98 =
Detection improvements: verified removals, unified C2 domain sweep, theme functions.php redirect-injection detection, and a scan time budget for constrained hosts. No schema changes; upload and activate as usual.

= 1.3.97 =
Detection and removal improvements: cloaked .htaccess redirects, .phtml/.phar coverage across all walkers, inactive-theme scanning, evidence-preserving option deletion, safer pre-clean backups, and web-root re-drop detection. No schema changes; upload and activate as usual.

= 1.3.96 =
Restores the original 1.3.94 colours exactly; Appearance now defaults to Light with dark opt-in. No detection or data changes.

= 1.3.95 =
UI release: new Appearance colour-scheme setting (Auto/Light/Dark), sectioned Settings cards, tokenised styling with dark-mode support. No detection or data changes.

= 1.3.94 =

Removal is now reversible: threats are quarantined (neutralised, restorable for 30 days) instead of destroyed, and root-level kits that previously escaped deletion are now actually removed. Recommended for all users.

= 1.3.93 =

Adds a Re-dropper hunt card to Forensics for kits that keep reappearing (system cron and off-webroot dropper search, which PHP cannot do itself). Recommended if you see RE-DROPPED findings.

= 1.3.92 =

The attack-window file query now runs inside the plugin, and the SSH log panel is honest about what actually needs SSH (and keeps its patterns current from the catalogue). Recommended.

= 1.3.91 =

Makes the doorway/backdoor kit recurrence-aware: re-drops under new random names are flagged as active re-infection with guidance to hunt the dropper. Recommended if a kit keeps reappearing.

= 1.3.90 =

Makes the premium-plugin integrity blind spot visible (low-severity awareness note) and fixes a checksum-cache bug around transient network failures. Recommended.

= 1.3.89 =

Adds wordpress.org checksum verification for installed plugins, flagging modified or planted PHP inside legitimate plugins. Strong coverage for injection that has no baseline. Recommended.

= 1.3.88 =

Validates a new externalized-payload variant (already caught) and adds the developer.wordpress.org placeholder URI as a camouflage backstop. Recommended.

= 1.3.87 =

Adds a baseline drift tripwire for uploads and mu-plugins that catches new or changed PHP files by deviation, regardless of payload. Strong early warning for novel strains. Recommended.

= 1.3.86 =

Known-bad DB options and malicious cron hooks now auto-clean with auto-remediation on, and detection no longer uses a stale option list that missed several variants. Recommended.

= 1.3.85 =

Confirmed base64 payload options now auto-clean when auto-remediation is on, and a "Delete all" button handles manual mode in one click instead of one-by-one. Recommended.

= 1.3.84 =

Bugfix. Lets you delete more than one flagged base64 option per page on the Forensics tab without re-running forensics between each. Recommended.

= 1.3.83 =

Detection update. Catches a new externalized-payload ClickFix variant and adds detection + removal for a co-residing doorway-spam / backdoor panel kit. Recommended.

= 1.3.82 =

Detection update. Catches a renamed persistence kit (obfuscated MU-plugin RAT with drop-in re-droppers) that earlier versions only flagged for review. Recommended.

= 1.3.81 =

Reconciliation update. Combines both 1.3.79 detection lineages (admin-cookie-stealer and theme-loader, plus the RC4 JS-injector) on top of the 1.3.80 safety guards. Recommended for anyone running either 1.3.79 build or 1.3.80.

= 1.3.80 =

Recommended safety update. Narrows automatic deletion to confirmed malware evidence and adds stronger file-write backups and deletion guards.

= 1.3.37 =

Recommended update. Adds confirmed advanced-asset-insights render-hijacker detection and cleanup coverage.

= 1.3.36 =

Recommended update. Adds generic ABSPATH scanning and detection for standalone wp-default.php webshells.

= 1.3.35 =

Recommended update. Reorganises admin tabs so destructive actions live directly with their corresponding data.

= 1.3.34 =

Recommended update. Adds detection for auto_prepend_file persistence patterns in .user.ini, .htaccess, and core files.

= 1.3.33 =

Recommended update. Adds detection for cookie-exfil toolkits and related ClickFix RAT rebuilds.

= 1.3.32 =

Recommended update. Adds a self-block recovery banner to prevent administrators from locking themselves out.

= 1.3.31 =

Recommended update. Centralises malware indicators and adds a redacted diagnostics export tool for support.

= 1.3.30 =

Recommended update. Splits the admin tab UI into discrete renderer classes for better maintainability.

= 1.3.29 =

Recommended update. Extracts all remediation handlers into a unified controller and slims the bootstrap file.

= 1.3.28 =

Recommended update. Adds tighter capability checks, path-containment validation, and pre-edit sanity checks for destructive actions.
= 1.3.27 =

Recommended update. Adds a Diagnostics Source Trace timeline for correlating upload attempts, file timestamps, database persistence findings, active hostile IPs, and SSH grep follow-up.

= 1.3.26 =

Recommended update. Adds confirmed site-speed-insights render-hijacker detection and wp-locale-handler language-directory RAT detection/removal.

= 1.3.25 =

Recommended update. Fixes a false positive that could label a legitimate long-standing admin account as a known attacker.

= 1.3.24 =

Recommended update. Fixes hardening actions that appeared to do nothing after confirmation.

= 1.3.23 =

Recommended update. Improves the Overview findings layout so scan results render cleanly.

= 1.3.22 =

Recommended update. Fixes .htaccess hardening Remove actions that could still display as Applied.

= 1.3.21 =

Recommended update. Fixes WP Perf Shield update ZIPs being blocked by the plugin's own indicator database.

= 1.3.20 =

Recommended update. Adds confirmed total-render-toolkit and pro-font-optimizer indicators, upload blocking, cleanup, and tracing coverage.

= 1.3.19 =

Recommended update. Blocks renamed malware ZIP uploads by inspecting ZIP contents, not just the outer filename.

= 1.3.18 =

Recommended update. Fixes Forensics delete buttons and clears stale database-anomaly rows after option cleanup.

= 1.3.17 =

Recommended update. Adds confirmed native-render-toolkit and total-render-profiler malware indicators, database-option cleanup, and broader source tracing.

= 1.3.16 =

Recommended update. Improves Hardening tab action feedback and spacing for a cleaner admin UI.

= 1.3.15 =

Recommended update. Adds targeted wp-config.php malware cleanup with backup, audit logging, and baseline reset after successful cleaning.

= 1.3.14 =

Recommended update. Reorganizes the admin tabs around the incident-response workflow and moves hostile-IP diagnostics out of Settings.

= 1.3.13 =

Recommended update. Adds upload-pathway tracing and a strict ZIP upload pathway guard to identify and close the route used by hostile upload attempts.

= 1.3.12 =

Recommended update. Adds an Analytics tab for tracking attacks, clearances, hostile IPs, scan outcomes, and diagnostics from the retained event log.

= 1.3.11 =

Recommended update. Turns confirmed malware upload attempts into temporary IP blocks with visible tracking in Settings.

= 1.3.10 =

Recommended update. Fixes wp-cron.php integrity status for current WordPress versions by using official WordPress checksums.

= 1.3.9 =

Recommended update. Adds explicit control and clearer logging for automatic deletion of confirmed malware artifacts.

= 1.3.8 =

Recommended update. Adds runtime readiness checks and creates a wp-cron.php backup before replacement.

= 1.3.7 =

Recommended update. Fixes one-click wp-cron.php replacement for valid WordPress source downloads.

= 1.3.6 =

Documentation layout update. WordPress readme.txt remains at root; project Markdown files now live under doc/.

= 1.3.5 =

Recommended update. Stores WP Perf Shield event logs inside the plugin folder and migrates the old wp-content log on first run.

= 1.3.4 =

Recommended update. Moves the admin UI CSS and JavaScript into enqueued asset files and cleans visible status text.

= 1.3.3 =

Recommended update. Adds sample-derived wp-perf-analytics hashes and detects self-healing wp-content drop-in persistence loaders.

= 1.3.2 =

Release package refreshed for version 1.3.2.

= 1.3.1 =

Recommended update. Improves logging safety, deletion boundary checks, custom indicator validation, multisite blocking coverage, and the admin user experience.
