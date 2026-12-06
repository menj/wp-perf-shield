<?php
/**
 * Regression test: the plugin's own release package passes the plugin's own upload guard (1.4.167).
 *
 * Run from the command line only:  php tests/test-self-package.php
 *
 * The source names malware indicators on purpose (the signature lists, the catalogue, the checks'
 * own comments), so the upload guard exempts a closed list of the plugin's own files when the
 * archive is the genuine package. From 1.4.1xx to 1.4.166 that list covered six files while ten
 * carried indicator strings, and the release zip was refused on a site that already ran the plugin.
 *
 * This builds the package from the repository's real files, the way a release is built (the tests
 * folder left out), and runs the real inspector over it. Adding an indicator to a file that is not
 * on the list fails here, not on a customer's site.
 */
if ( PHP_SAPI !== 'cli' ) {
	exit( 1 );
}
if ( ! class_exists( 'ZipArchive' ) ) {
	echo "SKIP ZipArchive is not available\n\nAll passed\n";
	exit( 0 );
}

$tmp  = sys_get_temp_dir() . '/wps-selfpkg-' . bin2hex( random_bytes( 4 ) );
$repo = dirname( __DIR__ );
mkdir( $tmp, 0777, true );
define( 'ABSPATH', '/x/' );
define( 'WPS_OPTION', 'wps_opts' );
define( 'WP_PLUGIN_DIR', $tmp . '/plugins' );
define( 'DAY_IN_SECONDS', 86400 );
define( 'HOUR_IN_SECONDS', 3600 );
define( 'MINUTE_IN_SECONDS', 60 );
function get_option( $k, $d = false ) { return $d; }
function update_option() { return true; }
function apply_filters( $t, $v ) { return $v; }
function wp_json_encode( $v ) { return json_encode( $v ); }
foreach ( [ 'add_action', 'add_filter' ] as $fn ) {
	eval( "function $fn() {}" );
}
require $repo . '/includes/class-wps-utils.php';
require $repo . '/includes/class-blocker.php';

$fail = 0;
function check( string $name, bool $ok, string $detail = '' ): void {
	global $fail;
	echo ( $ok ? 'PASS ' : 'FAIL ' ) . $name . ( $ok ? '' : ' :: ' . $detail ) . "\n";
	if ( ! $ok ) {
		++$fail;
	}
}

$iz = new ReflectionMethod( 'WPS_Blocker', 'inspect_zip_for_malware' );
$iz->setAccessible( true );

/** The files a release contains: everything in the repository except tests, git metadata and local junk. */
function package_files( string $repo ): array {
	$out = [];
	$it  = new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $repo, FilesystemIterator::SKIP_DOTS ) );
	foreach ( $it as $f ) {
		if ( ! $f->isFile() ) {
			continue;
		}
		$rel = str_replace( '\\', '/', substr( $f->getPathname(), strlen( $repo ) + 1 ) );
		if ( 0 === strpos( $rel, 'tests/' ) || 0 === strpos( $rel, '.git/' ) || 0 === strpos( $rel, 'logs/events' ) ) {
			continue;
		}
		$out[ $rel ] = $f->getPathname();
	}
	return $out;
}
function build_zip( string $path, array $files, array $extra = [], string $root = 'wp-perf-shield' ): array {
	$z = new ZipArchive();
	$z->open( $path, ZipArchive::CREATE | ZipArchive::OVERWRITE );
	foreach ( $files as $rel => $abs ) {
		$z->addFile( $abs, $root . '/' . $rel );
	}
	foreach ( $extra as $name => $content ) {
		$z->addFromString( $name, $content );
	}
	$z->close();
	return [ 'name' => 'wp-perf-shield.zip', 'tmp_name' => $path ];
}

$files = package_files( $repo );
check( 'the package has the main file and the includes', isset( $files['wp-perf-shield.php'] ) && count( $files ) > 40, (string) count( $files ) );

// 1. The genuine package is accepted.
$pkg    = build_zip( $tmp . '/genuine.zip', $files );
$result = $iz->invoke( null, $pkg );
check( 'the genuine release package passes the plugin\'s own upload guard', '' === $result, $result );

// 2. Every file that carries an indicator is on the list: find them, and say which are missing.
$with_signature = [];
$sig            = new ReflectionMethod( 'WPS_Blocker', 'zip_content_signature' );
$sig->setAccessible( true );
foreach ( $files as $rel => $abs ) {
	if ( 'php' === strtolower( pathinfo( $rel, PATHINFO_EXTENSION ) ) && '' !== $sig->invoke( null, (string) file_get_contents( $abs ) ) ) {
		$with_signature[] = $rel;
	}
}
$on_list = new ReflectionMethod( 'WPS_Blocker', 'zip_entry_is_wp_perf_shield_indicator_file' );
$on_list->setAccessible( true );
$missing = array_values( array_filter( $with_signature, static fn( $rel ) => ! $on_list->invoke( null, 'wp-perf-shield/' . $rel ) ) );
check( 'every file carrying an indicator string is on the exemption list', [] === $missing, implode( ', ', $missing ) );
check( 'there are indicator-carrying files, so the exemption is doing real work', count( $with_signature ) >= 8, (string) count( $with_signature ) );

// 3. The exemption stays narrow.
$extra = build_zip( $tmp . '/extra.zip', $files, [ 'wp-perf-shield/includes/class-planted.php' => "<?php\n\$k = 'wp_94d4678186_cfg';\n" ] );
check( 'an unknown extra PHP file in the package is still inspected', '' !== $iz->invoke( null, $extra ) );

$wrong = build_zip( $tmp . '/wrong.zip', $files, [], 'something-else' );
check( 'the same files under another folder name are not exempt', '' !== $iz->invoke( null, $wrong ) );

$no_main = $files;
unset( $no_main['wp-perf-shield.php'] );
$headless = build_zip( $tmp . '/headless.zip', $no_main );
check( 'a package without the real main file is not exempt', '' !== $iz->invoke( null, $headless ) );

$alone = build_zip( $tmp . '/alone.zip', [], [ 'wp-perf-shield/includes/class-scanner.php' => "<?php\n// wp_94d4678186_cfg\n" ] );
check( 'a lone file named like the plugin\'s own is not exempt', '' !== $iz->invoke( null, $alone ) );

// cleanup
$it = new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $tmp, FilesystemIterator::SKIP_DOTS ), RecursiveIteratorIterator::CHILD_FIRST );
foreach ( $it as $x ) {
	$x->isDir() ? @rmdir( $x->getPathname() ) : @unlink( $x->getPathname() );
}
@rmdir( $tmp );

echo $fail ? "\n$fail FAILED\n" : "\nAll passed\n";
exit( $fail ? 1 : 0 );
