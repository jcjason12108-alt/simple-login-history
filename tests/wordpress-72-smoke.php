<?php
require_once '/wordpress/wp-load.php';

global $wp_version, $wpdb;
if (version_compare($wp_version, '7.2', '<')) {
	throw new RuntimeException('Expected WordPress 7.2 or newer; got ' . $wp_version);
}
if (get_option('simple_login_history_version') !== '1.2.11') {
	throw new RuntimeException('Plugin activation or database upgrade failed.');
}

$plugin = Simple_Login_History::instance();
$table = Simple_Login_History::table_name();
$prefix = 'slh_sort_smoke_' . wp_generate_password(8, false, false);
$token_one = wp_generate_password(32, false, false);
$token_two = wp_generate_password(32, false, false);
$fixtures = [
	['username' => $prefix . 'a', 'login_at' => '2026-12-20 10:00:00', 'last_seen_at' => '2026-12-20 10:10:00', 'logout_at' => '2026-12-20 10:15:00', 'session_token' => $token_one],
	['username' => $prefix . 'b', 'login_at' => '2026-12-20 11:00:00', 'last_seen_at' => '2026-12-20 11:10:00', 'logout_at' => '2026-12-20 11:15:00', 'session_token' => $token_two],
	['username' => $prefix . 'c', 'login_at' => '2026-12-20 11:00:00', 'last_seen_at' => '2026-12-20 11:10:00', 'logout_at' => null, 'session_token' => ''],
	['username' => $prefix . 'd', 'login_at' => '2026-12-20 12:00:00', 'last_seen_at' => null, 'logout_at' => null, 'session_token' => ''],
];
$ids = [];
foreach ($fixtures as $fixture) {
	$inserted = $wpdb->insert($table, array_merge(['user_id' => 1, 'status' => 'logged_in', 'source' => 'wordpress'], $fixture));
	if (!$inserted) {
		throw new RuntimeException('Could not create sort fixtures: ' . $wpdb->last_error);
	}
	$ids[] = (int) $wpdb->insert_id;
}

$get_records = new ReflectionMethod(Simple_Login_History::class, 'get_records');
$get_records->setAccessible(true);
$ordered_ids = static function (string $column, string $direction, int $page = 1, int $per_page = 20) use ($get_records, $plugin, $prefix): array {
	$rows = $get_records->invoke($plugin, $page, $per_page, $prefix, '', '', $column, $direction);
	return array_map(static function ($row): int { return (int) $row->id; }, $rows);
};
$assert_order = static function (array $actual, array $expected, string $description): void {
	if ($actual !== $expected) {
		throw new RuntimeException($description . ': expected ' . implode(',', $expected) . ', got ' . implode(',', $actual));
	}
};
$assert_order($ordered_ids('last_seen_at', 'DESC'), [$ids[2], $ids[1], $ids[0], $ids[3]], 'Last Seen descending');
$assert_order($ordered_ids('last_seen_at', 'ASC'), [$ids[0], $ids[2], $ids[1], $ids[3]], 'Last Seen ascending');
$assert_order($ordered_ids('last_seen_at', 'DESC', 1, 2), [$ids[2], $ids[1]], 'First page');
$assert_order($ordered_ids('last_seen_at', 'DESC', 2, 2), [$ids[0], $ids[3]], 'Second page');
$assert_order($ordered_ids('logout_at', 'ASC'), [$ids[0], $ids[1], $ids[3], $ids[2]], 'Logout ascending');
$assert_order($ordered_ids('username', 'ASC'), $ids, 'Username ascending');
foreach (['source', 'user_id', 'username', 'role', 'old_role', 'browser', 'operating_system', 'ip_address', 'timezone', 'country', 'user_agent', 'last_seen_at', 'login_at', 'logout_at', 'status'] as $column) {
	if (count($ordered_ids($column, 'ASC')) !== count($fixtures) || count($ordered_ids($column, 'DESC')) !== count($fixtures)) {
		throw new RuntimeException('Sorting failed for ' . $column);
	}
}

$_SERVER['REQUEST_URI'] = '/wp-admin/admin.php?page=simple-login-history&source=app&slh_delete=7&_wpnonce=old';
$header_cell = new ReflectionMethod(Simple_Login_History::class, 'header_cell');
$header_cell->setAccessible(true);
ob_start();
$header_cell->invoke($plugin, 'last_seen_at', 'Last Seen', 'login_at', 'DESC');
$header = ob_get_clean();
if (strpos($header, 'orderby=last_seen_at') === false || strpos($header, 'order=desc') === false || strpos($header, 'source=app') === false || strpos($header, 'slh_delete') !== false || strpos($header, '_wpnonce') !== false) {
	throw new RuntimeException('Last Seen link did not preserve filters and clear delete arguments.');
}
ob_start();
$header_cell->invoke($plugin, 'last_seen_at', 'Last Seen', 'last_seen_at', 'DESC');
$header = ob_get_clean();
if (strpos($header, 'order=asc') === false || strpos($header, 'aria-sort="descending"') === false) {
	throw new RuntimeException('Last Seen link did not toggle direction.');
}

wp_set_current_user(1);
$_COOKIE['slh_session'] = $token_one;
$plugin->record_last_seen();
$first_seen = $wpdb->get_var($wpdb->prepare("SELECT last_seen_at FROM {$table} WHERE id = %d", $ids[0]));
$_COOKIE['slh_session'] = $token_two;
$plugin->record_last_seen();
$second_seen = $wpdb->get_var($wpdb->prepare("SELECT last_seen_at FROM {$table} WHERE id = %d", $ids[1]));
if ($first_seen === $fixtures[0]['last_seen_at'] || $second_seen === $fixtures[1]['last_seen_at']) {
	throw new RuntimeException('Last Seen was not refreshed independently for each session.');
}

$other_user_id = wp_create_user('slh_sort_other', wp_generate_password(), 'slh_sort_other@example.invalid');
if (is_wp_error($other_user_id)) {
	throw new RuntimeException('Could not create second user.');
}
$wpdb->update($table, ['last_seen_at' => $fixtures[0]['last_seen_at']], ['id' => $ids[0]]);
wp_set_current_user($other_user_id);
$_COOKIE['slh_session'] = $token_one;
$plugin->record_last_seen();
$plugin->record_logout($other_user_id);
$wrong_user_row = $wpdb->get_row($wpdb->prepare("SELECT last_seen_at, status FROM {$table} WHERE id = %d", $ids[0]));
if ($wrong_user_row->last_seen_at !== $fixtures[0]['last_seen_at'] || $wrong_user_row->status !== 'logged_in') {
	throw new RuntimeException('Another user changed the session record.');
}

wp_set_current_user(0);
$_COOKIE['slh_session'] = $token_two;
$plugin->record_logout(1);
$logout_status = $wpdb->get_var($wpdb->prepare("SELECT status FROM {$table} WHERE id = %d", $ids[1]));
if ($logout_status !== 'logged_out') {
	throw new RuntimeException('Logout hook user ID did not close the matching session.');
}

$get_ip = new ReflectionMethod(Simple_Login_History::class, 'get_ip_address');
$get_ip->setAccessible(true);
$_SERVER['REMOTE_ADDR'] = '198.51.100.42';
$_SERVER['HTTP_CF_CONNECTING_IP'] = '203.0.113.9';
$_SERVER['HTTP_X_REAL_IP'] = '203.0.113.10';
$_SERVER['HTTP_X_FORWARDED_FOR'] = '203.0.113.11';
if ($get_ip->invoke($plugin) !== '198.51.100.42') {
	throw new RuntimeException('Untrusted forwarding headers overrode the connecting IP.');
}

define('SLH_TRUSTED_PROXY_CIDRS', ['198.51.100.0/24', '2001:db8:1234::/48', 'bad-range', '0.0.0.0/0']);
if ($get_ip->invoke($plugin) !== '203.0.113.9') {
	throw new RuntimeException('Trusted proxy visitor IP was not read.');
}
$_SERVER['REMOTE_ADDR'] = '198.51.101.42';
if ($get_ip->invoke($plugin) !== '198.51.101.42') {
	throw new RuntimeException('Unlisted proxy address was trusted.');
}
$_SERVER['REMOTE_ADDR'] = '198.51.100.42';
$_SERVER['HTTP_CF_CONNECTING_IP'] = '203.0.113.9, 203.0.113.10';
if ($get_ip->invoke($plugin) !== '198.51.100.42') {
	throw new RuntimeException('Multiple visitor IP values were trusted.');
}
$_SERVER['REMOTE_ADDR'] = '2001:db8:1234::42';
$_SERVER['HTTP_CF_CONNECTING_IP'] = '2001:db8:feed::9';
if ($get_ip->invoke($plugin) !== '2001:db8:feed::9') {
	throw new RuntimeException('Trusted IPv6 proxy visitor IP was not read.');
}

$_SERVER['REMOTE_ADDR'] = '198.51.101.42';
$_SERVER['HTTP_CF_CONNECTING_IP'] = '203.0.113.9';
$plugin->record_failed_login($prefix . 'direct_ip');
$direct_ip = $wpdb->get_var($wpdb->prepare("SELECT ip_address FROM {$table} WHERE username = %s ORDER BY id DESC LIMIT 1", $prefix . 'direct_ip'));
if ($direct_ip !== '198.51.101.42') {
	throw new RuntimeException('Failed login stored a spoofed direct-request IP.');
}
$_SERVER['REMOTE_ADDR'] = '198.51.100.42';
$plugin->record_failed_login($prefix . 'trusted_ip');
$trusted_ip = $wpdb->get_var($wpdb->prepare("SELECT ip_address FROM {$table} WHERE username = %s ORDER BY id DESC LIMIT 1", $prefix . 'trusted_ip'));
if ($trusted_ip !== '203.0.113.9') {
	throw new RuntimeException('Failed login did not store the configured proxy visitor IP.');
}

unset($_SERVER['REMOTE_ADDR']);
if ($get_ip->invoke($plugin) !== '') {
	throw new RuntimeException('Forwarded IP was used without a connecting address.');
}

echo 'WordPress ' . $wp_version . ' login history and sorting smoke test passed.' . PHP_EOL;
