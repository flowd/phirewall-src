<?php

declare(strict_types=1);

/**
 * Example 33: File-backed IP blocklist with fileIp()
 *
 * $config->blocklists->fileIp() blocks client IPs listed in a plain text file
 * (one address or CIDR network per line, optional expiry) and returns a
 * FileIpBlocklistStore that writes to the same file. The matcher re-reads the
 * file when its modification time or size changes, checking at most once per
 * second, so a ban written by another process (a cron job, an admin tool, a
 * second worker) applies without a restart.
 * For lists of paths, headers or regexes use the pattern backends instead
 * (see 07-ip-blocklist.php and 15-in-memory-pattern-backend.php).
 *
 * This example shows:
 *   1. A file of addresses and networks: a listed and an unlisted client.
 *   2. Entries with an expiry.
 *   3. Adding an entry at run time; a request after the next check is blocked,
 *      and a timed ban ends at its expiry.
 *   4. A missing file: every evaluation throws until the file can be read,
 *      so the fail-open or fail-closed policy decides each request.
 *
 * Run: php examples/33-file-ip-blocklist.php
 */

require __DIR__ . '/../vendor/autoload.php';

use Flowd\Phirewall\Config;
use Flowd\Phirewall\Events\FirewallError;
use Flowd\Phirewall\Http\Firewall;
use Flowd\Phirewall\Middleware;
use Flowd\Phirewall\Store\ClockInterface;
use Flowd\Phirewall\Store\InMemoryCache;
use Nyholm\Psr7\Factory\Psr17Factory;
use Nyholm\Psr7\Response;
use Nyholm\Psr7\ServerRequest;
use Psr\EventDispatcher\EventDispatcherInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

echo "=== File-Backed IP Blocklist (fileIp) ===\n\n";

$demoDir = sys_get_temp_dir() . '/phirewall_file_ip_example_' . bin2hex(random_bytes(4));
mkdir($demoDir, 0o700, true);
$blocklistFile = $demoDir . '/banned-ips.txt';

// =============================================================================
// 1. A file of addresses and networks
// =============================================================================

echo "--- 1. Listed and unlisted clients ---\n";

// Format: entry[|expiresAt[|addedAt]], Unix timestamps; # and ; start comments.
file_put_contents($blocklistFile, implode("\n", [
    '# maintained by the abuse desk',
    '203.0.113.7',
    '198.51.100.0/24',
    '2001:db8:bad::/48',
    // Expired an hour ago: ignored when the file is read.
    '192.0.2.10|' . (time() - 3600),
    // Expires in an hour: blocked until then.
    '192.0.2.11|' . (time() + 3600),
]) . "\n");

// The clock lets the example move time forward instead of waiting; an
// application constructs its Config without one and the system time applies.
$clock = new class () implements ClockInterface {
    private float $now;

    public function __construct()
    {
        $this->now = microtime(true);
    }

    public function now(): float
    {
        return $this->now;
    }

    public function advance(float $seconds): void
    {
        $this->now += $seconds;
    }
};

$config = new Config(new InMemoryCache(), null, $clock);
$config->enableResponseHeaders();
$store = $config->blocklists->fileIp('banned-ips', $blocklistFile);
$firewall = new Firewall($config);

assertDecision($firewall, '203.0.113.7', 'blocked', 'listed address');
assertDecision($firewall, '198.51.100.42', 'blocked', 'address in listed network');
assertDecision($firewall, '2001:db8:bad::1', 'blocked', 'address in listed IPv6 network');
// IPv4-mapped IPv6 is how dual-stack servers often report IPv4 peers.
assertDecision($firewall, '::ffff:203.0.113.7', 'blocked', 'listed address, IPv4-mapped form');
assertDecision($firewall, '203.0.113.8', 'pass', 'unlisted address');

// =============================================================================
// 2. Entries with an expiry
// =============================================================================

echo "\n--- 2. Expiring entries ---\n";

assertDecision($firewall, '192.0.2.10', 'pass', 'entry that has expired');
assertDecision($firewall, '192.0.2.11', 'blocked', 'entry that has not expired yet');

// =============================================================================
// 3. Adding entries at run time
// =============================================================================

echo "\n--- 3. Adding entries at run time ---\n";

assertDecision($firewall, '192.0.2.77', 'pass', 'before the ban is written');
assertDecision($firewall, '192.0.2.88', 'pass', 'before the timed ban is written');

$store->add('192.0.2.77');
// A ban that removes itself: the line carries its expiry.
$store->addWithTtl('192.0.2.88', 900);

$written = array_map(
    static fn(string $line): string => explode('|', $line)[0] . (preg_match('/^[^|]+\|\d+/', $line) === 1 ? ' (with expiry)' : ''),
    array_slice(readEntries($blocklistFile), -2),
);
echo '   store wrote: ' . implode(', ', $written) . "\n";

// The rule checks the file at most once per second: until then it uses the
// entries it read last.
assertDecision($firewall, '192.0.2.77', 'pass', 'add(), before the next check');

// Stands for the time that passes between two requests.
$clock->advance(1);

assertDecision($firewall, '192.0.2.77', 'blocked', 'after add()');
assertDecision($firewall, '192.0.2.88', 'blocked', 'after addWithTtl(900)');

// The timed ban ends when its expiry passes, without the file changing.
$clock->advance(900);

assertDecision($firewall, '192.0.2.88', 'pass', '900 seconds after addWithTtl(900)');
assertDecision($firewall, '192.0.2.77', 'blocked', '900 seconds after add()');

// =============================================================================
// 4. A missing file
// =============================================================================

echo "\n--- 4. A missing file ---\n";

$missingFile = $demoDir . '/not-created-yet.txt';
$handler = new class () implements RequestHandlerInterface {
    public function handle(ServerRequestInterface $serverRequest): ResponseInterface
    {
        return new Response(200);
    }
};

$errors = new class () implements EventDispatcherInterface {
    /** @var list<FirewallError> */
    public array $events = [];

    public function dispatch(object $event): object
    {
        if ($event instanceof FirewallError) {
            $this->events[] = $event;
        }

        return $event;
    }
};

// Default fail-open: each exception is reported as a FirewallError event and
// the request reaches the application with no rule applied at all.
$failOpenConfig = new Config(new InMemoryCache(), $errors);
$failOpenConfig->blocklists->fileIp('banned-ips', $missingFile);
$failOpenConfig->blocklists->ip('also-skipped', '203.0.113.7');
$failOpenMiddleware = new Middleware($failOpenConfig, new Psr17Factory());

$statuses = [];
for ($i = 0; $i < 3; ++$i) {
    $statuses[] = $failOpenMiddleware->process(clientRequest('203.0.113.7'), $handler)->getStatusCode();
}

check($statuses === [200, 200, 200], 'fail-open: three requests of a listed client get 200');
// The exception says the blocklist file is not readable (an error handler
// that ignores the @ operator reports the failed stat call instead).
check(count($errors->events) === 3, 'fail-open: one FirewallError per request');

// Fail-closed: each exception reaches the caller (a 500 in a real stack).
$failClosedConfig = new Config(new InMemoryCache());
$failClosedConfig->setFailOpen(false);
$failClosedConfig->blocklists->fileIp('banned-ips', $missingFile);
$failClosedMiddleware = new Middleware($failClosedConfig, new Psr17Factory());

$exceptions = 0;
for ($i = 0; $i < 3; ++$i) {
    try {
        $failClosedMiddleware->process(clientRequest('203.0.113.7'), $handler);
    } catch (\Exception) {
        ++$exceptions;
    }
}

check($exceptions === 3, 'fail-closed: the exception propagates on every request');

// Once the file exists (empty is fine) the rule applies, with no restart and
// without waiting: until the first read succeeds every evaluation reads it.
// Create it at deploy time; the store creates it on its first write too.
file_put_contents($missingFile, "203.0.113.9\n");

$response = $failOpenMiddleware->process(clientRequest('203.0.113.9'), $handler);
check($response->getStatusCode() === 403, 'file created: a client it lists gets 403');
$response = $failOpenMiddleware->process(clientRequest('203.0.113.7'), $handler);
check($response->getStatusCode() === 403, 'file created: the other rules apply again');
$response = $failOpenMiddleware->process(clientRequest('203.0.113.10'), $handler);
check($response->getStatusCode() === 200, 'file created: an unlisted client gets 200');
check(count($errors->events) === 3, 'file created: no further FirewallError');

// =============================================================================
// Cleanup
// =============================================================================

foreach (glob($demoDir . '/*') ?: [] as $file) {
    unlink($file);
}

rmdir($demoDir);

echo "\n=== Example Complete ===\n";

function clientRequest(string $ip): ServerRequest
{
    return new ServerRequest('GET', '/', [], null, '1.1', ['REMOTE_ADDR' => $ip]);
}

function assertDecision(Firewall $firewall, string $ip, string $expected, string $label): void
{
    $actual = $firewall->decide(clientRequest($ip))->outcome->value;
    if ($actual !== $expected) {
        fwrite(STDERR, sprintf("ASSERTION FAILED: %s (%s), expected %s, got %s\n", $label, $ip, $expected, $actual));
        exit(1);
    }

    echo sprintf("   [ok] %-40s %-18s -> %s\n", $label, $ip, strtoupper($actual));
}

function check(bool $condition, string $label): void
{
    if (!$condition) {
        fwrite(STDERR, sprintf("ASSERTION FAILED: %s\n", $label));
        exit(1);
    }

    echo sprintf("   [ok] %s\n", $label);
}

/** @return list<string> */
function readEntries(string $file): array
{
    $lines = file($file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [];

    return array_values(array_filter($lines, static fn(string $line): bool => !str_starts_with($line, '#')));
}
