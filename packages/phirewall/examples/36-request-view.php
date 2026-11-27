<?php

declare(strict_types=1);

/**
 * Example 36: The two readings of a request (RequestView)
 *
 * A request reaches the firewall as the PSR-7 request the application's
 * library built and as the server parameters it was built from
 * (getServerParams(): REQUEST_METHOD, REQUEST_URI, HTTP_*). The two differ
 * when the library dropped or rewrote a value, or a middleware in front of
 * the firewall changed the request; the application can read either.
 *
 * Every built-in rule reads both: a rule that restricts (blocklist, fail2ban
 * and allow2ban filters, throttle scope, track) matches when one reading
 * matches, a safelist only when every reading matches.
 * Flowd\Phirewall\Http\RequestView gives closures you write the same two
 * readings.
 *
 * This example shows:
 *   1. What RequestView::of() returns for a request whose readings differ.
 *   2. A blocklist that matches on the server parameters alone.
 *   3. A safelist that does not apply because one reading differs.
 *   4. A closure rule written with the view.
 *   5. Config::inspectServerParameters(false): every rule, and the view,
 *      reads the PSR-7 request alone.
 *
 * Run: php examples/36-request-view.php
 */

require __DIR__ . '/../vendor/autoload.php';

use Flowd\Phirewall\Config;
use Flowd\Phirewall\Http\Firewall;
use Flowd\Phirewall\Http\RequestView;
use Flowd\Phirewall\Portable\PortableConfig;
use Flowd\Phirewall\Store\InMemoryCache;
use Nyholm\Psr7\ServerRequest;
use Psr\Http\Message\ServerRequestInterface;

echo "=== The Two Readings of a Request ===\n\n";

// =============================================================================
// 1. The view
// =============================================================================

echo "--- 1. RequestView::of() ---\n";

// A framework applied X-HTTP-Method-Override (POST became PUT), a front
// controller stripped the /admin prefix from the path, and the PSR-7 library
// did not carry the User-Agent header over. The server parameters still hold
// what the client sent.
$rewritten = new ServerRequest('PUT', '/settings', ['Host' => 'shop.example'], null, '1.1', [
    'REMOTE_ADDR' => '192.0.2.10',
    'REQUEST_METHOD' => 'POST',
    'REQUEST_URI' => '/admin/settings',
    'HTTP_HOST' => 'shop.example',
    'HTTP_X_HTTP_METHOD_OVERRIDE' => 'PUT',
    'HTTP_USER_AGENT' => 'sqlmap/1.7',
]);

$requestView = RequestView::of($rewritten);

// Each list starts with the PSR-7 value and adds the server parameter when it differs.
check($requestView->methods() === ['PUT', 'POST'], 'methods()            ' . json($requestView->methods()));
check($requestView->targets() === ['/settings', '/admin/settings'], 'targets()            ' . json($requestView->targets()));
check($requestView->paths() === ['/settings', '/admin/settings'], 'paths()              ' . json($requestView->paths()));
check($requestView->header('user-agent') === ['sqlmap/1.7'], "header('user-agent') " . json($requestView->header('user-agent')));
// Host is in both readings with the same value, so it is listed once.
check($requestView->header('Host') === ['shop.example'], "header('Host')       " . json($requestView->header('Host')));
check($rewritten->getHeaderLine('User-Agent') === '', 'the PSR-7 request alone has no User-Agent');
check(
    array_keys($requestView->headers()) === ['Host', 'X-Http-Method-Override', 'User-Agent'],
    'headers() names      ' . json(array_keys($requestView->headers())),
);

// =============================================================================
// Rules for steps 2 to 5
// =============================================================================

/**
 * @param list<string> $closureSawPaths filled with what the closure rule read
 */
function buildFirewall(bool $inspectServerParameters, array &$closureSawPaths): Firewall
{
    $config = (new Config(new InMemoryCache()))->with(
        PortableConfig::create()->safelist('health', PortableConfig::filterPathEquals('/health')),
    );
    $config->blocklists->knownScanners();

    // A closure receives the PSR-7 request. Reading the path through the view
    // also catches the address the client sent before a middleware rewrote it.
    $config->blocklists->add('admin-area', function (ServerRequestInterface $serverRequest) use (&$closureSawPaths): bool {
        $paths = RequestView::of($serverRequest)->paths();
        $closureSawPaths = $paths;
        foreach ($paths as $path) {
            if (str_starts_with($path, '/admin/')) {
                return true;
            }
        }

        return false;
    });

    $config->inspectServerParameters($inspectServerParameters);

    return new Firewall($config);
}

// The library turns a REQUEST_URI of //health into the path /health.
$ambiguousHealth = new ServerRequest('GET', '/health', [], null, '1.1', [
    'REQUEST_METHOD' => 'GET',
    'REQUEST_URI' => '//health',
    'HTTP_USER_AGENT' => 'Mozilla/5.0',
]);
$scannerInServerParameters = new ServerRequest('GET', '/products', ['User-Agent' => 'Mozilla/5.0'], null, '1.1', [
    'REQUEST_METHOD' => 'GET',
    'REQUEST_URI' => '/products',
    'HTTP_USER_AGENT' => 'Nikto/2.5.0',
]);
$health = new ServerRequest('GET', '/health', [], null, '1.1', [
    'REQUEST_METHOD' => 'GET',
    'REQUEST_URI' => '/health',
]);
$strippedPrefix = new ServerRequest('GET', '/settings', ['User-Agent' => 'Mozilla/5.0'], null, '1.1', [
    'REQUEST_METHOD' => 'GET',
    'REQUEST_URI' => '/admin/settings',
    'HTTP_USER_AGENT' => 'Mozilla/5.0',
]);

$closureSawPaths = [];
$firewall = buildFirewall(true, $closureSawPaths);

// =============================================================================
// 2. A blocklist that matches one reading
// =============================================================================

echo "\n--- 2. Blocklist: one reading is enough ---\n";
assertDecision($firewall, $scannerInServerParameters, 'blocked', 'scanner User-Agent only in HTTP_USER_AGENT');

// =============================================================================
// 3. A safelist that needs every reading
// =============================================================================

echo "\n--- 3. Safelist: every reading must match ---\n";
assertDecision($firewall, $health, 'safelisted', 'path and REQUEST_URI are /health');
assertDecision($firewall, $ambiguousHealth, 'pass', 'REQUEST_URI is //health: not safelisted');

// =============================================================================
// 4. A closure rule written with the view
// =============================================================================

echo "\n--- 4. Closure rule with RequestView ---\n";
assertDecision($firewall, $strippedPrefix, 'blocked', 'REQUEST_URI /admin/settings, path /settings');
check($closureSawPaths === ['/settings', '/admin/settings'], 'the closure read ' . json($closureSawPaths));

// =============================================================================
// 5. inspectServerParameters(false)
// =============================================================================

echo "\n--- 5. inspectServerParameters(false) ---\n";
// For rules written against the request as the framework rewrote it.
$psr7Only = buildFirewall(false, $closureSawPaths);

assertDecision($psr7Only, $scannerInServerParameters, 'pass', 'HTTP_USER_AGENT is not read');
assertDecision($psr7Only, $ambiguousHealth, 'safelisted', 'REQUEST_URI is not read');
assertDecision($psr7Only, $strippedPrefix, 'pass', 'closure: the view holds the PSR-7 path');
check($closureSawPaths === ['/settings'], 'the closure read ' . json($closureSawPaths));

echo "\n=== Example Complete ===\n";

function assertDecision(Firewall $firewall, ServerRequest $serverRequest, string $expected, string $label): void
{
    $actual = $firewall->decide($serverRequest)->outcome->value;
    if ($actual !== $expected) {
        fwrite(STDERR, sprintf("ASSERTION FAILED: %s, expected %s, got %s\n", $label, $expected, $actual));
        exit(1);
    }

    echo sprintf("   [ok] %-44s -> %s\n", $label, strtoupper($actual));
}

function check(bool $condition, string $label): void
{
    if (!$condition) {
        fwrite(STDERR, sprintf("ASSERTION FAILED: %s\n", $label));
        exit(1);
    }

    echo sprintf("   [ok] %s\n", $label);
}

/** @param list<mixed> $values */
function json(array $values): string
{
    return json_encode($values, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
}
