<?php

declare(strict_types=1);

/**
 * Example 35: Diagnostics headers from a matcher
 *
 * enableResponseHeaders() puts the type and name of the rule that blocked a
 * request on the response (X-Phirewall, X-Phirewall-Matched).
 * enableDiagnosticsHeaders() adds what the matcher itself says about its match:
 * a matcher declares headers in the `diagnostic_headers` metadata of its
 * MatchResult, and the firewall copies them onto the blocked response.
 *
 * Only names that start with X-Phirewall- are copied, and never the built-in
 * X-Phirewall-Matched or X-Phirewall-Safelist, so a matcher cannot overwrite
 * them or set arbitrary response headers. The headers tell a client which rule
 * fired and why: keep them off in production unless you need them.
 *
 * This example shows:
 *   1. The headers on a blocklist block, with the names that are dropped.
 *   2. The headers on a fail2ban block, and their absence once the ban holds.
 *   3. No diagnostics headers without the option.
 *
 * Run: php examples/35-diagnostics-headers.php
 */

require __DIR__ . '/../vendor/autoload.php';

use Flowd\Phirewall\Config;
use Flowd\Phirewall\Config\MatchResult;
use Flowd\Phirewall\Config\RequestMatcherInterface;
use Flowd\Phirewall\Config\Rule\BlocklistRule;
use Flowd\Phirewall\Config\Rule\Fail2BanRule;
use Flowd\Phirewall\Middleware;
use Flowd\Phirewall\Store\InMemoryCache;
use Nyholm\Psr7\Factory\Psr17Factory;
use Nyholm\Psr7\Response;
use Nyholm\Psr7\ServerRequest;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

echo "=== Diagnostics Headers ===\n\n";

/**
 * Matches requests for paths no real client asks for and says which entry of
 * its list matched. The last two headers are there to show that the firewall
 * drops them.
 */
final readonly class ProbePathMatcher implements RequestMatcherInterface
{
    /** @param array<string, string> $probes path => category */
    public function __construct(private array $probes)
    {
    }

    public function match(ServerRequestInterface $serverRequest): MatchResult
    {
        $path = $serverRequest->getUri()->getPath();
        if (!isset($this->probes[$path])) {
            return MatchResult::noMatch();
        }

        return MatchResult::matched('probe_path', [
            'diagnostic_headers' => [
                'X-Phirewall-Probe' => $this->probes[$path],
                'X-Phirewall-Probe-Path' => $path,
                'X-Phirewall-Matched' => 'spoofed',   // reserved: dropped
                'X-Debug-Probe' => 'not-prefixed',    // not X-Phirewall-*: dropped
            ],
        ]);
    }
}

function probeMiddleware(bool $diagnostics, bool $responseHeaders = true): Middleware
{
    $config = new Config(new InMemoryCache());
    $config->enableResponseHeaders($responseHeaders);
    $config->enableDiagnosticsHeaders($diagnostics);

    $config->blocklists->addRule(new BlocklistRule(
        'repository-probe',
        new ProbePathMatcher(['/.git/config' => 'vcs', '/.svn/entries' => 'vcs']),
    ));
    // Every match is blocked; the second match within ten minutes bans the client.
    $config->fail2ban->addRule(new Fail2BanRule(
        name: 'credential-probe',
        threshold: 2,
        period: 600,
        banSeconds: 3600,
        requestMatcher: new ProbePathMatcher(['/.env' => 'secrets', '/.aws/credentials' => 'secrets']),
        keyExtractor: null, // the client IP
    ));

    return new Middleware($config, new Psr17Factory());
}

$handler = new class () implements RequestHandlerInterface {
    public function handle(ServerRequestInterface $serverRequest): ResponseInterface
    {
        return new Response(200);
    }
};

/**
 * @param array<string, string> $expectedHeaders X-Phirewall-* headers the response must carry, and no others
 */
function expectHeaders(Middleware $middleware, RequestHandlerInterface $requestHandler, string $path, int $expectedStatus, array $expectedHeaders, string $label): void
{
    $request = new ServerRequest('GET', $path, [], null, '1.1', ['REMOTE_ADDR' => '192.0.2.50']);
    $response = $middleware->process($request, $requestHandler);

    $actualHeaders = [];
    foreach (array_keys($response->getHeaders()) as $name) {
        if (stripos((string) $name, 'X-Phirewall') === 0 || stripos((string) $name, 'X-Debug') === 0) {
            $actualHeaders[(string) $name] = $response->getHeaderLine((string) $name);
        }
    }

    ksort($actualHeaders);
    ksort($expectedHeaders);

    if ($response->getStatusCode() !== $expectedStatus || $actualHeaders !== $expectedHeaders) {
        fwrite(STDERR, sprintf(
            "ASSERTION FAILED: %s, expected %d %s, got %d %s\n",
            $label,
            $expectedStatus,
            json_encode($expectedHeaders),
            $response->getStatusCode(),
            json_encode($actualHeaders),
        ));
        exit(1);
    }

    echo sprintf("   [ok] %s: GET %s -> %d\n", $label, $path, $response->getStatusCode());
    foreach ($actualHeaders as $name => $value) {
        echo sprintf("          %s: %s\n", $name, $value);
    }
}

// =============================================================================
// 1. Blocklist
// =============================================================================

echo "--- 1. Blocklist block, diagnostics on ---\n";
$middleware = probeMiddleware(true);

expectHeaders($middleware, $handler, '/.git/config', 403, [
    'X-Phirewall' => 'blocklist',
    'X-Phirewall-Matched' => 'repository-probe',
    'X-Phirewall-Probe' => 'vcs',
    'X-Phirewall-Probe-Path' => '/.git/config',
], 'blocklist');

// Without the built-in headers the spoofed X-Phirewall-Matched would stand
// alone on the response if the firewall copied it; it does not.
expectHeaders(probeMiddleware(true, false), $handler, '/.svn/entries', 403, [
    'X-Phirewall-Probe' => 'vcs',
    'X-Phirewall-Probe-Path' => '/.svn/entries',
], 'blocklist, response headers off');

// =============================================================================
// 2. Fail2ban
// =============================================================================

echo "\n--- 2. Fail2ban block, diagnostics on ---\n";

expectHeaders($middleware, $handler, '/.env', 403, [
    'X-Phirewall' => 'fail2ban',
    'X-Phirewall-Matched' => 'credential-probe',
    'X-Phirewall-Probe' => 'secrets',
    'X-Phirewall-Probe-Path' => '/.env',
], 'first match');

expectHeaders($middleware, $handler, '/.aws/credentials', 403, [
    'X-Phirewall' => 'fail2ban',
    'X-Phirewall-Matched' => 'credential-probe',
    'X-Phirewall-Probe' => 'secrets',
    'X-Phirewall-Probe-Path' => '/.aws/credentials',
], 'second match, bans');

// A banned client is blocked on the ban alone; the matcher does not run, so
// there is nothing it could declare.
expectHeaders($middleware, $handler, '/', 403, [
    'X-Phirewall' => 'fail2ban',
    'X-Phirewall-Matched' => 'credential-probe',
], 'banned client');

// =============================================================================
// 3. Without enableDiagnosticsHeaders()
// =============================================================================

echo "\n--- 3. Diagnostics off ---\n";
$middleware = probeMiddleware(false);

expectHeaders($middleware, $handler, '/.git/config', 403, [
    'X-Phirewall' => 'blocklist',
    'X-Phirewall-Matched' => 'repository-probe',
], 'blocklist');

expectHeaders($middleware, $handler, '/.env', 403, [
    'X-Phirewall' => 'fail2ban',
    'X-Phirewall-Matched' => 'credential-probe',
], 'fail2ban');

expectHeaders($middleware, $handler, '/index.html', 200, [], 'unmatched request');

echo "\n=== Example Complete ===\n";
