<?php

declare(strict_types=1);

/**
 * Example 34: Blocking the request whose signal imposes the ban
 *
 * A handler behind Middleware records failures with
 * RequestContext::recordFailure(); the middleware counts them after the
 * handler has returned. When a signal reaches the fail2ban threshold:
 *   - by default the handler's response is delivered unchanged and the ban
 *     holds from the next request on;
 *   - with $config->enableBlockOnSignalBan() the middleware replaces the
 *     handler's response with the regular blocked response (403).
 *
 * Either way the handler has already run: the option changes what the client
 * sees, not what the application did. See 27-request-context.php for the
 * RequestContext API itself.
 *
 * Run: php examples/34-block-on-signal-ban.php
 */

require __DIR__ . '/../vendor/autoload.php';

use Flowd\Phirewall\Config;
use Flowd\Phirewall\Context\RequestContext;
use Flowd\Phirewall\Middleware;
use Flowd\Phirewall\Store\InMemoryCache;
use Nyholm\Psr7\Factory\Psr17Factory;
use Nyholm\Psr7\Response;
use Nyholm\Psr7\ServerRequest;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

echo "=== Block on Signal Ban ===\n\n";

// Rejects every login and signals the failure; counts how often it ran so the
// script can show that the handler also runs for the request that gets 403.
final class RejectingLoginHandler implements RequestHandlerInterface
{
    public int $calls = 0;

    public function handle(ServerRequestInterface $serverRequest): ResponseInterface
    {
        ++$this->calls;

        /** @var RequestContext|null $context */
        $context = $serverRequest->getAttribute(RequestContext::ATTRIBUTE_NAME);
        $context?->recordFailure('login-failures');

        return new Response(401);
    }
}

$loginHandler = new RejectingLoginHandler();

/**
 * Three failures in five minutes ban the client for an hour. The filter is
 * closed because a fail2ban filter blocks every request it matches; the
 * handler decides what a failure is.
 */
function loginMiddleware(bool $blockOnSignalBan): Middleware
{
    $config = new Config(new InMemoryCache());
    $config->fail2ban->add(
        name: 'login-failures',
        threshold: 3,
        period: 300,
        ban: 3600,
        filter: fn(ServerRequestInterface $serverRequest): bool => false,
    );
    $config->enableBlockOnSignalBan($blockOnSignalBan);

    return new Middleware($config, new Psr17Factory());
}

/**
 * @param list<array{int, bool}> $expected Status and whether the handler ran, per attempt
 */
function runLogins(Middleware $middleware, RejectingLoginHandler $rejectingLoginHandler, array $expected): void
{
    foreach ($expected as $index => [$expectedStatus, $expectedRan]) {
        $callsBefore = $rejectingLoginHandler->calls;
        $request = new ServerRequest('POST', '/login', [], null, '1.1', ['REMOTE_ADDR' => '198.51.100.23']);
        $response = $middleware->process($request, $rejectingLoginHandler);
        $status = $response->getStatusCode();
        $ran = $rejectingLoginHandler->calls > $callsBefore;

        if ($status !== $expectedStatus || $ran !== $expectedRan) {
            fwrite(STDERR, sprintf("ASSERTION FAILED: attempt %d, expected %d, got %d (handler ran: %s)\n", $index + 1, $expectedStatus, $status, $ran ? 'yes' : 'no'));
            exit(1);
        }

        echo sprintf(
            "   [ok] attempt %d -> %d  %s\n",
            $index + 1,
            $status,
            $ran ? 'handler ran' : 'handler not called, blocked by the ban',
        );
    }
}

// =============================================================================
// 1. Default: the banning request still gets the handler's response
// =============================================================================

echo "--- 1. Default ---\n";
// Attempt 3 imposes the ban but returns the handler's 401; attempt 4 is the
// first one the ban blocks, before the handler runs.
runLogins(loginMiddleware(false), $loginHandler, [[401, true], [401, true], [401, true], [403, false]]);

// =============================================================================
// 2. enableBlockOnSignalBan(): the banning request itself gets 403
// =============================================================================

echo "\n--- 2. enableBlockOnSignalBan() ---\n";
// Attempt 3 still runs the handler (its side effects happen), but the client
// receives the blocked response instead of the handler's 401.
runLogins(loginMiddleware(true), $loginHandler, [[401, true], [401, true], [403, true], [403, false]]);

echo "\n=== Example Complete ===\n";
