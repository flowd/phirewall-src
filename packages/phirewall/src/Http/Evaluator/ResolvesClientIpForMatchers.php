<?php

declare(strict_types=1);

namespace Flowd\Phirewall\Http\Evaluator;

use Flowd\Phirewall\Config\MatchResult;
use Flowd\Phirewall\Config\RequestMatcherInterface;
use Flowd\Phirewall\Matchers\ClientIpResolverAware;
use Flowd\Phirewall\Matchers\ReadingsAware;
use Psr\Http\Message\ServerRequestInterface;

/**
 * Shared matcher invocation that late-binds the client-IP resolver.
 *
 * A {@see ClientIpResolverAware} matcher (IP-aware) with no explicit resolver reads
 * the client IP through $defaultResolver - the evaluating Config's resolver
 * ({@see \Flowd\Phirewall\Config::clientIpResolver()}) - so IP rules honour the
 * Config they run under regardless of which layer or rule section defined them. A
 * {@see ReadingsAware} matcher also learns whether it is evaluated for a safelist
 * ($permissive) or for a rule that restricts. Any other matcher is matched directly.
 */
trait ResolvesClientIpForMatchers
{
    /**
     * @param callable(ServerRequestInterface): ?string $defaultResolver
     * @param bool $permissive True for a safelist, false for a rule that restricts.
     */
    private function matchWithClientIpResolver(
        RequestMatcherInterface $requestMatcher,
        ServerRequestInterface $serverRequest,
        callable $defaultResolver,
        bool $permissive,
    ): MatchResult {
        return match (true) {
            $requestMatcher instanceof ReadingsAware => $requestMatcher->matchReadings($serverRequest, $defaultResolver, $permissive),
            $requestMatcher instanceof ClientIpResolverAware => $requestMatcher->matchWithResolver($serverRequest, $defaultResolver),
            default => $requestMatcher->match($serverRequest),
        };
    }
}
