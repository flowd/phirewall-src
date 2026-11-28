<?php

declare(strict_types=1);

namespace Flowd\PhirewallPresetOwaspCrs;

use Flowd\Phirewall\Config\MatchResult;
use Flowd\Phirewall\Config\RequestMatcherInterface;
use Flowd\Phirewall\Matchers\ClientIpResolverAware;
use Flowd\Phirewall\Matchers\CompiledDataCacheAware;
use Flowd\Phirewall\Matchers\FailOpenAware;
use Flowd\Phirewall\Support\CompiledDataCache;
use Flowd\PhirewallPresetOwaspCrs\Engine\CoreRuleSetMatcher;
use Psr\Http\Message\ServerRequestInterface;

/**
 * Asks the CRS matcher only for a request without a client IP.
 *
 * The blocklist companion of the {@see Presets::fail2ban()} rule: the keyless
 * fail2ban rule skips a request for which the evaluating Config's resolver
 * yields no key (null or ''; {@see \Flowd\Phirewall\Config::resolveKey()}), so
 * this matcher returns no match without running the rules when that resolver
 * yields a client IP, and the CRS result otherwise. Both rules share one
 * {@see CoreRuleSetMatcher}, so the rules run at most once per request.
 *
 * @internal Part of {@see Presets::fail2ban()}; not part of the public API.
 */
final readonly class WithoutClientIpMatcher implements RequestMatcherInterface, ClientIpResolverAware, CompiledDataCacheAware, FailOpenAware
{
    public function __construct(private CoreRuleSetMatcher $coreRuleSetMatcher)
    {
    }

    public function match(ServerRequestInterface $serverRequest): MatchResult
    {
        return $this->matchWithResolver($serverRequest, static function (ServerRequestInterface $serverRequest): ?string {
            $remoteAddr = $serverRequest->getServerParams()['REMOTE_ADDR'] ?? null;
            return is_string($remoteAddr) && $remoteAddr !== '' ? $remoteAddr : null;
        });
    }

    public function matchWithResolver(ServerRequestInterface $serverRequest, callable $defaultResolver): MatchResult
    {
        $clientIp = $defaultResolver($serverRequest);
        if ($clientIp !== null && $clientIp !== '') {
            return MatchResult::noMatch();
        }

        return $this->coreRuleSetMatcher->match($serverRequest);
    }

    public function useCompiledDataCache(CompiledDataCache $compiledDataCache): void
    {
        $this->coreRuleSetMatcher->useCompiledDataCache($compiledDataCache);
    }

    public function useFailOpen(bool $failOpen): void
    {
        $this->coreRuleSetMatcher->useFailOpen($failOpen);
    }
}
