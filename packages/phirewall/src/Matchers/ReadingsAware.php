<?php

declare(strict_types=1);

namespace Flowd\Phirewall\Matchers;

use Flowd\Phirewall\Config\MatchResult;
use Psr\Http\Message\ServerRequestInterface;

/**
 * Capability that a {@see \Flowd\Phirewall\Config\RequestMatcherInterface} can add
 * when it serves as a safelist and as a rule that restricts, and reads the
 * readings of a request ({@see \Flowd\Phirewall\Http\RequestView}) by that use.
 *
 * The evaluators pass the use together with the IP resolver of the evaluating
 * Config ({@see ClientIpResolverAware}): `$permissive` is true for a safelist
 * (every reading has to match) and false for a blocklist, a throttle scope and
 * a fail2ban, allow2ban or track filter (one matching reading is a match), as
 * in {@see Support\Readings::match()}.
 *
 * @internal Shared infrastructure for phirewall internals. Not part of the public API.
 */
interface ReadingsAware
{
    /**
     * @param callable(ServerRequestInterface): ?string $defaultResolver
     */
    public function matchReadings(ServerRequestInterface $serverRequest, callable $defaultResolver, bool $permissive): MatchResult;
}
