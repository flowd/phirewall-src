<?php

declare(strict_types=1);

namespace Flowd\Phirewall\Matchers;

use Flowd\Phirewall\Config\MatchResult;
use Flowd\Phirewall\Config\RequestMatcherInterface;
use Flowd\Phirewall\Http\RequestView;
use Psr\Http\Message\ServerRequestInterface;

/**
 * Blocks requests whose User-Agent matches known attack tools, vulnerability scanners,
 * and exploit frameworks.
 *
 * Readings of User-Agent ({@see RequestView}): in a rule that restricts, one
 * reading that names a scanner is enough; on a safelist every reading has to
 * name one. The evaluators pass the use ({@see ReadingsAware}); match(), called
 * directly, reads the request as a rule that restricts does.
 *
 * Ships with a curated default list. Passing your own list to the constructor
 * replaces the defaults; to extend or reduce them, explicitly merge with DEFAULT_PATTERNS.
 *
 * Usage:
 *   // Use defaults
 *   $config->blocklists->knownScanners();
 *
 *   // Add custom patterns on top of defaults by merging with DEFAULT_PATTERNS
 *   $config->blocklists->knownScanners('scanners', [...KnownScannerMatcher::DEFAULT_PATTERNS, 'my-tool']);
 *
 *   // Use only your own list (no defaults)
 *   new KnownScannerMatcher(['my-tool', 'other-tool']);
 */
final readonly class KnownScannerMatcher implements RequestMatcherInterface, ReadingsAware
{
    /**
     * Default list of known attack tools and scanners (case-insensitive substrings).
     *
     * @var list<string>
     */
    public const DEFAULT_PATTERNS = [
        'sqlmap',
        'nikto',
        'nmap',
        'masscan',
        'zmeu',
        'havij',
        'acunetix',
        'nessus',
        'openvas',
        'w3af',
        'dirbuster',
        'gobuster',
        'wfuzz',
        'hydra',
        'medusa',
        'burpsuite',
        'burp suite',
        'skipfish',
        'whatweb',
        'metasploit',
        'msfconsole',
        'nuclei',
        'ffuf',
        'feroxbuster',
        'joomscan',
        'wpscan',
    ];

    /** @var list<string> */
    private array $patterns;

    /**
     * @param list<string>|null $patterns UA substrings to block (case-insensitive). Defaults to DEFAULT_PATTERNS.
     */
    public function __construct(?array $patterns = null)
    {
        $rawPatterns = $patterns ?? self::DEFAULT_PATTERNS;
        $normalized = [];
        foreach ($rawPatterns as $rawPattern) {
            $rawPattern = strtolower(trim($rawPattern));
            if ($rawPattern === '') {
                throw new \InvalidArgumentException('KnownScannerMatcher patterns must not contain empty strings.');
            }

            $normalized[] = $rawPattern;
        }

        $this->patterns = $normalized;
    }

    /**
     * As a rule that restricts: one reading of `User-Agent` that names a scanner is enough.
     */
    public function match(ServerRequestInterface $serverRequest): MatchResult
    {
        return $this->matchReadings($serverRequest, static fn(): ?string => null, false);
    }

    /**
     * @internal Called by the evaluators ({@see ReadingsAware}).
     */
    public function matchReadings(ServerRequestInterface $serverRequest, callable $defaultResolver, bool $permissive): MatchResult
    {
        $requestView = RequestView::of($serverRequest);
        if ($permissive) {
            // A safelist: every line of User-Agent, that of the PSR-7 request first, has to name a scanner.
            $named = null;
            foreach ($requestView->headerLines('User-Agent') as $userAgent) {
                $pattern = $this->patternIn($userAgent);
                if ($pattern === null) {
                    return MatchResult::noMatch();
                }

                $named ??= $pattern;
            }

            return MatchResult::matched('known_scanner', ['ua_pattern' => $named]);
        }

        // Also the User-Agent of the server parameters when the PSR-7 request holds another or none.
        foreach ($requestView->header('User-Agent') as $userAgent) {
            $pattern = $this->patternIn($userAgent);
            if ($pattern !== null) {
                return MatchResult::matched('known_scanner', ['ua_pattern' => $pattern]);
            }
        }

        return MatchResult::noMatch();
    }

    private function patternIn(string $userAgent): ?string
    {
        $userAgent = strtolower($userAgent);
        foreach ($this->patterns as $pattern) {
            if (str_contains($userAgent, $pattern)) {
                return $pattern;
            }
        }

        return null;
    }
}
