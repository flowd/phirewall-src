<?php

declare(strict_types=1);

namespace Flowd\Phirewall\Config;

use Flowd\Phirewall\Matchers\ClientIpResolverAware;
use Flowd\Phirewall\Matchers\ClockAware;
use Flowd\Phirewall\Matchers\Support\CidrMatcher;
use Flowd\Phirewall\Store\ClockInterface;
use Psr\Http\Message\ServerRequestInterface;

/**
 * Request matcher that blocks when the client IP appears in a file-based list.
 *
 * Supports plain IPs (IPv4/IPv6) and CIDR ranges. The file is reloaded when its
 * modification time or its size differs from the last successful load, so
 * third-party generated lists can be swapped in atomically (e.g., via rename)
 * without restarting the process, and an entry appended in the same second as
 * the last load is still seen. A rewrite in the same second that keeps the size
 * is not noticed until the file changes again.
 *
 * To avoid blocking I/O on every request and to reduce DoS risk from transient
 * filesystem issues, reload attempts are throttled by a minimal reload interval
 * and the matcher keeps using the last known good state if a reload fails.
 * Until the file has been read once there is no such state: every evaluation
 * tries to read it and throws when that fails.
 *
 * An entry with an expiry (`ip|expiresAt`) matches while the clock is before
 * `expiresAt` and stops matching from that second on, whether or not the file
 * changes in between.
 *
 * The interval and the expiry of entries follow the evaluating Config's clock
 * ({@see ClockAware}), or the system time when it has none.
 */
final class FileIpBlocklistMatcher implements RequestMatcherInterface, ClientIpResolverAware, ClockAware
{
    /**
     * Canonical address => second from which it no longer matches
     * (PHP_INT_MAX for an entry without expiry).
     *
     * @var array<string, int>
     */
    private array $exactIps = [];

    /** @var list<array{network:string,bits:int,expiresAt:int}> */
    private array $cidrBlocks = [];

    private ?int $lastModified = null;

    private ?int $lastSize = null;

    private ?int $lastReloadAttempt = null;

    private ?ClockInterface $clock = null;

    /**
     * @param (callable(ServerRequestInterface): ?string)|null $ipResolver
     *                                                                     How to extract the client IP from a request. When omitted
     *                                                                     ({@see ClientIpResolverAware}), the matcher late-binds to the
     *                                                                     resolver of the {@see \Flowd\Phirewall\Config} it is evaluated
     *                                                                     under, falling back to `REMOTE_ADDR` (the raw peer address,
     *                                                                     no proxy headers) when used standalone or when that
     *                                                                     Config sets none. Deployments behind a CDN, load balancer, or
     *                                                                     reverse proxy must configure a trusted client-IP resolver - set
     *                                                                     it on the Config via `setIpResolver((new TrustedProxyResolver([...]))->resolve(...))`,
     *                                                                     or pass one explicitly here as `(new TrustedProxyResolver([...]))->resolve(...)`
     *                                                                     - otherwise every request appears to come from the proxy's
     *                                                                     address and the blocklist will either fail to match real
     *                                                                     attackers or end up banning the proxy itself. An explicitly
     *                                                                     passed resolver always wins over the Config's.
     */
    public function __construct(
        private readonly string $filePath,
        ?callable $ipResolver = null,
        private readonly int $minReloadIntervalSec = 1,
    ) {
        if ($this->minReloadIntervalSec < 0) {
            throw new \InvalidArgumentException('minReloadIntervalSec must be >= 0');
        }

        $this->ipResolver = $ipResolver;
    }

    /** @var (callable(ServerRequestInterface):?string)|null */
    private $ipResolver;

    public function useClock(?ClockInterface $clock): void
    {
        $this->clock = $clock;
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
        $resolver = $this->ipResolver ?? $defaultResolver;
        $ipAddress = $resolver($serverRequest);
        if (!is_string($ipAddress) || $ipAddress === '') {
            return MatchResult::noMatch();
        }

        $now = $this->reloadIfChanged();

        // Collapse IPv4-mapped IPv6 peers (`::ffff:x.x.x.x`) so a client
        // presented in that form by a dual-stack host still matches IPv4 entries.
        // An entry matches while the clock is before its expiry, as at load.
        if (($this->exactIps[CidrMatcher::canonicalizeIp($ipAddress)] ?? 0) > $now) {
            return MatchResult::matched('ip_file_blocklist', ['ip' => $ipAddress]);
        }

        $ipBinary = @inet_pton($ipAddress);
        if ($ipBinary === false) {
            return MatchResult::noMatch();
        }

        foreach ($this->cidrBlocks as $cidrBlock) {
            if (CidrMatcher::matches($ipBinary, $cidrBlock) && $cidrBlock['expiresAt'] > $now) {
                return MatchResult::matched('ip_file_blocklist', ['ip' => $ipAddress]);
            }
        }

        return MatchResult::noMatch();
    }

    /**
     * @return int the current time, by which entries are matched
     */
    private function reloadIfChanged(): int
    {
        $now = $this->clock instanceof ClockInterface ? (int) floor($this->clock->now()) : time();
        // The interval only applies once the file has been read: before that
        // there are no entries to fall back on, so a skipped attempt would
        // match the request against an empty list.
        if ($this->lastModified !== null && $this->minReloadIntervalSec > 0 && $this->lastReloadAttempt !== null && ($now - $this->lastReloadAttempt) < $this->minReloadIntervalSec) {
            return $now;
        }

        $this->lastReloadAttempt = $now;

        clearstatcache(false, $this->filePath);
        $stat = @stat($this->filePath);
        if ($stat === false) {
            // On first load we must fail hard to avoid using an undefined state.
            if ($this->lastModified === null) {
                throw new \RuntimeException(sprintf('Blocklist file "%s" is not readable.', $this->filePath));
            }

            // For subsequent reloads, keep using the last known good state.
            return $now;
        }

        // Modification times have whole seconds: a write in the same second as
        // the last load keeps the time, an append still changes the size.
        $mtime = $stat['mtime'];
        $size = $stat['size'];
        if ($this->lastModified !== null && $mtime === $this->lastModified && $size === $this->lastSize) {
            return $now;
        }

        $content = @file_get_contents($this->filePath);
        if ($content === false) {
            if ($this->lastModified === null) {
                throw new \RuntimeException(sprintf('Failed to read blocklist file "%s".', $this->filePath));
            }

            // Keep using last known good state on transient read failures.
            return $now;
        }

        $lines = preg_split('/\r?\n/', $content) ?: [];
        $exactIps = [];
        $cidrBlocks = [];

        foreach ($lines as $line) {
            $trimmed = trim($line);
            if ($trimmed === '') {
                continue;
            }

            if (str_starts_with($trimmed, '#')) {
                continue;
            }

            if (str_starts_with($trimmed, ';')) {
                continue;
            }

            [$entry, $expiresAt] = $this->parseEntry($trimmed);
            if ($entry === null) {
                continue;
            }

            if ($expiresAt !== null && $expiresAt <= $now) {
                continue;
            }

            $expiresAt ??= PHP_INT_MAX;
            if (str_contains($entry, '/')) {
                $compiled = CidrMatcher::compile($entry);
                if ($compiled !== null) {
                    $cidrBlocks[] = $compiled + ['expiresAt' => $expiresAt];
                }

                continue;
            }

            if (filter_var($entry, FILTER_VALIDATE_IP) !== false) {
                // Of several lines for one address, the latest expiry applies.
                $key = CidrMatcher::canonicalizeIp($entry);
                $exactIps[$key] = max($exactIps[$key] ?? 0, $expiresAt);
            }
        }

        // Only swap state after successful parse.
        $this->lastModified = $mtime;
        $this->lastSize = $size;
        $this->exactIps = $exactIps;
        $this->cidrBlocks = $cidrBlocks;

        return $now;
    }

    /**
     * @return array{string|null,int|null}
     */
    private function parseEntry(string $line): array
    {
        [$entry, $expiresRaw] = array_pad(explode('|', $line, 3), 3, null);
        $entry = trim((string)$entry);
        if ($entry === '') {
            return [null, null];
        }

        $expiresAt = null;
        if ($expiresRaw !== null) {
            $expiresRaw = trim((string) $expiresRaw);
            if ($expiresRaw !== '' && ctype_digit($expiresRaw)) {
                $expiresAt = (int)$expiresRaw;
            }
        }

        return [$entry, $expiresAt];
    }
}
