<?php

declare(strict_types=1);

namespace Flowd\Phirewall\Tests\Config;

use Flowd\Phirewall\Config;
use Flowd\Phirewall\Config\FileIpBlocklistMatcher;
use Flowd\Phirewall\Config\FileIpBlocklistStore;
use Flowd\Phirewall\Events\FirewallError;
use Flowd\Phirewall\Http\Firewall;
use Flowd\Phirewall\Middleware;
use Flowd\Phirewall\Store\InMemoryCache;
use Flowd\Phirewall\Tests\Support\FakeClock;
use Flowd\Phirewall\Tests\Support\TemporaryFiles;
use Nyholm\Psr7\Factory\Psr17Factory;
use Nyholm\Psr7\Response;
use Nyholm\Psr7\ServerRequest;
use PHPUnit\Framework\TestCase;
use Psr\EventDispatcher\EventDispatcherInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

final class FileIpBlocklistMatcherTest extends TestCase
{
    use TemporaryFiles;

    public function testInitialMissingFileThrows(): void
    {
        $path = __DIR__ . '/non-existing-blocklist.txt';
        $fileIpBlocklistMatcher = new FileIpBlocklistMatcher($path);

        $serverRequest = new ServerRequest('GET', '/', [], null, '1.1', ['REMOTE_ADDR' => '1.2.3.4']);

        $this->expectException(\RuntimeException::class);
        $fileIpBlocklistMatcher->match($serverRequest);
    }

    public function testMissingFileThrowsOnEveryEvaluationWithinTheSameSecond(): void
    {
        // The default interval of one second: no evaluation may skip the read
        // and match against a list that was never loaded.
        $fileIpBlocklistMatcher = new FileIpBlocklistMatcher($this->temporaryPath('missing.txt'));
        $serverRequest = new ServerRequest('GET', '/', [], null, '1.1', ['REMOTE_ADDR' => '203.0.113.5']);

        $this->assertSame(5, $this->countFailures($fileIpBlocklistMatcher, $serverRequest, 5, 'is not readable'));
    }

    public function testUnreadableFileThrowsOnEveryEvaluationWithinTheSameSecond(): void
    {
        $path = $this->unreadableFile('blocklist.txt', "203.0.113.5\n");
        $fileIpBlocklistMatcher = new FileIpBlocklistMatcher($path);
        $serverRequest = new ServerRequest('GET', '/', [], null, '1.1', ['REMOTE_ADDR' => '203.0.113.5']);

        try {
            $failures = $this->countFailures($fileIpBlocklistMatcher, $serverRequest, 5, 'Failed to read blocklist file');
        } finally {
            chmod($path, 0o600);
        }

        $this->assertSame(5, $failures);
    }

    public function testFileThatAppearsLaterIsUsedWithoutRestart(): void
    {
        $path = $this->temporaryPath('later.txt');
        $fileIpBlocklistMatcher = new FileIpBlocklistMatcher($path);
        $serverRequest = new ServerRequest('GET', '/', [], null, '1.1', ['REMOTE_ADDR' => '203.0.113.5']);
        $this->assertSame(2, $this->countFailures($fileIpBlocklistMatcher, $serverRequest, 2, 'is not readable'));

        // Within the same second as the failed attempts.
        $this->temporaryFile('later.txt', "203.0.113.5\n");

        $this->assertTrue($fileIpBlocklistMatcher->match($serverRequest)->isMatch());
    }

    public function testUnreadableFileAfterSuccessfulLoadKeepsLastKnownGoodState(): void
    {
        $path = $this->temporaryFile('blocklist.txt', "192.0.2.1\n", 1_000_000);
        $fileIpBlocklistMatcher = new FileIpBlocklistMatcher($path, null, 0);
        $loaded = $fileIpBlocklistMatcher->match($this->request('192.0.2.1'))->isMatch();

        // A new version with a new modification time that cannot be read.
        $this->unreadableFile('blocklist.txt', "203.0.113.7\n", 1_000_100);
        $matches = [];
        try {
            foreach (['192.0.2.1', '203.0.113.7'] as $ip) {
                $matches[$ip] = $fileIpBlocklistMatcher->match($this->request($ip))->isMatch();
            }
        } finally {
            chmod($path, 0o600);
        }

        $this->assertTrue($loaded);
        $this->assertSame(['192.0.2.1' => true, '203.0.113.7' => false], $matches);
    }

    public function testFailOpenLetsEveryRequestPassWithAnErrorWhileTheFileIsMissing(): void
    {
        $errors = $this->errorCollector();
        $config = new Config(new InMemoryCache(), $errors);
        $config->blocklists->fileIp('banned', $this->temporaryPath('missing.txt'));
        $middleware = new Middleware($config, new Psr17Factory());

        $statuses = [];
        for ($i = 0; $i < 5; ++$i) {
            $statuses[] = $middleware->process($this->request('203.0.113.5'), $this->okHandler())->getStatusCode();
        }

        $this->assertSame([200, 200, 200, 200, 200], $statuses);
        $this->assertCount(5, $errors->events);
    }

    public function testFailClosedThrowsOnEveryRequestWhileTheFileIsUnreadable(): void
    {
        $path = $this->unreadableFile('blocklist.txt', "203.0.113.5\n");
        $config = new Config(new InMemoryCache());
        $config->setFailOpen(false);

        $config->blocklists->fileIp('banned', $path);
        $middleware = new Middleware($config, new Psr17Factory());

        $failures = 0;
        try {
            for ($i = 0; $i < 5; ++$i) {
                try {
                    $middleware->process($this->request('203.0.113.5'), $this->okHandler());
                } catch (\RuntimeException) {
                    ++$failures;
                }
            }
        } finally {
            chmod($path, 0o600);
        }

        $this->assertSame(5, $failures);
    }

    public function testSubsequentMissingFileKeepsLastKnownGoodState(): void
    {
        $path = $this->temporaryFile('blocklist.txt', "1.2.3.4\n");

        $fileIpBlocklistMatcher = new FileIpBlocklistMatcher($path, null, 0);
        $serverRequest = new ServerRequest('GET', '/', [], null, '1.1', ['REMOTE_ADDR' => '1.2.3.4']);
        $blocked = $fileIpBlocklistMatcher->match($serverRequest);
        $this->assertTrue($blocked->isMatch());

        // Remove file after initial successful load
        unlink($path);

        // Second match must not throw and should still use last known good state
        $stillBlocked = $fileIpBlocklistMatcher->match($serverRequest);
        $this->assertTrue($stillBlocked->isMatch());
    }

    public function testAWorkerThatAskedAboutTheListLastPicksUpAChange(): void
    {
        $path = $this->temporaryFile('blocklist.txt', "192.0.2.1\n", 1_000_000);
        $fileIpBlocklistMatcher = new FileIpBlocklistMatcher($path, null, 0);
        $blocked = new ServerRequest('GET', '/', [], null, '1.1', ['REMOTE_ADDR' => '192.0.2.1']);
        $added = new ServerRequest('GET', '/', [], null, '1.1', ['REMOTE_ADDR' => '203.0.113.7']);
        // Twice: the first match loads classes, which makes PHP forget the file.
        $fileIpBlocklistMatcher->match($blocked);
        $before = $fileIpBlocklistMatcher->match($blocked)->isMatch();

        // Replaced by another process, as a list is: PHP still remembers the old
        // time, and the matcher must not rely on that.
        $this->replaceFromAnotherProcess($path, "203.0.113.7\n", 1_000_100);

        $after = $fileIpBlocklistMatcher->match($added)->isMatch();

        $this->assertTrue($before);
        $this->assertTrue($after);
        $this->assertFalse($fileIpBlocklistMatcher->match($blocked)->isMatch());
    }

    public function testReloadIsThrottledByMinReloadInterval(): void
    {
        $path = $this->temporaryFile('blocklist.txt', "1.2.3.4\n");

        $fileIpBlocklistMatcher = new FileIpBlocklistMatcher($path, null, 5); // 5 seconds interval
        $serverRequest = new ServerRequest('GET', '/', [], null, '1.1', ['REMOTE_ADDR' => '1.2.3.4']);

        // First match loads 1.2.3.4
        $this->assertTrue($fileIpBlocklistMatcher->match($serverRequest)->isMatch());

        // Update file to only contain 5.6.7.8 but keep mtime the same by writing quickly
        $this->temporaryFile('blocklist.txt', "5.6.7.8\n");

        // Because reload attempts are throttled, a subsequent match shortly after
        // should still use the previous in-memory state.
        $stillBlocked = $fileIpBlocklistMatcher->match($serverRequest);
        $this->assertTrue($stillBlocked->isMatch());
    }

    public function testExpiredEntriesAreSkippedOnReload(): void
    {
        $now = time();
        // 1.2.3.4 expired, 5.6.7.8 still valid
        $path = $this->temporaryFile('blocklist.txt', "1.2.3.4|" . ($now - 10) . "\n5.6.7.8|" . ($now + 3600) . "\n");

        $fileIpBlocklistMatcher = new FileIpBlocklistMatcher($path, null, 0);
        $requestExpired = new ServerRequest('GET', '/', [], null, '1.1', ['REMOTE_ADDR' => '1.2.3.4']);
        $requestValid = new ServerRequest('GET', '/', [], null, '1.1', ['REMOTE_ADDR' => '5.6.7.8']);

        $expired = $fileIpBlocklistMatcher->match($requestExpired);
        $this->assertFalse($expired->isMatch());

        $valid = $fileIpBlocklistMatcher->match($requestValid);
        $this->assertTrue($valid->isMatch());
    }

    public function testIpv4MappedIpv6PeerMatchesIpv4EntryAndCidr(): void
    {
        $file = $this->temporaryFile('blocklist.txt', "1.2.3.4\n10.0.0.0/24\n");

        $fileIpBlocklistMatcher = new FileIpBlocklistMatcher($file, null, 0);

        // A dual-stack host presents an IPv4 client as ::ffff:x.x.x.x; it must
        // still match IPv4 entries written in plain notation.
        $exactRequest = new ServerRequest('GET', '/', [], null, '1.1', ['REMOTE_ADDR' => '::ffff:1.2.3.4']);
        $this->assertTrue($fileIpBlocklistMatcher->match($exactRequest)->isMatch(), 'Mapped peer should match IPv4 exact entry');

        $cidrRequest = new ServerRequest('GET', '/', [], null, '1.1', ['REMOTE_ADDR' => '::ffff:10.0.0.50']);
        $this->assertTrue($fileIpBlocklistMatcher->match($cidrRequest)->isMatch(), 'Mapped peer should match IPv4 CIDR entry');

        $miss = new ServerRequest('GET', '/', [], null, '1.1', ['REMOTE_ADDR' => '::ffff:8.8.8.8']);
        $this->assertFalse($fileIpBlocklistMatcher->match($miss)->isMatch());
    }

    public function testMatchWithResolverUsesSuppliedDefaultWhenNoExplicitResolver(): void
    {
        $file = $this->temporaryFile('blocklist.txt', "203.0.113.7\n");

        // No explicit resolver: the supplied default reads the client IP from X-Real-IP.
        $fileIpBlocklistMatcher = new FileIpBlocklistMatcher($file, null, 0);
        $serverRequest = (new ServerRequest('GET', '/', [], null, '1.1', ['REMOTE_ADDR' => '10.0.0.1']))
            ->withHeader('X-Real-IP', '203.0.113.7');

        $matchResult = $fileIpBlocklistMatcher->matchWithResolver($serverRequest, $this->headerResolver('X-Real-IP'));
        $this->assertTrue($matchResult->isMatch());
        $this->assertSame('203.0.113.7', $matchResult->metadata()['ip']);
    }

    public function testMatchWithResolverExplicitResolverWinsOverDefault(): void
    {
        $file = $this->temporaryFile('blocklist.txt', "203.0.113.7\n");

        // Explicit resolver (X-Trusted-IP) is used, not the supplied default (X-Real-IP).
        $fileIpBlocklistMatcher = new FileIpBlocklistMatcher($file, $this->headerResolver('X-Trusted-IP'), 0);
        $serverRequest = (new ServerRequest('GET', '/', [], null, '1.1', ['REMOTE_ADDR' => '10.0.0.1']))
            ->withHeader('X-Trusted-IP', '203.0.113.7')
            ->withHeader('X-Real-IP', '198.51.100.9');

        $this->assertTrue($fileIpBlocklistMatcher->matchWithResolver($serverRequest, $this->headerResolver('X-Real-IP'))->isMatch());
    }

    public function testAnEntryAppendedInTheSecondOfTheLastLoadIsSeenAtTheNextCheck(): void
    {
        $path = $this->temporaryFile('blocklist.txt', "192.0.2.1\n", 1_000_000);
        $fileIpBlocklistMatcher = new FileIpBlocklistMatcher($path, null, 0);
        $before = $fileIpBlocklistMatcher->match($this->request('203.0.113.7'))->isMatch();

        // The store appends; the file keeps the modification time of the load.
        (new FileIpBlocklistStore($path))->add('203.0.113.7');
        touch($path, 1_000_000);

        $this->assertFalse($before);
        $this->assertTrue($fileIpBlocklistMatcher->match($this->request('203.0.113.7'))->isMatch());
        $this->assertTrue($fileIpBlocklistMatcher->match($this->request('192.0.2.1'))->isMatch());
    }

    public function testAFileReplacedByAnotherProcessWithTheSameTimeAndAnotherSizeIsReloaded(): void
    {
        $path = $this->temporaryFile('blocklist.txt', "192.0.2.1\n", 1_000_000);
        $fileIpBlocklistMatcher = new FileIpBlocklistMatcher($path, null, 0);
        // Twice: the first match loads classes, which makes PHP forget the file.
        $fileIpBlocklistMatcher->match($this->request('192.0.2.1'));

        $before = $fileIpBlocklistMatcher->match($this->request('192.0.2.1'))->isMatch();

        $this->replaceFromAnotherProcess($path, "192.0.2.1\n203.0.113.7\n", 1_000_000);

        $this->assertTrue($before);
        $this->assertTrue($fileIpBlocklistMatcher->match($this->request('203.0.113.7'))->isMatch());
    }

    public function testARewriteThatKeepsTimeAndSizeIsNotNoticed(): void
    {
        $path = $this->temporaryFile('blocklist.txt', "192.0.2.1\n", 1_000_000);
        $fileIpBlocklistMatcher = new FileIpBlocklistMatcher($path, null, 0);
        $fileIpBlocklistMatcher->match($this->request('192.0.2.1'));

        // One address replaced by another of the same length, in the same second.
        $this->temporaryFile('blocklist.txt', "192.0.2.9\n", 1_000_000);

        $this->assertTrue($fileIpBlocklistMatcher->match($this->request('192.0.2.1'))->isMatch());
        $this->assertFalse($fileIpBlocklistMatcher->match($this->request('192.0.2.9'))->isMatch());
    }

    public function testTheIntervalFollowsTheInjectedClock(): void
    {
        $path = $this->temporaryFile('blocklist.txt', "192.0.2.1\n", 1_000_000);
        $fakeClock = new FakeClock();
        $fileIpBlocklistMatcher = new FileIpBlocklistMatcher($path, null, 5);
        $fileIpBlocklistMatcher->useClock($fakeClock);
        $fileIpBlocklistMatcher->match($this->request('192.0.2.1'));

        $this->temporaryFile('blocklist.txt', "203.0.113.7\n", 1_000_100);
        $fakeClock->advance(4.9);
        $withinInterval = $fileIpBlocklistMatcher->match($this->request('203.0.113.7'))->isMatch();
        $fakeClock->advance(0.1);
        $afterInterval = $fileIpBlocklistMatcher->match($this->request('203.0.113.7'))->isMatch();

        $this->assertFalse($withinInterval);
        $this->assertTrue($afterInterval);
    }

    public function testTheFirewallHandsTheConfigClockToTheRule(): void
    {
        $path = $this->temporaryFile('blocklist.txt', "192.0.2.1\n", 1_000_000);
        $fakeClock = new FakeClock();
        $config = new Config(new InMemoryCache(), null, $fakeClock);
        $store = $config->blocklists->fileIp('banned', $path);
        $firewall = new Firewall($config);
        $firewall->decide($this->request('192.0.2.1'));

        $store->add('203.0.113.7');
        $withinInterval = $firewall->decide($this->request('203.0.113.7'))->isBlocked();
        $fakeClock->advance(1);
        $afterInterval = $firewall->decide($this->request('203.0.113.7'))->isBlocked();

        $this->assertFalse($withinInterval);
        $this->assertTrue($afterInterval);
    }

    public function testWithAFrozenClockAMissingFileThrowsOnEveryEvaluationAndAFailedReloadKeepsTheEntries(): void
    {
        $path = $this->temporaryPath('blocklist.txt');
        $fakeClock = new FakeClock();
        $fileIpBlocklistMatcher = new FileIpBlocklistMatcher($path);
        $fileIpBlocklistMatcher->useClock($fakeClock);

        $failures = $this->countFailures($fileIpBlocklistMatcher, $this->request('192.0.2.1'), 3, 'is not readable');
        $this->temporaryFile('blocklist.txt', "192.0.2.1\n", 1_000_000);
        $loaded = $fileIpBlocklistMatcher->match($this->request('192.0.2.1'))->isMatch();

        unlink($path);
        $fakeClock->advance(1);

        $this->assertSame(3, $failures);
        $this->assertTrue($loaded);
        $this->assertTrue($fileIpBlocklistMatcher->match($this->request('192.0.2.1'))->isMatch());
    }

    public function testAnAddressAndANetworkStopMatchingWhenTheClockPassesTheirExpiryWhileTheFileIsUnchanged(): void
    {
        $fakeClock = new FakeClock();
        $expiresAt = (int) $fakeClock->now() + 60;
        $path = $this->temporaryFile('blocklist.txt', sprintf("192.0.2.1|%d\n198.51.100.0/24|%d\n", $expiresAt, $expiresAt), 1_000_000);
        $fileIpBlocklistMatcher = new FileIpBlocklistMatcher($path);
        $fileIpBlocklistMatcher->useClock($fakeClock);

        $before = [$this->blocks($fileIpBlocklistMatcher, '192.0.2.1'), $this->blocks($fileIpBlocklistMatcher, '198.51.100.7')];

        $fakeClock->advance(1000);

        $this->assertSame([true, true], $before);
        $this->assertFalse($this->blocks($fileIpBlocklistMatcher, '192.0.2.1'));
        $this->assertFalse($this->blocks($fileIpBlocklistMatcher, '198.51.100.7'));
    }

    public function testAnEntryMatchesUpToTheSecondBeforeItsExpiryAndNotInThatSecond(): void
    {
        $fakeClock = new FakeClock();
        $expiresAt = (int) $fakeClock->now() + 10;
        $path = $this->temporaryFile('blocklist.txt', sprintf("192.0.2.1|%d\n198.51.100.0/24|%d\n", $expiresAt, $expiresAt), 1_000_000);
        $fileIpBlocklistMatcher = new FileIpBlocklistMatcher($path, null, 0);
        $fileIpBlocklistMatcher->useClock($fakeClock);
        $fileIpBlocklistMatcher->match($this->request('203.0.113.7'));

        $fakeClock->advance(9.5);
        $lastSecond = [$this->blocks($fileIpBlocklistMatcher, '192.0.2.1'), $this->blocks($fileIpBlocklistMatcher, '198.51.100.7')];
        $fakeClock->advance(0.5);
        $atExpiry = [$this->blocks($fileIpBlocklistMatcher, '192.0.2.1'), $this->blocks($fileIpBlocklistMatcher, '198.51.100.7')];

        $this->assertSame([true, true], $lastSecond);
        $this->assertSame([false, false], $atExpiry);
    }

    public function testPermanentEntriesKeepMatchingAfterTheExpiringOnesEnded(): void
    {
        $fakeClock = new FakeClock();
        $expiresAt = (int) $fakeClock->now() + 60;
        $path = $this->temporaryFile('blocklist.txt', sprintf("192.0.2.1\n192.0.2.2|%d\n10.0.0.0/8||%d\n198.51.100.0/24|%d\n", $expiresAt, $expiresAt - 60, $expiresAt), 1_000_000);
        $fileIpBlocklistMatcher = new FileIpBlocklistMatcher($path);
        $fileIpBlocklistMatcher->useClock($fakeClock);
        $fileIpBlocklistMatcher->match($this->request('203.0.113.7'));

        $fakeClock->advance(60);

        $this->assertTrue($this->blocks($fileIpBlocklistMatcher, '192.0.2.1'));
        $this->assertTrue($this->blocks($fileIpBlocklistMatcher, '10.1.2.3'));
        $this->assertFalse($this->blocks($fileIpBlocklistMatcher, '192.0.2.2'));
        $this->assertFalse($this->blocks($fileIpBlocklistMatcher, '198.51.100.7'));
    }

    public function testTheLaterOfTwoExpiringEntriesStillMatchesAfterTheFirstEnded(): void
    {
        $fakeClock = new FakeClock();
        $now = (int) $fakeClock->now();
        $path = $this->temporaryFile('blocklist.txt', sprintf("192.0.2.1|%d\n192.0.2.2|%d\n198.51.100.0/24|%d\n198.51.0.0/16|%d\n", $now + 60, $now + 120, $now + 60, $now + 120), 1_000_000);
        $fileIpBlocklistMatcher = new FileIpBlocklistMatcher($path);
        $fileIpBlocklistMatcher->useClock($fakeClock);
        $fileIpBlocklistMatcher->match($this->request('203.0.113.7'));

        $fakeClock->advance(90);
        $between = [
            $this->blocks($fileIpBlocklistMatcher, '192.0.2.1'),
            $this->blocks($fileIpBlocklistMatcher, '192.0.2.2'),
            // In both networks: the narrower one has ended, the wider one has not.
            $this->blocks($fileIpBlocklistMatcher, '198.51.100.7'),
        ];
        $fakeClock->advance(30);
        $after = [
            $this->blocks($fileIpBlocklistMatcher, '192.0.2.2'),
            $this->blocks($fileIpBlocklistMatcher, '198.51.100.7'),
        ];

        $this->assertSame([false, true, true], $between);
        $this->assertSame([false, false], $after);
    }

    public function testOfTwoLinesForOneAddressTheLaterExpiryApplies(): void
    {
        $fakeClock = new FakeClock();
        $now = (int) $fakeClock->now();
        // The store appends a second line when it renews a ban within a minute of its last write.
        $path = $this->temporaryFile('blocklist.txt', sprintf("192.0.2.1|%d|%d\n192.0.2.1|%d|%d\n192.0.2.2|%d|%d\n192.0.2.2|%d|%d\n", $now + 120, $now, $now + 60, $now, $now + 60, $now, $now + 120, $now), 1_000_000);
        $fileIpBlocklistMatcher = new FileIpBlocklistMatcher($path);
        $fileIpBlocklistMatcher->useClock($fakeClock);
        $fileIpBlocklistMatcher->match($this->request('203.0.113.7'));

        $fakeClock->advance(90);

        $this->assertTrue($this->blocks($fileIpBlocklistMatcher, '192.0.2.1'));
        $this->assertTrue($this->blocks($fileIpBlocklistMatcher, '192.0.2.2'));
    }

    public function testAnEntryAddedAgainAfterItsExpiryMatchesAgain(): void
    {
        $fakeClock = new FakeClock();
        $path = $this->temporaryPath('blocklist.txt');
        $fileIpBlocklistStore = new FileIpBlocklistStore($path, static fn(): int => (int) $fakeClock->now());
        $fileIpBlocklistStore->addWithTtl('192.0.2.1', 60);

        $fileIpBlocklistMatcher = new FileIpBlocklistMatcher($path);
        $fileIpBlocklistMatcher->useClock($fakeClock);

        $banned = $this->blocks($fileIpBlocklistMatcher, '192.0.2.1');

        $fakeClock->advance(60);
        $expired = $this->blocks($fileIpBlocklistMatcher, '192.0.2.1');

        // Within a minute of the last write the store appends: the file then
        // holds the expired line and the new one.
        $fileIpBlocklistStore->addWithTtl('192.0.2.1', 60);
        $fakeClock->advance(1);
        $bannedAgain = $this->blocks($fileIpBlocklistMatcher, '192.0.2.1');
        $fakeClock->advance(59);
        $expiredAgain = $this->blocks($fileIpBlocklistMatcher, '192.0.2.1');

        $this->assertTrue($banned);
        $this->assertFalse($expired);
        $this->assertCount(2, file($path, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: []);
        $this->assertTrue($bannedAgain);
        $this->assertFalse($expiredAgain);
    }

    public function testATimedBanEndsAtItsExpiryOnTheFirewallPathWithTheConfigClock(): void
    {
        $fakeClock = new FakeClock();
        $path = $this->temporaryFile('blocklist.txt', sprintf("192.0.2.1|%d\n", (int) $fakeClock->now() + 60), 1_000_000);
        $config = new Config(new InMemoryCache(), null, $fakeClock);
        $config->blocklists->fileIp('banned', $path);
        $firewall = new Firewall($config);
        $banned = $firewall->decide($this->request('192.0.2.1'))->isBlocked();

        $fakeClock->advance(1000);

        $this->assertTrue($banned);
        $this->assertFalse($firewall->decide($this->request('192.0.2.1'))->isBlocked());
    }

    public function testAFirewallForAConfigWithoutAClockSharingTheRuleOfAClockedOneUsesTheSystemTime(): void
    {
        // The fake clock stands years before the system time: by the fake clock
        // the entry is banned, by the system time it has long expired.
        $fakeClock = new FakeClock();
        $path = $this->temporaryFile('blocklist.txt', sprintf("192.0.2.1|%d\n", (int) $fakeClock->now() + 60), 1_000_000);
        $clocklessConfig = new Config(new InMemoryCache());
        $clocklessConfig->blocklists->fileIp('banned', $path);
        // The composed Config takes the clock of its base and keeps the rule object.
        $clockedConfig = (new Config(new InMemoryCache(), null, $fakeClock))->with($clocklessConfig);
        $clockedFirewall = new Firewall($clockedConfig);
        $bannedByTheFakeClock = $clockedFirewall->decide($this->request('192.0.2.1'))->isBlocked();

        $clocklessFirewall = new Firewall($clocklessConfig);

        $this->assertTrue($bannedByTheFakeClock);
        $this->assertFalse($clocklessFirewall->decide($this->request('192.0.2.1'))->isBlocked());
    }

    public function testWithoutAClockAfterAClockTheMatcherFollowsTheSystemTimeAgain(): void
    {
        $fakeClock = new FakeClock();
        $path = $this->temporaryFile('blocklist.txt', sprintf("192.0.2.1|%d\n", (int) $fakeClock->now() + 60), 1_000_000);
        $fileIpBlocklistMatcher = new FileIpBlocklistMatcher($path, null, 0);
        $fileIpBlocklistMatcher->useClock($fakeClock);

        $bannedByTheFakeClock = $this->blocks($fileIpBlocklistMatcher, '192.0.2.1');

        $fileIpBlocklistMatcher->useClock(null);

        $this->assertTrue($bannedByTheFakeClock);
        $this->assertFalse($this->blocks($fileIpBlocklistMatcher, '192.0.2.1'));
    }

    public function testAnExpiryBetweenTwoChecksIsAppliedWithoutReadingTheFile(): void
    {
        $fakeClock = new FakeClock();
        $now = (int) $fakeClock->now();
        $path = $this->temporaryFile('blocklist.txt', sprintf("192.0.2.1|%d\n192.0.2.2|%d\n", $now + 2, $now + 60), 1_000_000);
        $fileIpBlocklistMatcher = new FileIpBlocklistMatcher($path, null, 5);
        $fileIpBlocklistMatcher->useClock($fakeClock);
        $fileIpBlocklistMatcher->match($this->request('203.0.113.7'));

        // A new version the matcher would read at its next check, five seconds
        // after the load; the expiry falls before that check.
        $this->temporaryFile('blocklist.txt', "203.0.113.7\n", 1_000_100);
        $fakeClock->advance(2);

        $this->assertFalse($this->blocks($fileIpBlocklistMatcher, '192.0.2.1'));
        $this->assertTrue($this->blocks($fileIpBlocklistMatcher, '192.0.2.2'));
        $this->assertFalse($this->blocks($fileIpBlocklistMatcher, '203.0.113.7'));
    }

    private function blocks(FileIpBlocklistMatcher $fileIpBlocklistMatcher, string $ip): bool
    {
        return $fileIpBlocklistMatcher->match($this->request($ip))->isMatch();
    }

    /**
     * How many of $attempts evaluations throw a RuntimeException with $message.
     */
    private function countFailures(FileIpBlocklistMatcher $fileIpBlocklistMatcher, ServerRequestInterface $serverRequest, int $attempts, string $message): int
    {
        $failures = 0;
        for ($i = 0; $i < $attempts; ++$i) {
            try {
                $fileIpBlocklistMatcher->match($serverRequest);
            } catch (\RuntimeException $runtimeException) {
                $this->assertStringContainsString($message, $runtimeException->getMessage());
                ++$failures;
            }
        }

        return $failures;
    }

    /**
     * A file this user cannot read; skips the test for a user that reads every file (root).
     */
    private function unreadableFile(string $path, string $content, ?int $modified = null): string
    {
        $file = $this->temporaryFile($path, $content, $modified);
        chmod($file, 0o000);
        if (is_readable($file)) {
            chmod($file, 0o600);
            $this->markTestSkipped('This user reads every file, whatever its permissions (root).');
        }

        return $file;
    }

    private function request(string $ip): ServerRequest
    {
        return new ServerRequest('GET', '/', [], null, '1.1', ['REMOTE_ADDR' => $ip]);
    }

    private function okHandler(): RequestHandlerInterface
    {
        return new class () implements RequestHandlerInterface {
            public function handle(ServerRequestInterface $serverRequest): ResponseInterface
            {
                return new Response(200);
            }
        };
    }

    /**
     * @return EventDispatcherInterface&object{events: list<FirewallError>}
     */
    private function errorCollector(): EventDispatcherInterface
    {
        return new class () implements EventDispatcherInterface {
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
    }

    /**
     * A resolver that reads the client IP from the named header (null when absent).
     *
     * @return callable(ServerRequestInterface): ?string
     */
    private function headerResolver(string $header): callable
    {
        return static function (ServerRequestInterface $serverRequest) use ($header): ?string {
            $value = $serverRequest->getHeaderLine($header);
            return $value === '' ? null : $value;
        };
    }
}
