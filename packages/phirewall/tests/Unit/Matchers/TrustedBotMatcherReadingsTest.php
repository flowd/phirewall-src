<?php

declare(strict_types=1);

namespace Flowd\Phirewall\Tests\Matchers;

use Flowd\Phirewall\Config;
use Flowd\Phirewall\Config\ClosureKeyExtractor;
use Flowd\Phirewall\Config\KeyExtractorInterface;
use Flowd\Phirewall\Config\Rule\BlocklistRule;
use Flowd\Phirewall\Config\Rule\SafelistRule;
use Flowd\Phirewall\Config\Rule\ThrottleRule;
use Flowd\Phirewall\Http\Firewall;
use Flowd\Phirewall\Http\Outcome;
use Flowd\Phirewall\Matchers\TrustedBotMatcher;
use Flowd\Phirewall\Store\InMemoryCache;
use Nyholm\Psr7\ServerRequest;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ServerRequestInterface;

/**
 * The readings of User-Agent: a safelist needs the bot in every reading, a rule
 * that restricts one reading that names a bot the client IP verifies for.
 */
final class TrustedBotMatcherReadingsTest extends TestCase
{
    private const GOOGLEBOT = 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)';

    private const BINGBOT = 'Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)';

    private const BROWSER = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0';

    private const IP = '66.249.66.1';

    /** @var list<string> */
    private array $reverseLookups = [];

    /**
     * A matcher whose client IP resolves to $hostname and back.
     *
     * @param (callable(ServerRequestInterface): ?string)|null $ipResolver
     */
    private function matcher(string $hostname = 'crawl-66-249-66-1.googlebot.com', ?callable $ipResolver = null): TrustedBotMatcher
    {
        return new TrustedBotMatcher(
            reverseResolve: function (string $ip) use ($hostname): string {
                $this->reverseLookups[] = $ip;
                return $hostname;
            },
            forwardResolve: static fn(string $host): array => $host === $hostname ? [self::IP] : [],
            ipResolver: $ipResolver,
        );
    }

    /**
     * @param array<string, string> $headers
     * @param array<string, string> $serverParameters
     */
    private function request(array $headers, array $serverParameters, bool $withRemoteAddr = true): ServerRequest
    {
        return new ServerRequest('GET', '/', $headers, null, '1.1', $serverParameters + ($withRemoteAddr ? ['REMOTE_ADDR' => self::IP] : []));
    }

    private function restricts(TrustedBotMatcher $trustedBotMatcher, ServerRequestInterface $serverRequest): bool
    {
        return $trustedBotMatcher->matchReadings($serverRequest, static fn(): string => self::IP, false)->isMatch();
    }

    private function safelists(TrustedBotMatcher $trustedBotMatcher, ServerRequestInterface $serverRequest): bool
    {
        return $trustedBotMatcher->matchReadings($serverRequest, static fn(): string => self::IP, true)->isMatch();
    }

    private function throttledFirewall(TrustedBotMatcher $trustedBotMatcher, bool $inspectServerParameters = true, ?KeyExtractorInterface $keyExtractor = null): Firewall
    {
        $config = new Config(new InMemoryCache());
        $config->inspectServerParameters($inspectServerParameters);

        $config->throttles->addRule(new ThrottleRule('trusted-bot-rate', limit: 1, period: 60, keyExtractor: $keyExtractor, scope: $trustedBotMatcher));

        return new Firewall($config);
    }

    private function safelistedFirewall(TrustedBotMatcher $trustedBotMatcher, bool $inspectServerParameters = true): Firewall
    {
        $config = new Config(new InMemoryCache());
        $config->inspectServerParameters($inspectServerParameters);

        $config->safelists->addRule(new SafelistRule('trusted-bots', $trustedBotMatcher));
        $config->blocklists->add('everything', static fn(): bool => true);

        return new Firewall($config);
    }

    public function testAThrottleCountsAVerifiedCrawlerWhoseReadingsDiffer(): void
    {
        foreach ([
            'server parameters name the bot' => $this->request(['User-Agent' => self::BROWSER], ['HTTP_USER_AGENT' => self::GOOGLEBOT]),
            'PSR-7 request names the bot' => $this->request(['User-Agent' => self::GOOGLEBOT], ['HTTP_USER_AGENT' => 'sqlmap/1.8']),
        ] as $case => $serverRequest) {
            $firewall = $this->throttledFirewall($this->matcher());

            $this->assertTrue($firewall->decide($serverRequest)->isPass(), $case);
            $this->assertSame(Outcome::THROTTLED, $firewall->decide($serverRequest)->outcome, $case);
        }
    }

    public function testASafelistDoesNotLetThroughTheSameRequest(): void
    {
        foreach ([
            $this->request(['User-Agent' => self::BROWSER], ['HTTP_USER_AGENT' => self::GOOGLEBOT]),
            $this->request(['User-Agent' => self::GOOGLEBOT], ['HTTP_USER_AGENT' => 'sqlmap/1.8']),
        ] as $serverRequest) {
            $this->assertTrue($this->safelistedFirewall($this->matcher())->decide($serverRequest)->isBlocked());
        }

        $this->assertSame([], $this->reverseLookups, 'A safelist does not verify a bot that one reading does not name.');
    }

    public function testEveryRuleThatRestrictsReadsAnyReading(): void
    {
        $config = new Config(new InMemoryCache());
        $config->blocklists->addRule(new BlocklistRule('crawlers', $this->matcher()));

        $this->assertTrue((new Firewall($config))->decide($this->request(['User-Agent' => self::BROWSER], ['HTTP_USER_AGENT' => self::GOOGLEBOT]))->isBlocked());
    }

    public function testReadingsThatAgreeAreVerifiedOnceInEitherUse(): void
    {
        $serverRequest = $this->request(['User-Agent' => self::GOOGLEBOT], ['HTTP_USER_AGENT' => self::GOOGLEBOT]);

        $this->assertTrue($this->restricts($this->matcher(), $serverRequest));
        $this->assertCount(1, $this->reverseLookups);

        $this->reverseLookups = [];
        $this->assertTrue($this->safelists($this->matcher(), $serverRequest));
        $this->assertCount(1, $this->reverseLookups);
    }

    public function testReadingsThatNameTwoBotsMatchTheOneTheClientIpVerifiesFor(): void
    {
        $serverRequest = $this->request(['User-Agent' => self::GOOGLEBOT], ['HTTP_USER_AGENT' => self::BINGBOT]);

        $matchResult = $this->matcher('msnbot-157-55-39-1.search.msn.com')->matchReadings($serverRequest, static fn(): string => self::IP, false);
        $this->assertTrue($matchResult->isMatch());
        $this->assertSame('bingbot', $matchResult->metadata()['bot_ua'] ?? null);
        $this->assertCount(2, $this->reverseLookups, 'One verification per bot named.');

        $this->reverseLookups = [];
        $matchResult = $this->matcher()->matchReadings($serverRequest, static fn(): string => self::IP, false);
        $this->assertSame('googlebot', $matchResult->metadata()['bot_ua'] ?? null);
        $this->assertCount(1, $this->reverseLookups, 'The bot of the PSR-7 request is verified first.');

        $this->reverseLookups = [];
        $this->assertFalse($this->restricts($this->matcher('host.example.net'), $serverRequest), 'Neither bot verifies.');
        $this->assertCount(2, $this->reverseLookups);

        $this->reverseLookups = [];
        $this->assertFalse($this->safelists($this->matcher('msnbot-157-55-39-1.search.msn.com'), $serverRequest));
        $this->assertFalse($this->safelists($this->matcher(), $serverRequest));
        $this->assertSame([], $this->reverseLookups);
    }

    public function testTwoBotsOfOneHostnameSuffixAreVerifiedOnce(): void
    {
        $serverRequest = $this->request(['User-Agent' => self::GOOGLEBOT], ['HTTP_USER_AGENT' => 'Mozilla/5.0 (compatible; Google-InspectionTool/1.0)']);

        $this->assertFalse($this->restricts($this->matcher('host.example.net'), $serverRequest));
        $this->assertCount(1, $this->reverseLookups);
    }

    public function testOneReadingNamesABotAndTheOtherIsABrowserOrMissing(): void
    {
        foreach ([
            'browser in the PSR-7 request' => $this->request(['User-Agent' => self::BROWSER], ['HTTP_USER_AGENT' => self::GOOGLEBOT]),
            'browser in the server parameters' => $this->request(['User-Agent' => self::GOOGLEBOT], ['HTTP_USER_AGENT' => self::BROWSER]),
            'no User-Agent in the PSR-7 request' => $this->request([], ['HTTP_USER_AGENT' => self::GOOGLEBOT]),
        ] as $case => $serverRequest) {
            $this->assertTrue($this->restricts($this->matcher(), $serverRequest), $case);
            $this->assertFalse($this->restricts($this->matcher('host.example.net'), $serverRequest), $case . ': a bot that does not verify');
            $this->assertFalse($this->safelists($this->matcher(), $serverRequest), $case);
        }

        // The server parameters without HTTP_USER_AGENT hold no other reading.
        $serverRequest = $this->request(['User-Agent' => self::GOOGLEBOT], []);
        $this->assertTrue($this->restricts($this->matcher(), $serverRequest));
        $this->assertTrue($this->safelists($this->matcher(), $serverRequest));
    }

    public function testWithoutTheServerParametersOnlyThePsr7RequestCounts(): void
    {
        $browserNamedByPsr7 = $this->request(['User-Agent' => self::BROWSER], ['HTTP_USER_AGENT' => self::GOOGLEBOT]);
        $firewall = $this->throttledFirewall($this->matcher(), inspectServerParameters: false);
        $this->assertTrue($firewall->decide($browserNamedByPsr7)->isPass());
        $this->assertTrue($firewall->decide($browserNamedByPsr7)->isPass(), 'Not counted.');
        $this->assertSame([], $this->reverseLookups);

        $botNamedByPsr7 = $this->request(['User-Agent' => self::GOOGLEBOT], ['HTTP_USER_AGENT' => 'sqlmap/1.8']);
        $this->assertSame(Outcome::SAFELISTED, $this->safelistedFirewall($this->matcher(), inspectServerParameters: false)->decide($botNamedByPsr7)->outcome);

        $firewall = $this->throttledFirewall($this->matcher(), inspectServerParameters: false);
        $firewall->decide($botNamedByPsr7);
        $this->assertSame(Outcome::THROTTLED, $firewall->decide($botNamedByPsr7)->outcome);
    }

    public function testEmptyServerParameters(): void
    {
        $serverRequest = $this->request(['User-Agent' => self::GOOGLEBOT], [], withRemoteAddr: false);

        // The Config's resolver reads REMOTE_ADDR: no client IP, no match, no lookup.
        $oneBucket = new ClosureKeyExtractor(static fn(): string => 'trusted-bot');
        $firewall = $this->throttledFirewall($this->matcher(), keyExtractor: $oneBucket);
        $firewall->decide($serverRequest);
        $this->assertTrue($firewall->decide($serverRequest)->isPass());
        $this->assertTrue($this->safelistedFirewall($this->matcher())->decide($serverRequest)->isBlocked());
        $this->assertSame([], $this->reverseLookups);

        // With a resolver that finds the IP elsewhere, the PSR-7 request is the one reading.
        $ipResolver = static fn(): string => self::IP;
        $firewall = $this->throttledFirewall($this->matcher(ipResolver: $ipResolver), keyExtractor: $oneBucket);
        $firewall->decide($serverRequest);
        $this->assertSame(Outcome::THROTTLED, $firewall->decide($serverRequest)->outcome);
        $this->assertSame(Outcome::SAFELISTED, $this->safelistedFirewall($this->matcher(ipResolver: $ipResolver))->decide($serverRequest)->outcome);
        $this->assertFalse($this->restricts($this->matcher(), $this->request(['User-Agent' => self::BROWSER], [], withRemoteAddr: false)));
    }

    public function testADirectCallReadsTheRequestAsASafelistDoes(): void
    {
        $trustedBotMatcher = $this->matcher();
        $differ = $this->request(['User-Agent' => self::BROWSER], ['HTTP_USER_AGENT' => self::GOOGLEBOT]);
        $agree = $this->request(['User-Agent' => self::GOOGLEBOT], ['HTTP_USER_AGENT' => self::GOOGLEBOT]);

        // The same instance as a throttle scope reads any reading.
        $firewall = $this->throttledFirewall($trustedBotMatcher);
        $firewall->decide($differ);
        $this->assertSame(Outcome::THROTTLED, $firewall->decide($differ)->outcome);

        $this->assertFalse($trustedBotMatcher->match($differ)->isMatch());
        $this->assertFalse($trustedBotMatcher->matchWithResolver($differ, static fn(): string => self::IP)->isMatch());
        $this->assertTrue($trustedBotMatcher->match($agree)->isMatch());
        $this->assertTrue($trustedBotMatcher->matchWithResolver($agree, static fn(): string => self::IP)->isMatch());
    }
}
