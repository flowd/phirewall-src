<?php

declare(strict_types=1);

namespace Flowd\PhirewallPresetOwaspCrs\Tests\Unit;

use Flowd\Phirewall\Config;
use Flowd\Phirewall\Config\DiagnosticsCounters;
use Flowd\Phirewall\Config\DiagnosticsDispatcher;
use Flowd\Phirewall\Config\Rule\BlocklistRule;
use Flowd\Phirewall\Config\Rule\Fail2BanRule;
use Flowd\Phirewall\Http\Firewall;
use Flowd\Phirewall\Matchers\ClientIpResolverAware;
use Flowd\Phirewall\Store\InMemoryCache;
use Flowd\PhirewallPresetOwaspCrs\Engine\CoreRuleSetMatcher;
use Flowd\PhirewallPresetOwaspCrs\Presets;
use Flowd\PhirewallPresetOwaspCrs\Tests\TemporaryFiles;
use Nyholm\Psr7\ServerRequest;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Log\AbstractLogger;

/**
 * The fail2ban preset for a request for which no client IP resolves: the
 * fail2ban rule has no key for it, the companion blocklist rule blocks it.
 */
final class PresetsFail2banWithoutClientIpTest extends TestCase
{
    use TemporaryFiles;

    /** Runs first (the rules run in file order) and matches every request with NOTICE (2): one log record per evaluation. */
    private const MARKER_RULE_ID = 942000;

    private const ATTACK = '1 union select password';

    /**
     * @return string The rules directory.
     */
    private function setUpRulesDirectory(): string
    {
        $this->temporaryFile(
            'REQUEST-942-SQLI.pl1.conf',
            'SecRule REQUEST_METHOD "@rx [A-Z]" "id:' . self::MARKER_RULE_ID . ',phase:1,block,severity:\'NOTICE\'"' . "\n"
                . 'SecRule ARGS|QUERY_STRING "@rx union[^a-z]+select" "id:942100,phase:2,block,msg:\'SQL Injection\'"' . "\n",
        );
        $this->temporaryFile('manifest.json', '{"crsVersion":"v4.0.0","importedAt":"2026-06-12T00:00:00+00:00"}');

        return $this->temporaryPath();
    }

    public function testTheLayerAddsTheBlocklistRuleNextToTheFail2banRule(): void
    {
        $config = (new Config(new InMemoryCache()))->with(
            Presets::fail2ban(rulesDirectory: $this->setUpRulesDirectory()),
        );

        $this->assertSame([Presets::FAIL2BAN_WITHOUT_CLIENT_IP_RULE_NAME], array_keys($config->blocklists->rules()));
        $this->assertSame([Presets::FAIL2BAN_RULE_NAME], array_keys($config->fail2ban->rules()));
        $this->assertSame('preset.owasp-crs.fail2ban-without-client-ip', Presets::FAIL2BAN_WITHOUT_CLIENT_IP_RULE_NAME);

        $blocklistRule = $config->blocklists->rules()[Presets::FAIL2BAN_WITHOUT_CLIENT_IP_RULE_NAME];
        $this->assertInstanceOf(BlocklistRule::class, $blocklistRule);
        $this->assertInstanceOf(ClientIpResolverAware::class, $blocklistRule->matcher());
    }

    public function testARequestWithClientIpIsCountedAndBannedByTheFail2banRule(): void
    {
        $diagnostics = new DiagnosticsCounters();
        $config = (new Config(new InMemoryCache(), new DiagnosticsDispatcher($diagnostics)))->with(
            Presets::fail2ban(threshold: 3, rulesDirectory: $this->setUpRulesDirectory()),
        );
        $firewall = new Firewall($config);
        $serverParameters = ['REMOTE_ADDR' => '203.0.113.5'];

        foreach ([1, 2, 3] as $attempt) {
            $result = $firewall->decide($this->request(self::ATTACK, $serverParameters));
            $this->assertTrue($result->isBlocked(), 'Attack ' . $attempt);
            $this->assertSame(Presets::FAIL2BAN_RULE_NAME, $result->rule);
            $this->assertSame('fail2ban', $result->blockType);
        }

        $this->assertTrue($firewall->decide($this->request('hello', $serverParameters))->isBlocked(), 'Banned after the threshold');

        $counters = $diagnostics->all();
        $this->assertSame(2, $counters['fail2ban_matched']['total'] ?? 0);
        $this->assertSame(1, $counters['fail2ban_banned']['total'] ?? 0);
        $this->assertSame(0, $counters['blocklisted']['total'] ?? 0);
    }

    public function testARequestWithoutClientIpIsBlockedOnEveryMatchAndNeverBanned(): void
    {
        $diagnostics = new DiagnosticsCounters();
        $config = (new Config(new InMemoryCache(), new DiagnosticsDispatcher($diagnostics)))->with(
            Presets::fail2ban(threshold: 3, rulesDirectory: $this->setUpRulesDirectory()),
        );
        $config->enableResponseHeaders();
        $config->enableDiagnosticsHeaders();

        $firewall = new Firewall($config);

        foreach ([1, 2, 3, 4, 5] as $attempt) {
            $result = $firewall->decide($this->request(self::ATTACK));
            $this->assertTrue($result->isBlocked(), 'Attack ' . $attempt);
            $this->assertSame(Presets::FAIL2BAN_WITHOUT_CLIENT_IP_RULE_NAME, $result->rule);
            $this->assertSame('blocklist', $result->blockType);
            $this->assertSame('blocklist', $result->headers['X-Phirewall'] ?? null);
            $this->assertSame(Presets::FAIL2BAN_WITHOUT_CLIENT_IP_RULE_NAME, $result->headers['X-Phirewall-Matched'] ?? null);
            $this->assertSame(self::MARKER_RULE_ID . ',942100', $result->headers['X-Phirewall-Owasp-Rule'] ?? null);
        }

        $this->assertTrue($firewall->decide($this->request('hello'))->isPass(), 'A benign request passes: nothing was banned');

        $counters = $diagnostics->all();
        $this->assertSame(5, $counters['blocklisted']['total'] ?? 0);
        $this->assertSame(0, $counters['fail2ban_matched']['total'] ?? 0);
        $this->assertSame(0, $counters['fail2ban_banned']['total'] ?? 0);
    }

    public function testAResolverDecidesWhichRuleHandlesTheRequest(): void
    {
        $config = (new Config(new InMemoryCache()))->with(
            Presets::fail2ban(threshold: 2, rulesDirectory: $this->setUpRulesDirectory()),
        );
        // null without the header, '' for an empty one, else the header value.
        $config->setIpResolver(static fn(ServerRequestInterface $serverRequest): ?string => $serverRequest->hasHeader('X-Client-Ip') ? $serverRequest->getHeaderLine('X-Client-Ip') : null);

        $firewall = new Firewall($config);

        $withoutHeader = $this->request(self::ATTACK);
        $emptyHeader = $this->request(self::ATTACK)->withHeader('X-Client-Ip', '');
        foreach ([$withoutHeader, $emptyHeader, $withoutHeader, $emptyHeader, $withoutHeader] as $serverRequest) {
            $this->assertSame(Presets::FAIL2BAN_WITHOUT_CLIENT_IP_RULE_NAME, $firewall->decide($serverRequest)->rule);
        }

        $this->assertTrue($firewall->decide($this->request('hello'))->isPass());
        $this->assertTrue($firewall->decide($this->request('hello')->withHeader('X-Client-Ip', ''))->isPass());

        // REMOTE_ADDR is not the client IP under this resolver.
        $client = $this->request(self::ATTACK, ['REMOTE_ADDR' => '203.0.113.5'])->withHeader('X-Client-Ip', '198.51.100.9');
        $this->assertSame(Presets::FAIL2BAN_RULE_NAME, $firewall->decide($client)->rule);
        $this->assertSame(Presets::FAIL2BAN_RULE_NAME, $firewall->decide($client)->rule);
        $this->assertTrue($firewall->decide($this->request('hello')->withHeader('X-Client-Ip', '198.51.100.9'))->isBlocked(), 'Banned');
        $this->assertTrue($firewall->decide($this->request('hello', ['REMOTE_ADDR' => '203.0.113.5']))->isPass(), 'No client IP, not banned');
    }

    public function testAKeyTheNormalizerEmptiesIsStillHandledByTheFail2banRule(): void
    {
        $config = (new Config(new InMemoryCache()))->with(
            Presets::fail2ban(threshold: 2, rulesDirectory: $this->setUpRulesDirectory()),
        );
        $config->setDiscriminatorNormalizer(static fn(string $key): string => '');

        $firewall = new Firewall($config);

        $result = $firewall->decide($this->request(self::ATTACK, ['REMOTE_ADDR' => '203.0.113.5']));

        $this->assertSame(Presets::FAIL2BAN_RULE_NAME, $result->rule);
    }

    public function testTheRulesRunOncePerRequest(): void
    {
        $logger = $this->evaluationCounter();
        $config = (new Config(new InMemoryCache()))->with(
            Presets::fail2ban(threshold: 2, rulesDirectory: $this->setUpRulesDirectory(), logger: $logger),
        );
        $firewall = new Firewall($config);
        $serverParameters = ['REMOTE_ADDR' => '203.0.113.5'];

        $this->assertEvaluations(1, $logger, fn(): bool => $firewall->decide($this->request('hello', $serverParameters))->isPass());
        $this->assertEvaluations(1, $logger, fn(): bool => $firewall->decide($this->request(self::ATTACK, $serverParameters))->isBlocked());
        $this->assertEvaluations(1, $logger, fn(): bool => $firewall->decide($this->request('hello'))->isPass());
        $this->assertEvaluations(1, $logger, fn(): bool => $firewall->decide($this->request(self::ATTACK))->isBlocked());

        // The second match bans; a banned client is blocked without evaluation.
        $this->assertEvaluations(1, $logger, fn(): bool => $firewall->decide($this->request(self::ATTACK, $serverParameters))->isBlocked());
        $this->assertEvaluations(0, $logger, fn(): bool => $firewall->decide($this->request('hello', $serverParameters))->isBlocked());
    }

    public function testThePresetAppliedTwiceRunsTheRulesOncePerRequest(): void
    {
        $logger = $this->evaluationCounter();
        $rulesDirectory = $this->setUpRulesDirectory();
        $config = (new Config(new InMemoryCache()))->with(
            Presets::fail2ban(rulesDirectory: $rulesDirectory, logger: $logger),
            Presets::fail2ban(rulesDirectory: $rulesDirectory, logger: $logger),
        );
        $firewall = new Firewall($config);

        $this->assertCount(1, $config->blocklists->rules());
        $this->assertEvaluations(1, $logger, fn(): bool => $firewall->decide($this->request('hello'))->isPass());
        $this->assertEvaluations(1, $logger, fn(): bool => $firewall->decide($this->request(self::ATTACK))->isBlocked());
    }

    public function testWithTheBlocklistPresetARequestWithoutClientIpIsEvaluatedAsOneWithClientIp(): void
    {
        $logger = $this->evaluationCounter();
        $rulesDirectory = $this->setUpRulesDirectory();
        $config = (new Config(new InMemoryCache()))->with(
            Presets::blocklist(rulesDirectory: $rulesDirectory, logger: $logger),
            Presets::fail2ban(rulesDirectory: $rulesDirectory, logger: $logger),
        );
        $firewall = new Firewall($config);
        $serverParameters = ['REMOTE_ADDR' => '203.0.113.5'];

        // The blocklist preset runs first and blocks; a benign request runs both matchers.
        $this->assertSame(Presets::BLOCKLIST_RULE_NAME, $firewall->decide($this->request(self::ATTACK))->rule);
        $this->assertEvaluations(1, $logger, fn(): bool => $firewall->decide($this->request(self::ATTACK))->isBlocked());
        $this->assertEvaluations(2, $logger, fn(): bool => $firewall->decide($this->request('hello'))->isPass());
        $this->assertEvaluations(2, $logger, fn(): bool => $firewall->decide($this->request('hello', $serverParameters))->isPass());
    }

    public function testConfigureAndServerParameterInspectionApplyToTheBlocklistRule(): void
    {
        $configured = 0;
        $config = (new Config(new InMemoryCache()))->with(Presets::fail2ban(
            rulesDirectory: $this->setUpRulesDirectory(),
            configure: static function (CoreRuleSetMatcher $coreRuleSetMatcher) use (&$configured): void {
                ++$configured;
                $coreRuleSetMatcher->excludeTarget('ARGS:/^utm_/');
            },
        ));
        $this->assertSame(1, $configured, 'Both rules share one matcher');

        $utmRequest = (new ServerRequest('GET', 'https://example.test/'))->withQueryParams(['utm_content' => self::ATTACK]);
        $this->assertTrue((new Firewall($config))->decide($utmRequest)->isPass(), 'The excluded parameter is not inspected');

        // The attack only in the server parameters, which hold no REMOTE_ADDR.
        $rawOnly = new ServerRequest('GET', 'https://example.test/', [], null, '1.1', ['QUERY_STRING' => 'q=1+union+select+password']);
        $this->assertSame(Presets::FAIL2BAN_WITHOUT_CLIENT_IP_RULE_NAME, (new Firewall($config))->decide($rawOnly)->rule);

        $config->inspectServerParameters(false);
        $this->assertTrue((new Firewall($config))->decide($rawOnly)->isPass());
    }

    public function testOverridingTheFail2banRuleKeepsTheBlocklistRule(): void
    {
        $neutral = new Config(new InMemoryCache());
        $neutral->fail2ban->addRule(new Fail2BanRule(
            Presets::FAIL2BAN_RULE_NAME,
            1,
            60,
            60,
            new Config\ClosureRequestMatcher(static fn(): bool => false),
            null,
        ));
        $config = (new Config(new InMemoryCache()))->with(
            Presets::fail2ban(rulesDirectory: $this->setUpRulesDirectory()),
            $neutral,
        );
        $firewall = new Firewall($config);

        $this->assertTrue($firewall->decide($this->request(self::ATTACK, ['REMOTE_ADDR' => '203.0.113.5']))->isPass());
        $this->assertSame(Presets::FAIL2BAN_WITHOUT_CLIENT_IP_RULE_NAME, $firewall->decide($this->request(self::ATTACK))->rule);
    }

    /**
     * @param array<string, mixed> $serverParameters
     */
    private function request(string $queryValue, array $serverParameters = []): ServerRequestInterface
    {
        return (new ServerRequest('GET', 'https://example.test/', [], null, '1.1', $serverParameters))
            ->withQueryParams(['q' => $queryValue]);
    }

    /**
     * @return AbstractLogger&object{evaluations: int}
     */
    private function evaluationCounter(): AbstractLogger
    {
        return new class () extends AbstractLogger {
            public int $evaluations = 0;

            public function log($level, \Stringable|string $message, array $context = []): void
            {
                if (($context['rule_id'] ?? null) === PresetsFail2banWithoutClientIpTest::markerRuleId()) {
                    ++$this->evaluations;
                }
            }
        };
    }

    public static function markerRuleId(): int
    {
        return self::MARKER_RULE_ID;
    }

    /**
     * @param AbstractLogger&object{evaluations: int} $logger
     * @param \Closure(): bool $decide
     */
    private function assertEvaluations(int $expected, AbstractLogger $logger, \Closure $decide): void
    {
        $before = $logger->evaluations;
        $this->assertTrue($decide());
        $this->assertSame($expected, $logger->evaluations - $before);
    }
}
