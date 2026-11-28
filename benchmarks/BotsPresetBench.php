<?php

declare(strict_types=1);

namespace Flowd\PhirewallBenchmarks;

use Flowd\Phirewall\Config;
use Flowd\Phirewall\Http\Firewall;
use Flowd\Phirewall\Store\InMemoryCache;
use Flowd\PhirewallBenchmarks\Support\FixedClock;
use Flowd\PhirewallBenchmarks\Support\Outcome;
use Flowd\PhirewallBenchmarks\Support\Requests;
use Flowd\PhirewallPresetBots\Presets;
use Psr\Http\Message\ServerRequestInterface;
use Tally\Attribute\Before;
use Tally\Attribute\Expected;
use Tally\Attribute\Warmup;

/**
 * The bots preset: AI crawlers blocked, SEO crawlers throttled, seen by a browser.
 */
#[Warmup(2)]
final class BotsPresetBench
{
    private Firewall $firewall;

    /** @var list<ServerRequestInterface> */
    private array $pageViews;

    /** Which of the unseen requests the next call takes, see {@see Requests::unseen()}. */
    private int $call = 0;

    #[Before]
    public function buildFirewall(): void
    {
        $this->pageViews = Requests::unseen(Requests::pageView(...));
        $this->firewall = new Firewall($this->config());

        Outcome::mustPass($this->firewall->decide(Requests::pageView()));
    }

    #[Expected(instructions: '60.99K', cycles: '98.59K', memory: '3.773KiB')]
    public function benchBrowserInAWorker(): void
    {
        $this->firewall->decide($this->pageViews[$this->call++]);
    }

    #[Expected(instructions: '315.8K', cycles: '430.4K', memory: '14.07KiB')]
    public function benchBrowserPerRequest(): void
    {
        (new Firewall($this->config()))->decide($this->pageViews[$this->call++]);
    }

    private function config(): Config
    {
        $fixedClock = new FixedClock();

        return (new Config(new InMemoryCache($fixedClock), null, $fixedClock))->with(
            Presets::blockAiCrawlers(),
            Presets::throttleSeoCrawlers(),
        );
    }
}
