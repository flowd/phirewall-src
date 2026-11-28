---
outline: deep
---

# Trusted Bots

Trusted bots are the beneficial crawlers you *want* visiting your site: search-engine
indexers such as Googlebot, Bingbot, Baidu, DuckDuckBot, Yandex, Yahoo (Slurp), and
Applebot. Letting them through keeps your pages indexed and discoverable. They are the
opposite of the crawlers you curb (aggressive scrapers and AI training bots).

The companion package [`flowd/phirewall-preset-bots`](/features/bot-presets) deliberately
**excludes** these search engines, because blocking them de-indexes your site. That package
does the opposite job: blocking AI crawlers and throttling aggressive SEO crawlers. Use it to
restrict unwanted traffic, and use the `TrustedBotMatcher` described here to recognise and
protect the wanted crawlers.

## The spoofing problem

A `User-Agent` header is forgeable. Any client can send `Googlebot` in its `User-Agent`, so
matching a trusted bot on the User-Agent alone is not a security control - it hands every
scraper a free pass.

`TrustedBotMatcher` solves this with **reverse + forward DNS verification**. For a request
claiming to be Googlebot it performs a reverse DNS lookup on the client IP, checks that the
resulting hostname ends in a trusted suffix (`.googlebot.com`), then performs a forward lookup
on that hostname and confirms it resolves back to the same IP. A genuine Googlebot request
passes all three steps; a spoofed one fails the rDNS check.

## Safelisting verified bots

Wire `TrustedBotMatcher` on the safelist to let verified crawlers bypass the rest of the
firewall:

```php
use Flowd\Phirewall\Config;
use Flowd\Phirewall\Config\Rule\SafelistRule;
use Flowd\Phirewall\Matchers\TrustedBotMatcher;
use Flowd\Phirewall\Store\InMemoryCache;

$cache  = new InMemoryCache();          // use RedisCache in production
$config = new Config($cache);

$config->safelists->addRule(new SafelistRule(
    'trusted-bots',
    new TrustedBotMatcher(cache: $cache),
));
```

## Rate-limiting verified bots

Safelisting gives verified crawlers unlimited access. If a crawler is well-behaved but you
still want a ceiling on its request rate, throttle it instead of safelisting it.

Use the matcher as the throttle's scope. Requests it does not match (ordinary visitors and
crawlers that fail DNS verification) are not counted by the rule:

```php
use Flowd\Phirewall\Config\Rule\ThrottleRule;

$config->throttles->addRule(new ThrottleRule(
    'trusted-bot-rate',
    limit: 60,
    period: 60,
    keyExtractor: null,
    scope: new TrustedBotMatcher(cache: $cache),
));
```

As a throttle scope, like on a safelist or blocklist and as a fail2ban, allow2ban or track
filter, the matcher resolves the client IP through the `Config`'s IP resolver. The rule has no
key, so each verified crawler IP gets its own bucket. For one bucket shared by all verified
crawlers, pass `keyExtractor: new ClosureKeyExtractor(fn($request): string => 'trusted-bot')`
(`Flowd\Phirewall\Config\ClosureKeyExtractor`).

Calling `match()` yourself, for example in a key closure, does not use the `Config`'s resolver;
pass `ipResolver:` to the constructor in that case.

Constructor arguments, the built-in bots, custom bots and the DNS cache TTLs are described in
[Bot Detection › Trusted Bot Verification](/features/bot-detection#trusted-bot-verification-rdns).

## Ordering

Safelist rules are evaluated before blocklists and throttles, whatever order you register
them in, so a verified crawler passes before a scanner or suspicious-header rule can catch it.
