> [!IMPORTANT]
> **Read-only mirror.** This repository is generated from the monorepo [`flowd/phirewall-src`](https://github.com/flowd/phirewall-src) on every release. Please open issues and pull requests there.

# Phirewall Bad-IP Preset

Block requests from known malicious IP addresses with [flowd/phirewall](https://github.com/flowd/phirewall).

Ships a snapshot of the public-domain [stamparm/ipsum](https://github.com/stamparm/ipsum) threat feed and exposes it as a `ConfigLayer` blocklist for `Config::with()`. The snapshot loads lazily on the first evaluated request; the raw address list stays available through `BadIpList::load()`.

## Installation

```bash
composer require flowd/phirewall-preset-bad-ips
```

## Usage

```php
use Flowd\Phirewall\Config;
use Flowd\PhirewallPresetBadIps\Presets;

$config = (new Config($cache))->with(Presets::blocklist());
```

| Preset | Effect |
| --- | --- |
| `Presets::blocklist()` | Blocks (403) requests whose client IP is in the bundled snapshot. |
| `Presets::track(period)` | Counts matches without blocking, to measure false positives before enforcing. |

### Skipping the per-request parse

Reading the snapshot and turning ~18k addresses into a lookup table costs
about 2 ms and, under PHP-FPM, would run on every request. Give your
`Config` a compiled-data cache and the table comes ready from one
OPcache-backed artifact, which leaves about 0.05 ms per request (PHP 8.5 with
OPcache, code on local disk). The artifact is rebuilt when the data file
changes:

```php
use Flowd\Phirewall\Support\CompiledDataCache;

$config->setCompiledDataCache(new CompiledDataCache('/path/to/var/cache/phirewall'));
$config = $config->with(Presets::blocklist());
```

## The bundled list

The snapshot comes from stamparm/ipsum `levels/3.txt` (addresses seen on at least three
source blacklists). ipsum is dedicated to the public domain under The Unlicense, which is why
it can be bundled here; see `resources/UPSTREAM-LICENSE`. `resources/manifest.json` records the
feed, level, address count and import time.

Refresh it with:

```bash
bin/badip-import            # level 3 (default)
bin/badip-import --level=4  # tighter, fewer false positives
```

The scheduled `Bad-IP Update` workflow refreshes it and opens a pull request. To keep a list of
your own, import it with `--dest=<dir>` and pass `<dir>/bad-ips.data` as the `$dataFile` argument
of `Presets::blocklist()` or `Presets::track()`.

## Limits to be aware of

- **The list matches the client IP from the `Config`'s IP resolver** (`setIpResolver()`), else
  `REMOTE_ADDR`. Behind a proxy or CDN without a resolver, the blocklist sees the proxy instead
  of the client.
- **A bundled snapshot goes stale** between refreshes, and IP reputation is never perfect: a
  shared host or CGNAT address can be listed for one offender. Prefer a higher level for fewer
  false positives, and consider `track()` first. Override the rule by name to combine with your
  own allowlist.
- ipsum is an aggregate of third-party lists; only the compiled artifact (what is bundled) is
  public domain.

## Development

```bash
composer install
composer test     # rector (dry-run), php-cs-fixer (dry-run), phpunit, phpstan
```

## License

LGPL-3.0-or-later (dual-licensed, proprietary licensing available), like flowd/phirewall. The
bundled IP data is public domain (The Unlicense) from stamparm/ipsum.
