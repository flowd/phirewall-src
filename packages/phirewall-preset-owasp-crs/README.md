> [!IMPORTANT]
> **Read-only mirror.** This repository is generated from the monorepo [`flowd/phirewall-src`](https://github.com/flowd/phirewall-src) on every release. Please open issues and pull requests there.

# Phirewall OWASP Core Rule Set

OWASP [Core Rule Set (CRS)](https://github.com/coreruleset/coreruleset) support for
[flowd/phirewall](https://github.com/flowd/phirewall), the PSR-7/PSR-15 PHP firewall.

This package provides two things:

1. **The ModSecurity SecRule engine** (`Flowd\PhirewallPresetOwaspCrs\Engine\`) - a parser and
   evaluator for ModSecurity-style `SecRule` directives, usable with any
   ruleset. It was extracted from the core `flowd/phirewall` package in 0.6.
2. **Ready-made CRS presets** - a pre-filtered, per-paranoia-level snapshot of
   the CRS request rules, exposed as `Config` overlays. Evaluation uses CRS-style
   [anomaly scoring](#anomaly-scoring): every matching rule contributes its severity
   score, and the request is blocked once the accumulated score reaches the threshold.
   - **Blocklist preset** - block every request whose anomaly score reaches the threshold.
   - **Fail2Ban preset** - block scoring requests and additionally ban a client key that keeps scoring.

The full documentation is the
[OWASP Core Rule Set page](https://phirewall.de/features/owasp-crs.html) of the Phirewall
documentation.

## Installation

```bash
composer require flowd/phirewall-preset-owasp-crs
```

Requires `flowd/phirewall` 0.12 or later; `bin/crs-import` also needs `ext-zlib`.

## Usage

Presets are `ConfigLayer`s. Apply them onto your existing configuration with
`Config::with()` (the preset never brings its own cache; your Config's cache,
event dispatcher and clock stay in charge):

```php
use Flowd\Phirewall\Config;
use Flowd\Phirewall\Store\InMemoryCache;
use Flowd\PhirewallPresetOwaspCrs\ParanoiaLevel;
use Flowd\PhirewallPresetOwaspCrs\Presets;

$config = new Config(new InMemoryCache());
$config = $config->with(
    Presets::blocklist(ParanoiaLevel::Level1),
);
```

Want to also ban probing clients, not just block their scoring requests? Use the fail2ban
preset. It blocks every request whose anomaly score reaches the threshold, like the blocklist,
and additionally bans the client key (the IP by default) once it produced `threshold`
such requests within `period` seconds, so all further traffic from that key is blocked
until the ban expires:

```php
$config = $config->with(
    Presets::fail2ban(ParanoiaLevel::Level1, threshold: 5, period: 600, ban: 3600),
);
```

The fail2ban preset keys on the client IP. A request for which no client IP resolves (no
`REMOTE_ADDR` in the server parameters and no IP resolver on the `Config`, as in a worker
that leaves the server parameters empty) is blocked by the preset's blocklist rule
`Presets::FAIL2BAN_WITHOUT_CLIENT_IP_RULE_NAME` when it reaches the threshold and does not
count toward a ban; to ban such clients, set an IP resolver on the `Config` (`setIpResolver()`).

Both presets accept an `anomalyThreshold` (default 5, the CRS standard), a `configure`
closure for [tuning](#excluding-parameters-from-rules-false-positives) and a PSR-3
`logger` for [match logging](#logging):

```php
use Flowd\PhirewallPresetOwaspCrs\Engine\CoreRuleSetMatcher;

$config = $config->with(Presets::blocklist(
    ParanoiaLevel::Level1,
    anomalyThreshold: 5,
    configure: static function (CoreRuleSetMatcher $matcher): void {
        $matcher->excludeTarget('ARGS:/^utm_/');
    },
    logger: $logger,
));
```

For manual wiring (custom rule name, enabling/disabling single CRS rule ids), get the
raw rule set:

```php
use Flowd\Phirewall\Config\Rule\BlocklistRule;
use Flowd\PhirewallPresetOwaspCrs\Engine\CoreRuleSetMatcher;

$coreRuleSet = Presets::coreRuleSet(ParanoiaLevel::Level2);
$coreRuleSet->disable(942430);
$config->blocklists->addRule(new BlocklistRule('my-crs-rule', new CoreRuleSetMatcher($coreRuleSet)));
```

`Presets::crsVersion()` returns the bundled upstream release tag.

### Anomaly scoring

Like upstream CRS, every matching rule contributes its severity score to the request's
anomaly score, and the request is blocked once the accumulated score **reaches** the
threshold (`score >= threshold`):

| Severity | Score |
| --- | --- |
| CRITICAL | 5 |
| ERROR | 4 |
| WARNING | 3 |
| NOTICE | 2 |

The default threshold is 5, the CRS standard inbound threshold. In the bundled CRS
snapshot most rules are CRITICAL and still block on their own; WARNING rules (for
example the `942430` restricted-character checks, a classic source of false positives)
no longer block alone - two of them together do. `anomalyThreshold: 1` restores
block-on-first-match behaviour; raising the threshold above 5 substantially increases
the risk of attacks passing.

Details:

- A rule without a recognizable `severity` action scores 5 (CRITICAL) - a bare
  `deny` rule in a custom ruleset still blocks alone at the default threshold.
- Evaluation stops once the threshold is reached. `CoreRuleSet::evaluate()` accepts
  `stopWhenThresholdReached: false` to evaluate every rule for complete diagnostics.
- Fail-closed decisions bypass the threshold: a variable truncated at the collection
  cap, a single value longer than the per-value inspection limit (2048 bytes,
  configurable via `CoreRuleSet::setMaxInspectableValueLength()`), or a PCRE subject
  error on a value blocks immediately, whatever the score. See
  [Per-Variable Value Cap](https://phirewall.de/features/owasp-crs.html#per-variable-value-cap)
  and [Per-Value Length Cap](https://phirewall.de/features/owasp-crs.html#per-value-length-cap).
- An *unexpected* engine fault (e.g. a manipulator that throws) follows the firewall's
  fail-open policy: the request is allowed under the default fail-open (with a
  `FirewallError` event) and blocked when fail-open is disabled - the matcher is
  `FailOpenAware`.
- Scores never accumulate across requests. The fail2ban preset counts a request
  with a client IP toward the ban whenever CRS blocks it - when its score reaches the threshold or
  the request fails closed.

The request attributes a block carries (`owasp_anomaly_score`, `owasp_rule_ids`,
`owasp_matched_variable`, ...) are listed under
[Anomaly Scoring](https://phirewall.de/features/owasp-crs.html#anomaly-scoring), the
`X-Phirewall-Owasp-*` headers of `Config::enableDiagnosticsHeaders()` under
[OWASP Diagnostics Header](https://phirewall.de/features/owasp-crs.html#owasp-diagnostics-header).

### Excluding parameters from rules (false positives)

`excludeTarget()`, `excludeTargetById()` and `excludeTargetByTag()` exclude a parameter,
cookie or header from inspection instead of disabling whole rules; a `when:` condition
excludes it only while the condition approves its value, `applyRuleExclusions()` reads
CRS rule-exclusion files, and a manipulator rewrites values before the rules see them.
All of them are on `CoreRuleSet` and on `CoreRuleSetMatcher`, so the presets' `configure:`
closure reaches them. See
[Tuning False Positives](https://phirewall.de/features/owasp-crs.html#tuning-false-positives).

Rules also inspect parameter names, so excluding a parameter's value usually wants its
`ARGS_NAMES` twin excluded too. Exclusions do not rewrite the raw `REQUEST_URI` and
`QUERY_STRING`: `920260`, `920540` and `920460` inspect `REQUEST_URI` and `931110`
inspects `QUERY_STRING`, so they still see the full string; the remedies are under
[Target Exclusions](https://phirewall.de/features/owasp-crs.html#target-exclusions).

### Logging

A PSR-3 logger on either preset (or on `CoreRuleSetMatcher`) logs every rule match at
`info` level, including matches on requests that stay below the threshold and pass, and
a `warning` for each blocked request. The context keys and the redaction of credentials
are listed under [Match Logging](https://phirewall.de/features/owasp-crs.html#match-logging).
The attacker-controlled context values (`matched_variable`, `matched_value`, `path`,
`log_data`) have control characters replaced with spaces and are length-bounded.

### Using the SecRule engine directly

The engine can load any ModSecurity-style ruleset, not just the bundled CRS:

```php
use Flowd\Phirewall\Config\Rule\BlocklistRule;
use Flowd\PhirewallPresetOwaspCrs\Engine\CoreRuleSetMatcher;
use Flowd\PhirewallPresetOwaspCrs\Engine\SecRuleLoader;

$coreRuleSet = SecRuleLoader::fromString(
    'SecRule ARGS "@rx (?i)\bunion\b.*\bselect\b" "id:942100,phase:2,deny,msg:\'SQLi\'"',
);
// or: SecRuleLoader::fromDirectory('/path/to/rules')

$config->blocklists->addRule(new BlocklistRule('owasp', new CoreRuleSetMatcher($coreRuleSet)));
```

The supported variables, operators, transformations and actions are listed under
[Supported SecRule Syntax](https://phirewall.de/features/owasp-crs.html#supported-secrule-syntax).
How the engine reads a custom rule file beyond that:

- Only the parsed action list decides whether a rule blocks (case-insensitive; the last
  disruptive action wins). Words in `msg`/`tag`/`logdata` values never count, and a rule
  whose action list is unbalanced by a stray quote around a disruptive action
  (`msg:'it's bad',deny`) is skipped rather than guessed. `setvar` scoring is not
  interpreted and `allow` does not whitelist.
- A rule with any operator the engine does not have, a chain, or a directive other than
  `SecRule` (such as `SecAction`, counted as `unparseable`) is skipped; check
  `SecRuleLoader::fromStringWithReport()` when loading your own rules
  ([With Parse Report](https://phirewall.de/features/owasp-crs.html#with-parse-report)).

### Paranoia levels

Like upstream CRS, paranoia levels are cumulative: `ParanoiaLevel::Level2` activates
all level 1 and level 2 rules. Level 1 is designed to be safe for most applications;
higher levels detect more but produce more false positives. In this snapshot almost
every rule at every level is CRITICAL and blocks on its own at the default threshold;
only the handful of WARNING rules merely accumulate score. Raising the paranoia level
therefore mostly adds more CRITICAL rules, so expect more blocking (and more false
positives), not just more accumulated score. Start with level 1, watch the
[match log](#logging) with a higher level against your real traffic, add
[exclusions](#excluding-parameters-from-rules-false-positives) for the false
positives you find, then raise the level.

### Skipping the per-request parse

Parsing the CRS rule files and reading their phrase files costs about ten milliseconds at
paranoia level 1. Both presets
load lazily, on the first evaluated request; with a compiled-data cache on the `Config`
the parsed rules come from an OPcache-backed artifact instead, and loading and evaluating
them takes between one and two milliseconds per request
([Performance](https://phirewall.de/advanced/performance.html#owasp-crs-cost)):

```php
use Flowd\Phirewall\Support\CompiledDataCache;

$config->setCompiledDataCache(new CompiledDataCache('/path/to/var/cache/phirewall'));
$config = $config->with(Presets::blocklist(ParanoiaLevel::Level1));
```

The artifact is rebuilt when a rule file or a `*.data` phrase file of the rules
directory changes, recognised by modification time and size: a file replaced by
one of the same size and time is not noticed, so clear the cache directory on
deployment if yours can produce that. What the artifact holds and how manual wiring
uses it: [Caching](https://phirewall.de/features/owasp-crs.html#caching).

## What is included (and what is not)

Phirewall's SecRule engine implements a pragmatic subset of ModSecurity. The import
process therefore ships only the CRS rules that the engine can evaluate faithfully:

| Filter | Effect |
| --- | --- |
| Request phase only | `RESPONSE-*.conf` files and exclusion templates are skipped |
| Blocking rules only | Rules without a `deny`/`block` action (initialization, control flow) are dropped; kept rules contribute their `severity` score to the anomaly total |
| No chains | Chained rules are dropped entirely; keeping only a chain's first condition would over-block |
| Supported operators | `@rx`, `@contains`, `@streq`, `@beginsWith`, `@endsWith`, `@pm`, `@pmFromFile`; everything else (`@detectSQLi`, `@validateByteRange`, ...) is dropped |
| Supported transformations | A rule that asks for a transformation (`t:`) the engine does not have is dropped; no rule of the bundled release does |
| Supported targets | `REQUEST_URI`, `REQUEST_METHOD`, `QUERY_STRING`, `ARGS`, `ARGS_NAMES`, `REQUEST_COOKIES`, `REQUEST_COOKIES_NAMES`, `REQUEST_HEADERS`, `REQUEST_HEADERS_NAMES`, `REQUEST_FILENAME` - bare or with a named selector (`REQUEST_HEADERS:User-Agent`, `!ARGS_NAMES:/^utm_/`); rules whose positive targets are all unsupported (`XML:/*`, `REQUEST_BODY`, ...) are dropped |

Further engine differences to be aware of:

- **Two readings of the request.** A variable holds the values of the PSR-7 request
  and what its server parameters (`getServerParams()`) hold beyond them: a header the
  PSR-7 library dropped, the address before a rewrite, a parameter PHP overwrote.
  `inspectServerParameters(false)` on the matcher (in the `configure:` closure) or
  `Config::inspectServerParameters(false)` inspects the PSR-7 request alone. See
  [What the Variables Hold](https://phirewall.de/features/owasp-crs.html#what-the-variables-hold).
- **Bodies are inspected only as arguments.** Query and form parameters are
  examined as `ARGS`: those of `getParsedBody()`, and those the body of a form
  (`application/x-www-form-urlencoded`, or a body without a content type, which
  some frameworks parse as a form; `inspectBodiesWithoutContentType(false)` leaves
  that out) holds besides. The engine does not parse
  raw JSON/XML bodies or inspect uploaded files (no `REQUEST_BODY`/`XML`/`FILES`
  collection), so a payload that appears only there is not seen.
- **Transformations.** The operator of a rule reads each collected value after the
  rule's transformations, in the order the rule lists them. They behave as in Coraza,
  without a Unicode mapping. Parameters and cookies are collected as PHP has decoded
  them, so a rule with `t:urlDecodeUni` decodes a parameter a second time, as it does in
  ModSecurity. See [Transformations](https://phirewall.de/features/owasp-crs.html#transformations).
- **String operators fold case.** `@streq`, `@contains`, `@beginsWith` and `@endsWith`
  compare without regard to case, whether or not the rule lists `t:lowercase`; a rule
  that wanted case-sensitive matching is matched case-insensitively instead (a safe
  over-match, never an under-match).
- **Regex semantics.** `@rx` patterns are compiled as PCRE with the `s` (DOTALL) and
  `u` modifiers, as ModSecurity and Coraza compile them: `.` also matches a line
  break, so a `%0a` inside a payload cannot split a CRS pattern. `$` keeps PCRE's
  default and also matches before a single trailing newline (as in libmodsecurity v3
  and Coraza; ModSecurity v2 sets `PCRE_DOLLAR_ENDONLY` instead), and `^`/`$` are not
  multiline. Name patterns in target selectors (`ARGS:/^utm_/`) also get `s`.
- **Partial target evaluation.** A kept rule that also lists unsupported selectors
  (for example `XML:/*`) evaluates against its supported targets only. Named and
  negated selectors of supported variables ARE honored: `REQUEST_HEADERS:User-Agent`
  inspects only that header, `!REQUEST_COOKIES:/__utm/` excludes matching cookies.

`resources/rules/manifest.json` records the imported release, per-level rule
counts and how many rules were dropped per reason; imports since 0.5 also
record per-severity rule counts (`ruleCountsBySeverity`).

This package hardens a PHP application but is **not** a replacement for a full WAF
deployment of the CRS.

## Updating the bundled rules

```bash
bin/crs-import --tag=v4.29.0                  # import a specific release (reproducible; preferred)
bin/crs-import --tag=v4.29.0 --sha256=<hex>   # additionally verify the tarball against a pinned hash
bin/crs-import                                # import the latest upstream release (warns: not reproducible)
bin/crs-import --source=/path/to/coreruleset --tag=v4.29.0   # offline, from a local checkout
```

The command downloads the release tarball, filters the rules as described above,
splits them per paranoia level into `resources/rules/*.plN.conf`, copies referenced
`.data` files and writes `manifest.json`. Prefer an explicit `--tag`; a bare import of
"latest" warns because it is not reproducible. `--sha256` verifies the downloaded
tarball before extraction (the computed hash is always printed so it can be pinned),
and `GITHUB_TOKEN`, if set, is sent only to the GitHub API, never with the tarball
download.

The scheduled `CRS Update` GitHub Actions workflow runs the import weekly and opens a
pull request when a new CRS release was imported. The test suite runs in that pull
request, where the required `CI passed` check gates the merge, so an import that breaks
the suite still surfaces as a reviewable PR. Because the PR is created with the workflow
`GITHUB_TOKEN`, its CI checks must be triggered manually once (close and reopen the PR).
Releases of this package are tagged manually after review.

## Development

```bash
composer install
composer test     # phpunit
```

PHPUnit test suites: `Unit` (preset logic), `Engine` (the SecRule engine),
`ShippedRules` (the committed CRS import), and `Integration` (`.phpt` end-to-end).

The `ShippedRules` PHPUnit test suite validates the committed import output
(manifest consistency, every rule parses, smoke checks against known attacks).
It also runs one behavioral test **per shipped rule**: a verified attack payload
is fed through the engine and asserted to trigger exactly that rule id. Rules that
cannot be triggered through a normalized PSR-7 request (for example a newline in the
request filename) are listed as documented exceptions, so no rule is silently
untested.

The payloads live in `tests/Fixtures/rule-payloads.php` and are regenerated after an
import with:

```bash
php tools/generate-rule-payloads.php
```

The generator derives a triggering payload for each rule from its own operator
(sampling the `@rx` regex, picking phrases for `@pm`/`@pmFromFile`) and only keeps
payloads it has verified fire the rule in isolation.

## Versioning

This package follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
It is still pre-1.0, so per the SemVer 0.x rules a breaking change may land in a
minor release; every such change is called out in `CHANGELOG.md`.

A change is breaking when it alters either:

- the **public PHP API** (the `Presets`, `ParanoiaLevel`, `CoreRuleSet`,
  `CoreRuleSetMatcher`, `SecRuleLoader` and related engine types), or
- the **engine behavior** - anomaly scoring, the default threshold, severity
  mapping or how rules are evaluated.

The bundled OWASP CRS rules are data, not API: updates to them ride in **minor
or patch** releases without counting as breaking, even though a new or revised
rule **can change which requests are blocked** (traffic that previously passed
may now match, and vice versa). Rule updates are always recorded in
`CHANGELOG.md`, so review it before upgrading. `Presets::crsVersion()` reports
the bundled upstream release tag.

Supported PHP versions: `>=8.2`, tested on 8.2, 8.3, 8.4, 8.5 and 8.6. Security fixes
are provided for the latest minor release and the 0.11 line (see `SECURITY.md`).

## License

The package code is dual-licensed under LGPL-3.0-or-later and a proprietary
license, like flowd/phirewall itself.

The bundled OWASP CRS rules under `resources/rules/` are a separate work:
Copyright (c) the OWASP CRS project, licensed under Apache License 2.0 (see
`resources/rules/LICENSE` and, when present, `resources/rules/NOTICE`). They are
a filtered subset of upstream CRS, reformatted per paranoia level. The Apache-2.0
terms govern the rules regardless of which license you use for the package code -
choosing the proprietary option does not relicense them.
