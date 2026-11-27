---
outline: deep
---

# Upgrading to 0.12

What changes for an installation of 0.11 when it moves to 0.12, by package. Features that change nothing for an existing setup are listed under [New in 0.12](#new-in-0-12).

## Checklist

- Update every Phirewall package in one step ([Requirements](#requirements)).
- Check whether the two readings of your requests differ, above all if a middleware in front of the firewall rewrites the path or the method ([Rules read both readings](#rules-read-both-readings-of-a-request)).
- With the OWASP preset: `PUT` and `PATCH` forms, bodies without a content type, forms larger than `max_input_vars` or `post_max_size` ([Form bodies](#form-bodies-are-inspected)).
- With rule files of your own: read the parse report ([Custom rule files](#custom-rule-files)).
- With a class of your own that implements `VariableCollectorInterface`: add the new parameter ([Collectors](#variablecollectorinterface-collect)).
- With `blocklists->fileIp()` and fail-closed: create the file before the first request ([File-backed IP blocklist](#fileip-throws-until-its-file-is-read)).
- Delete the compiled-data cache directory after the update; the old artifacts are not read any more.

## Requirements

PHP 8.2 or later, as before. Every preset and `flowd/phirewall-repository` require `flowd/phirewall` `>=0.12 <1.0`, so the packages move together:

```bash
composer require flowd/phirewall:^0.12 flowd/phirewall-preset-owasp-crs:^0.12
```

List every `flowd/phirewall*` package your project requires in that command.

## flowd/phirewall

### Rules read both readings of a request

**What changes.** Every built-in rule reads the PSR-7 request and its server parameters (`REQUEST_URI`, `REQUEST_METHOD`, `QUERY_STRING`, `HTTP_*`). A rule that restricts (blocklist, Fail2Ban / Allow2Ban filter, throttle scope, track) matches when one reading matches; a safelist only when every reading matches. Until 0.11 the rules read the PSR-7 request alone. Requests on which both readings agree are decided as before; an address that differs only in its percent-encoding counts as the same. See [Two Readings of a Request](/advanced/request-view).

**Who is affected.** Setups in which the readings differ:

- A framework or middleware in front of the firewall strips a path prefix, overrides the method (the Symfony PSR-7 bridge with `X-HTTP-Method-Override`), replaces `Host` with `X-Forwarded-Host` or decodes query parameters.
- A PSR-7 library drops a header value it does not accept, or turns a `REQUEST_URI` of `//health` into the path `/health`.

To find such requests, log those for which `Flowd\Phirewall\Http\RequestView::of($request)->paths()` or `->methods()` has two entries. For them:

- Path and method safelists (`path_*`, `method_*`) no longer apply. A safelist for `/health` does not let `//health` through.
- Blocklists, throttle scopes, Fail2Ban / Allow2Ban filters and tracks match on either reading; a method override matches a rule for `POST` and a rule for `PUT`.
- `TrustedBotMatcher` on a safelist needs the bot in every reading of `User-Agent`; in a restricting rule one reading that names a bot the client IP verifies for is enough. `match()`, called directly, reads as a safelist does.
- `suspiciousHeaders()` counts a header as sent when either reading holds it, so a header the PSR-7 library dropped no longer makes the request match.
- `KeyExtractors::header()`, `hashedHeader()`, `userAgent()` and `method()` (portable `keyHeader()`, `keyHashedHeader()`, `keyMethod()`) take the server parameter when the PSR-7 request has no value: a rule that skipped such a request now counts it. A request that had a key keeps it.
- `TrustedProxyResolver` reads `X-Forwarded-For` / `Forwarded` from the server parameters when the PSR-7 request has none.

**What to do.** Run the firewall before middleware that rewrites the request, or, when your rules are written for the rewritten request, turn the server parameters off. This restores the reading of 0.11 for every rule, the OWASP rules included:

```php
$config->inspectServerParameters(false);
```

In a portable configuration: `PortableConfig::create()->inspectServerParameters(false)`.

### `fileIp()` throws until its file is read

**What changes.** A `blocklists->fileIp()` file that is missing or cannot be read makes every evaluation throw until it has been read once. Until 0.11 only the first evaluation threw, and the following ones within the reload interval matched nothing. After a first read, a failed reload keeps the entries last read, as before.

**Who is affected.** `fileIp()` with a file that does not exist when the application starts (for example one created by the first ban), together with `setFailOpen(false)`: every request fails until the file exists. Under fail-open every request passes, as the policy says.

**What to do.** Create the file on deployment; an empty file is an empty list. See [File-Backed IP Blocklist](/features/safelists-blocklists#file-backed-ip-blocklist).

### Other changes

- The compiled artifact of an IP list (`safelists->ip()`, `blocklists->ip()`) is `ip-matcher-v2-...`; `ip-matcher-v1-...` files are not read any more.
- The exceptions of `$config->throttles->multi()` name the method (`throttles->multi("api"): period must be >= 1, got 0`), not `multiThrottle`.

## flowd/phirewall-preset-owasp-crs

### The rules inspect the server parameters

**What changes.** A variable holds the values of the PSR-7 request and what the server parameters hold beyond them: a header the library dropped or changed, `REQUEST_URI` and `QUERY_STRING` when they name another address, the first of two query parameters of one name, the second of two cookies, a name like `my.field` as it was written. A request whose `getQueryParams()` or `getCookieParams()` were never filled in has its parameters and cookies inspected. A query string or `Cookie` header with more parameters than `max_input_vars` fails closed for rules on `ARGS`, `ARGS_NAMES`, `REQUEST_COOKIES` and `REQUEST_COOKIES_NAMES`. See [What the Variables Hold](/features/owasp-crs#what-the-variables-hold).

**Who is affected.** Requests whose readings differ ([above](#rules-read-both-readings-of-a-request)), requests with repeated parameter names, and pages that send more parameters than `max_input_vars`.

**What to do.** A hidden value carries the name the request shows for its parameter, so existing target exclusions cover it. To inspect the PSR-7 request alone, use `$config->inspectServerParameters(false)`, or for these rules only:

```php
use Flowd\PhirewallPresetOwaspCrs\Engine\CoreRuleSetMatcher;

$config = $config->with(Presets::blocklist(
    ParanoiaLevel::Level1,
    configure: static fn (CoreRuleSetMatcher $matcher) => $matcher->inspectServerParameters(false),
));
```

### Form bodies are inspected

**What changes.** For a body of type `application/x-www-form-urlencoded`, and for a body for which no reading names a content type, `ARGS` and `ARGS_NAMES` hold what the body holds and `getParsedBody()` does not show. PHP parses the form of a `POST` only, so the fields of a `PUT` or `PATCH` form are inspected now, and so is a body whose parsing middleware runs after the firewall. A body without a content type is read as a form whatever it holds: an upload sent that way (`curl -T`) with line breaks matches at paranoia level 1, and binary data fails closed. A form body with more fields than `max_input_vars` or more bytes than `post_max_size` fails closed for rules on `ARGS` and `ARGS_NAMES`.

**Who is affected.** Endpoints that accept `PUT` or `PATCH` forms, clients that upload without a `Content-Type`, and forms larger than the PHP limits (also in a long-running worker that accepts larger forms than its PHP configuration says).

**What to do.**

- Uploads: have the client name the content type (`application/octet-stream`), or stop reading bodies without one with `inspectBodiesWithoutContentType(false)` in the `configure:` closure, as above.
- Large forms: raise `max_input_vars` or `post_max_size` in the PHP configuration of the process that runs the firewall. A runtime that parses more parameters than `max_input_vars` itself also needs a higher [per-variable value cap](/features/owasp-crs#per-variable-value-cap).
- `inspectServerParameters(false)` turns the reading of bodies off as well.

### Transformations are applied

**What changes.** The `t:` actions of a rule are applied before its operator; until 0.11 they were ignored. The bundled rules match what they were written for: `/%2eenv` is `/.env` to them, and a parameter is decoded a second time by a rule with `t:urlDecodeUni` (`?q=%253Cscript` counts as `<script`, a `+` as a space). A rule with a transformation the engine does not have is not loaded (`unsupportedTransformation` in the parse report), and exclusion text with such a condition is rejected with an `InvalidArgumentException`. See [Transformations](/features/owasp-crs#transformations).

**Who is affected.** Every installation of the preset (more requests can match), and rule files of your own that list `t:` actions.

**What to do.** Tune false positives with [target exclusions](/features/owasp-crs#target-exclusions). Check rule files of your own as described under [Custom rule files](#custom-rule-files).

### Custom rule files

**What changes.** Rules loaded with `SecRuleLoader` and exclusion text read as in ModSecurity:

- A chain (`chain`) is skipped as a whole and counted once as `chained`. Until 0.11 the first rule of a chain blocked on its own condition.
- An argument without an operator is an `@rx` pattern (`"attack"` is `"@rx attack"`, `"!attack"` is `"!@rx attack"`). Such rules were dropped or never matched; now they block.
- A negated operator (`"!@rx ^(?:GET|POST)$"`) matches a value its operator does not match. It never matched before. A rule with another operator (`@ipMatch`, `@detectSQLi`, ...) is skipped as `unsupportedOperator`. Exclusion rules accept negated conditions.
- Only the parsed action list decides whether a rule blocks: `deny`, `block`, `drop`, `redirect` and `proxy` block; `pass`, `allow` or no disruptive action leave the rule non-blocking, and it is not evaluated. A rule whose `msg`, `tag` or `logdata` merely contained `deny` or `block` blocked until 0.11. An action list with a stray quote around a disruptive action is skipped as `unparseable`.

The bundled snapshot contains none of these forms.

**Who is affected.** Rule files and exclusion text of your own.

**What to do.** Load each file with `SecRuleLoader::fromStringWithReport()` and check `skippedByReason` (`unparseable`, `unsupportedOperator`, `unsupportedTransformation`, `chained`); see [With Parse Report](/features/owasp-crs#with-parse-report). Review rules with negated or operator-less arguments, since they block now.

### `VariableCollectorInterface::collect()`

**What changes.** `collect()` has a second, optional parameter, the `RequestView` to collect from.

**Who is affected.** Classes of your own that implement the interface; callers are not.

**What to do.** Declare the parameter:

```php
public function collect(ServerRequestInterface $serverRequest, ?RequestView $requestView = null): array
```

### Exclusion conditions and manipulators

**What changes.** A global exclusion condition is asked once per request for an entry, a condition by tag once for all rules the tag applies to, and one by rule id for that rule. Until 0.11 they were asked once per rule.

**Who is affected.** Conditions and manipulators that count their calls or change their answer during a request.

**What to do.** Make them depend on their arguments only.

### The Fail2Ban preset blocks requests without a client IP

**What changes.** `Presets::fail2ban()` adds the blocklist rule `preset.owasp-crs.fail2ban-without-client-ip` (`Presets::FAIL2BAN_WITHOUT_CLIENT_IP_RULE_NAME`). It blocks a request for which no client IP resolves when the request reaches the anomaly threshold, dispatches `BlocklistMatched`, and counts toward no ban. Until 0.11 the Fail2Ban rule skipped such a request and it passed.

**Who is affected.** Setups whose IP resolver returns `null` for some requests, or that have no `REMOTE_ADDR` (a worker that leaves the server parameters empty); event listeners and log filters that expect the rule name `preset.owasp-crs.fail2ban`.

**What to do.** Set an IP resolver on the `Config` so that every request has a client IP ([Client IP Behind Proxies](/getting-started#client-ip-behind-proxies)), and add the new rule name where you filter on rule names.

### Compiled-data cache

The cache file of the rules is `owasp-crs-v5-...` and also holds the phrases of `*.data` files in the rules directory; `owasp-crs-v2-...` files are not read any more. See [Caching](/features/owasp-crs#caching).

## flowd/phirewall-preset-bad-ips

- The cache file is `bad-ips-v2-...` and holds the lookup table; `bad-ips-v1-...` files and the `ip-matcher-...` file of the list are not read any more.
- A data file that exists but cannot be read throws the preset's `RuntimeException` with the message `Bad-IP data file cannot be read: ...` (until 0.11: `not found`). An exception your error handler throws for the warning is its previous exception. A missing file still reports `Bad-IP data file not found: ...`. Code that matches the message needs the new text.

## flowd/phirewall-preset-bots

Nothing changes but the [requirement](#requirements).

## Upgrading from below 0.11

Read the released sections of the changelogs first:

- [flowd/phirewall](https://github.com/flowd/phirewall/blob/main/CHANGELOG.md), 0.11.1: path rules match the normalised path, safelist path filters never match an ambiguous path, `path_regex` patterns in safelists run against the decoded path, path keys are normalised. 0.11.0 has no code changes.
- [flowd/phirewall-preset-owasp-crs](https://github.com/flowd/phirewall-preset-owasp-crs/blob/main/CHANGELOG.md), 0.11.1: `@rx` patterns are compiled with DOTALL. 0.11.0: conditional target exclusions, the CRS rule-exclusion syntax, the request as an argument of closure manipulators.
- `ApacheHtaccessAdapter`: a managed section written by an older version is rewritten on the next change, see [Upgrading from Older Versions](/advanced/infrastructure#upgrading-from-older-versions).

## New in 0.12

- [Two Readings of a Request](/advanced/request-view): `RequestView` for rules of your own, `Config::inspectServerParameters()`.
- OWASP rules: [transformations](/features/owasp-crs#transformations), `inspectBodiesWithoutContentType()`, `skippedByReason` in the [parse report](/features/owasp-crs#with-parse-report).
- `IpLookupTable` and `CompiledDataCache::forget()` for data of your own: [Caching expensive preset data](/advanced/presets#caching-expensive-preset-data).
- Lower cost of IP lists and of the OWASP rules: [Performance](/advanced/performance).
- Signed rule repositories: [Rule Repositories](https://phirewall.de/features/rule-repositories) (`flowd/phirewall-repository`).
- Tested on PHP 8.6.
