---
outline: deep
---

# Two Readings of a Request

A request reaches the firewall twice: as the PSR-7 request your library built, and as the server parameters it was built from (`getServerParams()`, under PHP-FPM a copy of `$_SERVER`). They differ when the library dropped or rewrote a value it does not accept, or a middleware in front of the firewall changed the request, and the application can read either. Every built-in rule reads both through `Flowd\Phirewall\Http\RequestView`.

## Where Each Reading Comes From

| Value | PSR-7 request | Server parameters |
|-------|---------------|-------------------|
| Method | `getMethod()` | `REQUEST_METHOD` |
| Path | `getUri()->getPath()` | Path of `REQUEST_URI` |
| Query string | `getUri()->getQuery()` | `QUERY_STRING`, query string of `REQUEST_URI` |
| Headers | `getHeaders()` | `HTTP_*`, `CONTENT_TYPE`, `CONTENT_LENGTH` |
| Query parameters, cookies | `getQueryParams()`, `getCookieParams()` | The query strings and `Cookie` headers, parsed again ([hidden values](#hidden-parameters-cookies-and-form-fields)) |
| Form fields | `getParsedBody()` | The body of a form request, parsed again |

Each list of the view starts with the value of the PSR-7 request and adds the server parameter when it is another value. A request on which both readings agree has one value per list. Only the server parameters of the request are read, never the superglobals.

## Restricting Rules and Safelists

- **A rule that restricts** (blocklist, Fail2Ban / Allow2Ban filter, throttle scope, track) matches when **one** reading matches.
- **A safelist** matches only when **every** reading matches: a request is not let through for the reading your application does not use. That includes the [ambiguous paths](/features/safelists-blocklists#path-normalisation) a library hides: most libraries turn a `REQUEST_URI` of `//health` into the path `/health`, and a safelist for `/health` does not apply to it.

| Rule | PSR-7 request | Server parameters |
|------|---------------|-------------------|
| `path_equals`, `path_prefix`, `path_regex`, `PATH_*` pattern kinds | `getUri()->getPath()` | Path of `REQUEST_URI` |
| `method_equals`, `method_in` | `getMethod()` | `REQUEST_METHOD` |
| `header_equals`, `header_present`, `header_regex`, `HEADER_*` pattern kinds, `knownScanners()`, `suspiciousHeaders()`, trusted bots | The header | `HTTP_*`, `CONTENT_TYPE`, `CONTENT_LENGTH`; a header of the request whose name differs only in `-` and `_` |
| `REQUEST_REGEX` pattern kind | Path, query string and headers | `REQUEST_URI`, `QUERY_STRING`, the headers above |
| [OWASP rules](/features/owasp-crs#what-the-variables-hold) | Every variable | See there |

Rules with their own reading:

- **`suspiciousHeaders()`** counts a header as sent when the PSR-7 request or the server parameters hold it under its own name (`Content-Type` as `CONTENT_TYPE` or `HTTP_CONTENT_TYPE`); `Accept_Language` does not stand in for `Accept-Language`. On a safelist it thus matches only when every reading lacks the header.
- **`knownScanners()`** (`KnownScannerMatcher`, portable `filterKnownScanners()`) on a safelist needs a scanner in every reading of `User-Agent`. Calling `match()` yourself reads the request as a rule that restricts does.
- **`REQUEST_REGEX`** runs on a subject per address of the request with the headers of the PSR-7 request. When the server parameters hold a header value the PSR-7 request does not, it also runs on one with every value of either reading and on one with the headers of the server parameters alone, in their order.
- **`TrustedBotMatcher`** on a safelist needs the bot that the PSR-7 `User-Agent` names in every reading of `User-Agent`. In a rule that restricts, one reading that names a bot the client IP verifies for is enough; the bot of each reading is verified, one verification per hostname suffix. Calling `match()` yourself reads the request as a safelist does. See [Trusted Bot Verification](/features/safelists-blocklists#trusted-bot-verification).

A method override shows both rules at work: the Symfony PSR-7 bridge gives a `POST` with `X-HTTP-Method-Override: PUT` as `PUT`, so a rule for `POST` and a rule for `PUT` both match it, and a safelist for either does not.

## What Counts as the Same Value

- **Percent-encoding.** A path or query string that differs only in what a library percent-encodes (`/photo[1].jpg` and `/photo%5B1%5D.jpg`) is the same address and is not added as a second reading.
- **Header names.** A server parameter names its header in upper case with underscores, so it cannot tell `X-Token` from `X_Token`: its value counts for every header of the request that reads so. `header('User-Agent')` also returns a header the request holds as `User_Agent`.
- **Environment variables.** A variable of the process environment named like a header (`HTTP_PROXY` in a container) is in `$_SERVER` under PHP-FPM but is not a header of the request, unless the process runs as plain CGI, where the environment is the request.

## Keys and the Forwarding Chain

Where a rule needs one value, it takes that of the PSR-7 request, and that of the server parameters when the PSR-7 request has none:

- `KeyExtractors::header()`, `hashedHeader()`, `userAgent()` and `method()` (portable `keyHeader()`, `keyHashedHeader()`, `keyMethod()`): a server parameter, or a header whose name differs only in `-` and `_`. A rule keyed on a header the library dropped is not skipped.
- `KeyExtractors::path()` (portable `keyPath()`) is the normalised path of the PSR-7 request.
- `TrustedProxyResolver` reads `X-Forwarded-For` / `Forwarded` from the PSR-7 request and, when it has none, from the server parameters. The chain is walked from the trusted peer as before.

## Hidden Parameters, Cookies and Form Fields

PHP loses values when it parses a query string, a `Cookie` header or a form body: of `?q=a&q=b` it keeps the last `q`, of two cookies of one name the first, a name such as `my.field` or `a[` becomes `my_field` and `a_`, a value without a name is dropped, and parameters beyond `max_input_vars` are dropped. `hiddenQueryParameters()`, `hiddenCookies()` and `hiddenBodyParameters()` return those values. Each entry has:

| Key | Content |
|-----|---------|
| `name` | The name the request shows for the parameter (`my_field`), or the written name when the request shows that one |
| `writtenName` | The name as written, decoded |
| `value` | The decoded value when the request does not hold it under that name, else `null` |
| `nameIsHidden` | Whether the written name is one the request does not show |

All parameters of a request whose `getQueryParams()` or `getCookieParams()` were never filled in are hidden values.

The body is read only for a form: a body of type `application/x-www-form-urlencoded`, or, unless the second argument of `hiddenBodyParameters()` is `false`, one for which no reading names a content type (symfony/http-foundation 7 below PHP 8.4 and yii2 parse such a body as a form). It is read from its start, up to `post_max_size` bytes, and left at the position it was at. A body of another type, an empty one, a stream that is not seekable and a stream of slim/psr7 are not read.

`queryParametersComplete()`, `cookiesComplete()` and `bodyParametersComplete()` return `false` when there was more than the view reads: more parameters than `max_input_vars` (1000 when it is not set), or a form body longer than `post_max_size` (8 MiB when it is not set, no limit for `0`) by the size of its stream or by the `Content-Length` of any reading, whatever the stream holds. The OWASP rules fail closed then.

## Turning the Server Parameters Off

When a framework or a middleware in front of the firewall rewrites the request on purpose (a path prefix it strips, a method it overrides) and your rules are written for the rewritten request, turn the server parameters off. This covers every rule, the OWASP rules included:

```php
$config->inspectServerParameters(false);
```

In a portable configuration the option is `PortableConfig::create()->inspectServerParameters(false)`.

The setting goes along with the request as the attribute `phirewall.inspectServerParameters` (`RequestView::INSPECT_SERVER_PARAMETERS_ATTRIBUTE`). `Firewall::decide()` and the middleware set it to `false` when the setting is off and remove it when it is on, so the request your application receives from the middleware, and every copy of it, is read by `RequestView::of()` the way the rules read it. Only the boolean `false` turns the server parameters off.

## Runtimes Without Server Parameters

A runtime that leaves the server parameters empty (some long-running workers) gives the rules the PSR-7 request alone. Its query string, `Cookie` header and form body are still compared with its parsed parameters.

## Writing Your Own Rule

Closures you write yourself receive the PSR-7 request. `RequestView::of($request)` gives them both readings, or the PSR-7 request alone when the server parameters are turned off. Follow the rule of the built-in rules: in a blocklist, match when one reading matches; in a safelist, only when every reading matches.

```php
use Flowd\Phirewall\Http\RequestView;
use Psr\Http\Message\ServerRequestInterface;

$config->blocklists->add('admin-area', static function (ServerRequestInterface $request): bool {
    foreach (RequestView::of($request)->normalizedPaths() as $path) {
        if (str_starts_with($path->normalized, '/admin/')) {
            return true;
        }
    }

    return false;
});

$config->safelists->add('webhook', static function (ServerRequestInterface $request): bool {
    $requestView = RequestView::of($request);

    return $requestView->methods() === ['POST'] && $requestView->paths() === ['/webhook'];
});
```

The example script [36-request-view.php](https://github.com/flowd/phirewall/blob/main/examples/36-request-view.php) shows a view of a rewritten request, a rule of each kind deciding on it, and `inspectServerParameters(false)`.

### `RequestView` Methods

| Method | Returns |
|--------|---------|
| `of($request, $maxParameters = null, $maxBodyBytes = null)` | The view of a request; the same view for the same request object, without keeping the request alive. The bounds default to `max_input_vars` and `post_max_size`; a view with bounds of its own is not kept |
| `ofPsr7Only($request)` | A view of the PSR-7 request alone |
| `withServerParameterInspection($request, $inspect)` | The request with the attribute that tells `of()` whether to read the server parameters |
| `defaultMaxParameters()`, `defaultMaxBodyBytes()` | `max_input_vars` and `post_max_size` as the view reads them |
| `methods()` | The method, and `REQUEST_METHOD` when it is another |
| `targets()` | Path and query string, and `REQUEST_URI` when it names another address |
| `paths()` | The path, and the path of `REQUEST_URI` when it is another; percent-encoded as they are |
| `normalizedPaths()` | `paths()` as `NormalizedPath` objects (`raw`, `normalized`, `ambiguous`), see [Path Normalisation](/features/safelists-blocklists#path-normalisation) |
| `queryStrings()` | The query string, then `QUERY_STRING` and the query string of `REQUEST_URI` when they are others |
| `addresses()` | Path and query pairs of the request, of `REQUEST_URI` and with `QUERY_STRING` |
| `headers()` | All headers by name, with the values of the server parameters the request does not hold |
| `header($name)` | The values of one header in both readings, the name in any case |
| `headerLines($name)` | One header as a line per reading: first `getHeaderLine()` of the PSR-7 request (`''` without the header), then each other value |
| `serverHeader($name)` | What the server parameters hold for one header, `null` for nothing; for `Content-Type` and `Content-Length` `CONTENT_TYPE` and `CONTENT_LENGTH`, else `HTTP_CONTENT_TYPE` and `HTTP_CONTENT_LENGTH` |
| `queryParameters()`, `cookies()` | `getQueryParams()` and `getCookieParams()` as they were when the view was made |
| `hiddenQueryParameters()`, `hiddenCookies()` | What the query strings and `Cookie` headers hold and the parsed parameters do not show |
| `hiddenBodyParameters($request, $bodyWithoutContentTypeIsForm = true)` | What the body of a form request holds and `getParsedBody()` does not show |
| `queryParametersComplete()`, `cookiesComplete()`, `bodyParametersComplete($request, $bodyWithoutContentTypeIsForm = true)` | `false` when there was more than the view reads |
