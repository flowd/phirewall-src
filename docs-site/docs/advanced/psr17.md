---
outline: deep
---

# PSR-17 Response Factories

Phirewall builds its `403` and `429` responses with PSR-17 factories. There are two layers of response customization:

1. **Base response factory** - the `ResponseFactoryInterface` used by the `Middleware` to create bare responses (status code + headers). Auto-detected or injected explicitly.
2. **Custom response factories** - optional `BlocklistedResponseFactoryInterface` and `ThrottledResponseFactoryInterface` on `Config` that produce complete responses with body text, content negotiation, etc.

## Auto-Detection

Without a factory argument, the `Middleware` constructor instantiates the first of these classes that exists:

| Order | Package | Factory Class |
|------:|---------|---------------|
| 1 | `nyholm/psr7` | `Nyholm\Psr7\Factory\Psr17Factory` |
| 2 | `guzzlehttp/psr7` | `GuzzleHttp\Psr7\HttpFactory` |
| 3 | `http-interop/http-factory-guzzle` | `Http\Factory\Guzzle\ResponseFactory` |
| 4 | `laminas/laminas-diactoros` | `Laminas\Diactoros\ResponseFactory` |
| 5 | `slim/psr7` | `Slim\Psr7\Factory\ResponseFactory` |

```php
use Flowd\Phirewall\Middleware;

// Auto-detects PSR-17 factory from installed packages
$middleware = new Middleware($config);
```

If none exists, it throws a `RuntimeException`.

## Explicit Factory

Pass your own factory to the `Middleware` constructor:

```php
use Flowd\Phirewall\Middleware;
use Nyholm\Psr7\Factory\Psr17Factory;

$middleware = new Middleware($config, new Psr17Factory());
```

## Response Body with `usePsr17Responses()`

By default, blocked and throttled responses have the status code, `Content-Type: text/plain` and the firewall headers, but an empty body. `Config::usePsr17Responses()` sets both custom response factories at once.

```php
use Flowd\Phirewall\Config;
use Flowd\Phirewall\Store\InMemoryCache;
use Nyholm\Psr7\Factory\Psr17Factory;

$psr17 = new Psr17Factory();
$config = new Config(new InMemoryCache());

// Adds "Forbidden" body to 403 responses and "Too Many Requests" body to 429 responses
$config->usePsr17Responses($psr17, $psr17);
```

| Parameter | Type | Description |
|-----------|------|-------------|
| `$responseFactory` | `ResponseFactoryInterface` | Creates the HTTP response objects |
| `$streamFactory` | `?StreamFactoryInterface` | Creates response body streams. Without it, responses have an empty body. |

::: tip
Many PSR-17 implementations (like `nyholm/psr7`) implement both `ResponseFactoryInterface` and `StreamFactoryInterface` in a single class. Pass the same instance for both parameters.
:::

## Built-In PSR-17 Response Factories

`usePsr17Responses()` creates a `Psr17BlocklistedResponseFactory` (403, body `"Forbidden"`) and a `Psr17ThrottledResponseFactory` (429 with `Retry-After`, body `"Too Many Requests"`), both with `Content-Type: text/plain`. Instantiate them directly to change the body text:

```php
use Flowd\Phirewall\Config\Response\Psr17BlocklistedResponseFactory;
use Flowd\Phirewall\Config\Response\Psr17ThrottledResponseFactory;
use Nyholm\Psr7\Factory\Psr17Factory;

$psr17 = new Psr17Factory();

// Arguments: response factory, stream factory (optional), body text
$config->blocklistedResponseFactory = new Psr17BlocklistedResponseFactory($psr17, $psr17, 'Access Denied');
$config->throttledResponseFactory = new Psr17ThrottledResponseFactory($psr17, $psr17, 'Rate limit exceeded.');
```

## Custom Response Factories (Closure)

The closure-based factories build the whole response.

### Custom Blocked Response (403)

```php
use Flowd\Phirewall\Config\Response\ClosureBlocklistedResponseFactory;
use Nyholm\Psr7\Response;

$config->blocklistedResponseFactory = new ClosureBlocklistedResponseFactory(
    function (string $rule, string $type, $request) {
        return new Response(
            403,
            ['Content-Type' => 'application/json'],
            json_encode([
                'error' => 'Access denied',
                'code' => 'BLOCKED',
                'rule' => $rule,
                'type' => $type,  // 'blocklist', 'fail2ban', or 'allow2ban'
            ])
        );
    }
);
```

The closure receives:

| Parameter | Type | Description |
|-----------|------|-------------|
| `$rule` | `string` | Name of the rule that triggered the block |
| `$type` | `string` | Block type: `blocklist`, `fail2ban`, or `allow2ban` |
| `$request` | `ServerRequestInterface` | The original request |

### Custom Throttled Response (429)

```php
use Flowd\Phirewall\Config\Response\ClosureThrottledResponseFactory;
use Nyholm\Psr7\Response;

$config->throttledResponseFactory = new ClosureThrottledResponseFactory(
    function (string $rule, int $retryAfter, $request) {
        return new Response(
            429,
            ['Content-Type' => 'application/json'],
            json_encode([
                'error' => 'Rate limit exceeded',
                'code' => 'RATE_LIMITED',
                'rule' => $rule,
                'retry_after' => $retryAfter,
            ])
        );
    }
);
```

The closure receives:

| Parameter | Type | Description |
|-----------|------|-------------|
| `$rule` | `string` | Name of the throttle rule that triggered |
| `$retryAfter` | `int` | Seconds until the client can retry |
| `$request` | `ServerRequestInterface` | The original request |

::: tip
Phirewall sets `Retry-After` and any `X-RateLimit-*` headers on your custom response, replacing headers of the same name. When `enableResponseHeaders()` is active, `X-Phirewall` and `X-Phirewall-Matched` are set too. Other headers, `Content-Type` included, are left as you set them.
:::

## Implementing Your Own Factory

Both interfaces have one method, with the same arguments as the closures above:

```php
use Flowd\Phirewall\Config\Response\BlocklistedResponseFactoryInterface;
use Flowd\Phirewall\Config\Response\ThrottledResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;

class MyBlockedResponseFactory implements BlocklistedResponseFactoryInterface
{
    public function create(string $rule, string $type, ServerRequestInterface $serverRequest): ResponseInterface
    {
        // Return your custom 403 response
    }
}

class MyThrottledResponseFactory implements ThrottledResponseFactoryInterface
{
    public function create(string $rule, int $retryAfter, ServerRequestInterface $serverRequest): ResponseInterface
    {
        // Return your custom 429 response
    }
}

$config->blocklistedResponseFactory = new MyBlockedResponseFactory();
$config->throttledResponseFactory = new MyThrottledResponseFactory();
```

## Content Negotiation

Different formats by `Accept` header:

```php
use Flowd\Phirewall\Config\Response\ClosureBlocklistedResponseFactory;
use Nyholm\Psr7\Response;

$config->blocklistedResponseFactory = new ClosureBlocklistedResponseFactory(
    function (string $rule, string $type, $request) {
        $accept = $request->getHeaderLine('Accept');

        if (str_contains($accept, 'application/json')) {
            return new Response(
                403,
                ['Content-Type' => 'application/json'],
                json_encode(['error' => 'Blocked', 'rule' => $rule])
            );
        }

        if (str_contains($accept, 'text/html')) {
            return new Response(
                403,
                ['Content-Type' => 'text/html'],
                '<h1>403 Forbidden</h1><p>Access denied.</p>'
            );
        }

        return new Response(
            403,
            ['Content-Type' => 'text/plain'],
            '403 Forbidden'
        );
    }
);
```

## How Responses Are Built

The `Middleware` follows this logic when building blocked responses:

```text
Request blocked?
  ├── Throttled (429)
  │     ├── throttledResponseFactory set? → Use it
  │     └── Not set? → responseFactory->createResponse(429), Content-Type: text/plain
  │     └── Always: ensure Retry-After header
  │
  └── Blocklisted / Fail2Ban / Allow2Ban (403)
        ├── blocklistedResponseFactory set? → Use it
        └── Not set? → responseFactory->createResponse(403), Content-Type: text/plain

Finally: set firewall headers (Retry-After, X-RateLimit-*, opt-in X-Phirewall and diagnostic headers), replacing same-named ones
```

## Framework Integration

In every framework the wiring is the same two calls, `$config->usePsr17Responses($psr17, $psr17)` and `new Middleware($config, $psr17)`; see [Add to Your Application](/getting-started#step-5-add-to-your-application) for each framework.

## API Reference

### Built-In Factory Classes

| Class | Interface | Default Body |
|-------|-----------|-------------|
| `Psr17BlocklistedResponseFactory` | `BlocklistedResponseFactoryInterface` | `"Forbidden"` |
| `Psr17ThrottledResponseFactory` | `ThrottledResponseFactoryInterface` | `"Too Many Requests"` |
| `ClosureBlocklistedResponseFactory` | `BlocklistedResponseFactoryInterface` | (closure-defined) |
| `ClosureThrottledResponseFactory` | `ThrottledResponseFactoryInterface` | (closure-defined) |

## Best Practices

- **Do not leak rule details in production.** The rule name in a response helps during development and reveals your security configuration in production.
