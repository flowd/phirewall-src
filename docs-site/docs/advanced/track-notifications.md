---
outline: deep
---

# Track & Notifications

Track rules provide **passive counting without blocking**. They are ideal for observability, alerting thresholds, and feeding data into dashboards, all without affecting request processing.

## How Tracking Works

Track rules are evaluated **first** in the pipeline, before safelists and blocklists. They always run, even for requests that will be safelisted. This makes them reliable for monitoring all traffic.

```text
Request --> Track (passive) --> Safelist --> Blocklist --> Fail2Ban --> Throttle --> Allow2Ban --> Pass
              |
              v
         Count + Event (never blocks)
```

Here is what happens step by step:

1. A request arrives at the firewall
2. Each track rule's **filter** closure is evaluated against the request
3. If the filter returns `true`, the **key** closure extracts a grouping key (for example, the client IP)
4. The counter for that key is incremented in the cache, scoped to the rule's **period** (time window)
5. A `TrackHit` event is dispatched via the PSR-14 (PHP Standard Recommendation for Event Dispatching) event dispatcher
6. The request continues to the remaining pipeline stages; track rules **never** block

## API Reference

```php
$config->tracks->add(
    string   $name,
    int      $period,
    Closure  $filter,
    ?Closure $key = null,
    ?int     $limit = null   // optional threshold
): TrackSection
```

| Parameter | Type | Description |
|-----------|------|-------------|
| `$name` | `string` | Unique rule identifier (must not be empty) |
| `$period` | `int` | Time window for counting in seconds (must be >= 1) |
| `$filter` | `Closure` | `fn(ServerRequestInterface): bool` - return `true` to count this request |
| `$key` | `?Closure` | `fn(ServerRequestInterface): ?string` - return the grouping key, or `null` to skip counting. Omit to default to the client IP (Config IP resolver, else REMOTE_ADDR). |
| `$limit` | `?int` | Optional threshold, `>= 1`. When set, the `TrackHit` event includes a `thresholdReached` flag that becomes `true` once the counter reaches this value |

::: tip Return type
`add()` returns the `TrackSection` instance, so you can chain multiple calls:
```php
$config->tracks
    ->add('rule-a', 60, $filterA, $keyA)
    ->add('rule-b', 3600, $filterB, $keyB, limit: 100);
```
:::

## Basic Examples

### Track Login Attempts

Monitor login attempts per IP for dashboards and anomaly detection:

```php

$config->tracks->add('login-attempts',
    period: 3600,
    filter: fn($request) => $request->getMethod() === 'POST'
        && $request->getUri()->getPath() === '/login',
);
```

### Track API Usage by User

Monitor API consumption per client (keyed on the client IP by default):

```php
$config->tracks->add('api-usage',
    period: 3600,
    filter: fn($request) => str_starts_with($request->getUri()->getPath(), '/api/'),
);
```

### Track Requests to Sensitive Endpoints

Monitor access to admin or configuration pages:

```php

$config->tracks->add('admin-access',
    period: 600,
    filter: fn($request) => str_starts_with($request->getUri()->getPath(), '/admin/'),
);
```

### Track Requests by Country

Monitor geographic distribution of traffic (requires a CDN that sets a country header, for example Cloudflare's `CF-IPCountry`):

```php
$config->tracks->add('traffic-by-country',
    period: 3600,
    filter: fn($request) => true, // Track all requests
    key: function ($request): ?string {
        $country = $request->getHeaderLine('CF-IPCountry');
        return $country !== '' ? $country : null; // null = skip counting
    },
);
```

## Track with Threshold (Limit)

The optional `$limit` parameter adds a threshold to your track rule. The `TrackHit` event is dispatched on **every** matching request regardless of whether the threshold has been reached. The event's `thresholdReached` property tells you whether the current count has met or exceeded the limit.

This is useful for alerting: you get full observability of all traffic, but can filter your event listeners to only act when the threshold is crossed.

```php
// Fire TrackHit on every login request.
// thresholdReached becomes true at 5+ hits in 60 seconds.
$config->tracks->add('suspicious-login-burst',
    period: 60,
    filter: fn($request) => $request->getUri()->getPath() === '/login',
    limit: 5,
);
```

### How the Threshold Works

```text
Request #1  ->  count=1, thresholdReached=false
Request #2  ->  count=2, thresholdReached=false
Request #3  ->  count=3, thresholdReached=false
Request #4  ->  count=4, thresholdReached=false
Request #5  ->  count=5, thresholdReached=true   <-- threshold crossed
Request #6  ->  count=6, thresholdReached=true
Request #7  ->  count=7, thresholdReached=true
```

::: warning Track rules never block
Even after the threshold is reached, track rules do **not** block the request. If you need automatic blocking, use [Fail2Ban](/features/fail2ban) instead. Track rules are purely for observability and alerting.
:::

### Comparison: With and Without Limit

| Feature | Without `$limit` | With `$limit` |
|---------|-------------------|---------------|
| Event dispatched | On every matching request | On every matching request |
| `$event->thresholdReached` | Always `false` | `true` when `count >= limit` |
| `$event->limit` | `null` | The configured threshold |
| Blocks the request | Never | Never |

## The TrackHit Event

Every time a track rule matches a request, a `TrackHit` event is dispatched through the PSR-14 event dispatcher you provided to the `Config` constructor.

```php
use Flowd\Phirewall\Events\TrackHit;
```

### Properties

| Property | Type | Description |
|----------|------|-------------|
| `$event->rule` | `string` | The name of the track rule that matched |
| `$event->key` | `string` | The discriminator key (for example, client IP) |
| `$event->period` | `int` | The time window in seconds |
| `$event->count` | `int` | The current counter value within the window |
| `$event->serverRequest` | `ServerRequestInterface` | The request that triggered tracking |
| `$event->limit` | `?int` | The configured threshold, or `null` if none was set |
| `$event->thresholdReached` | `bool` | `true` when a limit is set and `count >= limit` |

For all other events see the [event summary](/advanced/observability#event-summary).

## Notification Examples

### Queue-Based Notifications

For production environments, send notifications asynchronously through a message queue to avoid blocking request processing:

```php
use Flowd\Phirewall\Events\Fail2BanBanned;
use Flowd\Phirewall\Events\TrackHit;
use Psr\EventDispatcher\EventDispatcherInterface;

$dispatcher = new class ($queue) implements EventDispatcherInterface {
    public function __construct(private QueueInterface $queue) {}

    public function dispatch(object $event): object
    {
        if ($event instanceof Fail2BanBanned) {
            $this->queue->push(new SendBanNotification($event->key, $event->rule));
        }

        if ($event instanceof TrackHit
            && $event->thresholdReached
            && $event->count === $event->limit
        ) {
            $this->queue->push(new SendThresholdAlert(
                $event->rule,
                $event->key,
                $event->count,
            ));
        }

        return $event;
    }
};
```

::: tip Alert exactly once
Compare `$event->count === $event->limit` rather than `$event->count >= $event->limit`: the alert then fires once per key and window instead of on every later request.
:::

::: danger Never use synchronous I/O in event handlers
In production, avoid making synchronous HTTP calls, database writes, or sending emails directly inside the event dispatcher. These operations block request processing and add latency. Send notifications through a message queue.
:::

## Diagnostics Counters

`DiagnosticsCounters` counts `TrackHit` events per rule in the `track_hit` category. See [Observability: Diagnostics Counters](/advanced/observability#diagnostics-counters) for setup and a metrics endpoint.

## Track vs. Fail2Ban

| Feature | Track | Fail2Ban |
|---------|-------|----------|
| Blocks requests | Never | Yes (after threshold) |
| Counts occurrences | Yes | Yes |
| Has threshold | Optional (`$limit`) | Required (`$threshold`) |
| Dispatches events | `TrackHit` | `Fail2BanMatched`, `Fail2BanBanned`, `Fail2BanBlocked` |
| Runs in pipeline | First (before safelists) | After blocklists |
| Use case | Monitoring, alerting, dashboards | Automatic banning |

## Best Practices

1. **Use tracks for monitoring before enforcement.** Deploy track rules first to understand your traffic patterns before adding Fail2Ban or blocklist rules that could affect legitimate users.

2. **Keep track filters lightweight.** Like all Phirewall rules, track filter closures run on every request. Avoid expensive operations (database queries, file reads, HTTP calls).

3. **Set appropriate periods.** The period determines how long counters accumulate. Use shorter periods (60-300s) for real-time alerting and longer periods (3600s) for trend analysis.

4. **Use the `$limit` parameter for alert thresholds.** Instead of checking `$event->count >= N` in your event handler, configure `limit: N` on the track rule and check `$event->thresholdReached`, which is more readable and keeps the threshold visible in your configuration.

5. **Return `null` from the key closure to skip counting.** If the key closure returns `null`, the request is not counted and no `TrackHit` event is dispatched. This is useful for conditional tracking based on request data that is only available at key-extraction time.

## Related Pages

- [Observability](/advanced/observability) - logging, OpenTelemetry, and monitoring integration
- [Fail2Ban & Allow2Ban](/features/fail2ban) - automatic banning based on thresholds
- [Request Context](/advanced/request-context) - post-handler failure signaling for Fail2Ban
- [Rate Limiting](/features/rate-limiting) - throttling and rate limit headers
