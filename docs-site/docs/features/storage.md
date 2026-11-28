---
outline: deep
---

# Storage Backends

Phirewall stores counters and bans in a PSR-16 cache.

All examples on this page assume `use Flowd\Phirewall\Config;` is imported.

## Comparison

| Backend | Persistence | Multi-Server | Atomic Counters | Latency | Best For |
|---------|:-----------:|:------------:|:---------------:|:-------:|----------|
| `InMemoryCache` | None | No | n/a (one process) | ~0 | Testing, development |
| `ApcuCache` | Process lifetime | No | Yes (native) | ~1 us | Single-server production |
| `RedisCache` | Full | Yes | Yes (Lua script) | ~100 us | Multi-server production |
| `PdoCache` | Full | Yes | Yes (upsert) | ~1 ms | Existing database, no Redis |
| Any PSR-16 | Varies | Varies | No | Varies | Custom integrations |

## InMemoryCache

A simple in-memory cache. Data is stored in a PHP array and lost when the process ends.

```php
use Flowd\Phirewall\Config;
use Flowd\Phirewall\Store\InMemoryCache;

$cache = new InMemoryCache();
$config = new Config($cache);
```

### Characteristics

- Zero external dependencies
- Data resets on every request in PHP-FPM (userland state does not persist between requests)
- Under long-running worker runtimes (Swoole, RoadRunner, FrankenPHP worker mode, Octane) the array lives for the worker's lifetime: state is **not** shared across workers (each worker is a separate process, so counters and bans fragment) and the array only evicts already-expired entries, so it is not a memory cap. This makes it unsafe as a firewall store there; see the warning below.
- Implements both `CacheInterface` (PSR-16) and `CounterStoreInterface`
- Automatic expired entry purging every 1000 operations

### Testing with a Custom Clock

For deterministic testing, inject a custom clock to control time progression:

```php
use Flowd\Phirewall\Store\ClockInterface;

$clock = new class implements ClockInterface {
    private float $time;
    public function __construct() { $this->time = microtime(true); }
    public function now(): float { return $this->time; }
    public function advance(int $seconds): void { $this->time += $seconds; }
};

$cache = new InMemoryCache($clock);

// In your tests, advance time to simulate window expiry
$clock->advance(60); // Move forward 60 seconds
```

::: tip
`InMemoryCache` is the recommended backend for unit tests and integration tests. It requires no external services and provides deterministic behavior with the clock interface.
:::

### When to Use

- Unit tests and integration tests
- Development and prototyping
- Single-script CLI tools

### When NOT to Use

- PHP-FPM production (counters reset each request)
- Multi-server deployments (no shared state)
- Long-running worker runtimes (Swoole, RoadRunner, FrankenPHP worker mode, Octane): state fragments across workers and grows unbounded within a worker

::: warning
Two distinct problems make `InMemoryCache` unsuitable for the firewall under long-running worker runtimes (Swoole, RoadRunner, FrankenPHP worker mode, Octane):

1. **No shared state across workers.** Each worker is a separate OS process with its own array, so a counter or ban set in one worker is invisible to the others. The effective rate limit becomes roughly N times the configured value (N workers), and a client banned on one worker is not banned on the rest.
2. **Coroutine races within a worker.** In coroutine servers like Swoole, the plain PHP arrays have no locking, so concurrent coroutines in the same worker can race.

Use a shared store under these runtimes: `RedisCache` (preferred) or `PdoCache`. `ApcuCache` does **not** solve problem 1: APCu memory is per process, so counters and bans still fragment across workers.
:::

## ApcuCache

High-performance in-process cache backed by the APCu PHP extension. Data is shared across all requests handled by the same PHP-FPM pool.

### Requirements

```bash
pecl install apcu
```

```ini
; php.ini
extension=apcu.so
apc.enable_cli=1  ; Required for CLI testing
```

### Usage

```php
use Flowd\Phirewall\Config;
use Flowd\Phirewall\Store\ApcuCache;

$cache = new ApcuCache();
$config = new Config($cache);
```

The constructor throws a `RuntimeException` when APCu is not enabled.

### With Custom Namespace

Every key is stored under a namespace prefix (default `Phirewall:`) so Phirewall's entries do not collide with other code sharing the same APCu segment, and `clear()` deletes only that namespace instead of wiping the whole shared segment:

```php
$cache = new ApcuCache('myapp:firewall:');
```

### Characteristics

- Shared memory within a single PHP-FPM pool
- Atomic counter operations via `apcu_inc()` / `apcu_add()`
- No network overhead (in-process memory access)
- Data lost on PHP-FPM restart or `apcu_clear_cache()`
- Implements both `CacheInterface` and `CounterStoreInterface`

### Performance Tuning

```ini
; php.ini
apc.shm_size=128M      ; Shared memory size (default 32M)
apc.ttl=0              ; No automatic expiration (Phirewall handles TTL)
apc.gc_ttl=3600        ; Garbage collection TTL
apc.entries_hint=4096  ; Expected number of cache entries
```

### When to Use

- Single-server production deployments
- High-traffic applications where latency matters
- Environments where Redis is not available

### When NOT to Use

- Multi-server deployments (each server has its own APCu)
- Kubernetes with horizontal pod autoscaling (pods don't share APCu)

## RedisCache

Distributed cache using Redis via the Predis client library. Counters are incremented atomically using Lua scripts to prevent race conditions under high concurrency.

### Installation

```bash
composer require predis/predis
```

### Basic Usage

```php
use Flowd\Phirewall\Config;
use Flowd\Phirewall\Store\RedisCache;
use Predis\Client as PredisClient;

$redis = new PredisClient(getenv('REDIS_URL') ?: 'redis://localhost:6379');
$cache = new RedisCache($redis);
$config = new Config($cache);
```

### With Custom Namespace

Isolate keys when sharing a Redis instance across applications:

```php
$cache = new RedisCache($redis, 'myapp:firewall:');
```

### Connection Options

::: code-group

```php [TCP]
$redis = new PredisClient([
    'scheme' => 'tcp',
    'host' => 'redis.example.com',
    'port' => 6379,
    'password' => 'secret',
    'database' => 1,
]);
```

```php [Unix Socket]
$redis = new PredisClient([
    'scheme' => 'unix',
    'path' => '/var/run/redis/redis.sock',
]);
```

```php [Cluster]
$redis = new PredisClient([
    ['host' => 'node1.example.com', 'port' => 6379],
    ['host' => 'node2.example.com', 'port' => 6379],
], ['cluster' => 'redis']);
```

```php [Sentinel]
$redis = new PredisClient([
    ['host' => 'sentinel1.example.com', 'port' => 26379],
    ['host' => 'sentinel2.example.com', 'port' => 26379],
], [
    'replication' => 'sentinel',
    'service' => 'mymaster',
]);
```

:::

### Characteristics

- Shared state across all application servers
- Atomic counter increments via Lua scripts (no race conditions)
- Full persistence (survives restarts with Redis persistence enabled)
- Network latency per operation (~100-500 us depending on network)
- Implements both `CacheInterface` and `CounterStoreInterface`

### Fail-Open Behavior

On a Redis error, `increment()` emits a diagnostic `E_USER_WARNING` via `trigger_error()` and then re-throws the underlying exception. Fail-open is applied one layer up: the middleware catches the error and, because `failOpen` is on by default (toggle it with `Config::setFailOpen()`), lets the request through and dispatches a `FirewallError` event. So a Redis outage does not block traffic under the default policy; with `setFailOpen(false)` the same outage fails closed and the exception surfaces as a 500. The warning message begins with `RedisCache::increment()`, so you can capture it in your application's error handler or logging setup:

```php
set_error_handler(function (int $errno, string $message): bool {
    if (str_starts_with($message, 'RedisCache::increment()')) {
        // Log or alert on Redis failures
        error_log('[Phirewall] ' . $message);
    }
    return false; // continue with the normal error handler
});
```

::: tip
In a production environment, monitor your Redis connection. A down Redis means your firewall rules are not being enforced. Watch for `E_USER_WARNING` messages from `RedisCache::increment()` in your application logs as an early signal of Redis connectivity issues.
:::

### When to Use

- Multi-server production deployments
- Kubernetes, Docker Swarm, or container orchestration
- Serverless environments (AWS Lambda, Google Cloud Functions)
- Any deployment where multiple processes need shared state

### When NOT to Use

- Simple single-server setups where APCu would be faster and simpler

## PdoCache

Database-backed cache using PDO for MySQL, PostgreSQL, and SQLite. PdoCache stores entries in a single table (`phirewall_cache` by default) with columns for the key, value, and expiry timestamp. The table is auto-created on first use when the database user has `CREATE TABLE` privileges.

### Supported Databases

| Database | Counter Strategy | Notes |
|----------|-----------------|-------|
| MySQL | Transaction + `ON DUPLICATE KEY UPDATE` | Compatible with MariaDB |
| PostgreSQL | `ON CONFLICT ... RETURNING` | Single atomic upsert |
| SQLite | `ON CONFLICT ... RETURNING` | Requires SQLite 3.35+ (PHP 8.1+ ships 3.36+) |

### Basic Usage

::: code-group

```php [SQLite]
use Flowd\Phirewall\Store\PdoCache;

// In-memory (testing)
$pdo = new PDO('sqlite::memory:');
$cache = new PdoCache($pdo);

// File-based (persistence across restarts)
$pdo = new PDO('sqlite:/var/lib/phirewall/cache.db');
$pdo->exec('PRAGMA journal_mode=WAL');
$cache = new PdoCache($pdo);
```

```php [MySQL]
use Flowd\Phirewall\Store\PdoCache;

$pdo = new PDO(
    'mysql:host=db.example.com;dbname=myapp',
    getenv('DB_USER'),
    getenv('DB_PASSWORD'),
);
$cache = new PdoCache($pdo);
```

```php [PostgreSQL]
use Flowd\Phirewall\Store\PdoCache;

$pdo = new PDO(
    'pgsql:host=db.example.com;dbname=myapp',
    getenv('DB_USER'),
    getenv('DB_PASSWORD'),
);
$cache = new PdoCache($pdo);
```

:::

### Custom Table Name

```php
$cache = new PdoCache($pdo, 'my_firewall_cache');

// Schema-qualified names are also supported
$cache = new PdoCache($pdo, 'myschema.firewall_cache');
```

### Table Schema

PdoCache auto-creates this table on first use:

```sql
CREATE TABLE IF NOT EXISTS phirewall_cache (
    cache_key VARCHAR(255) NOT NULL PRIMARY KEY,
    cache_value TEXT NOT NULL,
    expires_at BIGINT NULL
);
```

On MySQL, the `cache_key` column uses `CHARACTER SET ascii COLLATE ascii_bin` for case-sensitive matching.

If the database user lacks `CREATE TABLE` privileges, create the table manually before initializing PdoCache.

::: tip
For production, add an index on `expires_at` for efficient pruning:
```sql
CREATE INDEX idx_phirewall_expires ON phirewall_cache (expires_at);
```
:::

### Characteristics

- Shared state across all servers using the same database
- Automatic expired entry pruning (~1% of operations, limited to 1000 rows)
- Prepared statement caching for optimal performance
- Full persistence across application and server restarts
- Implements both `CacheInterface` and `CounterStoreInterface`
- No additional dependencies - uses PHP's built-in PDO extension
- The constructor sets `PDO::ATTR_ERRMODE` to `PDO::ERRMODE_EXCEPTION` on the connection you pass, and throws `InvalidArgumentException` for a driver other than `mysql`, `pgsql` or `sqlite`

### When to Use

- Applications that already have a database but no Redis
- Single-server deployments where APCu is not available
- Environments where you want persistence without adding infrastructure
- SQLite as a lightweight alternative for single-server setups

### When NOT to Use

- High-traffic applications where database latency is a concern (use Redis or APCu)
- Deployments where the database is already under heavy load

::: warning
PdoCache adds load to your database. Under high traffic, counter increments create significant write pressure. For high-throughput applications, prefer RedisCache or ApcuCache.
:::

## Using Any PSR-16 Cache

Phirewall works with any PSR-16 compatible cache implementation:

```php
// Symfony Cache
use Flowd\Phirewall\Config;
use Symfony\Component\Cache\Adapter\RedisAdapter;
use Symfony\Component\Cache\Psr16Cache;

$adapter = new RedisAdapter(RedisAdapter::createConnection('redis://localhost'));
$cache = new Psr16Cache($adapter);
$config = new Config($cache);
```

::: warning
Generic PSR-16 caches that do not implement `CounterStoreInterface` use a non-atomic read-modify-write pattern for counter increments. Under high concurrency, this can lead to inaccurate counts. For production use, prefer the bundled `RedisCache`, `ApcuCache`, or `PdoCache`.
:::

## CounterStoreInterface

The bundled storage backends implement `CounterStoreInterface` in addition to PSR-16:

```php
interface CounterStoreInterface
{
    /**
     * Increment a counter within a fixed time window.
     * Returns the new counter value.
     */
    public function increment(string $key, int $period): int;

    /**
     * Return the number of seconds remaining before the key expires.
     */
    public function ttlRemaining(string $key): int;
}
```

This interface enables atomic counter operations and precise TTL reporting. All four bundled backends implement it: `InMemoryCache`, `ApcuCache`, `RedisCache`, and `PdoCache`. Fixed-window throttles, Fail2Ban, Allow2Ban and track counters use it; sliding-window throttles (`sliding()`) use `get()` and `set()` on every backend and are not atomic.

## Decision Guide

```text
Need multi-server support?
  Yes --> Have Redis?
            Yes --> RedisCache
            No  --> Have a shared database?
                      Yes --> PdoCache
                      No  --> RedisCache (add it)
  No  --> Need persistence between requests?
            Yes --> APCu available?
                      Yes --> ApcuCache
                      No  --> PdoCache (SQLite) or RedisCache
            No  --> InMemoryCache (testing only)
```

| Environment | Recommended Backend |
|-------------|---------------------|
| Unit tests | `InMemoryCache` |
| Integration tests | `InMemoryCache` or `RedisCache` (Docker) |
| Development | `InMemoryCache` or `ApcuCache` |
| Single server | `ApcuCache` |
| Single server (no APCu) | `PdoCache` (SQLite) |
| Multiple servers | `RedisCache` |
| Multiple servers (no Redis) | `PdoCache` (MySQL/PostgreSQL) |
| Kubernetes | `RedisCache` |
| Serverless | `RedisCache` (external) |

## Cache Key Structure

Keys follow the format `{prefix}.{type}.{rule}.{hashed_key}`. The final segment is the SHA-256 hex of the discriminator (IP, header value, …), so it is fixed-length and does not show the value. Two keys differ: the ban registry (`{prefix}.ban-registry.{fail2ban|allow2ban}.{rule}`) holds the banned discriminators in plaintext with their expiry, and the trusted-bot DNS cache uses the fixed prefix `phirewall.trusted_bot.` whatever `setKeyPrefix()` is set to; see [Discriminator Normalizer](/advanced/discriminator-normalizer#how-cache-keys-are-generated). The counter and ban keys:

```
phirewall.throttle.ip-limit.<sha256 of "192.168.1.100">
phirewall.throttle.api-sliding.<sha256 of "192.168.1.100">.w.<window start>
phirewall.fail2ban.fail.login.<sha256 of "192.168.1.100">
phirewall.fail2ban.ban.login.<sha256 of "192.168.1.100">
phirewall.allow2ban.hit.high-volume.<sha256 of "192.168.1.100">
phirewall.allow2ban.ban.high-volume.<sha256 of "192.168.1.100">
phirewall.track.api-calls.<sha256 of "user-123">
```

Use `$config->setKeyPrefix('myapp')` to change the prefix and avoid collisions when sharing a cache instance.

::: tip Key segments join with `.`
`CacheKeyGenerator` (and the trusted-bot rDNS cache) join key segments with `.` rather than `:`. PSR-16 reserves `:` for the *cache implementation*, not its callers, so joining with `.` keeps Phirewall's own keys spec-compliant. `RedisCache`'s and `ApcuCache`'s own namespace prefix (default `Phirewall:` for both) is the backend's keyspace, prepended to the public key, and is unaffected.
:::

See [Discriminator Normalizer](/advanced/discriminator-normalizer) for details on how keys are sanitized.

## Cache Key Validation (PSR-16)

All four bundled backends (`InMemoryCache`, `ApcuCache`, `RedisCache`, and `PdoCache`) validate every key passed to their PSR-16 surface (`get`, `set`, `has`, `delete`, `getMultiple`, `setMultiple`, `deleteMultiple`). An invalid key throws `Flowd\Phirewall\Store\InvalidCacheKeyException`, which implements `Psr\SimpleCache\InvalidArgumentException` so it can be caught through the standard PSR-16 interface.

A key is rejected when it is:

- an **empty string**;
- a string containing a **reserved character**: any of `{}()/\@:` (the set PSR-16 reserves for cache implementations);
- a string containing a **control or whitespace character**; or
- for the multi-key methods (`getMultiple` / `setMultiple` / `deleteMultiple`), a **non-string key**.

```php
use Flowd\Phirewall\Store\InMemoryCache;
use Psr\SimpleCache\InvalidArgumentException;

$cache = new InMemoryCache();

try {
    $cache->get('user:42'); // ':' is reserved
} catch (InvalidArgumentException $exception) {
    // Flowd\Phirewall\Store\InvalidCacheKeyException
}
```

Per PSR-16 there is **no upper length limit**: keys longer than the mandated 64-character minimum remain valid. The rules live in a shared `KeyValidationTrait`, so they are identical across every bundled backend.

::: tip
Phirewall's own keys never trip this validation: the [key structure](#cache-key-structure) above uses only safe characters: rule names are sanitized and the discriminator is SHA-256 hashed. Validation matters mainly when you reuse a bundled backend as a general-purpose PSR-16 cache in your own code.
:::

## Monitoring

### Redis

Redis keys have two layers of prefixing: the RedisCache namespace (default `Phirewall:`) and the firewall key prefix (default `phirewall`). For example, a throttle counter key looks like `Phirewall:phirewall.throttle.ip-limit.<sha256…>`: the `Phirewall:` namespace (note the reserved `:`, which only the backend may use) followed by the `.`-joined public key, whose final segment is the SHA-256 hex of the discriminator. You can change the Redis namespace via `new RedisCache($redis, 'custom:')` and the key prefix via `$config->setKeyPrefix('custom')`.

```bash
# Watch Phirewall keys in real-time
redis-cli monitor | grep Phirewall

# Count Phirewall keys (use SCAN in production, see warning below)
redis-cli keys "Phirewall:*" | wc -l

# Check memory usage
redis-cli info memory

# List all counters for a rule (use SCAN, not KEYS)
redis-cli --scan --pattern "Phirewall:phirewall.throttle.ip-limit.*"
```

You cannot look up a specific client by plaintext IP; the discriminator segment is hashed.

::: danger
The `KEYS` command scans every key in Redis and blocks the server during execution. **Never use `KEYS` in production.** Use `SCAN` with a cursor instead:
```bash
redis-cli --scan --pattern "Phirewall:*" | wc -l
```
:::

### APCu

```php
$iterator = new APCuIterator('/^Phirewall:/'); // ApcuCache namespace
foreach ($iterator as $item) {
    printf("%s = %s (TTL: %ds)\n",
        $item['key'],
        print_r($item['value'], true),
        $item['ttl']
    );
}
```

### PDO (Database)

```sql
-- Count active entries
SELECT COUNT(*) FROM phirewall_cache WHERE expires_at IS NULL OR expires_at > UNIX_TIMESTAMP();

-- View throttle counters
SELECT cache_key, cache_value, expires_at
FROM phirewall_cache
WHERE cache_key LIKE '%throttle%'
ORDER BY cache_key;

-- Manual cleanup of expired entries
DELETE FROM phirewall_cache WHERE expires_at IS NOT NULL AND expires_at <= UNIX_TIMESTAMP();
```

::: tip
For SQLite, use `strftime('%s', 'now')` instead of `UNIX_TIMESTAMP()`. For PostgreSQL, use `EXTRACT(EPOCH FROM NOW())::bigint`.
:::
