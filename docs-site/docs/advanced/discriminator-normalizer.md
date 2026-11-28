---
outline: deep
---

# Discriminator Normalizer

Phirewall provides two layers of key normalization to ensure consistent counting, prevent bypass attacks, and keep cache keys safe across all storage backends.

## Overview

When a request is evaluated, the key goes through two normalization stages:

1. **Discriminator Normalizer** (optional, user-configured): transforms the raw key before it reaches the cache key generator. Use this for domain-specific normalization like case-insensitive matching.
2. **Cache Key Generator** (automatic): rule names are sanitized to safe characters; user-extracted keys are SHA-256 hashed for collision-free, fixed-length cache keys.

## The Bypass Problem

Without normalization, attackers can bypass rate limiting by manipulating the key used for counting:

```
phirewall.throttle.api.<hash of "192.168.1.100">   ← Real IP
phirewall.throttle.api.<hash of "192.168.1.100 ">  ← Trailing space
phirewall.throttle.api.<hash of " 192.168.1.100">  ← Leading space
```

Each of these would produce a different SHA-256 hash and create a separate counter, effectively multiplying the attacker's rate limit. The discriminator normalizer prevents this by transforming keys before hashing.

## Setting a Discriminator Normalizer

Use `Config::setDiscriminatorNormalizer()` to apply a transformation to all discriminator keys (throttle, fail2ban, allow2ban, track) before they are used for cache lookups:

```php
use Flowd\Phirewall\Config;
use Flowd\Phirewall\Store\InMemoryCache;

$config = new Config(new InMemoryCache());

// Case-insensitive key matching
$config->setDiscriminatorNormalizer(fn(string $key): string => strtolower(trim($key)));
```

The normalizer is a `Closure` that receives a string and returns a string. It is applied to every discriminator key extracted from requests before the cache key is generated.

### Parameters

| Method | Signature | Description |
|--------|-----------|-------------|
| `setDiscriminatorNormalizer()` | `Closure(string): string` | Set the normalizer for all keys |
| `getDiscriminatorNormalizer()` | returns `?Closure` | Get the current normalizer (null if none set) |

## How Cache Keys Are Generated

Phirewall's `CacheKeyGenerator` produces cache keys in this format:

```
{prefix}.{type}.{normalized_rule_name}.{hashed_key}
```

`{type}` is `throttle`, `track`, `fail2ban.fail`, `fail2ban.ban`, `allow2ban.hit` or `allow2ban.ban`; sliding-window throttle keys end in `.w.{windowStart}`. A `multi()` window uses the rule name `{name}:{period}s` and a throttle with a dynamic period `{name}:p{period}`, normalized to `{name}_{period}s` and `{name}_p{period}`.

The ban registry behind `BanManager::listBans()` and `listRulesWithBans()` has one key per rule and no hashed key: `{prefix}.ban-registry.{fail2ban|allow2ban}.{normalized_rule_name}`. It holds a map from each banned discriminator (normalized, not hashed) to its ban expiry as a Unix timestamp. `TrustedBotMatcher` stores each rDNS verification result (`true` or `false`) in the cache passed to it under `phirewall.trusted_bot.{sha256 of "{ip}|{hostname suffix}"}`, independent of the key prefix.

### Rule Name Normalization

Rule names are sanitized for safe use in cache keys:

1. **Trimmed** - leading and trailing whitespace removed
2. **Sanitized** - only `A-Za-z0-9._-` characters are kept; all others replaced with `_`
3. **Deduplicated** - consecutive underscores collapsed to one
4. **Truncated** - names longer than 120 characters are shortened with a SHA-1 suffix
5. **Empty-safe** - empty strings are replaced with `empty`

Rule names are memoized internally for performance.

### User Key Hashing

User-extracted keys (IP addresses, usernames, API keys, etc.) are hashed with SHA-256:

```
192.168.1.100 → 2a39f1...70eaae (64-character hex string)
```

This ensures:
- **Fixed length** - regardless of input length, the cache key is always the same size
- **No special characters** - hex output is always safe for any cache backend
- **Collision-free** - SHA-256 has negligible collision probability
- **No memory leak** - unlike memoized normalization, hashing is stateless and safe for long-running processes

### Examples

| Rule Name | Normalized |
|-----------|------------|
| `ip-limit` | `ip-limit` |
| `my rule with spaces` | `my_rule_with_spaces` |
| (empty string) | `empty` |
| (name over 120 chars) | `first_107_chars...-a1b2c3d4e5f6` |

| User Key | Cache Key Suffix |
|----------|-----------------|
| `192.168.1.100` | `2a39f1...` (SHA-256 hex) |
| `user@example.com` | `b4c9a2...` (SHA-256 hex) |
| (500-char User-Agent) | `f1e2d3...` (SHA-256 hex) |

## Common Normalizer Patterns

### Case-Insensitive Matching

The most common use case: ensure that `Admin` and `admin` hit the same counter.

```php
$config->setDiscriminatorNormalizer(fn(string $key): string => strtolower($key));
```

### Trim and Lowercase

Prevent whitespace and case variations from creating separate counters:

```php
$config->setDiscriminatorNormalizer(
    fn(string $key): string => strtolower(trim($key))
);
```

### Email Normalization

When rate limiting by email address (e.g., for password reset endpoints), normalize the address in the key extractor the way your application does when it looks up the account, usually lower-casing and trimming:

```php
$config->throttles->add('password-reset',
    limit: 3, period: 3600,
    key: function ($req): ?string {
        if ($req->getUri()->getPath() !== '/api/password-reset') {
            return null;
        }

        $body = (array) $req->getParsedBody();
        $email = $body['email'] ?? null;
        if (!is_string($email)) return null;

        // The same normalization as the account lookup
        return 'email:' . strtolower(trim($email));
    }
);
```

Spellings your application treats as one account must give one key; without the lower-casing, `User@example.com` and `user@example.com` get separate counters. Do not go further than the application does: Gmail delivers `u.ser@gmail.com` and `user+tag@gmail.com` to the inbox of `user@gmail.com`, but an application that stores `user@gmail.com` does not find the account under the other spellings, so merging them only makes different accounts share a counter.

## Why It Matters

### Cache Backend Compatibility

A hashed user key is always 64 hex characters, so every key fits the bundled backends (`PdoCache` stores keys in a `VARCHAR(255)` column) and any PSR-16 cache that rejects long keys or special characters.

### Security

Without normalization, user-supplied values (like User-Agent strings, API keys, or email addresses) could:

- **Enable bypass attacks** - padding, encoding, or case variations create distinct keys for the same identity
- **Exhaust cache memory** - long user-agents or query strings create bloated keys
- **Leak sensitive data** - raw keys may appear in cache monitoring tools; hashed keys are opaque

## Discriminator Normalizer vs. Key Extractor Normalization

The discriminator normalizer and key extractor serve different purposes:

| Concern | Where to Handle | Example |
|---------|----------------|---------|
| Global consistency (case, trim) | `setDiscriminatorNormalizer()` | `strtolower()` |
| Domain-specific logic | Key extractor closure | Email and username normalization |
| Cache safety | Automatic (CacheKeyGenerator) | SHA-256 hashing, rule name sanitization |

Apply the discriminator normalizer for concerns that apply to all rules. Use the key extractor for rule-specific logic.

## Custom Key Prefixes

Use `$config->setKeyPrefix()` to change the prefix and avoid collisions when sharing a cache instance:

```php
$config->setKeyPrefix('myapp');
// Keys become: myapp.throttle..., myapp.fail2ban..., etc.
```

The prefix is validated: it is trimmed (whitespace and a trailing `:` stripped), must be non-empty, and may not contain a PSR-16 reserved character (`{}()/\@:`) or any control/whitespace character; otherwise `setKeyPrefix()` throws `InvalidArgumentException` at the call site.

## Best Practices

1. **Do not change the normalizer on a running system lightly.** A key the new normalizer maps to a different value gets a new cache key: its counters restart and its bans no longer apply.

2. **Normalize application-level keys yourself.** The discriminator normalizer handles global concerns (case, trim). Domain-specific normalization (like an email address as the application looks it up) should happen in your key closure.

3. **Use consistent key structures.** When writing custom key closures, prefix your keys to avoid collisions between different rule types: `user:123` instead of `123`.

4. **Avoid sensitive data in keys.** While user keys are SHA-256 hashed in cache, the raw key is still visible in event payloads (`TrackHit`, `ThrottleExceeded`, etc.). Use hashed or anonymized identifiers when possible.
