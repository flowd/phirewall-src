<img src="packages/phirewall/docs/assets/logo.svg" width="200" alt="Phirewall Logo" align="right">

# Phirewall

**Protect your PHP application from brute force, DDoS, SQL injection, XSS, and bot attacks with a single middleware.**

**[Phirewall](https://phirewall.de)** is a PSR-15 middleware that provides application-layer protection. It is
lightweight, framework-agnostic, and easy to configure. This repository is the home of Phirewall and its
optional extensions: everything is developed, tested, and released from here.

---

## Packages

| Package | Install | What it does |
| --- | --- | --- |
| [**flowd/phirewall**](packages/phirewall) | `composer require flowd/phirewall` | The firewall: safelists, blocklists, throttling, Fail2Ban, Allow2Ban, tracking, PSR-14 events |
| [**flowd/phirewall-preset-owasp-crs**](packages/phirewall-preset-owasp-crs) | `composer require flowd/phirewall-preset-owasp-crs` | OWASP Core Rule Set: SQL injection, XSS, and more |
| [**flowd/phirewall-preset-bots**](packages/phirewall-preset-bots) | `composer require flowd/phirewall-preset-bots` | Block AI crawlers, rate-limit aggressive SEO crawlers |
| [**flowd/phirewall-preset-bad-ips**](packages/phirewall-preset-bad-ips) | `composer require flowd/phirewall-preset-bad-ips` | Threat-intelligence IP blocklist |

The extensions are optional, independent of each other, and require the core (`flowd/phirewall`).
All four packages are released together and share one version.

## Quick Start

```bash
composer require flowd/phirewall
```

```php
use Flowd\Phirewall\Config;
use Flowd\Phirewall\Middleware;
use Flowd\Phirewall\Store\InMemoryCache;

$config = new Config(new InMemoryCache());

// Rate limit: 100 requests per minute per IP
$config->throttles->add('api', limit: 100, period: 60);

// Add it to your PSR-15 pipeline
$middleware = new Middleware($config);
```

More in the [package README](packages/phirewall/README.md), the runnable
[examples](packages/phirewall/examples), and the [documentation](https://phirewall.de):

- [Getting Started](https://phirewall.de/getting-started.html)
- [Framework Integration](https://phirewall.de/examples.html): Laravel, Symfony, Slim, Mezzio, and more
- [Common Attacks](https://phirewall.de/common-attacks.html): protection recipes
- [FAQ](https://phirewall.de/faq.html)

---

## Repository

> [!NOTE]
> `flowd/phirewall` and the `flowd/phirewall-preset-*` repositories are **read-only mirrors** of
> `packages/<name>` in this repository. They are overwritten on every release so that Packagist can serve
> each package on its own. **Please open issues and pull requests here.**

```
packages/                   one directory per Composer package (src, tests, examples, composer.json, ...)
docs-site/                  documentation site (VitePress, pnpm)
bin/release                 prepares a release and opens the release pull request
bin/monorepo-merge          regenerates the root composer.json from the packages
bin/build-docs              builds the docs site of every release line
.github/workflows/          CI, scheduled updates, release and split
composer.json               root package: replaces all packages, holds the shared dev tools
monorepo-builder.php        configuration of symplify/monorepo-builder
```

The root `composer.json` is generated. Change the package `composer.json` files and run
`composer monorepo:merge` instead of editing its dependencies by hand.

## Development

```bash
composer install            # one install for all packages
composer test               # monorepo validation, Rector, PHP-CS-Fixer, PHPStan, PHPUnit
```

| Command | Purpose |
| --- | --- |
| `composer phpunit` | PHPUnit of every package |
| `composer phpunit:core`, `phpunit:owasp-crs`, `phpunit:bots`, `phpunit:bad-ips` | PHPUnit of one package |
| `composer phpstan` | PHPStan (level max) over all packages |
| `composer cs:check` / `composer cs:fix` | PHP-CS-Fixer |
| `composer rector:check` / `composer rector:fix` | Rector |
| `composer fix` | Rector and PHP-CS-Fixer, applying the changes |
| `composer monorepo:merge` / `composer monorepo:validate` | Root `composer.json` and consistency of the packages |
| `composer test:database` | `PdoCache` against SQLite, MySQL and PostgreSQL (needs Docker) |
| `composer benchmarks` | [Tally](https://github.com/phpstan/tally) benchmarks in `benchmarks/` (Linux only, see [CONTRIBUTING](CONTRIBUTING.md#benchmarks)) |

Rector, PHP-CS-Fixer and PHPStan are configured once at the root (`rector.php`, `.php-cs-fixer.php`,
`phpstan.neon.dist`). PHPUnit runs per package with the `phpunit.xml.dist` of that package.

Examples and the Infection run expect `vendor/` inside the package. To run one locally, link the root
directory temporarily: `ln -s ../../vendor packages/<package>/vendor` (the CI does the same, never commit it).

Docs: `cd docs-site && pnpm install && pnpm dev`, or use `docs-site/compose.yaml`. Both serve the working
tree at `/`, without version banner or sitemap.

**Docs versions.** The site has one build per release line: the newest line at `/` and at `/X.Y/`, every
older line from 0.11 on at `/X.Y/`, `main` at `/next/`. `bin/build-docs` builds them from the tags and
branches of the repository, each with the dependencies locked in its ref, and assembles them with
`versions.json` (read by the version switcher) in `docs-site/docs/.vitepress/dist`. It never uses the
working tree: `--dry-run` prints which ref each path is built from, `--only X.Y` builds one line, and any
static server on the output shows the result. A line is built from its maintenance branch `X.Y` if that
contains the newest tag of the line, otherwise from that tag. A docs change on `main` appears under `/next/`
at once and at `/` with the next release, unless the newest line has a maintenance branch. A docs fix for
an older line is a pull request into its maintenance branch; an older line without one shows the docs of
its last tag. A ref
needs `docs-site/docs/.vitepress/versioning.ts` to be built under `/X.Y/`: a new maintenance branch created
from a release tag has it, the branch `0.11` received it by hand.

**Docs image.** `ghcr.io/flowd/phirewall-docs` serves the assembled tree of all release lines with Caddy,
for `linux/amd64` and `linux/arm64`. It holds the Caddy binary, its configuration and the static files, no
shell, and runs as user 65532 on port 8080 with a read-only root filesystem:
`docker run --read-only -p 8080:8080 ghcr.io/flowd/phirewall-docs`. `/healthz` answers 200 for a probe.
`.github/workflows/docs.yml` builds and pushes it after every build of the tree: a docs push to `main`, a
release, a push to a maintenance branch, a manual run. Every image is the whole site as of its build, so the
tags are a build tag `YYYYMMDD-HHMM-<commit>`, `latest` for the newest build, and `X.Y.Z` when a release
started the build. A pull request builds and tests the image without pushing it. To build it locally, run
`bin/build-docs` and then `docker build -f docs-site/docker/production/Dockerfile -t phirewall-docs docs-site`.
Dependabot proposes updates of the Caddy base image (tag and digest), the docs toolchain and the GitHub
Actions every Monday, and merging one pushes a new image; a weekly scan of `latest` fails on a known
vulnerability that has a fix.

## Releases

All packages share one version and one git tag per release (`0.11.0`, no `v` prefix). A release tags the
state of the whole family, an unchanged package gets the new tag as well. The version is only ever raised by
the release pull request.

```bash
bin/release minor --dry-run   # which packages changed since the last tag, which version
bin/release minor             # or: patch | X.Y.Z
```

`bin/release` must run on an up-to-date, clean `main` (or maintenance branch, see below) and needs `vendor/` (`composer install`) and `gh`. It
creates `release/X.Y.Z` with one commit that

- sets the constraint between the packages to `>=X.Y <1.0` (`<2.0` from 1.0.0 on, with `bin/release 1.0.0`),
- moves the `dev-main` branch alias of all packages to the next minor (`X.(Y+1).x-dev`),
- renames `## Unreleased` in each `CHANGELOG.md` to `## X.Y.Z - <date>`,
- regenerates the root `composer.json` and validates the packages,

then pushes the branch and opens the pull request with a table of what changed per package (informational
only). `bin/release --no-push` stops after the commit. The first release needs an explicit version, and
`major` is refused below 1.0.0.

Merging the pull request (any merge method) runs `.github/workflows/release.yml`:

1. finds the pull request of the pushed commit: it must be merged into the pushed branch (`main` or a
   maintenance branch), have the pushed commit as its merge commit and come from a `release/X.Y.Z` branch
   of this repository. A pull request from a fork never
   releases, whatever its branch is called, and neither does a commit message on its own,
2. checks that the `dev-main` branch alias of all packages is `X.(Y+1).x-dev`, as `bin/release` sets it, and
   tags the merge commit `X.Y.Z`,
3. calls `split.yml`, which pushes every `packages/<name>` as a snapshot commit plus the tag to its mirror,
4. creates the GitHub release with generated notes,
5. calls `docs.yml`, which rebuilds the docs site of all release lines with `bin/build-docs` (after a
   release from a maintenance branch, `docs.yml` of `main` does that on its own).

Packagist picks the new tag up from the mirrors. The mirrors only receive release tags, so Packagist offers
released versions but no `dev-main`.

**Constraints between the packages.** The extensions require the core as `>=X.Y <1.0`. A release raises the
lower bound to the released minor, so every release of an extension needs the core of the same minor.
`monorepo-builder validate` (part of `composer test`) enforces consistent constraints.

**Maintenance releases.** Once `main` holds changes for the next minor, a patch of the released line is made
from a maintenance branch named after the line: `0.11` for `0.11.1`, `0.11.2`, ... Create it from the last
release of the line (or the last commit that still belongs in a patch), merge the fixes into it by pull
request, then run `bin/release patch` on that branch: it continues the tags of the line, keeps the constraint
`>=X.Y <1.0`, and opens the release pull request into the maintenance branch. Merging it releases as on
`main`; the workflow refuses any version that is not a patch of the branch's line. Do not release a patch of
an older line from `main`: its packages may need a newer core than the constraint of that line allows.
Afterwards, merge the maintenance branch into `main`, so `main` has the fixes and the changelog section of
the patch. The mirrors have one branch: each release adds its snapshot commit there and tags it, so after a
patch of an older line the mirror's branch shows that patch until the next release from `main`. The tags,
which are what Packagist reads, are not affected.

**If the split fails half way.** The four jobs are independent. A job pushes the snapshot commit, then the
tag. If a job fails after the push, "Re-run failed jobs" fails again with `tag already exists` in that
mirror: delete the tag in the mirror (the GitHub App may bypass the tag ruleset) and re-run only that job.

**The mirror of a new package** needs one initial commit before the first release: the split action cannot
push into a completely empty repository.

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md). Please report security issues as described in
[SECURITY.md](SECURITY.md), not in public issues.

## License

LGPL-3.0-or-later, see the `LICENSE` and `LICENSE.LGPL` files of each package.
