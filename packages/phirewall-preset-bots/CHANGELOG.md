# Changelog

All notable changes to this package are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Releases up to 0.11.1 were made before this file existed.

## Unreleased

### Added

- Tested on PHP 8.6.

### Changed

- Require `flowd/phirewall` `>=0.12 <1.0` (was `>=0.11 <1.0`). The packages of this repository share one constraint on the core, and the bad-IP preset needs 0.12.
- README and class docblocks say what the code does: the throttles key on the client IP of the `Config`'s IP resolver (`REMOTE_ADDR` without one), and a token matches as a whole word of the `User-Agent`. No change in behaviour.
