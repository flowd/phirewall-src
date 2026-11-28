<?php

declare(strict_types=1);

namespace Flowd\Phirewall\Matchers;

use Flowd\Phirewall\Store\ClockInterface;

/**
 * Capability that a {@see \Flowd\Phirewall\Config\RequestMatcherInterface} can add
 * when it keeps time of its own (a reload interval, an expiry).
 *
 * The {@see \Flowd\Phirewall\Http\Firewall} hands the evaluating Config's
 * {@see \Flowd\Phirewall\Config::$clock} to every aware matcher, filter, and
 * throttle scope at construction, mirroring {@see FailOpenAware}: always, also
 * when the Config has no clock, in which case it hands over null and the
 * matcher uses the system time. A matcher shared by several Configs follows
 * the clock of the Config whose Firewall was constructed last.
 */
interface ClockAware
{
    /**
     * Receive the evaluating Config's clock, or null for the system time.
     * Called before any match; implementations should treat repeated calls as
     * idempotent.
     */
    public function useClock(?ClockInterface $clock): void;
}
