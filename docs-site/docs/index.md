---
layout: home
hero:
  name: Phirewall
  text: Protect your PHP application with a single middleware
  tagline: PSR-15 firewall with rate limiting, bot detection, IP blocking, OWASP rules, and more.
  image:
    src: /logo.svg
    alt: Phirewall firewall shield logo
  actions:
    - theme: brand
      text: Get Started
      link: /getting-started
    - theme: alt
      text: View on GitHub
      link: https://github.com/flowd/phirewall
features:
  - icon: "\u26A1"
    title: Rate Limiting
    details: Fixed-window, sliding-window, and multi-window throttling with dynamic per-request limits.
  - icon: "\uD83D\uDEE1\uFE0F"
    title: Bot Detection
    details: Block known scanners and detect suspicious headers with a single method call. Verify search engine bots via reverse DNS using the built-in TrustedBotMatcher.
  - icon: "\uD83D\uDEAB"
    title: IP Blocking & Safelisting
    details: Safelist and blocklist IPs and CIDR ranges. Pattern backends with file-backed persistence and automatic expiration.
  - icon: "\uD83D\uDD12"
    title: OWASP Rules
    details: SQL injection, XSS, and PHP injection detection using OWASP CRS-style SecRule syntax.
  - icon: "\uD83D\uDD04"
    title: Fail2Ban & Allow2Ban
    details: Ban clients after threshold violations. Signal failures from your application handler via RequestContext.
  - icon: "\uD83E\uDDE9"
    title: Presets & Portable Config
    details: Ready-made, serializable rule bundles you can layer, compose, and override by name.
  - icon: "\uD83D\uDCE6"
    title: PSR-15 Compatible
    details: "Works with any PSR-15 pipeline (Slim, Mezzio, TYPO3), and with Laravel and Symfony through the PSR-7 bridge."
  - icon: "💾"
    title: Flexible Storage
    details: "PSR-16 cache backends included: in-memory, APCu, Redis, and PDO."
---

<div class="services-home">
  <div class="services-home-inner">
    <h2>Built by Flowd GmbH - Available for Your Next Project</h2>
    <p>
      <strong><a href="https://flowd.de" target="_blank" rel="noopener noreferrer">Flowd GmbH<span class="visually-hidden"> (opens in new tab)</span></a></strong> is a highly specialized partner for custom application solutions.
      Since 2018, our team of experienced software engineers and IT consultants builds tailored software for mid-market companies and enterprises: efficient, stable, and with long-term support.
    </p>
    <div class="services-home-grid">
      <div>
        <strong>Enterprise CMS</strong><br>
        Full-stack TYPO3 development, multi-site setups, brand platforms, CRM/PIM/DAM integrations, and long-term operations.
      </div>
      <div>
        <strong>Custom Web Applications</strong><br>
        Ruby on Rails &amp; PHP applications for internal tools, process automation, data-driven apps, APIs, and scalable backends.
      </div>
      <div>
        <strong>Architecture &amp; IT Consulting</strong><br>
        Technology decisions, system landscape design, security &amp; compliance (eIDAS), deployment concepts, and infrastructure review.
      </div>
      <div>
        <strong>Operations &amp; Support</strong><br>
        Hosting, monitoring, continuous development, and technical point of contact for your internal and external teams.
      </div>
      <div>
        <strong>Security Engineering</strong><br>
        Security assessments, compliance consulting, firewall integration, and the expertise behind Phirewall itself.
      </div>
      <div>
        <strong>Trusted by Industry Leaders</strong><br>
        Savencia, Paperless (eIDAS-certified signatures), and agencies across Germany trust our work.
      </div>
    </div>
    <p class="services-home-tagline">
      Management = Developers. No overhead. Direct communication with senior engineers. Long-term partnerships, not one-off projects.
    </p>
    <p class="services-home-contact">Let's talk about your project</p>
    <a href="mailto:hello@flowd.de" class="services-home-cta">
      hello@flowd.de
    </a>
  </div>
</div>
