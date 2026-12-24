# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Stack

delegated: hand-written static HTML, CSS and minimal JavaScript in `site/`, deployed by a dedicated GitHub Actions workflow with `actions/deploy-pages`. No Node toolchain, no changes to the existing Rust CI or release workflows, and no generated files committed to a `gh-pages` branch.

## Users

English-speaking macOS users, security practitioners and developers who discover BrutiFi through GitHub or search. They want to understand whether the application fits an educational or authorized audit workflow, what it does offline, and where to find the official source and releases.

## Product Purpose

Present BrutiFi as a local macOS security-testing application and lead visitors to the official GitHub releases page as the primary action, with the repository as a secondary path. The site is an entry point, not a replacement for the app or README. Success means a visitor quickly understands the product, its authorized-use boundary and its next official action. Creative demonstrations may be used only when clearly labeled as synthetic and grounded in repository facts.

## Positioning

BrutiFi is a local, offline macOS desktop application for educational and authorized WPA/WPA2 security testing. It provides network scanning and capture, PMKID and 4-way handshake methods, and native CPU or Hashcat GPU cracking engines. Its distinguishing presentation is careful measurement and authorized audit work, not hacking theatre.

## Operating Context

Visitors arrive from GitHub, search engines or direct links, on desktop or mobile. They read feature and installation information, follow official links and may copy a build command. The site has no account, cookies, analytics or third-party runtime requests. Content is English.

## Capabilities and Constraints

- Public URL: `https://brutifi.maxgfr.fr/`; canonical repository: `https://github.com/maxgfr/brutifi`.
- The old `maxgfr/bruteforce-wifi` URL redirects to the canonical repository.
- Use a dedicated Pages workflow. Do not edit Rust source, existing CI workflows or release workflows for this task. Use non-releasing commits such as `chore(site):`.
- Repository evidence describes scanning, capture to PCAP, offline cracking, PMKID and 4-way handshake capture, numeric and wordlist modes, native CPU and optional Hashcat GPU engines, and macOS DMG distribution.
- Release `v2.0.4` currently has Apple Silicon and Intel DMGs with SHA-256 files; earlier releases may not carry assets. Keep linking to the releases page rather than hardcoding a direct latest-DMG URL so future releases are not misrepresented.
- State clearly: educational and authorized security testing only. Do not publish operational attack instructions, deauthentication steps or new cracking guidance. Do not condense, hide or visually minimize this boundary.
- Do not present README performance figures as independently verified benchmarks; attribute them or omit them. Do not invent testimonials, customers, ratings, screenshots or capabilities.
- Required SEO: unique titles/descriptions, canonical URLs, Open Graph/Twitter metadata, robots.txt, sitemap.xml, truthful structured data, semantic HTML and content crawlable without JavaScript.
- Required performance: static first render, minimal JavaScript, local assets and no render-blocking third parties.

## Brand Commitments

Use the name **BrutiFi** and preserve the recognizable shield/lock identity from `assets/icon.svg`, `assets/icon.png` and `assets/icon.icns` when using the existing mark. The site must feel distinct from the rshc site. Creative execution is delegated; factual copy and the authorized-use boundary are binding.

## Evidence on Hand

`README.md`, `AGENTS.md`, `Cargo.toml`, `assets/`, `.github/workflows/ci.yml`, `.github/workflows/release.yml`, `.releaserc.json`, and verified GitHub releases. No app screenshots, customer evidence, testimonials or published benchmark dataset are available.

## Product Principles

1. Truth before spectacle: claims trace to repository evidence.
2. Make authorized measurement visible before aesthetic flourish.
3. Offer one obvious official next step, with GitHub as a secondary path.
4. Keep the page useful without JavaScript and fast on mobile.
5. Preserve the existing application and release system unchanged.

## Accessibility & Inclusion

Target WCAG 2.2 AA practices: semantic landmarks, keyboard operation, visible focus, sufficient contrast, reduced-motion support and narrow-screen reflow. This is a target, not a certification claim.
