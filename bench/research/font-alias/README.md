# System-font alias coherence research

This harness measures whether Apple CSS system-font aliases resolve with the
browser's generic `system-ui` family under native, UA-switched, mobile-emulated,
and page-defined alias-collision conditions. The collision condition declares
font faces with the measured alias names and a fixed local source; it retains
only the resulting relationship, not whether that local font exists. The
harness is research-only and is not imported by
the FCaptcha client or any server.

The retained result contains only a coarse OS claim and one of five relations:
`resolves-with-system`, `falls-back`, `distinct`, `ambiguous`, or `unsupported`.
Raw text metrics, rendered text, font names discovered at runtime, and font
inventories are never written. A positive alias resolution is `agreement` for
a macOS claim, `contradiction` for another OS claim, and `unknown` otherwise.
Missing or ambiguous measurements never become agreement.

Run locally after installing the benchmark's Chromium browser:

```bash
cd bench
npm ci
npx playwright install chromium
node research/font-alias/probe.js \
  --environment local-declared-environment \
  --engine chromium \
  --out test-results/font-alias/local.json
```

The CI research matrix runs the same probe with clean Chromium, Firefox and
WebKit engines on macOS, Windows, and Linux. Runner images and Playwright browser
builds are controlled environments, not a population sample or a substitute
for installed Safari, Firefox, Edge, Chrome, font packs,
enterprise policies, accessibility tools, or real users. UA switching and
device emulation change claims, not the host font resolver. Page-defined font
faces and legitimately installed cross-platform font packs can collide with
OS-specific aliases. For those reasons even a repeatable contradiction has no
standalone bot meaning and must remain outside scoring and enforcement.

See [`RESULTS.md`](RESULTS.md) for the retained cross-OS/engine measurement and
promotion decision.
