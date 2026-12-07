# System-font alias research result

## Decision

Do not promote system-font alias coherence into FCaptcha telemetry, a Node
detector, scoring, recommendations, tokens, challenge cost, state, or
enforcement. Keep the reproducible harness research-only.

The final matrix ran in GitHub Actions run
[`47722229119`](https://github.com/WebDecoy/FCaptcha/actions/runs/47722229119)
on 2026-12-07. It used clean Playwright browser builds on unmodified GitHub
macOS 15 arm64, Windows 2025 x64, and Ubuntu 24.04 x64 runner images. Each cell
covered the native claim, macOS/Windows/Linux UA switching, iPhone-like device
emulation, and page-defined font faces using the measured alias names.

## Native results

| Environment | Engine | Version | `-apple-system` | `BlinkMacSystemFont` |
|---|---|---:|---|---|
| macOS 15 arm64 | Chromium | 159.0.8154.6 | falls back | resolves with `system-ui` |
| macOS 15 arm64 | Firefox | 159.0 | resolves with `system-ui` | falls back |
| macOS 15 arm64 | WebKit | 27.2 | resolves with `system-ui` | falls back |
| Windows 2025 x64 | Chromium | 159.0.8154.6 | falls back | falls back |
| Windows 2025 x64 | Firefox | 159.0 | falls back | falls back |
| Windows 2025 x64 | WebKit | 27.2 | ambiguous | ambiguous |
| Ubuntu 24.04 x64 | Chromium | 159.0.8154.6 | falls back | falls back |
| Ubuntu 24.04 x64 | Firefox | 159.0 | ambiguous | ambiguous |
| Ubuntu 24.04 x64 | WebKit | 27.2 | ambiguous | ambiguous |

`ambiguous` means `system-ui` and generic `sans-serif` produced the same coarse
relationship, so the alias could not be distinguished. It is unknown, never an
agreement or a contradiction.

## Claim switching and collisions

Changing only the UA never changed alias resolution. On the macOS runner, the
one engine-supported alias therefore agreed with a macOS claim and contradicted
Windows or Linux claims. Windows and Linux remained unknown even when the UA
claimed macOS. Mobile emulation behaved like another claim change; it did not
create an Apple resolver on a non-Apple host.

Page-defined font faces changed the macOS result in Chromium and Firefox. In
Chromium, `-apple-system` changed from fallback to a distinct face while the
Blink alias remained tied to `system-ui`. In Firefox, both aliases became
distinct. WebKit retained its native relationship. This is a legitimate page
collision, not automation evidence.

## Why this has no demonstrated incremental value

- The relationship is host- and engine-specific rather than a portable browser
  invariant.
- A positive result on these clean runners repeats the same macOS-host fact
  already available to the existing observe-only font-set and GPU axes.
- Page CSS can change the result in two engines. Installed cross-platform font
  packs, enterprise fonts, and browser policies were not represented and can
  create additional legitimate collisions.
- The matrix contains controlled environments, not independent people or a
  representative browser population. It includes Playwright builds rather than
  installed Safari, Edge, Chrome, and Firefox release channels.
- Absence and indistinguishable generic fonts produced `unknown`, so there is no
  symmetric Windows/Linux agreement signal.

The run demonstrates a reproducible macOS-host distinction and a UA-switching
contradiction, but not value independent of existing axes or safety across
legitimate configurations. That falls short of the promotion requirement.

## Data boundary

Artifacts contain only the coarse environment label, engine/version, profile
label, coarse claimed OS, relationship status, and aggregate counts. The probe
does not retain raw text metrics, rendered text, discovered font names, font
inventories, field or page content, identifiers, or URLs. Missing and ambiguous
measurements stay unknown.
