# Human-control evidence panel

This protocol coordinates the real-person evidence required before browser
input observations or human/agent handoffs can influence scoring. It expands
the existing manual and accessibility capture paths; it does not change a
detector, score, challenge, recommendation, token, or enforcement decision.

Automation is useful for testing the recorder and schema, but it is never a
substitute for a human-labeled control. A browser session is also not an
independent person merely because it has a new sample ID. Repeated runs from
one operator/environment cohort use one community capture-family nonce and
count as one family.

## Evidence lanes

Keep these lanes separate in reports and conclusions:

| Lane | Label evidence | What it can establish |
|---|---|---|
| Real person, ordinary or assistive input | `verified-human` | An observed false positive or clear/unknown result for that capture family |
| Real person paired with a declared agent phase | `paired-human-control` | Handoff direction, misses, extras, and timing for that controlled session |
| Scripted browser or synthetic fixture | `observed-agent` or synthetic provenance | Functional behavior and automation regression coverage only |
| Hosted self-report | self-reported provenance | Exploratory coverage gaps only |

Do not combine denominators across lanes. Missing, malformed, unsupported, or
unavailable telemetry is `unknown`, never a clear human result.

## Target matrix

The panel is intentionally a coverage matrix rather than a claim that every
operator must run every combination. Retain at least one independently
observed family for each available row and keep unavailable combinations
listed as gaps.

| Axis | Required controls | Capture notes |
|---|---|---|
| Host/browser | Stock Windows and Linux plus macOS; Chromium, Firefox, and WebKit-family browsers where supported | Record only coarse OS/browser major versions. UA emulation does not satisfy another host. |
| Pointer | Mouse and trackpad | Use the device normally; do not choreograph a human-looking path. |
| Keyboard | Keyboard-only navigation | Complete the workflow without pointer help. |
| Screen reader | VoiceOver, NVDA, or Orca where available | The person operates the real accessibility workflow; DOM or accessibility-tree scripting is not human evidence. |
| Speech | Dictation and voice control | Keep dictation (text entry) distinct from voice control (page operation). Retain no audio or transcript. |
| Switch | Physical or OS switch input | Record the tool major version and bounded settings; a scripted key sequence is not a switch control. |
| Language input | IME composition | Use fictional test text and retain no composed text. |
| Direct input | Touch and pen | Record the method, not coordinates, pressure, handwriting, or content. |
| Managed fill | Explicit paste, browser autofill, and password manager | Use fictional data in a disposable profile or vault. Keep each workflow separate. |
| Motion preference | Reduced motion | Declare `reduced-motion`; do not infer it from animation timing. |
| Transport | Remote desktop, remote browser, or VM console | Declare the actual transport. Translated input remains legitimate human input and is not an automation label. |
| Lifecycle | Background-tab return | Record it as study context; do not treat a quiet interval as human evidence. |

The permanent contribution schema represents the bounded values above with
`inputMethods`, `inputTransport`, `settings`, `sessionContexts`, and
`assistiveTechnology`. It does not accept coordinates, keys, text, selectors,
DOM content, screenshots, audio, URLs, accounts, or contributor identity.

## Ordinary and accessibility capture

Use a fresh test-only browser profile or disposable device with fictional form
content. Do not sign in, reuse personal history or credentials, open unrelated
tabs, attach DevTools/CDP, normalize the environment, or let another person or
agent take over the session.

For ordinary manual input, follow the recorder and importer commands in
[`README.md`](README.md). For screen reader,
dictation/voice, switch, autofill, password-manager, paste, and reduced-motion
workflows, follow
[`capture/ACCESSIBILITY_OBSERVATION.md`](capture/ACCESSIBILITY_OBSERVATION.md).
Add a new structured workflow before collecting a modality that the recorder
does not yet represent; do not hide it in a free-form label.

An external contributor keeps the raw report local and prepares the permanent
sanitized row with the process in
[`COMMUNITY-CONTRIBUTIONS.md`](COMMUNITY-CONTRIBUTIONS.md). The source JSON must
use schema v2 and the exact permanent-publication consent. The sanitizer emits
a redaction manifest and refuses schema drift, operational identifiers,
content, common secret forms, and duplicate samples.

## Mixed-control capture

Use [`capture/HANDOFF_CALIBRATION.md`](capture/HANDOFF_CALIBRATION.md) for
human-to-agent, agent-to-human, human-agent-human, human-only, and agent-only
sessions. The terminal phase marker supplies ground truth without adding a
browser action. Analyze mixed sessions separately; never import a mixed session
as a single human corpus row.

At minimum, report per session:

- declared actor phases and classification;
- expected and detected transition directions;
- missed and extra transitions;
- quantized timing error; and
- whether the report was truncated, invalid, or unknown.

## Review and stop conditions

Before proposing any scoring change:

1. Run `npm test`, `npm run community:coverage`, and
   `node run-bench.js --gate` from `bench/`.
2. Verify Node, Go, Python, and embedded Node return identical observation and
   production decisions for the retained fixtures, including invalid and
   unknown inputs.
3. Report capture counts and capture-family counts separately. Do not turn
   repeated sessions from one family into independent people.
4. Report sufficient-data coverage for each candidate signal and conjunction;
   exclude unknowns from both the clear numerator and sufficient-data
   denominator.
5. Inspect every sanitized sample and redaction manifest. Reject ambiguity
   instead of editing a contributor's evidence in public.

Stop calibration and keep the observation non-enforcing when any legitimate
control is detected, a human-only session produces a handoff, actor timing is
placed before the declared control change, cross-runtime decisions diverge, or
the independent-family panel is too small to support the proposed bound. A
clean convenience panel is evidence about those captures, not a population
false-positive estimate.

