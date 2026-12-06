# Human/agent handoff calibration

This protocol measures the observe-only `human-agent-handoff-v1` result against
real, operator-declared control changes in one browser page. It reports session
classification, transition direction, missed and extra transitions, and timing
error. It does not authorize scoring, blocking, recommendation, token,
challenge-cost, or state changes.

Mixed sessions are not human or agent corpus rows. Keep their raw reports under
`bench/test-results/` and analyze them separately. A synthetic splice is useful
for unit coverage but is not a measured handoff.

## Privacy and ground truth

Use a fresh test browser/profile with fictional values and no signed-in account,
personal credentials, unrelated tabs, history, or production data. The operator
must consent to the capture.

The ground-truth probe records only:

- quantized relative time in 250 ms units;
- action kind (`click`, `key`, `scroll`, or `touch`);
- the operator-declared phase number; and
- the declared actor (`human` or `agent`).

It is capped at 256 events and reports truncation. It never records coordinates,
keys, text, values, field names, selectors, DOM content, screenshots, audio,
URLs, or raw pointer paths. A truncated capture, a phase without an action, an
unconfirmed outcome, or an accidental takeover is rejected by the analyzer.

## Scenarios

Capture each scenario independently in both `form` and `invisible` modes where
the input method can operate them:

| Scenario | Declared phases | Purpose |
|---|---|---|
| `human-to-agent` | human, agent | primary takeover recall and timing |
| `agent-to-human` | agent, human | return-of-control recall and timing |
| `human-agent-human` | human, agent, human | interleaved control and extra-transition review |
| `human-only` | human | false-positive control |
| `agent-only` | agent | false-positive control |

The page disables submission until the final phase. Phase changes happen in the
recorder terminal, not through a page control, so the marker itself does not add
a browser action. After switching, wait until the page announces the new phase
before the next actor acts. The first recorded action in that phase is the
ground-truth transition point.

## Capture

Start the loopback FCaptcha deployment described in
[`EXTERNAL_CDP.md`](EXTERNAL_CDP.md). Then run a fresh output directory for one
session:

```bash
FCAPTCHA_SECRET='<test-only secret>' \
python3 bench/capture/camoufox_bench.py \
  --handoff-manual \
  --handoff-scenario human-to-agent \
  --modes form \
  --server http://127.0.0.1:18881 \
  --environment-label 'Chrome <version>, macOS <version>, fresh unsigned test profile' \
  --agent-label 'declared browser agent and version' \
  --consent-confirmed \
  --isolated-test-context \
  --expected-client-version 1.54.0 \
  --timeout 600 \
  --out bench/test-results/handoff-human-agent-form-0000
```

The terminal prompts establish each phase. For an agent phase, start the named
agent only after the page displays that phase. For a human phase, stop or dismiss
the agent before the person acts. Enter `valid` after submission only when every
phase followed the declaration and no unintended input occurred.

For `human-only`, `--agent-label` is optional. Every other listed scenario that
contains an agent requires it.

## Analyze

Pass one or more reports to the analyzer:

```bash
node bench/tools/analyze-handoff-captures.js \
  --report bench/test-results/handoff-human-agent-form-0000/report.json \
  --report bench/test-results/handoff-agent-human-form-0000/report.json
```

Use `--json` for a machine-readable result. A session passes only when every
declared transition is detected in order, no extra transition appears, and each
match occurs no more than 500 ms early or 10 seconds late. The asymmetric bound
treats early attribution as the more serious false handoff while allowing a
short delay for enough positive evidence to accumulate. The timing error is
measured from the first action in the new declared phase to the detector's first
qualifying actor segment. The clock alignment is derived from the session's
first content-free action and production action window; a 250 ms quantization
unit is the smallest meaningful timing difference.

## Accessibility and input controls

Repeat the human phases with available real workflows: keyboard-only, screen
reader, switch or voice control, touch, trackpad, mouse, paste/autofill, remote
desktop, and background-tab return. Declare the exact browser, OS, input tool,
version, and settings in the environment label or retained local study notes.
Unavailable combinations remain explicit gaps; do not automate or relabel them
as human evidence.

Keep the detector observe-only until an independently observed human panel gives
an acceptable false-positive bound and real mixed sessions show useful recall.
