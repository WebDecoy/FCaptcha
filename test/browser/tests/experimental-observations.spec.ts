import { test, expect } from '../fixtures';

test.beforeEach(async ({ page }) => {
  await page.goto('/health');
  await page.addScriptTag({ url: '/fcaptcha.js' });
});

for (const reducedMotion of ['reduce', 'no-preference'] as const) {
  test(`normal animation measurements stay neutral with reduced motion ${reducedMotion}`, async ({ page }) => {
    await page.emulateMedia({ reducedMotion });
    const result = await page.evaluate(() => {
      const before = document.body.childElementCount;
      const probe = (window as any).FCaptcha.getSignals().environmental.animationConsistency;
      return { probe, remaining: document.body.childElementCount - before,
        animations: document.getAnimations().length };
    });
    const realm = { status: 'ok', specified: [1000, 1000, 1000],
      durations: Array.from({ length: 3 }, () => [1000, 1000, 1000, 1000]) };
    expect(result).toEqual({ probe: { version: 1, main: realm, iframe: realm }, remaining: 0, animations: 0 });
  });
}

test('missing animation APIs are unsupported, with no elements left behind', async ({ page }) => {
  const result = await page.evaluate(() => {
    const session = (window as any).FCaptcha.invisible({ autoScore: false });
    const before = document.body.childElementCount;
    const original = Element.prototype.animate;
    try {
      (Element.prototype as any).animate = undefined;
      const probe = session.environmental._checkAnimationConsistency();
      return { status: probe.main.status, remaining: document.body.childElementCount - before };
    } finally { Element.prototype.animate = original; session.destroy(); }
  });
  expect(result).toEqual({ status: 'unsupported', remaining: 0 });
});

test('an unavailable iframe is unknown data, not a failed verification', async ({ page }) => {
  const result = await page.evaluate(() => {
    const session = (window as any).FCaptcha.invisible({ autoScore: false });
    const original = document.createElement;
    const before = document.body.childElementCount;
    document.createElement = function (tag: string, ...args: any[]) {
      if (tag === 'iframe') throw new Error('frame blocked');
      return original.call(this, tag, ...args);
    } as typeof document.createElement;
    try {
      const probe = session.environmental._checkAnimationConsistency();
      return { main: probe.main.status, frame: probe.iframe.status, remaining: document.body.childElementCount - before };
    } finally { document.createElement = original; session.destroy(); }
  });
  expect(result).toEqual({ main: 'ok', frame: 'error', remaining: 0 });
});

test('timing API errors cancel animations and clean up the probe', async ({ page }) => {
  const result = await page.evaluate(() => {
    const session = (window as any).FCaptcha.invisible({ autoScore: false });
    const original = AnimationEffect.prototype.getComputedTiming;
    const before = document.body.childElementCount;
    AnimationEffect.prototype.getComputedTiming = () => { throw new Error('unavailable'); };
    try {
      const probe = session.environmental._checkAnimationConsistency();
      return { status: probe.main.status, remaining: document.body.childElementCount - before,
        animations: document.getAnimations().length };
    } finally { AnimationEffect.prototype.getComputedTiming = original; session.destroy(); }
  });
  expect(result).toEqual({ status: 'error', remaining: 0, animations: 0 });
});

test('input collector summarizes repeated move-before-click and global key timing', async ({ page }) => {
  const result = await page.evaluate(() => {
    const session = (window as any).FCaptcha.invisible({ autoScore: false });
    const collector = session.behavioral;
    for (let i = 0; i < 3; i++) {
      collector.recordPointer({
        type: 'pointermove', pointerType: 'mouse', clientX: 100 + i, clientY: 200 + i,
        movementX: 1, movementY: 1, pressure: 0, tiltX: 0, tiltY: 0,
        tangentialPressure: 0, getCoalescedEvents: () => [],
      });
      collector._lastPointerMove.t = performance.now() - 5;
      collector.recordPointer({
        type: 'pointerdown', pointerType: 'mouse', isPrimary: true, button: 0,
        clientX: 100 + i, clientY: 200 + i, pressure: 0, tiltX: 0, tiltY: 0,
        tangentialPressure: 0,
      });
      collector.recordMouseDown({ clientX: 100 + i, clientY: 200 + i, button: 0 });
    }
    for (let i = 0; i < 4; i++) {
      collector.recordKeyEvent({ type: 'keydown', code: `Key${i}`, key: 'a', repeat: false });
      collector._keyDownAt.set(`Key${i}`, performance.now() - 25);
      collector.recordKeyEvent({ type: 'keyup', code: `Key${i}`, key: 'a', repeat: false });
    }
    const forensics = collector.analyze().inputForensics;
    session.destroy();
    return { click: forensics.clickPrelude, key: forensics.keyTiming, press: forensics.pressProvenance };
  });
  expect(result.click).toMatchObject({
    version: 1, samples: 3, singleCoalescedRatio: 1,
    delays: { samples: 3 }, distances: { samples: 3, mean: 0, variance: 0, min: 0, max: 0 },
  });
  expect(result.click.delays.mean).toBeGreaterThanOrEqual(5);
  expect(result.click.delays.mean).toBeLessThan(20);
  expect(result.key).toMatchObject({
    version: 1, keydowns: 4,
    intervals: { samples: 3 },
    holds: { samples: 4 },
  });
  expect(result.key.holds.mean).toBeGreaterThanOrEqual(25);
  expect(result.key.holds.mean).toBeLessThan(40);
  expect(result.press).toMatchObject({
    version: 1, supported: true, maxPresses: 64, truncated: false,
    mousePresses: 3, zeroPressurePresses: 3, samePointMovePresses: 3,
  });
  expect(result.press.distinctPressPlaces).toBeGreaterThanOrEqual(1);
});

test('press provenance excludes non-mouse input, reused approaches, and raw placement', async ({ page }) => {
  const result = await page.evaluate(() => {
    const session = (window as any).FCaptcha.invisible({ autoScore: false });
    const collector = session.behavioral;
    collector.recordPointer({
      type: 'pointermove', pointerType: 'mouse', clientX: 40, clientY: 60,
      movementX: 1, movementY: 1, pressure: 0, tiltX: 0, tiltY: 0,
      tangentialPressure: 0, getCoalescedEvents: () => [{}],
    });
    for (let i = 0; i < 2; i++) collector.recordPointer({
      type: 'pointerdown', pointerType: 'mouse', isPrimary: true, button: 0,
      clientX: 40, clientY: 60, pressure: i, tiltX: 0, tiltY: 0, tangentialPressure: 0,
    });
    collector.recordPointer({
      type: 'pointerdown', pointerType: 'touch', isPrimary: true, button: 0,
      clientX: 900, clientY: 700, pressure: 0, tiltX: 0, tiltY: 0, tangentialPressure: 0,
    });
    const press = collector.analyze().inputForensics.pressProvenance;
    session.destroy();
    return { press, encoded: JSON.stringify(press) };
  });
  expect(result.press).toEqual({
    version: 1, supported: true, maxPresses: 64, truncated: false,
    mousePresses: 2, zeroPressurePresses: 1, samePointMovePresses: 1,
    distinctPressPlaces: 1,
  });
  expect(result.encoded).not.toMatch(/clientX|clientY|coordinate|selector|target|40|60|900|700/);
});

test('hidden-page input separates trusted browser delivery from foreground and script events', async ({ page, context }) => {
  await page.evaluate(() => {
    const session = (window as any).FCaptcha.invisible({ autoScore: false });
    (window as any).__hiddenInputSession = session;
    const button = document.createElement('button');
    button.id = 'hidden-input-target';
    button.textContent = 'target';
    document.body.appendChild(button);
  });

  // An ordinary trusted foreground action and an untrusted scripted event are
  // controls: neither may enter the hidden-page count.
  await page.click('#hidden-input-target');
  await page.evaluate(() => document.dispatchEvent(new KeyboardEvent('keydown', { key: 'x' })));

  // Headless Chromium intentionally keeps every tab visible. Override only the
  // read-only visibility surface; CDP still delivers a real trusted browser
  // event, so the collector's isTrusted boundary remains under test.
  await page.evaluate(() => {
    Object.defineProperty(document, 'visibilityState', {
      configurable: true,
      get: () => 'hidden',
    });
  });
  expect(await page.evaluate(() => document.visibilityState)).toBe('hidden');

  const cdp = await context.newCDPSession(page);
  await cdp.send('Input.dispatchMouseEvent', { type: 'mousePressed', x: 10, y: 10, button: 'left', clickCount: 1 });
  await cdp.send('Input.dispatchMouseEvent', { type: 'mouseReleased', x: 10, y: 10, button: 'left', clickCount: 1 });

  const result = await page.evaluate(() => {
    const session = (window as any).__hiddenInputSession;
    const summary = session.behavioral.analyze().inputForensics.hiddenPageInput;
    session.destroy();
    return { summary, encoded: JSON.stringify(summary) };
  });
  expect(result.summary).toMatchObject({
    version: 1, supported: true, maxEvents: 64, truncated: false,
    hiddenTrustedEvents: 1, hiddenTrustedPointerDowns: 1,
    actionKinds: ['pointer'],
  });
  expect(result.summary.hiddenTrustedFocusedEvents).toBeGreaterThanOrEqual(0);
  expect(result.summary.hiddenTrustedFocusedEvents).toBeLessThanOrEqual(1);
  expect(result.encoded).not.toMatch(/key|text|clientX|clientY|coordinate|selector|target/);
});

test('action windows retain bounded actor evidence without replay content', async ({ page }) => {
  const result = await page.evaluate(() => {
    const session = (window as any).FCaptcha.invisible({ autoScore: false });
    const collector = session.behavioral;
    for (let i = 0; i < 3; i++) {
      collector.recordPointer({
        type: 'pointermove', pointerType: 'mouse', clientX: 20 + i, clientY: 30 + i,
        movementX: 1, movementY: 1, pressure: 0, tiltX: 0, tiltY: 0,
        tangentialPressure: 0, getCoalescedEvents: () => [{}, {}],
      });
    }
    const moves = collector._actionWindows.pointerMoves;
    moves[0].t -= 80;
    moves[1].t -= 40;
    collector.recordMouseDown({ clientX: 22, clientY: 32, button: 0 });

    collector.recordPointer({
      type: 'pointermove', pointerType: 'mouse', clientX: 300, clientY: 300,
      movementX: 0, movementY: 0, pressure: 0, tiltX: 0, tiltY: 0,
      tangentialPressure: 0, getCoalescedEvents: () => [],
    });
    collector.recordMouseDown({ clientX: 300, clientY: 300, button: 0 });

    const actionWindows = collector.analyze().actionWindows;
    session.destroy();
    return { actionWindows, encoded: JSON.stringify(actionWindows) };
  });

  expect(result.actionWindows).toMatchObject({
    version: 1, quantumMs: 250, maxWindows: 48, truncated: false,
    windows: [
      { kind: 'click', events: 1, humanEvidenceFamilies: ['pointer_path'], agentEvidenceFamilies: [] },
      { kind: 'click', events: 1, humanEvidenceFamilies: [], agentEvidenceFamilies: ['pointer_provenance'] },
    ],
  });
  expect(result.encoded.length).toBeLessThanOrEqual(8192);
  expect(result.encoded).not.toMatch(/clientX|clientY|movementX|movementY|key|text|selector|target/);
});
