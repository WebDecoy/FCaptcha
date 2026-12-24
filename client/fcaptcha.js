/**
 * FCaptcha - Open Source CAPTCHA
 *
 * Detects bots, vision AI agents, headless browsers, and automation frameworks
 * through behavioral analysis, environmental fingerprinting, and temporal signals.
 *
 * MIT License
 */

(function(window) {
  'use strict';

  const FCaptcha = {
    // Keep in sync with server-node/package.json when cutting a release; this
    // string ships to integrators. server-node/version.test.js enforces it
    // across every file that carries the version, and lists them.
    version: '1.56.2',
    widgets: new Map(),
    serverUrl: '',
    // Site-wide language default. Per-widget `lang` still wins; leaving both
    // unset detects from the page and then the browser.
    lang: null,
  };

  // ============================================================
  // Localization
  // ============================================================

  /**
   * The widget's entire user-facing vocabulary: five strings.
   *
   * Bundled rather than fetched. The widget is a security control on someone
   * else's login form — a runtime request for a language pack would be another
   * origin to trust, another thing to fail closed on a flaky network, and a
   * render delay on the critical path. Thirty-six languages of five short
   * strings costs about 3 KB before compression, which is not a trade worth
   * agonising over.
   *
   * Keys, and where each appears:
   *   label     the resting state, next to the checkbox
   *   verifying while signals are collected and the proof of work is solved
   *   verified  the success state
   *   failed    a rejected verification
   *   retry     a verification that errored, where retrying is the advice
   *
   * Region tags appear only where the wording genuinely differs (pt-BR vs pt,
   * zh-CN vs zh-TW). Everything else resolves by base language, so `de-AT` and
   * `de-CH` both land on `de` rather than needing their own entry.
   */
  const I18N = {
    en:      ["I'm not a robot", 'Verifying…', 'Verified', 'Verification failed', 'Verification failed. Please try again.'],
    es:      ['No soy un robot', 'Verificando…', 'Verificado', 'Error de verificación', 'Error de verificación. Inténtalo de nuevo.'],
    pt:      ['Não sou um robô', 'A verificar…', 'Verificado', 'Falha na verificação', 'Falha na verificação. Tente novamente.'],
    'pt-br': ['Não sou um robô', 'Verificando…', 'Verificado', 'Falha na verificação', 'Falha na verificação. Tente novamente.'],
    fr:      ['Je ne suis pas un robot', 'Vérification…', 'Vérifié', 'Échec de la vérification', 'Échec de la vérification. Veuillez réessayer.'],
    de:      ['Ich bin kein Roboter', 'Überprüfung…', 'Bestätigt', 'Überprüfung fehlgeschlagen', 'Überprüfung fehlgeschlagen. Bitte erneut versuchen.'],
    it:      ['Non sono un robot', 'Verifica in corso…', 'Verificato', 'Verifica non riuscita', 'Verifica non riuscita. Riprova.'],
    nl:      ['Ik ben geen robot', 'Verifiëren…', 'Geverifieerd', 'Verificatie mislukt', 'Verificatie mislukt. Probeer het opnieuw.'],
    pl:      ['Nie jestem robotem', 'Weryfikacja…', 'Zweryfikowano', 'Weryfikacja nie powiodła się', 'Weryfikacja nie powiodła się. Spróbuj ponownie.'],
    ru:      ['Я не робот', 'Проверка…', 'Проверено', 'Ошибка проверки', 'Ошибка проверки. Попробуйте ещё раз.'],
    uk:      ['Я не робот', 'Перевірка…', 'Перевірено', 'Помилка перевірки', 'Помилка перевірки. Спробуйте ще раз.'],
    tr:      ['Ben robot değilim', 'Doğrulanıyor…', 'Doğrulandı', 'Doğrulama başarısız', 'Doğrulama başarısız. Lütfen tekrar deneyin.'],
    ar:      ['لست روبوتًا', 'جارٍ التحقق…', 'تم التحقق', 'فشل التحقق', 'فشل التحقق. يرجى المحاولة مرة أخرى.'],
    he:      ['אני לא רובוט', 'מאמת…', 'אומת', 'האימות נכשל', 'האימות נכשל. נסו שוב.'],
    fa:      ['من ربات نیستم', 'در حال تأیید…', 'تأیید شد', 'تأیید ناموفق بود', 'تأیید ناموفق بود. لطفاً دوباره تلاش کنید.'],
    hi:      ['मैं रोबोट नहीं हूँ', 'सत्यापित किया जा रहा है…', 'सत्यापित', 'सत्यापन विफल', 'सत्यापन विफल। कृपया पुनः प्रयास करें।'],
    bn:      ['আমি রোবট নই', 'যাচাই করা হচ্ছে…', 'যাচাই হয়েছে', 'যাচাই ব্যর্থ হয়েছে', 'যাচাই ব্যর্থ হয়েছে। অনুগ্রহ করে আবার চেষ্টা করুন।'],
    id:      ['Saya bukan robot', 'Memverifikasi…', 'Terverifikasi', 'Verifikasi gagal', 'Verifikasi gagal. Silakan coba lagi.'],
    ms:      ['Saya bukan robot', 'Mengesahkan…', 'Disahkan', 'Pengesahan gagal', 'Pengesahan gagal. Sila cuba lagi.'],
    th:      ['ฉันไม่ใช่โปรแกรมอัตโนมัติ', 'กำลังยืนยัน…', 'ยืนยันแล้ว', 'การยืนยันล้มเหลว', 'การยืนยันล้มเหลว โปรดลองอีกครั้ง'],
    vi:      ['Tôi không phải là người máy', 'Đang xác minh…', 'Đã xác minh', 'Xác minh thất bại', 'Xác minh thất bại. Vui lòng thử lại.'],
    ja:      ['私はロボットではありません', '確認中…', '確認済み', '確認に失敗しました', '確認に失敗しました。もう一度お試しください。'],
    ko:      ['로봇이 아닙니다', '확인 중…', '확인됨', '확인 실패', '확인에 실패했습니다. 다시 시도해 주세요.'],
    'zh-cn': ['我不是机器人', '正在验证…', '已验证', '验证失败', '验证失败，请重试。'],
    'zh-tw': ['我不是機器人', '驗證中…', '已驗證', '驗證失敗', '驗證失敗，請重試。'],
    sv:      ['Jag är ingen robot', 'Verifierar…', 'Verifierad', 'Verifieringen misslyckades', 'Verifieringen misslyckades. Försök igen.'],
    da:      ['Jeg er ikke en robot', 'Bekræfter…', 'Bekræftet', 'Bekræftelsen mislykkedes', 'Bekræftelsen mislykkedes. Prøv igen.'],
    nb:      ['Jeg er ikke en robot', 'Bekrefter…', 'Bekreftet', 'Bekreftelsen mislyktes', 'Bekreftelsen mislyktes. Prøv igjen.'],
    fi:      ['En ole robotti', 'Vahvistetaan…', 'Vahvistettu', 'Vahvistus epäonnistui', 'Vahvistus epäonnistui. Yritä uudelleen.'],
    cs:      ['Nejsem robot', 'Ověřování…', 'Ověřeno', 'Ověření selhalo', 'Ověření selhalo. Zkuste to znovu.'],
    sk:      ['Nie som robot', 'Overovanie…', 'Overené', 'Overenie zlyhalo', 'Overenie zlyhalo. Skúste to znova.'],
    hu:      ['Nem vagyok robot', 'Ellenőrzés…', 'Ellenőrizve', 'Az ellenőrzés sikertelen', 'Az ellenőrzés sikertelen. Próbálja újra.'],
    ro:      ['Nu sunt robot', 'Se verifică…', 'Verificat', 'Verificare eșuată', 'Verificare eșuată. Încercați din nou.'],
    el:      ['Δεν είμαι ρομπότ', 'Επαλήθευση…', 'Επαληθεύτηκε', 'Η επαλήθευση απέτυχε', 'Η επαλήθευση απέτυχε. Δοκιμάστε ξανά.'],
    bg:      ['Не съм робот', 'Проверка…', 'Проверено', 'Проверката е неуспешна', 'Проверката е неуспешна. Опитайте отново.'],
    ca:      ['No sóc un robot', "S'està verificant…", 'Verificat', 'La verificació ha fallat', 'La verificació ha fallat. Torneu-ho a provar.'],
  };

  /**
   * Escapes text destined for innerHTML.
   *
   * The shipped strings are safe by construction, but the `strings` option lets
   * an integrator supply their own, and those may well come from a CMS or a
   * locale file. Interpolating that into innerHTML unescaped would make the
   * widget an XSS vector on the very form it is protecting.
   */
  function escapeHtml(value) {
    return String(value)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  // Positional, to keep the table above readable at a glance.
  const I18N_KEYS = ['label', 'verifying', 'verified', 'failed', 'retry'];

  // Scripts written right-to-left. The widget is a horizontal row — checkbox,
  // label, branding — so without this the layout reads backwards for roughly
  // half a billion people.
  const RTL_LANGUAGES = new Set(['ar', 'he', 'fa', 'ur', 'ps', 'sd', 'yi']);

  // All three servers reject a token older than 300s. The widget expires its
  // own a little sooner, so a form submitted right on the boundary is not
  // refused by a token the checkbox still shows as valid.
  const TOKEN_LIFETIME_MS = 300000;
  const TOKEN_EXPIRY_MARGIN_MS = 15000;

  // A PoW challenge is fetched when the widget loads and is only good until the
  // server's expiry. Anything left sitting on the page longer than that — a
  // contact form filled in slowly, a tab restored from the background — would
  // otherwise submit a solution to a challenge that no longer exists and be
  // refused, so a challenge this close to expiring is replaced before solving.
  const CHALLENGE_REFRESH_MARGIN_MS = 15000;

  /**
   * Picks the best available translation for a requested tag.
   *
   * Exact match first (`pt-BR`), then the base language (`pt`), then English.
   * Case-insensitive and tolerant of the underscore form some systems emit,
   * because this value arrives from whatever the page or browser happened to
   * set and being strict about it would just mean silently falling back.
   */
  function resolveLanguage(requested) {
    if (!requested || typeof requested !== 'string') return 'en';
    const tag = requested.trim().toLowerCase().replace(/_/g, '-');
    if (I18N[tag]) return tag;
    const base = tag.split('-')[0];
    if (I18N[base]) return base;
    return 'en';
  }

  /**
   * The language the widget should render in, in descending order of how
   * deliberate the signal is:
   *
   *   1. an explicit `lang` option        — the integrator said so
   *   2. `data-lang` on the container     — the markup said so
   *   3. `<html lang>`                    — the page said so
   *   4. `navigator.language`             — the browser said so
   *   5. English
   *
   * The page outranks the browser on purpose: a German speaker reading an
   * explicitly Japanese page is better served by a widget that matches the form
   * around it than one that matches their locale.
   */
  function detectLanguage(explicit, container) {
    const candidates = [
      explicit,
      container && container.dataset ? container.dataset.lang : null,
      typeof document !== 'undefined' && document.documentElement
        ? document.documentElement.getAttribute('lang')
        : null,
      typeof navigator !== 'undefined' ? navigator.language : null,
    ];
    // Take the first candidate that actually names a language we ship, rather
    // than the first non-empty one: a page declaring lang="tlh" should not stop
    // us consulting the browser.
    for (const candidate of candidates) {
      if (!candidate || typeof candidate !== 'string') continue;
      const tag = candidate.trim().toLowerCase().replace(/_/g, '-');
      if (I18N[tag]) return tag;
      const base = tag.split('-')[0];
      if (I18N[base]) return base;
    }
    return 'en';
  }

  /**
   * Builds the string table for a language, applying any caller overrides.
   *
   * `strings` exists so that an integrator whose language we do not ship is not
   * blocked on us adding it, and so anyone who dislikes a particular rendering
   * can change it without forking the widget.
   */
  function buildStrings(lang, overrides) {
    const source = I18N[lang] || I18N.en;
    const strings = {};
    I18N_KEYS.forEach((key, i) => { strings[key] = source[i]; });
    if (overrides && typeof overrides === 'object') {
      for (const key of I18N_KEYS) {
        if (typeof overrides[key] === 'string') strings[key] = overrides[key];
      }
    }
    return strings;
  }

  // ============================================================
  // Behavioral Signal Collector
  // ============================================================

  // Keys whose hold says nothing about typing: held across other presses.
  const KEY_HOLD_EXCLUDED = new Set(['Shift', 'Control', 'Alt', 'Meta', 'CapsLock', 'NumLock', 'ScrollLock']);

  // Content-free, bounded action summaries for the observe-only actor timeline.
  // No coordinates, keys, text, field names, selectors, or DOM content leave
  // this collector. Ambiguous input deliberately remains unknown.
  class ActionWindowCollector {
    constructor() {
      this.startedAt = performance.now();
      this.windows = [];
      this.truncated = false;
      this.pointerMoves = [];
      this.keyDowns = new Map();
      this.lastScroll = null;
    }

    _window(kind, now, mergeWithin = 0) {
      const last = this.windows[this.windows.length - 1];
      if (mergeWithin > 0 && last && last.kind === kind && now - last.lastAt <= mergeWithin) {
        last.lastAt = now;
        return last;
      }
      if (this.windows.length >= 48) {
        this.truncated = true;
        return null;
      }
      const window = {
        t: Math.min(65535, Math.max(0, Math.floor((now - this.startedAt) / 250))),
        kind, events: 0, firstAt: now, lastAt: now,
        humanEvidenceFamilies: new Set(), agentEvidenceFamilies: new Set()
      };
      this.windows.push(window);
      return window;
    }

    recordPointerMove(now, coalesced, zeroMovement) {
      this.pointerMoves.push({ t: now, coalesced, zeroMovement });
      if (this.pointerMoves.length > 16) this.pointerMoves.shift();
    }

    recordClick(now, teleport) {
      const window = this._window('click', now);
      if (!window) return;
      window.events = 1;
      const recent = this.pointerMoves.filter((move) => now >= move.t && now - move.t <= 1000);
      if (recent.length >= 3 && recent[recent.length - 1].t - recent[0].t >= 32 &&
          recent.some((move) => move.coalesced > 1) && !recent.some((move) => move.zeroMovement)) {
        window.humanEvidenceFamilies.add('pointer_path');
      }
      const last = recent[recent.length - 1];
      if (teleport || (last && now - last.t <= 50 && last.coalesced <= 1 && last.zeroMovement)) {
        window.agentEvidenceFamilies.add('pointer_provenance');
      }
      this.pointerMoves = [];
    }

    recordKeyDown(e, now) {
      if (e.repeat || KEY_HOLD_EXCLUDED.has(e.key)) return;
      const keyId = e.code || e.key;
      if (!keyId) return;
      const window = this._window('key', now, 1000);
      if (!window) return;
      window.events++;
      if (!window.keyTimes) window.keyTimes = [];
      if (!window.holds) window.holds = [];
      window.keyTimes.push(now);
      this.keyDowns.set(keyId, { at: now, window });
    }

    recordKeyUp(e, now) {
      const keyId = e.code || e.key;
      const press = this.keyDowns.get(keyId);
      if (!press) return;
      this.keyDowns.delete(keyId);
      const hold = now - press.at;
      if (hold > 0 && hold < 2000) press.window.holds.push(hold);
    }

    recordScroll(now, x, y) {
      const window = this._window('scroll', now, 250);
      if (!window) return;
      window.events++;
      const prior = this.lastScroll;
      const step = prior ? Math.abs(x - prior.x) + Math.abs(y - prior.y) : 0;
      window.maxStep = Math.max(window.maxStep || 0, step);
      this.lastScroll = { x, y };
    }

    recordTouch(e, now, touch) {
      const window = this._window('touch', now, e.type === 'touchstart' ? 0 : 750);
      if (!window) return;
      window.events++;
      const force = typeof touch.force === 'number' ? touch.force : 0;
      const radius = Math.max(typeof touch.radiusX === 'number' ? touch.radiusX : 0,
        typeof touch.radiusY === 'number' ? touch.radiusY : 0);
      window.forceMin = Math.min(window.forceMin ?? force, force);
      window.forceMax = Math.max(window.forceMax ?? force, force);
      window.radiusMin = Math.min(window.radiusMin ?? radius, radius);
      window.radiusMax = Math.max(window.radiusMax ?? radius, radius);
      window.multiTouch = window.multiTouch || Boolean(e.touches && e.touches.length > 1);
    }

    analyze() {
      const windows = this.windows.map((window) => {
        if (window.kind === 'key' && window.holds && window.holds.length >= 3) {
          const plausible = window.holds.filter((hold) => hold >= 20 && hold <= 500);
          const range = Math.max(...window.holds) - Math.min(...window.holds);
          if (plausible.length >= 2 && range >= 5) window.humanEvidenceFamilies.add('typing_cadence');
          if (window.holds.every((hold) => hold <= 5)) window.agentEvidenceFamilies.add('typing_cadence');
        }
        if (window.kind === 'scroll') {
          if (window.events >= 3 && window.lastAt - window.firstAt >= 32) {
            window.humanEvidenceFamilies.add('scroll_behavior');
          } else if (window.events === 1 && (window.maxStep || 0) >= 300) {
            window.agentEvidenceFamilies.add('scroll_behavior');
          }
        }
        if (window.kind === 'touch' && window.events >= 3 &&
            (window.multiTouch || window.forceMax - window.forceMin > 0.05 || window.radiusMax - window.radiusMin > 1)) {
          window.humanEvidenceFamilies.add('touch_provenance');
        }
        return {
          t: window.t, kind: window.kind, events: Math.min(255, window.events),
          humanEvidenceFamilies: Array.from(window.humanEvidenceFamilies).sort(),
          agentEvidenceFamilies: Array.from(window.agentEvidenceFamilies).sort()
        };
      });
      const result = { version: 1, quantumMs: 250, maxWindows: 48, truncated: this.truncated, windows };
      while (JSON.stringify(result).length > 8192 && result.windows.length) {
        result.windows.pop();
        result.truncated = true;
      }
      return result;
    }
  }

  class BehavioralCollector {
    constructor() {
      this.mousePositions = [];
      this.mouseVelocities = [];
      this.mouseAccelerations = [];
      this.scrollEvents = [];
      this.keyEvents = [];
      this.touchEvents = [];
      this.touchMultiTouchSeen = false;
      this.touchIdentifiers = new Set();
      this.pointerPoints = [];
      this.focusEvents = [];
      this.clickData = null;
      this.startTime = Date.now();
      this.lastMousePos = null;
      this.lastMouseTime = null;
      this.lastVelocity = null;
      this.eventDeltas = [];

      // --- Input-event forensics (AI-agent detection, PRD phase 2) ---
      // Cross-input activity timeline for think-time cadence.
      this._lastActivityT = null;
      this._cadenceGaps = [];
      // Key hold (keydown→keyup) per physical key. Only durations are kept —
      // never which key — and modifiers and auto-repeat are excluded. A hand
      // on a key holds it for tens of milliseconds; an automation protocol
      // releases it in one or two. The server reads the summary before it
      // grants the keyboard-only accessibility exemption.
      this._keyDownAt = new Map();
      this.keyHolds = [];
      this._teleportClicks = 0;
      // Coalesced pointermove batches: real mice coalesce multiple hardware
      // samples per frame; CDP-injected moves produce single-entry batches.
      this._coalescedSamples = 0;
      this._coalescedEmpty = 0;
      this._coalescedSum = 0;
      this._coalescedMax = 0;
      // movementX/Y vs position-delta coherence (synthetic input is incoherent).
      this._ptrLastX = null;
      this._ptrLastY = null;
      this._ptrMoveSamples = 0;
      this._ptrMoveZero = 0;
      // Browser-internal actors can emit a synthetic pointer move directly to
      // a resolved target immediately before mousedown. Keep only compact
      // timing/coherence summaries for the last few clicks; never coordinates.
      this._lastPointerMove = null;
      this._clickPreludes = [];
      // Pointer press provenance is deliberately content-free. Coordinates
      // exist only long enough to compare one move/press pair and to count a
      // coarse viewport cell; only bounded counts leave the browser.
      this._pressProvenanceSupported = typeof window !== 'undefined' && 'PointerEvent' in window;
      this._pointerMoveSerial = 0;
      this._lastConsumedPointerMoveSerial = 0;
      this._mousePresses = 0;
      this._zeroPressurePresses = 0;
      this._samePointMovePresses = 0;
      this._pressPlaces = new Set();
      this._pressProvenanceTruncated = false;
      // Hidden-page input is a bounded page-lifecycle observation. It records
      // only trusted action counts and coarse kinds, never keys or coordinates.
      this._hiddenPageInputSupported = typeof document !== 'undefined' &&
        typeof document.visibilityState === 'string' && typeof document.hasFocus === 'function';
      this._hiddenTrustedEvents = 0;
      this._hiddenTrustedPointerDowns = 0;
      this._hiddenTrustedFocusedEvents = 0;
      this._hiddenInputKinds = new Set();
      this._hiddenPageInputTruncated = false;
      // Global, content-free key timing. Per-field cadence intentionally stays
      // textarea-only, but fixed-delay browser actuation can target any input.
      this._typingKeyDowns = [];
      this._actionWindows = new ActionWindowCollector();
    }

    // Record any user-input event on a single timeline so the server can spot
    // the agent act -> screenshot -> think (dead air) -> act loop.
    _markActivity(now) {
      if (this._lastActivityT !== null) {
        this._cadenceGaps.push(now - this._lastActivityT);
        if (this._cadenceGaps.length > 1000) this._cadenceGaps.shift();
      }
      this._lastActivityT = now;
    }

    recordMouseMove(e) {
      const now = performance.now();
      this._markActivity(now);
      const pos = { x: e.clientX, y: e.clientY, t: now };

      this.mousePositions.push(pos);

      // Calculate velocity and acceleration
      if (this.lastMousePos && this.lastMouseTime) {
        const dt = now - this.lastMouseTime;
        if (dt > 0) {
          const dx = e.clientX - this.lastMousePos.x;
          const dy = e.clientY - this.lastMousePos.y;
          const distance = Math.sqrt(dx * dx + dy * dy);
          const velocity = distance / dt;

          this.mouseVelocities.push({ v: velocity, t: now });
          this.eventDeltas.push(dt);

          if (this.lastVelocity !== null) {
            const acceleration = (velocity - this.lastVelocity) / dt;
            this.mouseAccelerations.push({ a: acceleration, t: now });
          }
          this.lastVelocity = velocity;
        }
      }

      this.lastMousePos = { x: e.clientX, y: e.clientY };
      this.lastMouseTime = now;

      // Limit memory usage
      if (this.mousePositions.length > 500) {
        this.mousePositions.shift();
        if (this.mouseVelocities.length > 500) this.mouseVelocities.shift();
        if (this.mouseAccelerations.length > 500) this.mouseAccelerations.shift();
      }
    }

    recordMouseDown(e) {
      const now = performance.now();
      this._markActivity(now);
      const move = this._lastPointerMove;
      if (move && move.pointerType === 'mouse' && now >= move.t) {
        this._clickPreludes.push({
          delay: now - move.t,
          distance: Math.hypot(e.clientX - move.x, e.clientY - move.y),
          coalesced: move.coalesced,
          zeroMovement: move.zeroMovement
        });
        if (this._clickPreludes.length > 32) this._clickPreludes.shift();
      }
      // Teleport click: mousedown landing far from the last observed mouse
      // position with no intervening movement = injected click (computer-use
      // agents dispatch a click at coordinates without an approach path).
      let teleport = false;
      if (this.lastMousePos) {
        const d = Math.hypot(e.clientX - this.lastMousePos.x, e.clientY - this.lastMousePos.y);
        if (d > 150) { this._teleportClicks++; teleport = true; }
      }
      this._actionWindows.recordClick(now, teleport);
      this.clickData = {
        x: e.clientX,
        y: e.clientY,
        button: e.button,
        downTime: now
      };
    }

    recordMouseUp(_e) {
      if (this.clickData) {
        this.clickData.upTime = performance.now();
        this.clickData.holdDuration = this.clickData.upTime - this.clickData.downTime;
      }
    }

    recordScroll(_e) {
      const now = performance.now();
      this._markActivity(now);
      this._actionWindows.recordScroll(now, window.scrollX, window.scrollY);
      this.scrollEvents.push({
        x: window.scrollX,
        y: window.scrollY,
        t: now
      });
      if (this.scrollEvents.length > 100) this.scrollEvents.shift();
    }

    recordKeyEvent(e) {
      const now = performance.now();
      if (e.type === 'keydown') this._recordHiddenPageInput(e, 'keyboard');
      this._markActivity(now);
      this.keyEvents.push({
        type: e.type,
        keyLength: e.key ? e.key.length : 0, // Don't store actual keys
        t: now
      });
      const keyId = e.code || e.key;
      if (!keyId || KEY_HOLD_EXCLUDED.has(e.key)) return;
      if (e.type === 'keydown') {
        if (!e.repeat) {
          this._actionWindows.recordKeyDown(e, now);
          this._keyDownAt.set(keyId, now);
          this._typingKeyDowns.push(now);
          if (this._typingKeyDowns.length > 200) this._typingKeyDowns.shift();
        }
      } else if (e.type === 'keyup') {
        this._actionWindows.recordKeyUp(e, now);
        const downAt = this._keyDownAt.get(keyId);
        if (downAt === undefined) return;
        this._keyDownAt.delete(keyId);
        const hold = now - downAt;
        if (hold > 0 && hold < 2000 && this.keyHolds.length < 200) this.keyHolds.push(hold);
      }
    }

    recordTouch(e) {
      const now = performance.now();
      this._markActivity(now);
      const touches = (e.touches && e.touches.length) ? e.touches : e.changedTouches;
      if (!touches || touches.length === 0) return;
      if (touches.length > 1) this.touchMultiTouchSeen = true;

      const touch = touches[0];
      this._actionWindows.recordTouch(e, now, touch);
      if (typeof touch.identifier === 'number') this.touchIdentifiers.add(touch.identifier);

      this.touchEvents.push({
        x: touch.clientX,
        y: touch.clientY,
        t: now,
        force: typeof touch.force === 'number' ? touch.force : 0,
        radiusX: typeof touch.radiusX === 'number' ? touch.radiusX : 0,
        radiusY: typeof touch.radiusY === 'number' ? touch.radiusY : 0,
        rotationAngle: typeof touch.rotationAngle === 'number' ? touch.rotationAngle : 0,
        identifier: typeof touch.identifier === 'number' ? touch.identifier : -1,
        touchCount: touches.length
      });
      if (this.touchEvents.length > 500) this.touchEvents.shift();
    }

    recordPointer(e) {
      const now = performance.now();
      if (e.type === 'pointerdown') this._recordHiddenPageInput(e, 'pointer');
      this._markActivity(now);

      if (e.type === 'pointermove') {
        let coalescedCount = 1;
        // Coalesced-events batch size. Only mouse pointers; touch/pen coalesce
        // differently and are scored via their own kinematics.
        if (e.pointerType !== 'touch' && typeof e.getCoalescedEvents === 'function') {
          try {
            const coalesced = e.getCoalescedEvents();
            coalescedCount = (coalesced && coalesced.length) ? coalesced.length : 1;
          } catch (_err) { coalescedCount = 1; }
          this._coalescedSamples++;
          if (coalescedCount <= 1) this._coalescedEmpty++;
          this._coalescedSum += coalescedCount;
          if (coalescedCount > this._coalescedMax) this._coalescedMax = coalescedCount;
        }
        // movementX/Y should be nonzero whenever the position actually changed.
        let zeroMovement = false;
        if (e.pointerType !== 'touch' && this._ptrLastX !== null) {
          const dx = e.clientX - this._ptrLastX;
          const dy = e.clientY - this._ptrLastY;
          if (dx !== 0 || dy !== 0) {
            this._ptrMoveSamples++;
            const mx = typeof e.movementX === 'number' ? e.movementX : 0;
            const my = typeof e.movementY === 'number' ? e.movementY : 0;
            if (mx === 0 && my === 0) {
              this._ptrMoveZero++;
              zeroMovement = true;
            }
          }
        }
        this._pointerMoveSerial++;
        this._lastPointerMove = {
          x: e.clientX,
          y: e.clientY,
          t: now,
          serial: this._pointerMoveSerial,
          pointerType: e.pointerType || 'unknown',
          coalesced: coalescedCount,
          zeroMovement
        };
        this._ptrLastX = e.clientX;
        this._ptrLastY = e.clientY;
        this._actionWindows.recordPointerMove(now, coalescedCount, zeroMovement);
      } else if (e.type === 'pointerdown') {
        this._recordPressProvenance(e, now);
      }

      this.pointerPoints.push({
        x: e.clientX,
        y: e.clientY,
        t: now,
        type: e.type,
        pressure: typeof e.pressure === 'number' ? e.pressure : 0,
        tiltX: typeof e.tiltX === 'number' ? e.tiltX : 0,
        tiltY: typeof e.tiltY === 'number' ? e.tiltY : 0,
        tangentialPressure: typeof e.tangentialPressure === 'number' ? e.tangentialPressure : 0,
        pointerType: e.pointerType || 'unknown'
      });
      if (this.pointerPoints.length > 500) this.pointerPoints.shift();
    }

    _recordPressProvenance(e, now) {
      this._pressProvenanceSupported = true;
      if (e.pointerType !== 'mouse' || e.isPrimary === false ||
          (typeof e.button === 'number' && e.button !== 0) ||
          !Number.isFinite(e.clientX) || !Number.isFinite(e.clientY) ||
          !Number.isFinite(e.pressure)) return;
      if (this._mousePresses >= 64) {
        this._pressProvenanceTruncated = true;
        return;
      }

      this._mousePresses++;
      if (e.pressure === 0) this._zeroPressurePresses++;
      const move = this._lastPointerMove;
      if (move && move.pointerType === 'mouse' && move.serial > this._lastConsumedPointerMoveSerial &&
          now >= move.t && now - move.t <= 2000 &&
          Math.hypot(e.clientX - move.x, e.clientY - move.y) <= 1) {
        this._samePointMovePresses++;
      }
      if (move) this._lastConsumedPointerMoveSerial = Math.max(this._lastConsumedPointerMoveSerial, move.serial);

      const width = Math.max(document.documentElement?.clientWidth || 0, window.innerWidth || 0);
      const height = Math.max(document.documentElement?.clientHeight || 0, window.innerHeight || 0);
      if (width > 0 && height > 0) {
        const column = Math.min(15, Math.max(0, Math.floor(e.clientX / width * 16)));
        const row = Math.min(15, Math.max(0, Math.floor(e.clientY / height * 16)));
        this._pressPlaces.add(`${column}:${row}`);
      }
    }

    _recordHiddenPageInput(e, kind) {
      if (!this._hiddenPageInputSupported || e.isTrusted !== true ||
          document.visibilityState !== 'hidden') return;
      if (this._hiddenTrustedEvents >= 64) {
        this._hiddenPageInputTruncated = true;
        return;
      }
      this._hiddenTrustedEvents++;
      if (kind === 'pointer') this._hiddenTrustedPointerDowns++;
      if (document.hasFocus()) this._hiddenTrustedFocusedEvents++;
      this._hiddenInputKinds.add(kind);
    }

    // Aggregate the input-event forensics into a compact object consumed by the
    // server's detectCDP / detectVisionAI. All thresholds live server-side.
    /**
     * Scroll morphology: the *shape* of scrolling, not the amount.
     *
     * A wheel, a trackpad and a finger all produce a burst of scroll events
     * spread over hundreds of milliseconds, because a scroll is a physical
     * gesture with acceleration and a tail. `element.scrollIntoView()` produces
     * a single event, or a few in one frame, and lands on the same offsets
     * every time because it is aiming at the same elements.
     *
     * So this segments the raw event buffer into gestures — consecutive events
     * separated by less than a pause — and reports how long each took and how
     * far it went. A population of zero-duration gestures means the page was
     * scrolled by an API call rather than by a hand. That is an architecture
     * tell as much as a bot tell: DOM-driven agents jump, vision-driven ones
     * emit short bursts, people produce long variable ones.
     *
     * Reports distributions, never raw offsets: where on a page someone
     * scrolled is more revealing about them than how they got there.
     */
    _analyzeScrollMorphology() {
      const events = this.scrollEvents;
      if (events.length < 2) {
        return {
          gestures: 0, instantGestures: 0, instantRatio: 0,
          maxStep: 0, distancePerEvent: 0, samples: events.length
        };
      }

      // A gap this long means the hand stopped and started again. Short enough
      // that two flicks do not merge, long enough that one flick does not split.
      const GESTURE_GAP_MS = 200;

      const gestures = [];
      let start = 0;
      for (let i = 1; i <= events.length; i++) {
        const ended = i === events.length || events[i].t - events[i - 1].t > GESTURE_GAP_MS;
        if (!ended) continue;

        const first = events[start];
        const last = events[i - 1];
        gestures.push({
          duration: last.t - first.t,
          distance: Math.abs(last.y - first.y) + Math.abs(last.x - first.x),
          events: i - start
        });
        start = i;
      }

      const durations = gestures.map(g => g.duration);
      const distances = gestures.map(g => g.distance);
      const mean = (a) => (a.length ? a.reduce((x, y) => x + y, 0) / a.length : 0);
      const variance = (a) => {
        if (a.length < 2) return 0;
        const m = mean(a);
        return a.reduce((acc, v) => acc + Math.pow(v - m, 2), 0) / a.length;
      };

      // A gesture that began and ended in the same instant did not involve a
      // hand. One frame of slack so a fast real flick is not miscounted.
      const instant = gestures.filter(g => g.duration <= 16).length;

      // The sharper tell is how far the page moved per event.
      //
      // A wheel notch or a trackpad flick advances tens of pixels and emits an
      // event for each, so a person covering 2000px produces dozens of them.
      // `scrollIntoView` covers the same 2000px in a single event, because it is
      // aiming at an element rather than turning a wheel. Measured here: a human
      // scroll averaged 58px per event, an agent jump around 700px.
      //
      // Duration alone misses this — three jumps 30ms apart segment into one
      // gesture with a plausible-looking 60ms duration.
      let maxStep = 0;
      for (let i = 1; i < events.length; i++) {
        const step = Math.abs(events[i].y - events[i - 1].y) + Math.abs(events[i].x - events[i - 1].x);
        if (step > maxStep) maxStep = step;
      }
      const totalDistance = distances.reduce((a, b) => a + b, 0);
      const distancePerEvent = events.length > 1 ? totalDistance / (events.length - 1) : 0;

      // Repeated landing offsets: scrollIntoView aims at elements, so it stops
      // at the same y over and over. Rounded to absorb sub-pixel differences.
      const endOffsets = gestures.map(g => Math.round(events[0].y + g.distance));
      const uniqueEnds = new Set(endOffsets).size;

      return {
        gestures: gestures.length,
        instantGestures: instant,
        instantRatio: gestures.length ? instant / gestures.length : 0,
        avgDuration: mean(durations),
        durationVariance: variance(durations),
        avgDistance: mean(distances),
        distanceVariance: variance(distances),
        repeatedEndRatio: gestures.length ? 1 - uniqueEnds / gestures.length : 0,
        maxStep,
        distancePerEvent,
        samples: events.length
      };
    }

    _analyzeInputForensics() {
      const gaps = this._cadenceGaps;
      let silentGaps = 0;
      let silentTime = 0;
      let totalTime = 0;
      for (const g of gaps) {
        totalTime += g;
        if (g > 1500) { silentGaps++; silentTime += g; }
      }
      const mean = gaps.length ? totalTime / gaps.length : 0;
      let variance = 0;
      if (gaps.length) {
        variance = gaps.reduce((acc, g) => acc + (g - mean) * (g - mean), 0) / gaps.length;
      }
      const gapCV = mean > 0 ? Math.sqrt(variance) / mean : 0;
      const clickPrelude = this._analyzeClickPreludes();
      const keyTiming = this._analyzeGlobalKeyTiming();
      return {
        coalescedSamples: this._coalescedSamples,
        coalescedEmptyRatio: this._coalescedSamples ? this._coalescedEmpty / this._coalescedSamples : 0,
        coalescedAvg: this._coalescedSamples ? this._coalescedSum / this._coalescedSamples : 0,
        coalescedMax: this._coalescedMax,
        pointerMoveSamples: this._ptrMoveSamples,
        pointerMoveZeroRatio: this._ptrMoveSamples ? this._ptrMoveZero / this._ptrMoveSamples : 0,
        cadenceEvents: gaps.length,
        cadenceSilentGaps: silentGaps,
        cadenceGapCV: gapCV,
        cadenceSilentRatio: totalTime > 0 ? silentTime / totalTime : 0,
        teleportClicks: this._teleportClicks,
        clickPrelude,
        keyTiming,
        pressProvenance: {
          version: 1,
          supported: this._pressProvenanceSupported,
          maxPresses: 64,
          truncated: this._pressProvenanceTruncated,
          mousePresses: this._mousePresses,
          zeroPressurePresses: this._zeroPressurePresses,
          samePointMovePresses: this._samePointMovePresses,
          distinctPressPlaces: this._pressPlaces.size
        },
        hiddenPageInput: {
          version: 1,
          supported: this._hiddenPageInputSupported,
          maxEvents: 64,
          truncated: this._hiddenPageInputTruncated,
          hiddenTrustedEvents: this._hiddenTrustedEvents,
          hiddenTrustedPointerDowns: this._hiddenTrustedPointerDowns,
          hiddenTrustedFocusedEvents: this._hiddenTrustedFocusedEvents,
          actionKinds: Array.from(this._hiddenInputKinds).sort()
        }
      };
    }

    _analyzeClickPreludes() {
      const samples = this._clickPreludes;
      const singleCoalesced = samples.filter((p) => p.coalesced <= 1).length;
      const zeroMovement = samples.filter((p) => p.zeroMovement).length;
      return {
        version: 1,
        samples: samples.length,
        delays: this._summarizeValues(samples.map((p) => p.delay)),
        distances: this._summarizeValues(samples.map((p) => p.distance)),
        singleCoalescedRatio: samples.length ? singleCoalesced / samples.length : 0,
        zeroMovementRatio: samples.length ? zeroMovement / samples.length : 0
      };
    }

    _analyzeGlobalKeyTiming() {
      const intervals = [];
      for (let i = 1; i < this._typingKeyDowns.length; i++) {
        intervals.push(this._typingKeyDowns[i] - this._typingKeyDowns[i - 1]);
      }
      return {
        version: 1,
        keydowns: this._typingKeyDowns.length,
        intervals: this._summarizeValues(intervals),
        holds: this._summarizeValues(this.keyHolds)
      };
    }

    _summarizeValues(values) {
      const mean = values.length ? values.reduce((a, b) => a + b, 0) / values.length : 0;
      const variance = values.length
        ? values.reduce((acc, value) => acc + Math.pow(value - mean, 2), 0) / values.length
        : 0;
      return {
        samples: values.length,
        mean,
        variance,
        min: values.length ? Math.min(...values) : 0,
        max: values.length ? Math.max(...values) : 0
      };
    }

    recordFocus(e) {
      this.focusEvents.push({
        type: e.type,
        target: e.target?.tagName,
        t: performance.now()
      });
    }

    analyze() {
      const positions = this.mousePositions;
      const velocities = this.mouseVelocities;
      const accelerations = this.mouseAccelerations;

      if (positions.length < 10) {
        return this._getEmptyAnalysis(positions.length);
      }

      // Velocity statistics
      let avgVelocity = 0;
      let velocityVariance = 0;
      if (velocities.length > 0) {
        const sum = velocities.reduce((acc, v) => acc + v.v, 0);
        avgVelocity = sum / velocities.length;
        velocityVariance = velocities.reduce((acc, v) => {
          return acc + Math.pow(v.v - avgVelocity, 2);
        }, 0) / velocities.length;
      }

      // Acceleration statistics
      let avgAcceleration = 0;
      let accelerationChanges = 0;
      if (accelerations.length > 0) {
        avgAcceleration = accelerations.reduce((acc, a) => acc + a.a, 0) / accelerations.length;
        for (let i = 1; i < accelerations.length; i++) {
          if (Math.sign(accelerations[i].a) !== Math.sign(accelerations[i-1].a)) {
            accelerationChanges++;
          }
        }
      }

      // Micro-tremor detection (high-frequency noise - humans shake at 3-25Hz)
      const microTremorScore = this._detectMicroTremor(positions);

      // Straight line ratio (bots often move in straight lines)
      const straightLineRatio = this._calculateStraightLineRatio(positions);

      // Micro-movements (small jitters that humans make)
      let microMovements = 0;
      for (let i = 1; i < positions.length; i++) {
        const dx = Math.abs(positions[i].x - positions[i-1].x);
        const dy = Math.abs(positions[i].y - positions[i-1].y);
        if (dx < 3 && dy < 3 && (dx > 0 || dy > 0)) {
          microMovements++;
        }
      }

      // Direction changes
      const directionChanges = this._countDirectionChanges(positions);

      // Event timing variance
      const eventDeltaVariance = this._variance(this.eventDeltas);
      const mouseEventRate = positions.length > 1 ?
        positions.length / ((positions[positions.length-1].t - positions[0].t) / 1000) : 0;

      // Calculate trajectory length
      let trajectoryLength = 0;
      for (let i = 1; i < positions.length; i++) {
        const dx = positions[i].x - positions[i-1].x;
        const dy = positions[i].y - positions[i-1].y;
        trajectoryLength += Math.sqrt(dx*dx + dy*dy);
      }

      // Touch kinematics (mobile-native behavioral signal)
      const touchAnalysis = this._analyzeTouchPoints(this.touchEvents);

      // Pointer event aggregates (stylus/pen high-entropy signal)
      const pointerAnalysis = this._analyzePointerPoints(this.pointerPoints);

      return {
        totalPoints: positions.length,
        trajectoryLength,
        avgVelocity,
        velocityVariance,
        avgAcceleration,
        accelerationChanges,
        microTremorScore,
        straightLineRatio,
        microMovements,
        directionChanges,
        eventDeltas: this.eventDeltas.slice(-50),
        eventDeltaVariance,
        mouseEventRate,
        scrollEvents: this.scrollEvents.length,
        scrollMorphology: this._analyzeScrollMorphology(),
        keyEvents: this.keyEvents.length,
        ...this._keyHoldSummary(),
        touchEvents: this.touchEvents.length,
        focusEvents: this.focusEvents.length,
        clickData: this.clickData,
        interactionDuration: Date.now() - this.startTime,
        inputForensics: this._analyzeInputForensics(),
        actionWindows: this._actionWindows.analyze(),
        ...touchAnalysis,
        ...pointerAnalysis
      };
    }

    _analyzeTouchPoints(touches) {
      if (!touches || touches.length === 0) {
        return {
          touchTotalPoints: 0,
          touchTrajectoryLength: 0,
          touchAvgVelocity: 0,
          touchVelocityVariance: 0,
          touchMicroTremorScore: 0,
          touchStraightLineRatio: 0,
          touchDirectionChanges: 0,
          touchForceMin: 0,
          touchForceMax: 0,
          touchForceVariance: 0,
          touchRadiusMin: 0,
          touchRadiusMax: 0,
          touchRadiusVariance: 0,
          touchMultiTouchSeen: this.touchMultiTouchSeen,
          touchUniqueIdentifiers: this.touchIdentifiers.size,
          touchForceAllZero: false,
          touchForceAllOne: false
        };
      }

      let trajLen = 0;
      const vels = [];
      for (let i = 1; i < touches.length; i++) {
        const dx = touches[i].x - touches[i-1].x;
        const dy = touches[i].y - touches[i-1].y;
        const dist = Math.sqrt(dx*dx + dy*dy);
        trajLen += dist;
        const dt = touches[i].t - touches[i-1].t;
        if (dt > 0) vels.push(dist / dt);
      }
      const avgVel = vels.length > 0 ? vels.reduce((a, b) => a + b, 0) / vels.length : 0;

      const forces = touches.map(p => p.force);
      const radii = touches.map(p => Math.max(p.radiusX || 0, p.radiusY || 0));
      const forceAllZero = forces.length > 0 && forces.every(f => f === 0);
      const forceAllOne = forces.length > 0 && forces.every(f => f === 1);

      return {
        touchTotalPoints: touches.length,
        touchTrajectoryLength: trajLen,
        touchAvgVelocity: avgVel,
        touchVelocityVariance: this._variance(vels),
        touchMicroTremorScore: this._detectMicroTremor(touches),
        touchStraightLineRatio: this._calculateStraightLineRatio(touches),
        touchDirectionChanges: this._countDirectionChanges(touches),
        touchForceMin: forces.length > 0 ? Math.min(...forces) : 0,
        touchForceMax: forces.length > 0 ? Math.max(...forces) : 0,
        touchForceVariance: this._variance(forces),
        touchRadiusMin: radii.length > 0 ? Math.min(...radii) : 0,
        touchRadiusMax: radii.length > 0 ? Math.max(...radii) : 0,
        touchRadiusVariance: this._variance(radii),
        touchMultiTouchSeen: this.touchMultiTouchSeen,
        touchUniqueIdentifiers: this.touchIdentifiers.size,
        touchForceAllZero: forceAllZero,
        touchForceAllOne: forceAllOne
      };
    }

    _analyzePointerPoints(points) {
      if (!points || points.length === 0) {
        return {
          pointerEvents: 0,
          pointerAvgPressure: 0,
          pointerPressureVariance: 0,
          pointerMaxTilt: 0,
          pointerHasNonMouseType: false,
          pointerTypes: []
        };
      }
      const pressures = points.map(p => p.pressure);
      const avgP = pressures.length > 0 ? pressures.reduce((a, b) => a + b, 0) / pressures.length : 0;
      let maxTilt = 0;
      const types = new Set();
      for (const p of points) {
        const tilt = Math.abs(p.tiltX || 0) + Math.abs(p.tiltY || 0);
        if (tilt > maxTilt) maxTilt = tilt;
        if (p.pointerType) types.add(p.pointerType);
      }
      return {
        pointerEvents: points.length,
        pointerAvgPressure: avgP,
        pointerPressureVariance: this._variance(pressures),
        pointerMaxTilt: maxTilt,
        pointerHasNonMouseType: Array.from(types).some(t => t !== 'mouse' && t !== 'unknown'),
        pointerTypes: Array.from(types)
      };
    }

    analyzeClick(clickX, clickY, targetRect) {
      const positions = this.mousePositions;
      if (positions.length < 5) {
        return this._getEmptyClickAnalysis(positions.length);
      }

      // Approach trajectory (last 20 points)
      const approachPoints = positions.slice(-20);

      // Click precision (distance from target center)
      const targetCenterX = targetRect.left + targetRect.width / 2;
      const targetCenterY = targetRect.top + targetRect.height / 2;
      const clickPrecision = Math.sqrt(
        Math.pow(clickX - targetCenterX, 2) +
        Math.pow(clickY - targetCenterY, 2)
      );

      // Exploration ratio (movement outside target area)
      let outsideMovement = 0;
      let totalMovement = 0;

      for (let i = 1; i < positions.length; i++) {
        const dist = Math.sqrt(
          Math.pow(positions[i].x - positions[i-1].x, 2) +
          Math.pow(positions[i].y - positions[i-1].y, 2)
        );
        totalMovement += dist;

        const inTarget = (
          positions[i].x >= targetRect.left &&
          positions[i].x <= targetRect.right &&
          positions[i].y >= targetRect.top &&
          positions[i].y <= targetRect.bottom
        );
        if (!inTarget) outsideMovement += dist;
      }

      const explorationRatio = totalMovement > 0 ? outsideMovement / totalMovement : 0;

      // Overshoot detection
      let overshoots = 0;
      let wasInTarget = false;
      let passedTarget = false;

      for (const point of approachPoints) {
        const inTarget = (
          point.x >= targetRect.left &&
          point.x <= targetRect.right &&
          point.y >= targetRect.top &&
          point.y <= targetRect.bottom
        );

        if (wasInTarget && !inTarget) passedTarget = true;
        if (passedTarget && inTarget) {
          overshoots++;
          passedTarget = false;
        }
        wasInTarget = inTarget;
      }

      // Hover time before click
      let hoverTime = 0;
      for (let i = approachPoints.length - 1; i >= 0; i--) {
        const point = approachPoints[i];
        const inTarget = (
          point.x >= targetRect.left &&
          point.x <= targetRect.right &&
          point.y >= targetRect.top &&
          point.y <= targetRect.bottom
        );
        if (inTarget && i < approachPoints.length - 1) {
          hoverTime = approachPoints[approachPoints.length - 1].t - point.t;
        } else if (!inTarget) {
          break;
        }
      }

      // Approach directness
      const directDistance = Math.sqrt(
        Math.pow(approachPoints[approachPoints.length-1].x - approachPoints[0].x, 2) +
        Math.pow(approachPoints[approachPoints.length-1].y - approachPoints[0].y, 2)
      );
      let approachPathLength = 0;
      for (let i = 1; i < approachPoints.length; i++) {
        approachPathLength += Math.sqrt(
          Math.pow(approachPoints[i].x - approachPoints[i-1].x, 2) +
          Math.pow(approachPoints[i].y - approachPoints[i-1].y, 2)
        );
      }
      const approachDirectness = approachPathLength > 0 ? directDistance / approachPathLength : 1;

      return {
        clickPrecision,
        explorationRatio,
        overshootCorrections: overshoots,
        hoverTime,
        approachDirectness,
        approachPoints: approachPoints.length
      };
    }

    _detectMicroTremor(positions) {
      if (positions.length < 20) return 0.5;

      const windowSize = 5;
      let totalNoise = 0;

      for (let i = windowSize; i < positions.length - windowSize; i++) {
        let smoothX = 0, smoothY = 0;
        for (let j = i - windowSize; j <= i + windowSize; j++) {
          smoothX += positions[j].x;
          smoothY += positions[j].y;
        }
        smoothX /= (windowSize * 2 + 1);
        smoothY /= (windowSize * 2 + 1);

        const deviation = Math.sqrt(
          Math.pow(positions[i].x - smoothX, 2) +
          Math.pow(positions[i].y - smoothY, 2)
        );
        totalNoise += deviation;
      }

      const avgNoise = totalNoise / (positions.length - windowSize * 2);
      return Math.min(1, avgNoise / 2);
    }

    _calculateStraightLineRatio(positions) {
      if (positions.length < 3) return 0;

      let straightSegments = 0;
      let totalSegments = 0;

      for (let i = 2; i < positions.length; i++) {
        const p1 = positions[i-2];
        const p2 = positions[i-1];
        const p3 = positions[i];

        const angle1 = Math.atan2(p2.y - p1.y, p2.x - p1.x);
        const angle2 = Math.atan2(p3.y - p2.y, p3.x - p2.x);
        const angleDiff = Math.abs(angle2 - angle1);

        totalSegments++;
        if (angleDiff < 0.1) straightSegments++;
      }

      return totalSegments > 0 ? straightSegments / totalSegments : 0;
    }

    _countDirectionChanges(positions) {
      let changes = 0;
      for (let i = 2; i < positions.length; i++) {
        const angle1 = Math.atan2(
          positions[i-1].y - positions[i-2].y,
          positions[i-1].x - positions[i-2].x
        );
        const angle2 = Math.atan2(
          positions[i].y - positions[i-1].y,
          positions[i].x - positions[i-1].x
        );
        if (Math.abs(angle2 - angle1) > Math.PI / 6) changes++;
      }
      return changes;
    }

    _variance(arr) {
      if (arr.length === 0) return 0;
      const mean = arr.reduce((a, b) => a + b, 0) / arr.length;
      return arr.reduce((sum, val) => sum + Math.pow(val - mean, 2), 0) / arr.length;
    }

    // Average keydown→keyup hold and how many presses it rests on.
    _keyHoldSummary() {
      const n = this.keyHolds.length;
      return {
        keyHoldSamples: n,
        keyHoldAvg: n ? this.keyHolds.reduce((a, b) => a + b, 0) / n : 0
      };
    }

    _getEmptyAnalysis(totalPoints = 0) {
      return {
        // A short trace is insufficient for stable trajectory statistics, but
        // its sample count is still an observed fact. Reporting zero here made
        // 1-9 genuine mouse moves indistinguishable from no mouse use at all.
        totalPoints, trajectoryLength: 0, avgVelocity: 0, velocityVariance: 0,
        avgAcceleration: 0, accelerationChanges: 0, microTremorScore: 0.5,
        straightLineRatio: 0, microMovements: 0, directionChanges: 0,
        eventDeltas: [], eventDeltaVariance: 0, mouseEventRate: 0,
        scrollEvents: this.scrollEvents.length,
        scrollMorphology: this._analyzeScrollMorphology(),
        keyEvents: this.keyEvents.length,
        ...this._keyHoldSummary(),
        touchEvents: this.touchEvents.length, focusEvents: this.focusEvents.length,
        clickData: this.clickData, interactionDuration: Date.now() - this.startTime,
        inputForensics: this._analyzeInputForensics(),
        actionWindows: this._actionWindows.analyze(),
        ...this._analyzeTouchPoints(this.touchEvents),
        ...this._analyzePointerPoints(this.pointerPoints)
      };
    }

    _getEmptyClickAnalysis(approachPoints = 0) {
      return {
        clickPrecision: 0, explorationRatio: 0, overshootCorrections: 0,
        hoverTime: 0, approachDirectness: 1, approachPoints
      };
    }
  }

  // ============================================================
  // Sensor Collector (passive DeviceMotion/Orientation)
  // ============================================================
  //
  // Listens opportunistically for devicemotion/deviceorientation events.
  // Does NOT call requestPermission(): on iOS 13+ events simply won't fire
  // without permission, which we treat as neutral server-side. On Android
  // and older iOS the events fire freely, and flat accelerometer readings
  // distinguish emulators from real phones.

  class SensorCollector {
    constructor() {
      this.motionEvents = [];
      this.orientationEvents = [];
      this._motionHandler = (e) => this._recordMotion(e);
      this._orientationHandler = (e) => this._recordOrientation(e);
      this._attached = false;
    }

    attach() {
      if (this._attached) return;
      this._attached = true;
      try {
        window.addEventListener('devicemotion', this._motionHandler, { passive: true });
        window.addEventListener('deviceorientation', this._orientationHandler, { passive: true });
      } catch (_e) { /* ignore */ }
    }

    detach() {
      if (!this._attached) return;
      this._attached = false;
      try {
        window.removeEventListener('devicemotion', this._motionHandler);
        window.removeEventListener('deviceorientation', this._orientationHandler);
      } catch (_e) { /* ignore */ }
    }

    _recordMotion(e) {
      const a = e.accelerationIncludingGravity || e.acceleration || {};
      this.motionEvents.push({
        x: typeof a.x === 'number' ? a.x : 0,
        y: typeof a.y === 'number' ? a.y : 0,
        z: typeof a.z === 'number' ? a.z : 0,
        t: performance.now()
      });
      if (this.motionEvents.length > 300) this.motionEvents.shift();
    }

    _recordOrientation(e) {
      this.orientationEvents.push({
        alpha: typeof e.alpha === 'number' ? e.alpha : 0,
        beta: typeof e.beta === 'number' ? e.beta : 0,
        gamma: typeof e.gamma === 'number' ? e.gamma : 0,
        t: performance.now()
      });
      if (this.orientationEvents.length > 300) this.orientationEvents.shift();
    }

    analyze() {
      const motion = this.motionEvents;
      const orientation = this.orientationEvents;

      let motionAccelVariance = 0;
      let motionAccelAvg = 0;
      if (motion.length > 1) {
        const mags = motion.map(m => Math.sqrt(m.x*m.x + m.y*m.y + m.z*m.z));
        motionAccelAvg = mags.reduce((a, b) => a + b, 0) / mags.length;
        motionAccelVariance = mags.reduce((s, v) => s + (v - motionAccelAvg) * (v - motionAccelAvg), 0) / mags.length;
      }

      let orientationVariance = 0;
      if (orientation.length > 1) {
        const tilts = orientation.map(o => Math.abs(o.beta) + Math.abs(o.gamma));
        const mean = tilts.reduce((a, b) => a + b, 0) / tilts.length;
        orientationVariance = tilts.reduce((s, v) => s + (v - mean) * (v - mean), 0) / tilts.length;
      }

      return {
        motionEventCount: motion.length,
        motionAccelAvg,
        motionAccelVariance,
        orientationEventCount: orientation.length,
        orientationVariance,
        hasSensorSupport: typeof window.DeviceMotionEvent !== 'undefined'
      };
    }
  }

  // ============================================================
  // Form Interaction Analyzer (Credential Stuffing & Spam Detection)
  // ============================================================

  class FormAnalyzer {
    constructor() {
      this.pageLoadTime = performance.now();
      this.firstInteractionTime = null;
      this.lastInteractionTime = null;
      this.totalEvents = 0;
      this.eventLog = []; // Recent events before submit
      this.textareaStats = new Map(); // Per-textarea keyboard analysis
      this.submitData = null;

      // Typing modality — see _recordModalityKey. Shape only, no content.
      this.typing = {
        pasteShortcutMeta: 0,      // Meta+V  (macOS muscle memory)
        pasteShortcutControl: 0,   // Ctrl+V  (Windows/Linux)
        selectAllShortcuts: 0,
        pasteEvents: 0,            // real `paste` events, anywhere on the page
        pasteInputs: 0,            // input events the browser attributes to a paste
        inputEvents: 0,
        inputsWithoutKeys: 0,      // text appeared with no keystroke behind it
        inputsWithoutInputType: 0, // synthetic events carry no inputType
        keydownsBeforeInput: 0     // running counter, reset on each input
      };

      this._listenerController = new AbortController();
      this._setupListeners();
    }

    _setupListeners() {
      // Track first and ongoing interactions
      const interactionEvents = ['mousedown', 'keydown', 'touchstart', 'scroll'];
      interactionEvents.forEach(eventType => {
        document.addEventListener(eventType, (e) => this._recordInteraction(e), { passive: true, signal: this._listenerController.signal });
      });

      // Track textarea keyboard patterns (spam detection)
      document.addEventListener('keydown', (e) => this._recordTextareaKey(e), { passive: true, signal: this._listenerController.signal });
      document.addEventListener('keyup', (e) => this._recordTextareaKey(e), { passive: true, signal: this._listenerController.signal });

      // Typing modality (see _recordModality). Document-level and field-agnostic:
      // unlike the textarea keystroke stats, this records only *how* text arrived,
      // never what or where, so it is safe to run across every field including
      // password inputs a password manager fills.
      document.addEventListener('keydown', (e) => this._recordModalityKey(e), { passive: true, signal: this._listenerController.signal });
      document.addEventListener('input', (e) => this._recordModalityInput(e), { passive: true, signal: this._listenerController.signal });

      // Track form submissions
      document.addEventListener('submit', (e) => this._recordSubmit(e), { capture: true, signal: this._listenerController.signal });

      // Track programmatic submit detection
      this._interceptFormSubmit();
      document.addEventListener('paste', (e) => this.recordPaste(e), { passive: true, signal: this._listenerController.signal });
    }

    _recordInteraction(e) {
      const now = performance.now();

      if (this.firstInteractionTime === null) {
        this.firstInteractionTime = now;
      }
      this.lastInteractionTime = now;
      this.totalEvents++;

      // Keep last 50 events for analysis
      this.eventLog.push({
        type: e.type,
        time: now,
        target: e.target?.tagName || 'unknown'
      });
      if (this.eventLog.length > 50) {
        this.eventLog.shift();
      }
    }

    _recordTextareaKey(e) {
      // Only analyze textareas (safe from password manager conflicts)
      if (e.target?.tagName !== 'TEXTAREA') return;

      const textareaId = e.target.id || e.target.name || 'unnamed';
      if (!this.textareaStats.has(textareaId)) {
        this.textareaStats.set(textareaId, {
          keydowns: [],
          keyups: [],
          intervals: [],
          lastKeyTime: null,
          inputWithoutKey: 0,
          pasteCount: 0,
          dwellTimes: [],
          rollovers: 0,
          activeKeyCount: 0,
          pendingKeydowns: []
        });
      }

      const stats = this.textareaStats.get(textareaId);
      const now = performance.now();

      // Modifier keys excluded from dwell/rollover tracking
      const isModifier = ['Shift', 'Control', 'Alt', 'Meta', 'CapsLock', 'NumLock', 'ScrollLock'].includes(e.key);

      if (e.type === 'keydown') {
        stats.keydowns.push(now);
        if (stats.lastKeyTime !== null) {
          stats.intervals.push(now - stats.lastKeyTime);
        }
        stats.lastKeyTime = now;

        // Dwell/rollover tracking (non-modifier, non-repeat only)
        if (!isModifier && !e.repeat) {
          if (stats.activeKeyCount > 0) {
            stats.rollovers++;
          }
          stats.activeKeyCount++;
          stats.pendingKeydowns.push(now);
        }

        // Limit memory
        if (stats.keydowns.length > 200) stats.keydowns.shift();
        if (stats.intervals.length > 200) stats.intervals.shift();
      } else if (e.type === 'keyup') {
        stats.keyups.push(now);
        if (stats.keyups.length > 200) stats.keyups.shift();

        // Dwell time tracking (non-modifier only)
        if (!isModifier && stats.activeKeyCount > 0) {
          stats.activeKeyCount--;
          if (stats.pendingKeydowns.length > 0) {
            const keydownTime = stats.pendingKeydowns.shift();
            const dwell = now - keydownTime;
            if (dwell > 0 && dwell < 2000) {
              stats.dwellTimes.push(dwell);
              // Ring buffer: cap at 100
              if (stats.dwellTimes.length > 100) stats.dwellTimes.shift();
            }
          }
        }
      }
    }

    /**
     * Typing modality: how did text get into a field?
     *
     * Real keystrokes, a paste, a paste keyboard shortcut, or a value assigned
     * straight into the DOM all leave different traces, and agents differ from
     * each other as much as they differ from people — some drive keystrokes,
     * some fire Ctrl+V, some dispatch a bare `input`/`change` event.
     *
     * The most useful thing here is not a timing threshold but a
     * *contradiction*: an agent that fires Ctrl+V while its own navigator
     * reports MacIntel has told us two incompatible things about itself. Mac
     * users paste with Meta+V. That check needs no calibration, no distribution
     * and no per-machine tuning, which is what makes it worth having.
     *
     * Records shape only — which modifier accompanied a paste shortcut, and how
     * many inputs arrived with no keystroke behind them. Never key identities
     * (beyond the single 'v'), never field names, never content. That is why it
     * can safely run document-wide while the keystroke-cadence stats stay
     * confined to textareas.
     */
    _recordModalityKey(e) {
      const t = this.typing;
      if (e.key === 'v' || e.key === 'V') {
        // Which modifier the visitor's muscle memory reached for. On macOS that
        // is Meta; on Windows and Linux it is Control. Recording both lets the
        // server compare against the platform the client claims.
        if (e.metaKey && !e.ctrlKey) t.pasteShortcutMeta++;
        else if (e.ctrlKey && !e.metaKey) t.pasteShortcutControl++;
      }
      if (e.key === 'a' || e.key === 'A') {
        // Select-all before paste — the Comet-on-Windows shape noted in the PRD.
        if (e.metaKey || e.ctrlKey) t.selectAllShortcuts++;
      }
      if (!['Shift', 'Control', 'Alt', 'Meta', 'CapsLock', 'Tab'].includes(e.key)) {
        t.keydownsBeforeInput++;
      }
    }

    _recordModalityInput(e) {
      const t = this.typing;
      t.inputEvents++;

      // An input event with no keystroke and no paste behind it is a value that
      // was assigned, not typed. `inputType` distinguishes the browser's own
      // account of what happened; it is absent on synthetic events, which is
      // itself the tell.
      const inputType = e.inputType || null;
      if (inputType === null) t.inputsWithoutInputType++;
      else if (inputType.startsWith('insertFromPaste')) t.pasteInputs++;

      if (t.keydownsBeforeInput === 0 && t.pasteEvents === 0) t.inputsWithoutKeys++;
      t.keydownsBeforeInput = 0;
    }

    _interceptFormSubmit() {
      // Detect programmatic form.submit() calls
      const self = this;
      const originalSubmit = HTMLFormElement.prototype.submit;

      this._originalSubmit = originalSubmit;
      this._submitWrapper = function() {
        self._recordProgrammaticSubmit(this);
        return originalSubmit.apply(this, arguments);
      };
      HTMLFormElement.prototype.submit = this._submitWrapper;
    }

    destroy() {
      this._listenerController.abort();
      if (HTMLFormElement.prototype.submit === this._submitWrapper) {
        HTMLFormElement.prototype.submit = this._originalSubmit;
      }
    }

    _recordProgrammaticSubmit(_form) {
      const now = performance.now();
      this.submitData = {
        method: 'programmatic', // form.submit() called directly
        time: now,
        timeSincePageLoad: now - this.pageLoadTime,
        timeSinceFirstInteraction: this.firstInteractionTime ? now - this.firstInteractionTime : null,
        timeSinceLastInteraction: this.lastInteractionTime ? now - this.lastInteractionTime : null,
        eventsBeforeSubmit: this.totalEvents,
        hadTriggerEvent: false
      };
    }

    _recordSubmit(_e) {
      const now = performance.now();

      // What gesture triggered this submit?
      //
      // Two things were wrong here and both punished real people.
      //
      // `touchstart` is recorded in the event log but was never consulted — only
      // keydown and mousedown were. A tap produces a compatibility mousedown, but
      // it can lag or be suppressed, so a genuine mobile submit was liable to be
      // classified programmatic. Same shape as the touch exemption bug fixed in
      // v1.18.0, and observed on real demo traffic.
      //
      // The window was also 100ms, measured from the gesture to the submit event.
      // A click has to travel mousedown -> mouseup -> click -> submit, through any
      // validation the page does, and on a loaded or low-end device that is easily
      // more than 100ms. Widening it costs little: an agent that dispatches a
      // synthetic gesture before submitting evades either way, so the check really
      // only separates "a gesture happened" from "nothing happened at all".
      //
      // Selecting by time rather than by the last five entries, because scroll
      // events share this log and could push the real trigger out of the window.
      const RECENT_GESTURE_MS = 500;
      const recent = this.eventLog.filter(ev => now - ev.time < RECENT_GESTURE_MS);
      const recentKeydown = recent.find(ev => ev.type === 'keydown');
      const recentMousedown = recent.find(ev => ev.type === 'mousedown');
      const recentTouch = recent.find(ev => ev.type === 'touchstart');

      let method = 'unknown';
      if (recentKeydown) {
        method = 'keyboard'; // Enter key or similar
      } else if (recentTouch) {
        method = 'touch'; // tap on a phone or tablet
      } else if (recentMousedown) {
        method = 'mouse'; // Mouse click
      } else if (!this.submitData) {
        // No recent user event and not programmatic - likely programmatic click()
        method = 'programmatic_click';
      }

      // Don't overwrite if already recorded by intercepted submit()
      if (!this.submitData || this.submitData.method === 'programmatic') {
        this.submitData = {
          method,
          time: now,
          timeSincePageLoad: now - this.pageLoadTime,
          timeSinceFirstInteraction: this.firstInteractionTime ? now - this.firstInteractionTime : null,
          timeSinceLastInteraction: this.lastInteractionTime ? now - this.lastInteractionTime : null,
          eventsBeforeSubmit: this.totalEvents,
          hadTriggerEvent: method === 'keyboard' || method === 'mouse' || method === 'touch'
        };
      }
    }

    analyze() {
      const now = performance.now();

      // Textarea analysis (spam detection)
      const textareaAnalysis = {};
      this.textareaStats.forEach((stats, id) => {
        const intervals = stats.intervals;
        let avgInterval = 0;
        let intervalVariance = 0;

        if (intervals.length > 0) {
          avgInterval = intervals.reduce((a, b) => a + b, 0) / intervals.length;
          intervalVariance = intervals.reduce((acc, i) => acc + Math.pow(i - avgInterval, 2), 0) / intervals.length;
        }

        textareaAnalysis[id] = {
          keyCount: stats.keydowns.length,
          avgKeyInterval: avgInterval,
          keyIntervalVariance: intervalVariance,
          keydownUpRatio: stats.keyups.length > 0 ? stats.keydowns.length / stats.keyups.length : 0,
          pasteCount: stats.pasteCount,
          intervals: stats.intervals.slice(-100),
          dwellTimes: stats.dwellTimes.slice(-100),
          rollovers: stats.rollovers
        };
      });

      // Check for textareas with content but no keyboard events (DOM manipulation)
      const textareas = document.querySelectorAll('textarea');
      textareas.forEach(ta => {
        const id = ta.id || ta.name || 'unnamed';
        const contentLength = (ta.value || '').length;

        if (contentLength > 0) {
          if (!textareaAnalysis[id]) {
            // Textarea has content but we never saw any keyboard events - DOM manipulation!
            textareaAnalysis[id] = {
              keyCount: 0,
              avgKeyInterval: 0,
              keyIntervalVariance: 0,
              keydownUpRatio: 0,
              pasteCount: 0,
              contentLength: contentLength,
              noKeyboardEvents: true // Flag for server-side detection
            };
          } else {
            // Add content length for comparison
            textareaAnalysis[id].contentLength = contentLength;
            textareaAnalysis[id].noKeyboardEvents = textareaAnalysis[id].keyCount === 0;
          }
        }
      });

      return {
        // Timing signals
        pageLoadToFirstInteraction: this.firstInteractionTime ? this.firstInteractionTime - this.pageLoadTime : null,
        pageLoadToNow: now - this.pageLoadTime,
        totalInteractionEvents: this.totalEvents,

        // Submit analysis (credential stuffing detection)
        submit: this.submitData || {
          method: 'none',
          eventsBeforeSubmit: this.totalEvents,
          hadTriggerEvent: false
        },

        // Textarea analysis (spam detection)
        textareaKeyboard: Object.keys(textareaAnalysis).length > 0 ? textareaAnalysis : null,

        // Typing modality (see _recordModalityKey)
        typing: { ...this.typing }
      };
    }

    // Track paste events on textareas
    recordPaste(e) {
      // Page-wide modality counter first: a human pasting into a login field is
      // still a human pasting, and the modality checks need to know that even
      // though the per-textarea stats deliberately do not look at that field.
      this.typing.pasteEvents++;

      if (e.target?.tagName !== 'TEXTAREA') return;

      const textareaId = e.target.id || e.target.name || 'unnamed';
      if (this.textareaStats.has(textareaId)) {
        this.textareaStats.get(textareaId).pasteCount++;
      }
    }
  }

  // One analyzer per set of mounted widgets; release every listener on teardown.
  let globalFormAnalyzer = null;
  let formAnalyzerUsers = 0;
  function getFormAnalyzer() {
    if (!globalFormAnalyzer) globalFormAnalyzer = new FormAnalyzer();
    return globalFormAnalyzer;
  }
  function acquireFormAnalyzer() {
    formAnalyzerUsers++;
    return getFormAnalyzer();
  }
  function releaseFormAnalyzer() {
    if (formAnalyzerUsers > 0 && --formAnalyzerUsers === 0) {
      globalFormAnalyzer.destroy();
      globalFormAnalyzer = null;
    }
  }

  // ============================================================
  // Environmental Signal Collector
  // ============================================================

  class EnvironmentalCollector {
    collect() {
      return {
        // Comprehensive automation detection
        webdriver: this._detectWebdriver(),
        automationFlags: this._getAutomationFlags(),
        cdp: this._detectCDP(),
        cdpRuntime: this._detectCDPRuntime(),
        playwright: this._detectPlaywright(),
        stealthArtifacts: this._detectStealthArtifacts(),

        // Browser fingerprints
        canvasHash: this._getCanvasHash(),
        webglInfo: this._getWebGLInfo(),
        audioInfo: this._getAudioInfo(),

        // Headless detection
        headlessIndicators: this._getHeadlessIndicators(),

        // System info
        screen: this._getScreenInfo(),
        navigator: this._getNavigatorInfo(),

        // Timing fingerprints
        jsExecutionTime: this._measureJSExecution(),

        // Advanced fingerprint detections
        mathFingerprint: this._getMathFingerprint(),
        errorFingerprint: this._getErrorFingerprint(),
        engineProbes: this._getEngineProbes(),
        domRectFingerprint: this._getDOMRectFingerprint(),
        cssMediaQueries: this._getCSSMediaQueries(),
        permissionsInfo: this._getPermissionsInfo(),
        fontsInfo: this._getFontsInfo(),
        animationConsistency: this._checkAnimationConsistency(),
      };
    }

    // Experimental only. Keep the compact measurements separate from every
    // production detector. A supported Camoufox configuration removes this
    // finite/infinite timing contradiction; it is not a browser identity.
    _checkAnimationConsistency() {
      const measure = (doc) => {
        let element;
        try {
          if (!doc?.body || typeof doc.defaultView?.Element?.prototype.animate !== 'function') {
            return { status: 'unsupported' };
          }
          element = doc.createElement('div');
          element.style.cssText = 'position:fixed;left:-10000px;visibility:hidden;pointer-events:none';
          doc.body.append(element);
          const specified = [];
          const durations = [];
          for (const iterations of [1, 3, Infinity]) {
            const animation = element.animate([{ opacity: 0.2 }, { opacity: 0.8 }], {
              duration: 1000, iterations, fill: 'both', easing: 'linear',
            });
            try {
              animation.pause();
              specified.push(animation.effect.getTiming().duration);
              durations.push([0, 250, 500, 750].map((time) => {
                animation.currentTime = time;
                return animation.effect.getComputedTiming().duration;
              }));
            } finally { animation.cancel(); }
          }
          return { status: 'ok', specified, durations };
        } catch { return { status: 'error' }; }
        finally { element?.remove(); }
      };
      const result = { version: 1, main: measure(document), iframe: { status: 'unsupported' } };
      let frame;
      try {
        if (!document.body) return result;
        frame = document.createElement('iframe');
        frame.setAttribute('aria-hidden', 'true');
        frame.tabIndex = -1;
        frame.style.cssText = 'position:fixed;left:-10000px;width:1px;height:1px;visibility:hidden;pointer-events:none';
        // The initial same-origin about:blank document needs no script, URL,
        // network request, or load-event wait. Unavailable contexts are neutral.
        document.body.append(frame);
        result.iframe = measure(frame.contentDocument);
      } catch { result.iframe = { status: 'error' }; }
      finally { frame?.remove(); }
      return result;
    }

    // Async detections collected separately
    async collectAsync() {
      const [speechInfo, webrtcInfo, workerConsistency, permissionProbe] = await Promise.all([
        this._getSpeechInfo(),
        this._getWebRTCInfo(),
        this._checkWorkerConsistency(),
        this._checkPermissionContradiction()
      ]);
      return { speechInfo, webrtcInfo, workerConsistency, permissionProbe };
    }

    _detectWebdriver() {
      return !!(
        navigator.webdriver ||
        window.document.__webdriver_evaluate ||
        window.document.__selenium_evaluate ||
        window.document.__webdriver_script_fn ||
        window.document.__webdriver_script_func ||
        window.document.__webdriver_script_function ||
        window.document['$cdc_asdjflasutopfhvcZLmcfl_'] ||
        window.document['$wdc_'] ||
        window['_Selenium_IDE_Recorder'] ||
        window['_phantom'] ||
        window['__nightmare'] ||
        window.callPhantom ||
        window._phantom
      );
    }

    _getAutomationFlags() {
      return {
        // Core automation
        webdriver: !!navigator.webdriver,
        domAutomation: !!window.domAutomation,
        domAutomationController: !!window.domAutomationController,

        // Selenium
        _selenium: !!window._selenium,
        __webdriver_script_fn: !!window.__webdriver_script_fn,
        __driver_evaluate: !!window.__driver_evaluate,
        __webdriver_evaluate: !!window.__webdriver_evaluate,
        __fxdriver_evaluate: !!window.__fxdriver_evaluate,
        __driver_unwrapped: !!window.__driver_unwrapped,
        __webdriver_unwrapped: !!window.__webdriver_unwrapped,
        __fxdriver_unwrapped: !!window.__fxdriver_unwrapped,
        _Selenium_IDE_Recorder: !!window._Selenium_IDE_Recorder,
        calledSelenium: !!window.calledSelenium,
        $chrome_asyncScriptInfo: !!window.$chrome_asyncScriptInfo,
        $cdc_asdjflasutopfhvcZLmcfl_: !!window.$cdc_asdjflasutopfhvcZLmcfl_,

        // PhantomJS
        _phantom: !!window._phantom,
        callPhantom: !!window.callPhantom,

        // Nightmare
        __nightmare: !!window.__nightmare,

        // Watir
        __lastWatirAlert: !!window.__lastWatirAlert,
        __lastWatirConfirm: !!window.__lastWatirConfirm,
        __lastWatirPrompt: !!window.__lastWatirPrompt,

        // Browser properties
        plugins: navigator.plugins ? navigator.plugins.length : 0,
        languages: navigator.languages && navigator.languages.length > 0,
        mimeTypes: navigator.mimeTypes ? navigator.mimeTypes.length : 0,
        cookieEnabled: navigator.cookieEnabled,
        doNotTrack: navigator.doNotTrack,

        // Chrome specific
        chrome: !!window.chrome,
        chromeRuntime: !!(window.chrome && window.chrome.runtime && window.chrome.runtime.id),

        // Permissions API
        permissionsAPI: !!navigator.permissions
      };
    }

    _detectPlaywright() {
      try {
        const signals = [];

        // Playwright names its page globals after itself. Its shorter names are
        // listed in full, because a bare __pw prefix also matches ordinary
        // web-app globals such as __pwaInstall.
        const pwKeys = Object.getOwnPropertyNames(window).filter(k =>
          k.startsWith('__playwright') ||
          /^__pw(?:_manual|_resume|Clock|InitScripts|WebAuthnBinding|WebAuthnInstalled|WebSocketBinding|WebSocketDispatch|WebViewInput)$/.test(k)
        );
        if (pwKeys.length > 0) signals.push('playwright_globals');

        // Check if navigator.webdriver was deleted.
        //
        // Deletion is deliberate tampering: the property is defined on
        // Navigator.prototype in every current browser, so its absence cannot
        // happen by accident.
        //
        // What is NOT checked here any more is whether the descriptor is
        // *configurable*. That was reported as `webdriver_configurable` and
        // treated as an automation artifact, and it is not one — WebIDL defines
        // the attribute as configurable, so an ordinary browser reports exactly
        // what a patched one does. Measured in Chrome 150 with
        // navigator.webdriver === false: descriptor present, configurable true.
        const proto = Object.getPrototypeOf(navigator);
        const desc = Object.getOwnPropertyDescriptor(proto, 'webdriver');
        if (!desc) {
          signals.push('webdriver_deleted');
        }

        // chrome.runtime is NOT checked either, for the same reason. It is only
        // exposed to a page when an extension declares externally_connectable
        // matching it, so on an ordinary site an ordinary Chrome has no
        // chrome.runtime at all. Measured in Chrome 150: window.chrome present,
        // chrome.runtime absent, on a page with no such extension.
        //
        // Both checks fired together on genuine browsers, which is the worst
        // shape a signal can have: common, correlated, and confidently wrong.

        return { detected: signals.length > 0, signals };
      } catch (e) {
        return { detected: false, signals: [] };
      }
    }

    // Detect stealth-automation patch artifacts. A genuine browser keeps its
    // built-in functions native and internally consistent. Anti-detection
    // tooling (puppeteer-extra-stealth, patchright, etc.) overrides natives to
    // spoof fingerprints and then hides the overrides — leaving traces a real
    // user never produces. Returns a list of signal strings; the server scores
    // only the false-positive-safe ones (see server detectStealthArtifacts).
    _detectStealthArtifacts() {
      const signals = [];
      try {
        // Pristine reference to the native toString. Used to stringify other
        // functions so a patched Function.prototype.toString can't mask them.
        const fnToString = Function.prototype.toString;
        const isNative = (fn) => {
          if (typeof fn !== 'function') return true; // not a function: ignore
          try {
            return /\{\s*\[native code\]\s*\}/.test(fnToString.call(fn));
          } catch (e) {
            // A throwing toString is itself anomalous, but be conservative.
            return true;
          }
        };

        // 1. FP-SAFE: Function.prototype.toString itself must be native.
        //    Stealth tooling proxies it to make its other overrides look native
        //    — essentially the signature move of anti-detection frameworks.
        //    Real browsers (and privacy extensions) leave it untouched.
        if (!isNative(fnToString)) signals.push('tostring_proxied');

        // 2. Observability only (NOT scored server-side): native functions that
        //    stealth tooling commonly overrides. Legitimate privacy/anti-
        //    fingerprint extensions also patch some of these (canvas/webgl), so
        //    they are collected for analysis but never affect the verdict.
        const watched = {
          'permissions_query': navigator.permissions && navigator.permissions.query,
          'webgl_getparameter': typeof WebGLRenderingContext !== 'undefined' && WebGLRenderingContext.prototype.getParameter,
          'canvas_todataurl': typeof HTMLCanvasElement !== 'undefined' && HTMLCanvasElement.prototype.toDataURL,
        };
        for (const name in watched) {
          const fn = watched[name];
          if (fn && !isNative(fn)) signals.push('patched_' + name);
        }
      } catch (e) {
        // Never let collection throw.
      }
      return { signals };
    }

    // FP-SAFE permission-state contradiction. In a real browser, when
    // Notification.permission is "denied" the Permissions API must also report
    // "denied". Headless/stealth Chromium classically reports "denied" while the
    // Permissions API still says "prompt" (or stealth tooling patches query to
    // paper over it but misses an edge) — a state a genuine browser can't reach.
    async _checkPermissionContradiction() {
      try {
        if (typeof Notification === 'undefined' || !navigator.permissions || !navigator.permissions.query) {
          return { supported: false };
        }
        const notif = Notification.permission;
        let queryState = null;
        try {
          const status = await navigator.permissions.query({ name: 'notifications' });
          queryState = status && status.state;
        } catch (e) {
          return { supported: false };
        }
        const contradiction = notif === 'denied' && queryState === 'prompt';
        return { supported: true, notificationPermission: notif, queryState, contradiction };
      } catch (e) {
        return { supported: false };
      }
    }

    // Detect an attached CDP Runtime/DevTools console consumer. When a client
    // (DevTools, chrome.debugger, Playwright/Puppeteer over CDP) is attached and
    // consuming console output, the host eagerly serializes logged objects,
    // firing accessor traps that never fire for an ordinary visitor. Low
    // confidence server-side: a developer with DevTools open also trips this.
    _detectCDPRuntime() {
      let consoleAttached = false;
      try {
        const bait = new Error();
        Object.defineProperty(bait, 'message', {
          configurable: true,
          get() { consoleAttached = true; return ''; }
        });
        // debug level is hidden from the visible console by default, so this is
        // silent for real users while still serialized by an attached consumer.
        console.debug(bait);
      } catch (_e) {
        consoleAttached = false;
      }
      return { consoleAttached };
    }

    _detectCDP() {
      try {
        const signals = [];

        // ChromeDriver injects cdc_ prefixed properties (ChromeDriver Canary Detection)
        // These are randomly named but always start with cdc_
        const cdcKeys = Object.keys(window).filter(k => k.startsWith('cdc_'));
        if (cdcKeys.length > 0) {
          signals.push('chromedriver_cdc');
        }

        // Selenium WebDriver specific properties
        if ('__webdriver_evaluate' in window) signals.push('selenium_evaluate');
        if ('__driver_evaluate' in window) signals.push('selenium_driver_evaluate');
        if ('__webdriver_unwrapped' in window) signals.push('selenium_unwrapped');
        if ('__driver_unwrapped' in window) signals.push('selenium_driver_unwrapped');
        if ('__selenium_evaluate' in window) signals.push('selenium_direct');
        if ('__fxdriver_evaluate' in window) signals.push('firefox_driver');
        if ('__fxdriver_unwrapped' in window) signals.push('firefox_driver_unwrapped');

        // Puppeteer-specific CDP artifacts
        if ('__puppeteer_evaluation_script__' in window) signals.push('puppeteer_eval');

        // Check for CDP Runtime.evaluate artifacts
        // These appear when scripts are injected via CDP
        if (document.__webdriver_script_fn) signals.push('cdp_script_injection');

        // Check for modified navigator.webdriver getter
        // Some tools try to hide webdriver but leave traces
        try {
          const descriptor = Object.getOwnPropertyDescriptor(navigator, 'webdriver');
          if (descriptor && typeof descriptor.get === 'function') {
            const getterStr = descriptor.get.toString();
            if (getterStr.indexOf('[native code]') === -1) {
              signals.push('webdriver_getter_modified');
            }
          }
        } catch (e) {
          // Skip if can't access descriptor
        }

        return {
          detected: signals.length > 0,
          signals: signals
        };
      } catch (e) {
        return { detected: false, signals: [] };
      }
    }

    _getCanvasHash() {
      try {
        // Read the same fixed scene from two fresh canvases. Stock browsers are
        // deterministic within a page load; anti-fingerprinting tools can add
        // new noise on each readback. This remains weak evidence because Brave,
        // resistFingerprinting and privacy extensions can do that for people.
        const render = () => {
          const canvas = document.createElement('canvas');
          canvas.width = 200;
          canvas.height = 50;
          const ctx = canvas.getContext('2d');
          if (!ctx) throw new Error('2d canvas unavailable');

          ctx.textBaseline = 'top';
          ctx.font = '14px Arial';
          ctx.fillStyle = '#f60';
          ctx.fillRect(125, 1, 62, 20);
          ctx.fillStyle = '#069';
          ctx.fillText('FCaptcha', 2, 15);
          ctx.fillStyle = 'rgba(102, 204, 0, 0.7)';
          ctx.fillText('FCaptcha', 4, 17);
          return canvas.toDataURL();
        };

        const dataUrl = render();
        const repeatedDataUrl = render();
        let hash = 0;
        for (let i = 0; i < dataUrl.length; i++) {
          hash = ((hash << 5) - hash) + dataUrl.charCodeAt(i);
          hash = hash & hash;
        }
        return {
          hash: hash.toString(16),
          dataLength: dataUrl.length,
          supported: true,
          canvasStable: dataUrl === repeatedDataUrl,
        };
      } catch (e) {
        return { error: true, supported: false };
      }
    }

    _getWebGLInfo() {
      try {
        const canvas = document.createElement('canvas');
        const gl = canvas.getContext('webgl') || canvas.getContext('experimental-webgl');

        if (!gl) return { supported: false };

        const debugInfo = gl.getExtension('WEBGL_debug_renderer_info');
        const vendor = debugInfo ? gl.getParameter(debugInfo.UNMASKED_VENDOR_WEBGL) : 'unknown';
        const renderer = debugInfo ? gl.getParameter(debugInfo.UNMASKED_RENDERER_WEBGL) : 'unknown';

        const rendererLower = renderer.toLowerCase();
        const suspiciousRenderer =
          rendererLower.includes('swiftshader') ||
          rendererLower.includes('llvmpipe') ||
          rendererLower.includes('softpipe') ||
          rendererLower.includes('virtualbox') ||
          rendererLower.includes('vmware');

        return {
          supported: true,
          vendor,
          renderer,
          version: gl.getParameter(gl.VERSION),
          shadingVersion: gl.getParameter(gl.SHADING_LANGUAGE_VERSION),
          suspiciousRenderer
        };
      } catch (e) {
        return { supported: false, error: true };
      }
    }

    _getAudioInfo() {
      try {
        const AudioContext = window.AudioContext || window.webkitAudioContext;
        if (!AudioContext) return { supported: false };

        const audioCtx = new AudioContext();
        const info = {
          supported: true,
          sampleRate: audioCtx.sampleRate,
          state: audioCtx.state,
          baseLatency: audioCtx.baseLatency
        };
        audioCtx.close();
        return info;
      } catch (e) {
        return { supported: false, error: true };
      }
    }

    _getHeadlessIndicators() {
      return {
        hasOuterDimensions: window.outerWidth > 0 && window.outerHeight > 0,
        innerEqualsOuter: window.innerWidth === window.outerWidth && window.innerHeight === window.outerHeight,
        screenColorDepth: window.screen.colorDepth,
        screenPixelDepth: window.screen.pixelDepth,
        connectionType: navigator.connection ? navigator.connection.type : 'unknown',
        connectionRtt: navigator.connection ? navigator.connection.rtt : -1,
        notificationPermission: typeof Notification !== 'undefined' ? Notification.permission : 'unsupported',
        hasBattery: 'getBattery' in navigator,
        hasCredentials: 'credentials' in navigator,
        hasMediaDevices: 'mediaDevices' in navigator
      };
    }

    _getScreenInfo() {
      return {
        width: screen.width,
        height: screen.height,
        colorDepth: screen.colorDepth,
        pixelRatio: window.devicePixelRatio,
        availWidth: screen.availWidth,
        availHeight: screen.availHeight,
        innerWidth: window.innerWidth,
        innerHeight: window.innerHeight
      };
    }

    _getNavigatorInfo() {
      return {
        language: navigator.language,
        languageCount: navigator.languages?.length || 0,
        platform: navigator.platform,
        hardwareConcurrency: navigator.hardwareConcurrency,
        deviceMemory: navigator.deviceMemory,
        maxTouchPoints: navigator.maxTouchPoints || 0,
        vendor: navigator.vendor,
        userAgent: navigator.userAgent,
        timezone: Intl.DateTimeFormat().resolvedOptions().timeZone,
        timezoneOffset: new Date().getTimezoneOffset()
      };
    }

    _measureJSExecution() {
      const results = {};

      let start = performance.now();
      for (let i = 0; i < 1000; i++) {
        Math.sqrt(i) * Math.sin(i);
      }
      results.mathOps = performance.now() - start;

      start = performance.now();
      const arr = [];
      for (let i = 0; i < 1000; i++) arr.push(i);
      results.arrayOps = performance.now() - start;
      results.arrayLen = arr.length; // Ensure array is "used" to prevent optimization

      start = performance.now();
      let str = '';
      for (let i = 0; i < 100; i++) str += 'a';
      results.stringOps = performance.now() - start;

      return results;
    }

    async measureRAFConsistency() {
      return new Promise((resolve) => {
        const times = [];
        let frameCount = 0;
        const maxFrames = 10;

        function measure(timestamp) {
          times.push(timestamp);
          frameCount++;

          if (frameCount < maxFrames) {
            requestAnimationFrame(measure);
          } else {
            const deltas = [];
            for (let i = 1; i < times.length; i++) {
              deltas.push(times[i] - times[i-1]);
            }

            const mean = deltas.reduce((a, b) => a + b, 0) / deltas.length;
            const variance = deltas.reduce((sum, d) => sum + Math.pow(d - mean, 2), 0) / deltas.length;

            resolve({ avgFrameTime: mean, frameTimeVariance: variance, frames: maxFrames });
          }
        }

        requestAnimationFrame(measure);
      });
    }

    // ============================================================
    // Advanced Fingerprint Detection Methods
    // ============================================================

    /**
     * Math fingerprint - Different JS engines produce slightly different results
     * for certain math operations. Headless browsers/VMs may show inconsistencies.
     */
    _getMathFingerprint() {
      try {
        const results = {
          // These produce engine-specific results
          acos: Math.acos(0.123456789),
          acosh: Math.acosh(1e308),
          asin: Math.asin(0.123456789),
          asinh: Math.asinh(1),
          atanh: Math.atanh(0.5),
          cbrt: Math.cbrt(100),
          cosh: Math.cosh(1),
          expm1: Math.expm1(1),
          log1p: Math.log1p(10),
          sinh: Math.sinh(1),
          tan: Math.tan(-1e308),
          tanh: Math.tanh(1),
          // These can expose VM artifacts
          pow: Math.pow(Math.PI, -100),
          sin: Math.sin(Math.PI),
        };

        // Create a hash of the results
        const str = Object.values(results).map(v => String(v)).join(',');
        let hash = 0;
        for (let i = 0; i < str.length; i++) {
          hash = ((hash << 5) - hash) + str.charCodeAt(i);
          hash = hash & hash;
        }

        return {
          hash: hash.toString(16),
          // Include a few key values for cross-checking
          sinPi: results.sin,
          tanLarge: results.tan,
          supported: true
        };
      } catch (e) {
        return { supported: false, error: true };
      }
    }

    /**
     * Error fingerprint - Error message formatting varies by engine
     * Uses safe error triggers (no eval/Function) to get engine-specific messages
     */
    _getErrorFingerprint() {
      try {
        const errors = {};

        // TypeError - null property access
        try { null.foo; } catch (e) { errors.typeError = e.message; }

        // RangeError - invalid array length
        try { [].length = -1; } catch (e) { errors.rangeError = e.message; }

        // URIError - bad URI encoding
        try { decodeURIComponent('%'); } catch (e) { errors.uriError = e.message; }

        // ReferenceError - undefined variable (via indirect detection)
        try {
          const obj = {};
          obj.undefinedMethod();
        } catch (e) { errors.refTypeError = e.message; }

        // Generate hash from error messages
        const str = Object.values(errors).join('|');
        let hash = 0;
        for (let i = 0; i < str.length; i++) {
          hash = ((hash << 5) - hash) + str.charCodeAt(i);
          hash = hash & hash;
        }

        return {
          hash: hash.toString(16),
          typeError: errors.typeError,
          supported: true
        };
      } catch (e) {
        return { supported: false, error: true };
      }
    }

    /**
     * Cheap, bounded engine probes for the observe-only identity-coherence
     * measurement. No single boolean identifies an engine reliably, so the
     * servers require these to agree with the independent error/math
     * fingerprints before reporting a JavaScript-engine family.
     */
    _getEngineProbes() {
      try {
        const supports = typeof CSS !== 'undefined' && typeof CSS.supports === 'function';
        return {
          errorCaptureStackTrace: typeof Error.captureStackTrace === 'function',
          mozAppearance: supports && CSS.supports('(-moz-appearance: none)'),
          webkitTouchCallout: supports && CSS.supports('(-webkit-touch-callout: none)'),
          supported: true
        };
      } catch (e) {
        return { supported: false, error: true };
      }
    }

    /**
     * DOMRect fingerprint - Element rendering varies slightly between browsers/configs
     */
    _getDOMRectFingerprint() {
      try {
        const container = document.createElement('div');
        container.style.cssText = 'position:absolute;left:-9999px;font-size:16px;font-family:Arial,sans-serif;';

        // Test element A - simple text
        const textA = document.createElement('span');
        textA.textContent = 'FCaptcha Test String 123';
        container.appendChild(textA);

        // Test element B - styled text
        const textB = document.createElement('span');
        textB.style.cssText = 'letter-spacing:1px;word-spacing:2px;';
        textB.textContent = 'WWWW 0000';
        container.appendChild(textB);

        document.body.appendChild(container);

        const rectA = textA.getBoundingClientRect();
        const rectB = textB.getBoundingClientRect();

        // Create range for additional precision
        const range = document.createRange();
        range.selectNode(textA);
        const rangeRect = range.getBoundingClientRect();

        document.body.removeChild(container);

        // Hash the measurements
        const values = [
          rectA.width, rectA.height, rectA.x, rectA.y,
          rectB.width, rectB.height,
          rangeRect.width, rangeRect.height
        ];

        const str = values.map(v => v.toFixed(6)).join(',');
        let hash = 0;
        for (let i = 0; i < str.length; i++) {
          hash = ((hash << 5) - hash) + str.charCodeAt(i);
          hash = hash & hash;
        }

        return {
          hash: hash.toString(16),
          rectAWidth: rectA.width,
          rectBWidth: rectB.width,
          rangeWidth: rangeRect.width,
          supported: true
        };
      } catch (e) {
        return { supported: false, error: true };
      }
    }

    /**
     * CSS Media Queries - Detect screen/device characteristics
     */
    _getCSSMediaQueries() {
      try {
        const queries = {
          // Color scheme preference
          prefersColorScheme: window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light',
          prefersReducedMotion: window.matchMedia('(prefers-reduced-motion: reduce)').matches,
          prefersReducedTransparency: window.matchMedia('(prefers-reduced-transparency: reduce)').matches,
          prefersContrast: window.matchMedia('(prefers-contrast: more)').matches ? 'more' :
                          window.matchMedia('(prefers-contrast: less)').matches ? 'less' : 'no-preference',

          // Pointer capabilities (helps identify device type)
          anyHover: window.matchMedia('(any-hover: hover)').matches,
          anyPointer: window.matchMedia('(any-pointer: fine)').matches ? 'fine' :
                      window.matchMedia('(any-pointer: coarse)').matches ? 'coarse' : 'none',
          hover: window.matchMedia('(hover: hover)').matches,
          pointer: window.matchMedia('(pointer: fine)').matches ? 'fine' :
                   window.matchMedia('(pointer: coarse)').matches ? 'coarse' : 'none',

          // Display characteristics
          colorGamut: window.matchMedia('(color-gamut: p3)').matches ? 'p3' :
                      window.matchMedia('(color-gamut: srgb)').matches ? 'srgb' : 'none',
          displayMode: window.matchMedia('(display-mode: standalone)').matches ? 'standalone' :
                       window.matchMedia('(display-mode: fullscreen)').matches ? 'fullscreen' : 'browser',
          orientation: window.matchMedia('(orientation: portrait)').matches ? 'portrait' : 'landscape',

          // HDR
          dynamicRange: window.matchMedia('(dynamic-range: high)').matches ? 'high' : 'standard',

          // Forced colors (accessibility)
          forcedColors: window.matchMedia('(forced-colors: active)').matches
        };

        return { ...queries, supported: true };
      } catch (e) {
        return { supported: false, error: true };
      }
    }

    /**
     * Permissions API - Check browser permission states
     */
    _getPermissionsInfo() {
      // Sync check - async detailed check happens separately
      try {
        return {
          hasPermissionsAPI: 'permissions' in navigator,
          hasClipboard: 'clipboard' in navigator,
          hasShare: 'share' in navigator,
          hasCredentials: 'credentials' in navigator,
          hasBluetooth: 'bluetooth' in navigator,
          hasUsb: 'usb' in navigator,
          hasSerial: 'serial' in navigator,
          hasHid: 'hid' in navigator,
          hasXR: 'xr' in navigator,
          hasGeolocation: 'geolocation' in navigator,
          hasMIDI: 'requestMIDIAccess' in navigator,
          supported: true
        };
      } catch (e) {
        return { supported: false, error: true };
      }
    }

    /**
     * Font detection - Check for system fonts
     * Uses canvas-based detection (fast, doesn't require font loading)
     */
    _getFontsInfo() {
      try {
        const baseFonts = ['monospace', 'sans-serif', 'serif'];
        const testFonts = [
          // Common system fonts
          'Arial', 'Helvetica', 'Times New Roman', 'Courier New', 'Georgia',
          'Verdana', 'Trebuchet MS', 'Comic Sans MS', 'Impact', 'Lucida Console',
          // Mac fonts
          'Menlo', 'Monaco', 'SF Pro', 'Helvetica Neue',
          // Windows fonts
          'Segoe UI', 'Consolas', 'Calibri', 'Cambria',
          // Linux fonts
          'DejaVu Sans', 'Liberation Sans', 'Ubuntu', 'Cantarell',
          // CJK fonts
          'MS Gothic', 'Meiryo', 'SimHei', 'Microsoft YaHei'
        ];

        const canvas = document.createElement('canvas');
        canvas.width = 400;
        canvas.height = 40;
        const ctx = canvas.getContext('2d');

        const testString = 'mmMWWLLiiff00';
        const testSize = '72px';

        // Get baseline widths
        const baseWidths = {};
        for (const baseFont of baseFonts) {
          ctx.font = testSize + ' ' + baseFont;
          baseWidths[baseFont] = ctx.measureText(testString).width;
        }

        // Test each font against baselines
        const detectedFonts = [];
        for (const font of testFonts) {
          let detected = false;
          for (const baseFont of baseFonts) {
            ctx.font = testSize + ' "' + font + '", ' + baseFont;
            const width = ctx.measureText(testString).width;
            if (width !== baseWidths[baseFont]) {
              detected = true;
              break;
            }
          }
          if (detected) {
            detectedFonts.push(font);
          }
        }

        // Create hash of detected fonts
        const str = detectedFonts.join(',');
        let hash = 0;
        for (let i = 0; i < str.length; i++) {
          hash = ((hash << 5) - hash) + str.charCodeAt(i);
          hash = hash & hash;
        }

        return {
          hash: hash.toString(16),
          count: detectedFonts.length,
          // Only include a few key fonts to keep payload small
          hasArial: detectedFonts.includes('Arial'),
          hasTimesNewRoman: detectedFonts.includes('Times New Roman'),
          hasSegoeUI: detectedFonts.includes('Segoe UI'),
          hasSFPro: detectedFonts.includes('SF Pro'),
          hasDejaVuSans: detectedFonts.includes('DejaVu Sans'),
          // OS-coherence markers (PRD §7.3). Calibri ships with Windows/Office;
          // Menlo is macOS-only. Reported so the server can score a font list
          // that *contradicts* the claimed platform — never raw enumeration,
          // which fires on privacy extensions and minimal Linux installs.
          hasCalibri: detectedFonts.includes('Calibri'),
          hasMenlo: detectedFonts.includes('Menlo'),
          supported: true
        };
      } catch (e) {
        return { supported: false, error: true };
      }
    }

    /**
     * Speech Synthesis API - Get available voices
     * Voices are OS/browser specific and hard to spoof
     */
    async _getSpeechInfo() {
      try {
        if (!('speechSynthesis' in window)) {
          return { supported: false };
        }

        // Voices may load async
        const getVoices = () => {
          return new Promise((resolve) => {
            let voices = speechSynthesis.getVoices();
            if (voices.length > 0) {
              resolve(voices);
              return;
            }

            // Wait for voiceschanged event
            const timeout = setTimeout(() => resolve([]), 1000);
            speechSynthesis.onvoiceschanged = () => {
              clearTimeout(timeout);
              resolve(speechSynthesis.getVoices());
            };
          });
        };

        const voices = await getVoices();

        // Categorize voices
        const localVoices = voices.filter(v => v.localService);
        const defaultVoice = voices.find(v => v.default);

        // Get unique languages
        const languages = [...new Set(voices.map(v => v.lang))];

        // Create hash
        const voiceNames = voices.map(v => v.name).sort().join(',');
        let hash = 0;
        for (let i = 0; i < voiceNames.length; i++) {
          hash = ((hash << 5) - hash) + voiceNames.charCodeAt(i);
          hash = hash & hash;
        }

        return {
          hash: hash.toString(16),
          totalVoices: voices.length,
          localVoices: localVoices.length,
          languages: languages.length,
          defaultVoiceLang: defaultVoice?.lang || null,
          hasGoogleVoices: voices.some(v => v.name.includes('Google')),
          hasMicrosoftVoices: voices.some(v => v.name.includes('Microsoft')),
          hasAppleVoices: voices.some(v => v.name.includes('Samantha') || v.name.includes('Alex')),
          supported: true
        };
      } catch (e) {
        return { supported: false, error: true };
      }
    }

    /**
     * WebRTC media-device enumeration. Local IPs are not collected: browsers
     * hide host candidates behind mDNS names, so a real visitor has none to
     * report and the absence says nothing.
     */
    async _getWebRTCInfo() {
      try {
        const info = {
          supported: 'RTCPeerConnection' in window,
          mediaDevices: { supported: false }
        };

        if (!info.supported) return info;

        // Get media devices (doesn't require permission for enumeration)
        if (navigator.mediaDevices && navigator.mediaDevices.enumerateDevices) {
          try {
            const devices = await navigator.mediaDevices.enumerateDevices();
            info.mediaDevices = {
              supported: true,
              audioInputs: devices.filter(d => d.kind === 'audioinput').length,
              audioOutputs: devices.filter(d => d.kind === 'audiooutput').length,
              videoInputs: devices.filter(d => d.kind === 'videoinput').length,
              // Headless browsers typically have 0 devices
              totalDevices: devices.length
            };
          } catch (e) {
            info.mediaDevices = { supported: false, error: true };
          }
        }

        return info;
      } catch (e) {
        return { supported: false, error: true };
      }
    }

    /**
     * Worker consistency check - Compare main thread vs worker values
     * Spoofed values often don't match between contexts
     */
    async _checkWorkerConsistency() {
      let worker;
      let workerUrl;
      try {
        if (typeof Worker === 'undefined') {
          return { supported: false };
        }

        // Create inline worker
        const workerCode = `
          self.onmessage = function() {
            const data = {
              userAgent: navigator.userAgent,
              language: navigator.language,
              languages: navigator.languages ? Array.from(navigator.languages) : [],
              platform: navigator.platform,
              hardwareConcurrency: navigator.hardwareConcurrency,
              deviceMemory: navigator.deviceMemory,
              timezone: Intl.DateTimeFormat().resolvedOptions().timeZone,
              timezoneOffset: new Date().getTimezoneOffset()
            };
            self.postMessage(data);
          };
        `;

        const blob = new Blob([workerCode], { type: 'application/javascript' });
        workerUrl = URL.createObjectURL(blob);
        worker = new Worker(workerUrl);

        const workerData = await new Promise((resolve, reject) => {
          const timeout = setTimeout(() => reject(new Error('timeout')), 2000);
          worker.onmessage = (e) => {
            clearTimeout(timeout);
            resolve(e.data);
          };
          worker.onerror = () => {
            clearTimeout(timeout);
            reject(new Error('worker error'));
          };
          worker.postMessage('collect');
        });

        worker.terminate();

        // Compare with main thread values
        const mainData = {
          userAgent: navigator.userAgent,
          language: navigator.language,
          languages: navigator.languages ? Array.from(navigator.languages) : [],
          platform: navigator.platform,
          hardwareConcurrency: navigator.hardwareConcurrency,
          deviceMemory: navigator.deviceMemory,
          timezone: Intl.DateTimeFormat().resolvedOptions().timeZone,
          timezoneOffset: new Date().getTimezoneOffset()
        };

        // Check for mismatches (indicates spoofing)
        const mismatches = [];
        if (workerData.userAgent !== mainData.userAgent) mismatches.push('userAgent');
        if (workerData.language !== mainData.language) mismatches.push('language');
        if (workerData.platform !== mainData.platform) mismatches.push('platform');
        if (workerData.hardwareConcurrency !== mainData.hardwareConcurrency) mismatches.push('hardwareConcurrency');
        if (workerData.deviceMemory !== mainData.deviceMemory) mismatches.push('deviceMemory');
        if (workerData.timezone !== mainData.timezone) mismatches.push('timezone');
        if (workerData.timezoneOffset !== mainData.timezoneOffset) mismatches.push('timezoneOffset');
        if (JSON.stringify(workerData.languages) !== JSON.stringify(mainData.languages)) mismatches.push('languages');

        return {
          supported: true,
          consistent: mismatches.length === 0,
          mismatches: mismatches,
          mismatchCount: mismatches.length
        };
      } catch (e) {
        return { supported: false, error: true };
      } finally {
        if (worker) worker.terminate();
        if (workerUrl) URL.revokeObjectURL(workerUrl);
      }
    }
  }

  // ============================================================
  // Recoverable proof-of-work failures
  // ============================================================

  // A proof of work can fail through no fault of the visitor. The challenge is
  // fetched when the widget loads, and by the time it is submitted the device
  // may have changed networks (wifi to cellular, IPv4 to IPv6), left the tab
  // open past expiry, or met a server restart that dropped it. The server then
  // withholds the token and the visitor sees "Verification failed".
  //
  // The client cannot always tell which: /api/score deliberately returns no
  // detections. So any withheld proof of work gets one retry. A fresh challenge
  // is issued to, and priced for, the network the visitor is on now, so the
  // retry costs the visitor a second solve and gives a client nothing it could
  // not get by asking for a challenge itself.
  function needsFreshChallenge(result) {
    return !!result && !result.success && result.reason === 'pow_not_satisfied';
  }

  // ============================================================
  // SHA-256 Helper (main thread)
  // ============================================================

  async function sha256(message) {
    const msgBuffer = new TextEncoder().encode(message);
    const hashBuffer = await crypto.subtle.digest('SHA-256', msgBuffer);
    const hashArray = Array.from(new Uint8Array(hashBuffer));
    return hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
  }

  // ============================================================
  // Proof of Work Manager (Web Worker based)
  // ============================================================

  class PoWManager {
    constructor(serverUrl = null) {
      this.serverUrl = serverUrl;
      this.generation = 0;
      this.fetchPromise = null;
      this.fetchController = null;
      this._cancelSolve = null;
      this.workers = [];
      this.challenge = null;
      this.challengeReceivedAt = null;
      this.solution = null;
      this.solving = false;
      this.solvePromise = null;
      this.startTime = null;
    }

    // Create inline Web Worker for PoW computation.
    // Each worker scans a disjoint nonce slice via (startNonce + k*stride),
    // so N workers explore the search space N-way in parallel.
    _createWorker() {
      const workerCode = `
        async function sha256(message) {
          const msgBuffer = new TextEncoder().encode(message);
          const hashBuffer = await crypto.subtle.digest('SHA-256', msgBuffer);
          const hashArray = Array.from(new Uint8Array(hashBuffer));
          return hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
        }

        self.onmessage = async function(e) {
          const { prefix, difficulty, signalsHash, startNonce = 0, stride = 1, batchSize = 10000 } = e.data;
          const target = '0'.repeat(difficulty);
          let nonce = startNonce;
          let iterations = 0;
          const startTime = performance.now();

          // Build PoW input: include signalsHash if provided
          const inputPrefix = signalsHash ? prefix + ':' + signalsHash : prefix;

          while (true) {
            // Process in batches for better responsiveness
            for (let i = 0; i < batchSize; i++) {
              const hash = await sha256(inputPrefix + ':' + nonce);
              iterations++;

              if (hash.startsWith(target)) {
                self.postMessage({
                  found: true,
                  nonce,
                  hash,
                  iterations,
                  duration: performance.now() - startTime
                });
                return;
              }
              nonce += stride;
            }

            // Report progress every batch
            self.postMessage({
              found: false,
              progress: iterations,
              elapsed: performance.now() - startTime
            });
          }
        };
      `;

      const blob = new Blob([workerCode], { type: 'application/javascript' });
      const url = URL.createObjectURL(blob);
      try { return new Worker(url); } finally { URL.revokeObjectURL(url); }
    }

    // Pick a worker count that uses available cores without monopolizing them.
    // Half of hardwareConcurrency leaves headroom for the page itself.
    _threadCount() {
      const hc = (typeof navigator !== 'undefined' && navigator.hardwareConcurrency) || 1;
      return Math.min(4, Math.max(1, Math.floor(hc / 2)));
    }

    _terminateWorkers() {
      for (const w of this.workers) {
        try { w.terminate(); } catch (_) { /* ignore */ }
      }
      this.workers = [];
    }

    // Fetch challenge from server
    async ensureChallenge(siteKey) {
      if (this.fetchPromise) await this.fetchPromise;
      if (!this.challenge || this.solution || this.challengeExpired()) {
        await this.fetchChallenge(siteKey);
      }
      return this.challenge;
    }

    fetchChallenge(siteKey) {
      if (this.fetchPromise) return this.fetchPromise;
      const generation = this.generation;
      this.fetchPromise = this._fetchChallenge(siteKey).finally(() => {
        if (generation === this.generation) this.fetchPromise = null;
      });
      return this.fetchPromise;
    }

    async _fetchChallenge(siteKey) {
      const generation = this.generation;
      const serverUrl = this.serverUrl ?? FCaptcha.serverUrl ?? '';
      try {
        this.fetchController = new AbortController();
        // Protocol negotiation is additive. Older servers ignore the query
        // parameter and return the original v1 shape; newer servers explicitly
        // select the highest mutually supported version.
        const response = await fetch(`${serverUrl}/api/pow/challenge?siteKey=${encodeURIComponent(siteKey || 'default')}&protocolVersions=1`, {
          signal: this.fetchController.signal
        });
        if (!response.ok) {
          throw new Error('FCaptcha challenge unavailable (HTTP ' + response.status + ')');
        }
        const challenge = await response.json();
        const protocolVersion = challenge.protocolVersion == null ? 1 : Number(challenge.protocolVersion);
        if (protocolVersion !== 1) {
          throw new Error('FCaptcha challenge uses an unsupported protocol version');
        }
        if (generation !== this.generation) throw new Error('Challenge fetch cancelled');
        this.challenge = challenge;
        this.solution = null;
        // Time the wait from when the challenge arrived, not from the
        // timestamp inside it. Receipt is necessarily later than issue, so a
        // wait measured from here always clears the server's floor — and it
        // costs nothing to a client whose clock disagrees with the server's.
        this.challengeReceivedAt = Date.now();
        return this.challenge;
      } catch (e) {
        if (generation !== this.generation || e.name === 'AbortError') throw e;
        this.challenge = null;
        e.code = 'server_unavailable';
        throw e;
      }
    }

    // Whether the held challenge is at or near its expiry. A challenge with no
    // expiry stated is treated as good, since there is nothing to compare.
    //
    // expiresAt is on the server's clock. Comparing it with Date.now() meant a
    // device clock running ~5 minutes fast saw every fresh challenge as
    // expired, and the widget could never verify. When the issue time is known,
    // measure the challenge's lifetime (expiresAt - issued) from when it
    // arrived, which uses the device clock on both sides.
    challengeExpired() {
      const expiresAt = this.challenge && this.challenge.expiresAt;
      if (!expiresAt) return false;

      const issuedAt = this._challengeIssuedAt();
      if (issuedAt !== null && this.challengeReceivedAt) {
        return Date.now() >= this.challengeReceivedAt + (expiresAt - issuedAt) - CHALLENGE_REFRESH_MARGIN_MS;
      }
      return Date.now() >= expiresAt - CHALLENGE_REFRESH_MARGIN_MS;
    }

    // The server's issue time for the held challenge: an explicit numeric
    // `timestamp` when the server sends one, else the issue time every server
    // writes into the signed prefix ("<id>:<issuedAtMs>:<difficulty>"), else
    // null.
    _challengeIssuedAt() {
      const c = this.challenge;
      if (typeof c.timestamp === 'number' && isFinite(c.timestamp)) return c.timestamp;
      const parts = typeof c.prefix === 'string' ? c.prefix.split(':') : [];
      if (parts.length === 3 && /^\d+$/.test(parts[1])) {
        const issued = Number(parts[1]);
        if (issued > 0 && issued <= c.expiresAt) return issued;
      }
      return null;
    }

    // Hold a solved challenge until it is old enough for the server to accept
    // without penalty.
    //
    // The server prices a challenge by how suspicious the requesting source
    // has recently been, and the part of that price it can actually enforce is
    // wall-clock: an attacker can buy faster hardware but cannot make less time
    // pass. Waiting here is what turns that price into a short delay for an
    // ordinary visitor instead of a worse score — which matters most for
    // someone who shares an address with whatever earned the delay.
    //
    // Usually free: by the time a person has finished with the form, the wait
    // has already elapsed.
    async _awaitMinAge() {
      const minAge = Number(this.challenge && this.challenge.minAgeMs) || 0;
      if (!minAge || !this.challengeReceivedAt) return;

      // Clamp. A server that asks for an implausible delay gets a bounded one
      // rather than a page that never finishes.
      const remaining = Math.min(minAge, 30000) - (Date.now() - this.challengeReceivedAt);
      if (remaining > 0) {
        await new Promise((r) => setTimeout(r, remaining));
      }
    }

    // Start solving in background (legacy - solve without signals binding)
    async startSolving(siteKey) {
      return this._solve(siteKey, null);
    }

    // Solve with signals hash bound into PoW input
    async solveWithSignalsHash(siteKey, signalsHash, challenge = null) {
      return this._solve(siteKey, signalsHash, challenge);
    }

    async _solve(siteKey, signalsHash, boundChallenge = null) {
      if (this.solving) return this.solvePromise;

      if (boundChallenge) {
        if (this.challenge !== boundChallenge || this.challengeExpired()) {
          throw new Error('Challenge changed before solving');
        }
      } else {
        await this.ensureChallenge(siteKey);
      }
      const generation = this.generation;

      this.solving = true;
      this.startTime = performance.now();

      this.solvePromise = new Promise((resolve, reject) => {
        this._cancelSolve = () => reject(new Error('PoW cancelled'));
        const threads = this._threadCount();
        let settled = false;

        const finish = (fn, value) => {
          if (settled) return;
          settled = true;
          this._terminateWorkers();
          // Resolvers wait out the server's floor first; rejections do not,
          // since there is no solution to hold back.
          if (fn === resolve) {
            this._awaitMinAge().then(() => {
              if (generation !== this.generation) return;
              this.solving = false;
              this._cancelSolve = null;
              fn(value);
            });
            return;
          }
          this.solving = false;
          this._cancelSolve = null;
          fn(value);
        };

        for (let i = 0; i < threads; i++) {
          const worker = this._createWorker();

          worker.onmessage = (e) => {
            if (e.data.found) {
              // Report the winning worker's iteration count, not the sum across
              // workers. With N-way striding the winner has explored ~total/N
              // iterations in wall-clock time ~total/(N*rate), so the ratio
              // iterations/duration stays at the per-thread browser hash rate
              // that server-side timing detection (server.js) expects.
              this.solution = {
                challengeId: this.challenge.challengeId,
                nonce: e.data.nonce,
                hash: e.data.hash,
                iterations: e.data.iterations,
                duration: e.data.duration,
                difficulty: this.challenge.difficulty,
                signalsHash: signalsHash || null,
                local: this.challenge.local || false
              };
              finish(resolve, this.solution);
            }
            // Progress updates can be used for UI if needed
          };

          worker.onerror = (e) => {
            finish(reject, e);
          };

          worker.postMessage({
            prefix: this.challenge.prefix,
            difficulty: this.challenge.difficulty,
            signalsHash: signalsHash || null,
            startNonce: i,
            stride: threads,
            batchSize: 5000
          });

          this.workers.push(worker);
        }
      });

      return this.solvePromise;
    }

    // Wait for solution (or solve if not started)
    async getSolution(siteKey) {
      if (this.solution) return this.solution;
      if (this.solving) return this.solvePromise;
      return this.startSolving(siteKey);
    }

    // Reset for new challenge
    reset() {
      this.generation++;
      if (this.fetchController) this.fetchController.abort();
      this.fetchController = null;
      this.fetchPromise = null;
      if (this._cancelSolve) this._cancelSolve();
      this._cancelSolve = null;
      this._terminateWorkers();
      this.challenge = null;
      this.challengeReceivedAt = null;
      this.solution = null;
      this.solving = false;
      this.solvePromise = null;
    }
  }

  // ============================================================
  // Temporal Signal Collector
  // ============================================================

  class TemporalCollector {
    constructor() {
      this.pageLoadTime = performance.now();
      this.firstInteractionTime = null;
      this.powResult = null;
    }

    recordFirstInteraction() {
      if (!this.firstInteractionTime) {
        this.firstInteractionTime = performance.now();
      }
    }

    // Legacy PoW method (still works but prefer PoWManager)
    async performProofOfWork(difficulty = 4) {
      const prefix = `${Date.now()}:${Math.random().toString(36).substr(2)}`;
      const target = '0'.repeat(difficulty);
      const startTime = performance.now();
      let nonce = 0;
      let iterations = 0;

      while (true) {
        const hash = await this._sha256(`${prefix}:${nonce}`);
        iterations++;

        if (hash.startsWith(target)) {
          this.powResult = {
            prefix,
            nonce,
            hash,
            iterations,
            duration: performance.now() - startTime,
            difficulty
          };
          return this.powResult;
        }

        nonce++;

        // Yield to main thread every 1000 iterations
        if (iterations % 1000 === 0) {
          await new Promise(resolve => setTimeout(resolve, 0));
        }
      }
    }

    collect(clickTime) {
      const performanceTiming = {};
      if (performance.timing) {
        const timing = performance.timing;
        performanceTiming.dnsLookup = timing.domainLookupEnd - timing.domainLookupStart;
        performanceTiming.tcpConnection = timing.connectEnd - timing.connectStart;
        performanceTiming.serverResponse = timing.responseEnd - timing.requestStart;
        performanceTiming.domLoad = timing.domContentLoadedEventEnd - timing.navigationStart;
        performanceTiming.fullLoad = timing.loadEventEnd - timing.navigationStart;
      }

      return {
        pageLoadToFirstInteraction: this.firstInteractionTime ?
          this.firstInteractionTime - this.pageLoadTime : null,
        firstInteractionToClick: this.firstInteractionTime && clickTime ?
          clickTime - this.firstInteractionTime : null,
        totalSessionTime: performance.now() - this.pageLoadTime,
        performanceTiming,
        pow: this.powResult
      };
    }

    async _sha256(message) {
      const msgBuffer = new TextEncoder().encode(message);
      const hashBuffer = await crypto.subtle.digest('SHA-256', msgBuffer);
      const hashArray = Array.from(new Uint8Array(hashBuffer));
      return hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
    }
  }

  // ============================================================
  // Checkbox Widget
  // ============================================================

  class CaptchaWidget {
    constructor(container, options) {
      this.container = typeof container === 'string' ?
        document.getElementById(container) : container;

      this.options = Object.assign({
        siteKey: null,
        theme: 'light',
        size: 'normal',
        // null means detect: data-lang, then <html lang>, then navigator.
        lang: null,
        // Per-key overrides, for a language we do not ship or a wording an
        // integrator would rather phrase differently.
        strings: null,
        callback: null,
        errorCallback: null,
        expiredCallback: null,
        // A hidden input carrying the token, so a widget inside a <form>
        // submits with it and needs no callback (as Turnstile does).
        responseField: true,
        responseFieldName: 'fcaptcha_token',
        powDifficulty: 4
      }, options);

      this.lang = detectLanguage(this.options.lang || FCaptcha.lang, this.container);
      this.strings = buildStrings(this.lang, this.options.strings);
      this.rtl = RTL_LANGUAGES.has(this.lang.split('-')[0]);

      this.id = 'fcaptcha_' + Math.random().toString(36).substr(2, 9);
      this.behavioral = new BehavioralCollector();
      this.environmental = new EnvironmentalCollector();
      this.temporal = new TemporalCollector();
      this.sensor = new SensorCollector();
      this.powManager = new PoWManager();
      this.token = null;
      this.verified = false;

      this.destroyed = false;
      this._listenerController = new AbortController();
      this.formAnalyzer = acquireFormAnalyzer();
      this._init();
    }

    _init() {
      this._createWidget();
      this._createResponseField();
      this._attachListeners();
      // Fetch challenge eagerly but defer solving until signals are collected
      this._fetchChallenge();
    }

    async _fetchChallenge() {
      try {
        await this.powManager.fetchChallenge(this.options.siteKey);
      } catch (e) {
        console.warn('PoW challenge fetch failed:', e);
      }
    }

    // Skipped when the form already has a field of that name, which is how
    // integrations wired the token before this existed: two same-named fields
    // post as an array on most backends, and the callback-filled one would
    // then sit beside an empty duplicate.
    _createResponseField() {
      this.responseInput = null;
      if (this.options.responseField === false) return;
      const name = this.options.responseFieldName || 'fcaptcha_token';
      const form = this.container.closest('form');
      if (form && Array.from(form.elements).some(el => el.name === name)) return;
      const input = document.createElement('input');
      input.type = 'hidden';
      input.name = name;
      this.container.appendChild(input);
      this.responseInput = input;
    }

    _createWidget() {
      const isDark = this.options.theme === 'dark';

      this.container.innerHTML = `
        <div class="fcaptcha-widget ${isDark ? 'fcaptcha-dark' : ''}" id="${this.id}"
             lang="${this.lang}"${this.rtl ? ' dir="rtl"' : ''}>
          <style>
            .fcaptcha-widget[dir="rtl"] { flex-direction: row-reverse; }
            .fcaptcha-widget[dir="rtl"] .fcaptcha-branding { align-items: flex-start; }
            .fcaptcha-widget {
              font-family: 'IBM Plex Sans', -apple-system, BlinkMacSystemFont, sans-serif;
              background: ${isDark ? '#1e1e1e' : '#fafafa'};
              border: 1px solid ${isDark ? '#424242' : '#d3d3d3'};
              border-radius: 6px;
              padding: 12px 16px;
              display: inline-flex;
              align-items: center;
              gap: 12px;
              min-width: 280px;
              box-sizing: border-box;
              user-select: none;
            }
            /*
              Colours below are chosen from measured contrast ratios, not by eye.
              WCAG 2.2 AA wants 4.5:1 for text and 3:1 for the visual boundary of
              a control (SC 1.4.3, 1.4.11), and the previous palette missed on
              seven counts — the checkbox border itself was 1.72:1, so the edge of
              the control a person has to find and click was the worst offender.
              Ratios are in the comments so the next person changing a colour can
              check rather than guess.
            */
            .fcaptcha-checkbox {
              width: 24px;                                    /* SC 2.5.8 minimum */
              height: 24px;
              border: 2px solid ${isDark ? '#8a8a8a' : '#767676'};  /* 4.83:1 / 4.35:1 */
              border-radius: 4px;
              cursor: pointer;
              display: flex;
              align-items: center;
              justify-content: center;
              background: ${isDark ? '#252525' : '#fff'};
              transition: all 0.15s ease;
              flex-shrink: 0;
            }
            .fcaptcha-checkbox:hover { border-color: ${isDark ? '#00bcd4' : '#00838f'}; }
            .fcaptcha-checkbox.loading { border-color: ${isDark ? '#00bcd4' : '#00838f'}; }
            /*
              Focus indication, drawn two ways on purpose (SC 2.4.7).
              
              This widget is injected into someone else's page, and a host
              stylesheet doing a global outline reset — commonly with !important —
              wins the cascade and leaves a keyboard user with nothing to see. A
              test asserts exactly that scenario, and an outline alone failed it.
              
              box-shadow is the robust half: an outline reset cannot remove it.
              outline is the accessible half: Windows High Contrast and other
              forced-colors modes drop box-shadow but honour outline. Neither
              covers both cases, so both are set.
            */
            .fcaptcha-checkbox:focus-visible {
              outline: 3px solid ${isDark ? '#8ab4f8' : '#1a56db'};
              outline-offset: 2px;
              box-shadow: 0 0 0 3px ${isDark ? '#8ab4f8' : '#1a56db'};
            }
            /* Fallback for browsers without :focus-visible. */
            .fcaptcha-checkbox:focus {
              outline: 3px solid ${isDark ? '#8ab4f8' : '#1a56db'};
              outline-offset: 2px;
              box-shadow: 0 0 0 3px ${isDark ? '#8ab4f8' : '#1a56db'};
            }
            .fcaptcha-checkbox:focus:not(:focus-visible) { outline: none; box-shadow: none; }
            .fcaptcha-checkbox.verified {
              background: #2e7d32;                            /* 4.91:1 vs surface */
              border-color: #2e7d32;
            }
            .fcaptcha-checkbox.failed {
              background: #c62828;                            /* 5.39:1 vs surface */
              border-color: #c62828;
            }
            .fcaptcha-spinner {
              width: 16px;
              height: 16px;
              border: 2px solid ${isDark ? '#555' : '#e0e0e0'};
              border-top-color: ${isDark ? '#00bcd4' : '#00838f'};
              border-radius: 50%;
              animation: fcaptcha-spin 0.8s linear infinite;
            }
            @keyframes fcaptcha-spin { to { transform: rotate(360deg); } }
            /*
              A continuously spinning element is exactly what someone with a
              vestibular disorder turns this setting on to avoid. The spinner
              still marks the busy state, it just stops moving.
            */
            @media (prefers-reduced-motion: reduce) {
              .fcaptcha-spinner { animation: none; }
              .fcaptcha-checkbox { transition: none; }
            }
            /* white on #2e7d32 = 5.13:1, on #c62828 = 5.62:1 */
            .fcaptcha-checkmark { display: none; color: #fff; font-size: 14px; font-weight: bold; }
            .fcaptcha-checkbox.verified .fcaptcha-checkmark { display: block; }
            .fcaptcha-x { display: none; color: #fff; font-size: 14px; font-weight: bold; }
            .fcaptcha-checkbox.failed .fcaptcha-x { display: block; }
            .fcaptcha-label { color: ${isDark ? '#e0e0e0' : '#555'}; font-size: 14px; flex-grow: 1; }
            .fcaptcha-branding {
              display: flex; flex-direction: column; align-items: flex-end; gap: 2px; flex-shrink: 0;
            }
            /* 5.63:1 light / 4.61:1 dark */
            .fcaptcha-brand {
              font-size: 11px; font-weight: 600; letter-spacing: 0.5px;
              color: ${isDark ? '#ff2a6d' : '#c2185b'};
            }
            /* 5.11:1 light / 6.45:1 dark */
            .fcaptcha-logo { font-size: 9px; font-weight: 500; color: ${isDark ? '#a1a1a1' : '#6b6b6b'}; }
          </style>
          <div class="fcaptcha-checkbox" role="checkbox" aria-checked="false" tabindex="0"
               aria-labelledby="${this.id}-label">
            <div class="fcaptcha-spinner" style="display: none;" aria-hidden="true"></div>
            <span class="fcaptcha-checkmark" aria-hidden="true">✓</span>
            <span class="fcaptcha-x" aria-hidden="true">✕</span>
          </div>
          <!--
            aria-labelledby, because the label is a sibling rather than a
            wrapping <label>: without it the control announced as "checkbox, not
            checked" with no name at all.

            aria-live, because every state this widget has — verifying, verified,
            failed — is communicated by swapping this text. A sighted user sees
            the change; without a live region nobody else is told.
          -->
          <span class="fcaptcha-label" id="${this.id}-label" aria-live="polite">${escapeHtml(this.strings.label)}</span>
          <div class="fcaptcha-branding">
            <span class="fcaptcha-brand">WebDecoy</span>
            <span class="fcaptcha-logo">FCaptcha</span>
          </div>
        </div>
      `;

      this.checkbox = this.container.querySelector('.fcaptcha-checkbox');
      this.spinner = this.container.querySelector('.fcaptcha-spinner');
      this.label = this.container.querySelector('.fcaptcha-label');
    }

    _attachListeners() {
      // Global tracking
      document.addEventListener('mousemove', (e) => this.behavioral.recordMouseMove(e), { passive: true, signal: this._listenerController.signal });
      document.addEventListener('mousedown', (e) => this.behavioral.recordMouseDown(e), { passive: true, signal: this._listenerController.signal });
      document.addEventListener('mouseup', (e) => this.behavioral.recordMouseUp(e), { passive: true, signal: this._listenerController.signal });
      document.addEventListener('scroll', (e) => this.behavioral.recordScroll(e), { passive: true, signal: this._listenerController.signal });
      document.addEventListener('keydown', (e) => this.behavioral.recordKeyEvent(e), { passive: true, signal: this._listenerController.signal });
      document.addEventListener('keyup', (e) => this.behavioral.recordKeyEvent(e), { passive: true, signal: this._listenerController.signal });
      document.addEventListener('touchstart', (e) => this.behavioral.recordTouch(e), { passive: true, signal: this._listenerController.signal });
      document.addEventListener('touchmove', (e) => this.behavioral.recordTouch(e), { passive: true, signal: this._listenerController.signal });
      document.addEventListener('pointermove', (e) => this.behavioral.recordPointer(e), { passive: true, signal: this._listenerController.signal });
      document.addEventListener('pointerdown', (e) => this.behavioral.recordPointer(e), { passive: true, signal: this._listenerController.signal });
      document.addEventListener('pointerup', (e) => this.behavioral.recordPointer(e), { passive: true, signal: this._listenerController.signal });
      document.addEventListener('focus', (e) => this.behavioral.recordFocus(e), { passive: true, capture: true, signal: this._listenerController.signal });
      document.addEventListener('blur', (e) => this.behavioral.recordFocus(e), { passive: true, capture: true, signal: this._listenerController.signal });

      // Passive device sensors (no permission request; absence treated as neutral server-side)
      this.sensor.attach();

      // First interaction
      const recordFirst = () => this.temporal.recordFirstInteraction();
      document.addEventListener('mousemove', recordFirst, { once: true, signal: this._listenerController.signal });
      document.addEventListener('touchstart', recordFirst, { once: true, signal: this._listenerController.signal });
      document.addEventListener('keydown', recordFirst, { once: true, signal: this._listenerController.signal });

      // Checkbox click
      this.checkbox.addEventListener('click', (e) => this._handleClick(e), { signal: this._listenerController.signal });
      this.checkbox.addEventListener('keydown', (e) => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          this._handleClick(e);
        }
      }, { signal: this._listenerController.signal });
    }

    async _handleClick(e) {
      if (this.destroyed || this.verified || this.checkbox.classList.contains('loading')) return;

      const clickTime = performance.now();
      const rect = this.checkbox.getBoundingClientRect();

      this.checkbox.classList.add('loading');
      this.spinner.style.display = 'block';
      this.label.textContent = this.strings.verifying;

      try {
        // Step 1: Collect all signals (sync and async in parallel)
        const behavioralData = this.behavioral.analyze();
        const clickData = this.behavioral.analyzeClick(e.clientX, e.clientY, rect);
        const envData = this.environmental.collect();

        const [rafData, asyncEnvData] = await Promise.all([
          this.environmental.measureRAFConsistency(),
          this.environmental.collectAsync()
        ]);

        // Collect temporal data WITHOUT pow timing (not yet solved)
        const temporalData = this.temporal.collect(clickTime);

        const formAnalysis = this.formAnalyzer.analyze();

        // Retry once with a fresh challenge when the first could not be
        // honoured for a reason outside the visitor's control.
        let result;
        for (let attempt = 0; ; attempt++) {
          if (this.destroyed) return;
          const challenge = await this.powManager.ensureChallenge(this.options.siteKey);
          if (this.destroyed) return;

          // Step 2: Build signals object (without pow timing)
          const sensorData = this.sensor.analyze();
          const signals = {
            behavioral: { ...behavioralData, ...clickData },
            environmental: { ...envData, rafConsistency: rafData, ...asyncEnvData, sensor: sensorData },
            temporal: temporalData,
            formAnalysis: formAnalysis,
            meta: {
              widgetId: this.id,
              siteKey: this.options.siteKey,
              challengeNonce: challenge.nonce || null,
              timestamp: Date.now(),
              userAgent: navigator.userAgent,
              screenSize: `${screen.width}x${screen.height}`,
              viewportSize: `${window.innerWidth}x${window.innerHeight}`,
              timezone: Intl.DateTimeFormat().resolvedOptions().timeZone
            }
          };

          // Step 3: Serialize and hash signals for PoW binding
          const signalsJson = JSON.stringify(signals);
          const signalsHash = await sha256(signalsJson);

          // Step 4: Solve PoW with signalsHash bound
          const powSolution = await this.powManager.solveWithSignalsHash(this.options.siteKey, signalsHash, challenge);

          // Step 5: Build powTiming separately (not part of committed signals)
          const powTiming = {
            duration: powSolution.duration,
            iterations: powSolution.iterations,
            difficulty: powSolution.difficulty
          };

          // Step 6: Submit with signals, signalsJson, signalsHash, and powTiming
          result = await this._verify(signals, powSolution, signalsJson, signalsHash, powTiming);
          if (attempt === 0 && needsFreshChallenge(result)) continue;
          break;
        }

        if (result.success) {
          this._showSuccess(result.token);
        } else {
          this._showFailure(result.message);
        }
      } catch (error) {
        console.error('FCaptcha error:', error);
        this._showFailure(this.strings.retry);
      }
    }

    async _verify(signals, powSolution = null, signalsJson = null, signalsHash = null, powTiming = null) {
      try {
        const response = await fetch(FCaptcha.serverUrl + '/api/verify', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            siteKey: this.options.siteKey,
            signals,
            signalsJson: signalsJson || null,
            powSolution: powSolution ? {
              challengeId: powSolution.challengeId,
              nonce: powSolution.nonce,
              hash: powSolution.hash,
              signalsHash: signalsHash || null
            } : null,
            powTiming: powTiming || null
          })
        });
        if (!response.ok) throw new Error('FCaptcha verification unavailable (HTTP ' + response.status + ')');
        const result = await response.json();
        if (result.success && (typeof result.token !== 'string' || !result.token)) throw new Error('FCaptcha returned no token');
        return result;
      } catch (error) {
        error.code = 'server_unavailable';
        throw error;
      }
    }

    _showSuccess(token) {
      if (this.destroyed) return;
      this.verified = true;
      this.token = token;
      this.checkbox.classList.remove('loading');
      this.checkbox.classList.add('verified');
      this.checkbox.setAttribute('aria-checked', 'true');
      this.spinner.style.display = 'none';
      this.label.textContent = this.strings.verified;

      this._armTokenExpiry();

      if (this.responseInput) this.responseInput.value = token;
      if (this.options.callback) this.options.callback(token);
      this.container.dispatchEvent(new CustomEvent('fcaptcha:verified', { detail: { token } }));
    }

    // A token is only good for TOKEN_LIFETIME_MS server-side. Until now the
    // widget kept showing "verified" past that point and expiredCallback — a
    // documented option since the first release — was never called, so a form
    // left open for five minutes failed on submit with nothing to react to.
    _armTokenExpiry() {
      this._clearTokenExpiry();
      this._expiryTimer = setTimeout(() => {
        this._expiryTimer = null;
        if (!this.verified) return;
        this.reset();
        if (this.options.expiredCallback) this.options.expiredCallback();
        this.container.dispatchEvent(new CustomEvent('fcaptcha:expired'));
      }, Math.max(1000, TOKEN_LIFETIME_MS - TOKEN_EXPIRY_MARGIN_MS));
    }

    _clearTokenExpiry() {
      if (this._expiryTimer) {
        clearTimeout(this._expiryTimer);
        this._expiryTimer = null;
      }
    }

    _showFailure(message) {
      if (this.destroyed) return;
      this.checkbox.classList.remove('loading');
      this.checkbox.classList.add('failed');
      this.spinner.style.display = 'none';
      // A refused verification carries no message: all three servers answer
      // with success:false and no `message` field, so this is undefined on the
      // most common failure path. Resolve it once so the label and the
      // integrator's errorCallback get the same localized string, rather than
      // the callback being handed undefined.
      const reason = message || this.strings.failed;
      this.label.textContent = reason;

      if (this.options.errorCallback) this.options.errorCallback(reason);

      // The challenge that produced this attempt is spent either way — the
      // server has seen its solution, or it refused one it no longer holds — so
      // clicking again with the same one fails again. Line up a fresh challenge
      // now, while the label counts down, so the retry has one to work with.
      this.powManager.reset();
      this._fetchChallenge();

      clearTimeout(this._failureTimer);
      this._failureTimer = setTimeout(() => {
        this.checkbox.classList.remove('failed');
        this.label.textContent = this.strings.label;
      }, 3000);
    }

    destroy() {
      if (this.destroyed) return;
      this.destroyed = true;
      releaseFormAnalyzer();
      this._listenerController.abort();
      this.sensor.detach();
      this.powManager.reset();
      this._clearTokenExpiry();
      clearTimeout(this._failureTimer);
      FCaptcha.widgets.delete(this.id);
      this.container.innerHTML = '';
    }

    getToken() { return this.token; }

    reset() {
      if (this.destroyed) return;
      clearTimeout(this._failureTimer);
      this._clearTokenExpiry();
      this.verified = false;
      this.token = null;
      if (this.responseInput) this.responseInput.value = '';
      this.behavioral = new BehavioralCollector();
      this.temporal = new TemporalCollector();
      if (this.sensor) this.sensor.detach();
      this.sensor = new SensorCollector();
      this.sensor.attach();
      this.powManager.reset();
      this.checkbox.classList.remove('verified', 'failed', 'loading');
      this.checkbox.setAttribute('aria-checked', 'false');
      this.spinner.style.display = 'none';
      this.label.textContent = this.strings.label;
      // Fetch new challenge in background
      this._fetchChallenge();
    }
  }

  // ============================================================
  // Invisible Mode (Zero-Click)
  // ============================================================

  class InvisibleSession {
    constructor(options) {
      this.options = Object.assign({
        siteKey: null,
        serverUrl: null,
        minCollectionTime: 2000,
        autoScore: true,
        scoreThreshold: 0.5,
        powDifficulty: 3
      }, options);

      this.id = 'fcaptcha_inv_' + Math.random().toString(36).substr(2, 9);
      this.behavioral = new BehavioralCollector();
      this.environmental = new EnvironmentalCollector();
      this.temporal = new TemporalCollector();
      this.sensor = new SensorCollector();
      this.powManager = new PoWManager(this.options.serverUrl);
      this.startTime = Date.now();
      this.lastScore = null;
      this.listeners = [];

      this.destroyed = false;
      this._listenerController = new AbortController();
      this.formAnalyzer = acquireFormAnalyzer();
      this._init();
    }

    _init() {
      this._attachListeners();

      const recordFirst = () => this.temporal.recordFirstInteraction();
      document.addEventListener('mousemove', recordFirst, { once: true, signal: this._listenerController.signal });
      document.addEventListener('touchstart', recordFirst, { once: true, signal: this._listenerController.signal });
      document.addEventListener('keydown', recordFirst, { once: true, signal: this._listenerController.signal });
      document.addEventListener('scroll', recordFirst, { once: true, signal: this._listenerController.signal });

      if (this.options.autoScore) this._attachToForms();

      // Fetch challenge eagerly but defer solving until signals are collected
      this._fetchChallenge();
    }

    async _fetchChallenge() {
      try {
        await this.powManager.fetchChallenge(this.options.siteKey);
      } catch (e) {
        console.warn('PoW challenge fetch failed:', e);
      }
    }

    _attachListeners() {
      const handlers = {
        mousemove: (e) => this.behavioral.recordMouseMove(e),
        mousedown: (e) => this.behavioral.recordMouseDown(e),
        mouseup: (e) => this.behavioral.recordMouseUp(e),
        scroll: (e) => this.behavioral.recordScroll(e),
        keydown: (e) => this.behavioral.recordKeyEvent(e),
        keyup: (e) => this.behavioral.recordKeyEvent(e),
        touchmove: (e) => this.behavioral.recordTouch(e),
        touchstart: (e) => this.behavioral.recordTouch(e),
        pointermove: (e) => this.behavioral.recordPointer(e),
        pointerdown: (e) => this.behavioral.recordPointer(e),
        pointerup: (e) => this.behavioral.recordPointer(e),
        focus: (e) => this.behavioral.recordFocus(e),
        blur: (e) => this.behavioral.recordFocus(e)
      };

      for (const [event, handler] of Object.entries(handlers)) {
        const opts = event === 'focus' || event === 'blur' ?
          { passive: true, capture: true, signal: this._listenerController.signal } : { passive: true, signal: this._listenerController.signal };
        document.addEventListener(event, handler, opts);
        this.listeners.push({ event, handler, opts });
      }

      // Passive device sensors (no permission request)
      this.sensor.attach();
    }

    _attachToForms() {
      const approved = new WeakSet();
      document.addEventListener('submit', async (e) => {
        const form = e.target;
        if (approved.has(form)) return;
        if (form.dataset.fcaptchaIgnore) return;

        let tokenField = form.querySelector('input[name="fcaptcha_token"]');
        if (!tokenField) {
          tokenField = document.createElement('input');
          tokenField.type = 'hidden';
          tokenField.name = 'fcaptcha_token';
          form.appendChild(tokenField);
        }

        e.preventDefault();
        tokenField.value = '';

        try {
          const result = await this.execute(form.dataset.fcaptchaAction || 'form_submit');
          if (this.destroyed) return;
          tokenField.value = result.token || '';

          if (result.success && result.token) {
            approved.add(form);
            try { form.requestSubmit(e.submitter || undefined); }
            finally { approved.delete(form); }
          } else {
            document.dispatchEvent(new CustomEvent('fcaptcha:blocked', {
              detail: { score: result.score, form }
            }));
          }
        } catch (error) {
          if (this.destroyed) return;
          console.error('FCaptcha error:', error);
          tokenField.value = '';
          document.dispatchEvent(new CustomEvent('fcaptcha:error', { detail: { error, form } }));
          if (this.options.errorCallback) this.options.errorCallback(error);
        }
      }, { signal: this._listenerController.signal });
    }

    execute(action = '', cdata = '') {
      const run = () => {
        if (this.destroyed) throw new Error('Session destroyed');
        return this._execute(action, cdata);
      };
      const next = (this._executeQueue || Promise.resolve()).then(run, run);
      this._executeQueue = next.catch(() => {});
      return next;
    }

    async _execute(action, cdata) {
      try {
        const elapsed = Date.now() - this.startTime;
        if (elapsed < this.options.minCollectionTime) {
          await new Promise(r => setTimeout(r, this.options.minCollectionTime - elapsed));
        }

        // Step 1: Collect all signals
        const behavioralData = this.behavioral.analyze();
        const envData = this.environmental.collect();

        // Collect temporal data WITHOUT pow timing (not yet solved)
        const temporalData = this.temporal.collect(Date.now());

        const [rafData, asyncEnvData] = await Promise.all([
          this.environmental.measureRAFConsistency(),
          this.environmental.collectAsync()
        ]);

        const formAnalysis = this.formAnalyzer.analyze();

        // Retry once with a fresh challenge, as the checkbox widget does.
        let result;
        for (let attempt = 0; ; attempt++) {
          if (this.destroyed) throw new Error('Session destroyed');
          const challenge = await this.powManager.ensureChallenge(this.options.siteKey);
          if (this.destroyed) throw new Error('Session destroyed');

          // Step 2: Build signals object (without pow timing)
          const sensorData = this.sensor.analyze();
          const signals = {
            behavioral: behavioralData,
            environmental: { ...envData, rafConsistency: rafData, ...asyncEnvData, sensor: sensorData },
            temporal: temporalData,
            formAnalysis: formAnalysis,
            meta: {
              sessionId: this.id,
              siteKey: this.options.siteKey,
              action,
              challengeNonce: challenge.nonce || null,
              timestamp: Date.now(),
              userAgent: navigator.userAgent,
              screenSize: `${screen.width}x${screen.height}`,
              viewportSize: `${window.innerWidth}x${window.innerHeight}`,
              timezone: Intl.DateTimeFormat().resolvedOptions().timeZone,
              sessionDuration: Date.now() - this.startTime,
              invisible: true
            }
          };

          // Step 3: Serialize and hash signals for PoW binding
          const signalsJson = JSON.stringify(signals);
          const signalsHash = await sha256(signalsJson);

          // Step 4: Solve PoW with signalsHash bound
          const powSolution = await this.powManager.solveWithSignalsHash(this.options.siteKey, signalsHash, challenge);

          // Step 5: Build powTiming separately
          const powTiming = {
            duration: powSolution.duration,
            iterations: powSolution.iterations,
            difficulty: powSolution.difficulty
          };

          // Step 6: Submit
          result = await this._score(signals, action, powSolution, signalsJson, signalsHash, powTiming, cdata);
          if (this.destroyed) throw new Error('Session destroyed');
          if (attempt === 0 && needsFreshChallenge(result)) continue;
          break;
        }
        this.lastScore = { ...result, timestamp: Date.now() };
        return result;
      } finally {
        this.powManager.reset();
      }
    }

    async _score(signals, action, powSolution = null, signalsJson = null, signalsHash = null, powTiming = null, cdata = '') {
      const url = this.options.serverUrl ?? FCaptcha.serverUrl ?? '';

      try {
        const response = await fetch(url + '/api/score', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            siteKey: this.options.siteKey,
            signals,
            signalsJson: signalsJson || null,
            action,
            // Opaque customer data, signed into the token and echoed back by
            // siteverify so the backend can tie a token to its own record
            // (an order id, a session id) without a side channel.
            cdata,
            powSolution: powSolution ? {
              challengeId: powSolution.challengeId,
              nonce: powSolution.nonce,
              hash: powSolution.hash,
              signalsHash: signalsHash || null
            } : null,
            powTiming: powTiming || null
          })
        });
        if (!response.ok) throw new Error('FCaptcha scoring unavailable (HTTP ' + response.status + ')');
        const result = await response.json();
        if (result.success && (typeof result.token !== 'string' || !result.token)) throw new Error('FCaptcha returned no token');
        return result;
      } catch (error) {
        error.code = 'server_unavailable';
        throw error;
      }
    }

    getScore() { return this.lastScore; }

    destroy() {
      if (this.destroyed) return;
      this.destroyed = true;
      releaseFormAnalyzer();
      this._listenerController.abort();
      this.sensor.detach();
      FCaptcha.widgets.delete(this.id);
      for (const { event, handler, opts } of this.listeners) {
        document.removeEventListener(event, handler, opts);
      }
      this.listeners = [];
      if (this.powManager) {
        this.powManager.reset();
      }
    }
  }

  // ============================================================
  // Public API
  // ============================================================

  FCaptcha.invisible = function(options) {
    const session = new InvisibleSession(options);
    this.widgets.set(session.id, session);
    return session;
  };

  FCaptcha.execute = async function(siteKey, options = {}) {
    const session = new InvisibleSession({
      siteKey,
      serverUrl: this.serverUrl,
      minCollectionTime: options.minTime || 1000,
      autoScore: false,
      powDifficulty: options.powDifficulty || 3
    });

    try {
      return await session.execute(options.action || '', options.cdata || '');
    } finally {
      session.destroy();
    }
  };

  FCaptcha.render = function(container, options) {
    const widget = new CaptchaWidget(container, options);
    this.widgets.set(widget.id, widget);
    return widget.id;
  };

  FCaptcha.getResponse = function(widgetId) {
    const widget = this.widgets.get(widgetId);
    return widget ? widget.getToken() : null;
  };

  FCaptcha.destroy = function(widgetId) {
    const widget = this.widgets.get(widgetId);
    if (widget && widget.destroy) widget.destroy();
  };

  FCaptcha.reset = function(widgetId) {
    const widget = this.widgets.get(widgetId);
    if (widget && widget.reset) widget.reset();
  };

  FCaptcha.configure = function(options) {
    if (Object.prototype.hasOwnProperty.call(options, 'serverUrl')) this.serverUrl = options.serverUrl;
    if (options.lang) this.lang = options.lang;
  };

  /** The languages the widget ships strings for. */
  FCaptcha.languages = function() {
    return Object.keys(I18N);
  };

  FCaptcha.getSignals = function() {
    // For debugging - returns current signal collectors
    const collector = {
      behavioral: new BehavioralCollector(),
      environmental: new EnvironmentalCollector(),
      temporal: new TemporalCollector()
    };
    return {
      environmental: collector.environmental.collect()
    };
  };

  // ============================================================
  // Provider compatibility (Turnstile / hCaptcha / reCAPTCHA)
  // ============================================================

  // Apps that support Turnstile, hCaptcha or reCAPTCHA load the provider's
  // api.js and call its global — turnstile.render, hcaptcha.getResponse,
  // grecaptcha.execute. Several let an admin change both the script URL and the
  // siteverify URL, but nothing else, so the server serves this file on each
  // provider's script path and the file answers to that provider's global.
  //
  // Keyed on the path the page loaded us from, never installed otherwise: a page
  // that loads the real Turnstile next to /fcaptcha.js must keep the real one.
  const COMPAT_PROVIDERS = [
    { suffix: '/turnstile/v0/api.js', global: 'turnstile', selector: '.cf-turnstile',
      fields: ['cf-turnstile-response'], numericIds: false },
    { suffix: '/1/api.js', global: 'hcaptcha', selector: '.h-captcha',
      // hCaptcha writes both, for backends written against reCAPTCHA.
      fields: ['h-captcha-response', 'g-recaptcha-response'], numericIds: false },
    { suffix: '/recaptcha/api.js', global: 'grecaptcha', selector: '.g-recaptcha',
      fields: ['g-recaptcha-response'], numericIds: true },
  ];

  function installCompat(script) {
    let url;
    try { url = new URL(script.src, location.href); } catch (e) { return; }
    const provider = COMPAT_PROVIDERS.find(p => url.pathname.endsWith(p.suffix));
    if (!provider || window[provider.global]) return;

    // Loaded by path from the FCaptcha server, so that server is the API. An
    // explicit FCaptcha.configure still wins.
    if (!FCaptcha.serverUrl) {
      FCaptcha.serverUrl = url.origin + url.pathname.slice(0, -provider.suffix.length);
    }

    const params = url.searchParams;
    const lang = params.get('hl') || params.get('language') || null;
    const ids = [];   // compat id -> FCaptcha widget id, in render order
    const expiredIds = new Set();
    const fallbackSiteKey = () => {
      const r = params.get('render');
      return r && r !== 'explicit' && r !== 'onload' ? r : null;
    };

    const fn = (value) => typeof value === 'function' ? value
      : (typeof value === 'string' && typeof window[value] === 'function' ? window[value] : null);

    const resolve = (ref) => {
      if (ref === undefined || ref === null || ref === '') return ids[ids.length - 1];
      if (typeof ref === 'number') return ids[ref];
      if (ids.includes(ref)) return ref;
      const el = typeof ref === 'string' ? document.querySelector(ref) : ref;
      for (const id of ids) {
        const w = FCaptcha.widgets.get(id);
        if (w && w.container === el) return id;
      }
      return undefined;
    };

    const setExtraFields = (container, token) => {
      for (const name of provider.fields.slice(1)) {
        let input = container.querySelector(`input[name="${name}"]`);
        if (!input) {
          input = document.createElement('input');
          input.type = 'hidden';
          input.name = name;
          container.appendChild(input);
        }
        input.value = token;
      }
    };

    const render = (container, opts = {}) => {
      const el = typeof container === 'string'
        ? (document.getElementById(container) || document.querySelector(container))
        : container;
      if (!el) throw new Error(`${provider.global}: container not found`);
      const data = el.dataset || {};
      const pick = (key, dataKey) => opts[key] !== undefined ? opts[key] : data[dataKey];

      const siteKey = pick('sitekey', 'sitekey') || fallbackSiteKey();
      let theme = pick('theme', 'theme') || 'light';
      if (theme === 'auto') {
        theme = window.matchMedia && matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
      }
      const callback = fn(pick('callback', 'callback'));
      const expired = fn(pick('expired-callback', 'expiredCallback'));
      const error = fn(pick('error-callback', 'errorCallback'));
      const fieldName = pick('response-field-name', 'responseFieldName') || provider.fields[0];

      const id = FCaptcha.render(el, {
        siteKey,
        theme,
        lang: pick('language', 'language') || pick('hl', 'hl') || lang,
        responseField: pick('response-field', 'responseField') !== false && data.responseField !== 'false',
        responseFieldName: fieldName,
        callback: (token) => {
          expiredIds.delete(id);
          setExtraFields(el, token);
          if (callback) callback(token);
        },
        expiredCallback: () => {
          expiredIds.add(id);
          setExtraFields(el, '');
          if (expired) expired();
        },
        errorCallback: (reason) => { if (error) error(reason); },
      });
      ids.push(id);
      return provider.numericIds ? ids.length - 1 : id;
    };

    const api = {
      render,
      getResponse: (ref) => FCaptcha.getResponse(resolve(ref)) || '',
      reset: (ref) => {
        const id = resolve(ref);
        const w = FCaptcha.widgets.get(id);
        if (w) setExtraFields(w.container, '');
        FCaptcha.reset(id);
      },
      remove: (ref) => {
        const id = resolve(ref);
        FCaptcha.destroy(id);
        const i = ids.indexOf(id);
        if (i !== -1) ids[i] = undefined;
      },
      ready: (cb) => {
        if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', cb);
        else cb();
      },
      // There is no programmatic click to make on a checkbox: a synthetic one is
      // exactly what the widget scores as automation. Invisible-style callers
      // get an invisible-mode token instead.
      execute: (ref, opts = {}) => {
        // grecaptcha v3: execute(siteKey, { action }) -> Promise<token>
        if (provider.global === 'grecaptcha' && typeof ref === 'string' && !ids.includes(ref) && !document.querySelector('#' + CSS.escape(ref))) {
          return FCaptcha.execute(ref, { action: opts.action || '' }).then(r => r.token || '');
        }
        const id = resolve(ref);
        const w = FCaptcha.widgets.get(id);
        const siteKey = w ? w.options.siteKey : fallbackSiteKey();
        const run = FCaptcha.execute(siteKey, { action: opts.action || '', cdata: opts.cdata || '' }).then(r => {
          const token = r.token || '';
          if (w && token) w._showSuccess(token);
          return token;
        });
        // hcaptcha.execute(id, { async: true }) resolves to { response }
        if (provider.global === 'hcaptcha') return opts.async ? run.then(response => ({ response })) : undefined;
        if (provider.global === 'turnstile') return undefined;
        return run;
      },
      isExpired: (ref) => expiredIds.has(resolve(ref)),
    };
    window[provider.global] = api;

    const start = () => {
      if (params.get('render') !== 'explicit') {
        document.querySelectorAll(provider.selector).forEach(el => {
          if (!el.dataset.fcaptchaRendered) {
            el.dataset.fcaptchaRendered = '1';
            render(el);
          }
        });
      }
      const onload = fn(params.get('onload'));
      if (onload) onload();
    };
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start);
    else setTimeout(start, 0);
  }

  if (document.currentScript) installCompat(document.currentScript);

  // Auto-init
  FCaptcha.autoInit = function() {
    document.querySelectorAll('[data-fcaptcha]').forEach(container => {
      const siteKey = container.dataset.sitekey || container.dataset.fcaptcha;
      const theme = container.dataset.theme || 'light';
      const endpoint = container.dataset.endpoint;
      const callback = container.dataset.callback ? window[container.dataset.callback] : null;
      // null rather than a default, so detection still runs when unset.
      const lang = container.dataset.lang || null;
      const responseField = container.dataset.responseField !== 'false';
      const responseFieldName = container.dataset.responseFieldName || undefined;

      if (endpoint) FCaptcha.serverUrl = endpoint;

      FCaptcha.render(container, { siteKey, theme, lang, callback, responseField, responseFieldName });
    });
  };

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', () => FCaptcha.autoInit());
  } else {
    FCaptcha.autoInit();
  }

  // Export
  window.FCaptcha = FCaptcha;
  window.Fcaptcha = FCaptcha; // Alias for compatibility

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = FCaptcha;
  }

})(window);
