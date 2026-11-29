"use client";

import Script from "next/script";
import { useEffect, useRef, useState } from "react";

const captchaOrigin = process.env.NEXT_PUBLIC_FCAPTCHA_ORIGIN || "http://127.0.0.1:3000";
const siteKey = process.env.NEXT_PUBLIC_FCAPTCHA_SITE_KEY || "nextjs-example";

const messages = {
  idle: "",
  submitting: "",
  captcha_rejected: "Verification failed or expired. Complete a fresh CAPTCHA and try again.",
  unavailable: "Verification is temporarily unavailable. Your message is still here. Try again with a fresh CAPTCHA.",
  rate_limited: "Too many attempts. Wait for Submit to re-enable, then complete a fresh CAPTCHA and try again.",
  retry_ready: "You can try again now. Complete a fresh CAPTCHA first.",
  invalid: "Check your message and complete the CAPTCHA before trying again.",
  widget_error: "Could not load the local FCaptcha widget.",
  success: "Verified. This demo did not send or store your message.",
};

function retryDeadline(header) {
  const now = Date.now();
  if (header && /^\d+$/.test(header)) {
    const delay = Number(header) * 1000;
    if (Number.isFinite(delay)) return now + delay;
  }
  const date = header && /^[A-Za-z]/.test(header) ? Date.parse(header) : NaN;
  return Number.isFinite(date) ? Math.max(now, date) : now + 60_000;
}

export default function ContactPage() {
  const containerRef = useRef(null);
  const widgetIdRef = useRef(null);
  const [scriptReady, setScriptReady] = useState(false);
  const inFlightRef = useRef(false);
  const [status, setStatus] = useState({ kind: "idle" });
  const busy = status.kind === "submitting";
  const coolingDown = status.kind === "rate_limited";

  // The widget owns its DOM and listeners, so mount and destroy it with this component.
  useEffect(() => {
    if (!scriptReady || !containerRef.current) return;
    window.FCaptcha.configure({ serverUrl: captchaOrigin });
    const widgetId = window.FCaptcha.render(containerRef.current, { siteKey });
    widgetIdRef.current = widgetId;
    return () => {
      window.FCaptcha.destroy(widgetId);
      widgetIdRef.current = null;
    };
  }, [scriptReady]);

  useEffect(() => {
    if (status.kind !== "rate_limited") return;
    let timeout;
    function schedule() {
      const remaining = status.retryAt - Date.now();
      if (remaining <= 0) {
        setStatus({ kind: "retry_ready" });
        return;
      }
      timeout = setTimeout(schedule, Math.min(remaining, 2_147_483_647));
    }
    schedule();
    return () => clearTimeout(timeout);
  }, [status]);

  async function submit(event) {
    event.preventDefault();
    if (!scriptReady || inFlightRef.current || coolingDown) return;
    inFlightRef.current = true;
    setStatus({ kind: "submitting" });
    try {
      const response = await fetch("/api/contact", {
        method: "POST",
        body: new FormData(event.currentTarget),
        signal: AbortSignal.timeout(8000),
      });
      if (response.status === 429) {
        setStatus({ kind: "rate_limited", retryAt: retryDeadline(response.headers.get("retry-after")) });
      } else if (response.status >= 500) {
        setStatus({ kind: "unavailable" });
      } else {
        const result = await response.json();
        const kind = response.ok && result.accepted === true ? "success"
          : result.error === "captcha_rejected" ? "captcha_rejected" : "invalid";
        setStatus({ kind });
      }
    } catch {
      setStatus({ kind: "unavailable" });
    } finally {
      // The verifier may have consumed the token even when its reply never arrived.
      inFlightRef.current = false;
      if (widgetIdRef.current) window.FCaptcha.reset(widgetIdRef.current);
    }
  }

  return (
    <main style={{ maxWidth: 520, margin: "4rem auto", fontFamily: "system-ui", padding: "0 1rem" }}>
      <h1>FCaptcha with Next.js</h1>
      <p>Try a server-verified form. Messages are neither sent nor stored.</p>
      <form onSubmit={submit}>
        <label htmlFor="message">Sample message</label>
        <textarea id="message" name="message" required maxLength={2000} style={{ display: "block", width: "100%", minHeight: 100, margin: "0.5rem 0 1rem" }} />
        <div ref={containerRef} />
        <button type="submit" disabled={!scriptReady || busy || coolingDown} style={{ marginTop: "1rem" }}>
          {busy ? "Verifying…" : "Submit"}
        </button>
      </form>
      <p role="status" aria-live="polite">{messages[status.kind]}</p>
      <Script
        src={`${captchaOrigin}/fcaptcha.js`}
        onReady={() => setScriptReady(true)}
        onError={() => setStatus({ kind: "widget_error" })}
      />
    </main>
  );
}
