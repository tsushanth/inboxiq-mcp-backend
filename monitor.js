/**
 * Failure reporting for the relay: sends to the unified app-failure-reporter Worker (it dedupes and emails).
 * Fire-and-forget, never throws. Off unless FAILURE_REPORTER_KEY is set (Fly secret), and always off
 * under NODE_ENV=test or FAILURE_REPORTER_DISABLED=1. Needs an `inboxiq-mcp#backend` entry in APP_KEYS.
 *
 * PRIVACY: this relay carries phone numbers, OTP codes and SMS content. Nothing from those may reach the
 * reporter. Messages are stable strings; context is a numeric provider error code or a count. Error
 * messages from Twilio contain phone numbers, so they are NEVER forwarded (only `code`/`name`).
 */
const endpoint = (env) => env.FAILURE_REPORTER_URL || 'https://app-failure-reporter.t-sushanth.workers.dev/v1/report';

// Twilio codes caused by the person typing a number (invalid / unreachable / unverified trial destination),
// not by our account or Twilio. These must not page the owner.
const TWILIO_CALLER_SIDE = new Set([21201, 21211, 21213, 21214, 21217, 21219, 21401, 21421, 21614, 13224, 13225]);

/** Returns { alert:boolean, message, context } for an OTP delivery failure, using only error codes. */
export function classifyDeliveryError(err) {
  if (err?.message === 'otp_delivery_not_configured') {
    return { alert: true, message: 'InboxIQ relay OTP delivery is not configured', context: { cls: 'not-configured' } };
  }
  const code = Number(err?.code);
  if (Number.isFinite(code) && code > 0) {
    if (TWILIO_CALLER_SIDE.has(code)) return { alert: false };
    return { alert: true, message: 'InboxIQ relay OTP call failed at Twilio', context: { twilioCode: String(code), status: String(err?.status ?? '') } };
  }
  return { alert: true, message: 'InboxIQ relay OTP call failed (network or unknown)', context: { cls: String(err?.name || 'error').slice(0, 40) } };
}

/**
 * The only error text that may leave the relay: a short line of plain words (no digits, quotes, @, + or slashes), such as our own
 * codes "relay_timeout" or "otp_delivery_not_configured". Anything else is withheld: Twilio and SQLite messages can carry numbers.
 */
export function safeLine(err) {
  const raw = String(err?.message ?? '').split('\n')[0].trim();
  return raw && raw.length <= 120 && /^[A-Za-z ,.:;_()-]+$/.test(raw) ? raw : 'message withheld';
}
const errorClass = (err) => (err instanceof Error && /^[A-Za-z]{1,40}$/.test(err.name) ? err.name : err instanceof Error ? 'Error' : 'NonError');
/** "<Class>: <safe line>", plus the provider/system code when there is one (a number or SQLITE_FULL, never text). */
function errorLine(err) {
  const code = err?.code !== undefined && /^[A-Z0-9_]{1,40}$/.test(String(err.code)) ? ` [${err.code}]` : '';
  return `${errorClass(err)}: ${safeLine(err)}${code}`;
}

export function createMonitor({ env = process.env, fetchImpl, version } = {}) {
  // A test run (node --test, vitest, jest) never posts with the real fetch, even with a key; tests inject fetchImpl.
  const live = !fetchImpl;
  const doFetch = fetchImpl || ((...a) => fetch(...a));
  const inTestRunner = () => Boolean(process.env.NODE_TEST_CONTEXT || process.env.VITEST || process.env.JEST_WORKER_ID) && process.env.FAILURE_REPORTER_FORCE !== '1';
  const enabled = () => Boolean(env.FAILURE_REPORTER_KEY) && env.FAILURE_REPORTER_DISABLED !== '1' && env.NODE_ENV !== 'test' && !(live && inTestRunner());
  const ver = version || env.FLY_IMAGE_REF || 'unknown';
  async function post(kind, flow, message, context, timeoutMs, err) {
    if (!enabled()) return;
    try {
      await doFetch(endpoint(env), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Report-Key': env.FAILURE_REPORTER_KEY },
        // No stack: frames are our own code, but the message/stack text of provider errors can embed numbers.
        body: JSON.stringify({ kind, platform: 'backend', version: ver, flow, message: String(message).slice(0, 300), stack: err?.stack ? String(err.stack).split('\n').filter((l) => l.trim().startsWith('at ')).join('\n').slice(0, 4000) : '', context }),
        signal: AbortSignal.timeout(timeoutMs),
      });
    } catch { /* reporting must never cause a failure of its own */ }
  }
  return {
    enabled,
    /**
     * One 5xx response (called once per response by the finish hook in app.js). Pass the route template (req.route.path), never
     * the concrete path. Message "HTTP <status>: <Class>: <safe line> [code]".
     */
    backendError(method, routeTemplate, err, status = 500, requestId = 'unknown', extra = {}) {
      if (status < 500) return;
      void post('backend_error', `${method} ${routeTemplate}`, `HTTP ${status}: ${errorLine(err)}`, { ...extra, status: String(status), request_id: String(requestId) }, 5000, err);
    },
    /** An error outside any request (unhandledRejection): backend_error with flow "process <event>". */
    processError(event, err) {
      void post('backend_error', `process ${event}`, `${event}: ${errorLine(err)}`, { status: 'none', source: 'process' }, 5000, err);
    },
    failure(flow, message, context = {}) { void post('failure', flow, message, context, 5000); },
    crash(flow, err) { return post('crash', flow, `${flow}: ${errorLine(err)}`, {}, 2500, err); },
  };
}
