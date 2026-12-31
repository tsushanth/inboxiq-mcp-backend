// Server errors reach app-failure-reporter: every 5xx response is ONE backend_error report with the route template, status and
// request id; 4xx and the phone-offline 503 are none; nothing from the request (body, query, phone number, token, IP) is sent;
// the 500 body is generic with the request id. The real monitor posts to a fake fetch; nothing leaves the machine.
import test from 'node:test';
import assert from 'node:assert/strict';
import { startServer, linkLegacy, oauthFlow, mcp, PHONE, RELAY_TOKEN } from './helpers.js';
import { createMonitor, safeLine } from '../monitor.js';

const settle = () => new Promise((r) => setTimeout(r, 30));
function realMonitor() {
  const sent = [];
  const fetchImpl = async (u, init) => { sent.push(JSON.parse(init.body)); return { ok: true, status: 202 }; };
  return { sent, monitor: createMonitor({ env: { FAILURE_REPORTER_KEY: 'k', NODE_ENV: 'production' }, fetchImpl }) };
}

test('a thrown error in /mcp: one backend_error report, generic 500 with request_id, no phone number or token', async () => {
  const { sent, monitor } = realMonitor();
  const s = await startServer({ monitor });
  try {
    await linkLegacy(s, PHONE, RELAY_TOKEN);
    const f = await oauthFlow(s, PHONE);
    sent.length = 0;
    const prepare = s.db.prepare.bind(s.db);
    s.db.prepare = (sql) => { if (sql.includes('FROM access_tokens WHERE token_hash')) throw Object.assign(new Error(`disk I/O error for ${PHONE}`), { code: 'SQLITE_IOERR' }); return prepare(sql); };
    const r = await fetch(`${s.base}/mcp?x=qvalue777`, { method: 'POST', headers: { 'content-type': 'application/json', Authorization: `Bearer ${f.tokens.access_token}` }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { email: 'a@b.co' } }) });
    const body = await r.json();
    s.db.prepare = prepare;
    await settle();
    assert.equal(r.status, 500);
    assert.deepEqual(body, { error: 'server_error', request_id: r.headers.get('x-request-id') });
    assert.equal(sent.length, 1);
    assert.equal(sent[0].kind, 'backend_error');
    assert.equal(sent[0].flow, 'POST /mcp');
    assert.equal(sent[0].message, 'HTTP 500: Error: message withheld [SQLITE_IOERR]');
    assert.deepEqual(sent[0].context, { status: '500', request_id: body.request_id });
    assert.ok(sent[0].stack.includes('at '));
    const raw = JSON.stringify(sent);
    for (const leak of ['415555', 'qvalue777', 'a@b.co', f.tokens.access_token, 'disk I/O']) assert.ok(!raw.includes(leak), leak);
  } finally { await s.close(); }
});

test('5xx answered by a route: one report each; caller typos, the phone-offline 503 and 4xx: none', async () => {
  const { sent, monitor } = realMonitor();
  const s = await startServer({ monitor });
  const start = (body) => fetch(`${s.base}/phone/link/start`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
  try {
    s.behaviour.configured = false;
    let r = await fetch(`${s.base}/healthz/deep`);
    await settle();
    assert.equal(r.status, 503);
    assert.equal((await r.json()).request_id, r.headers.get('x-request-id'));
    assert.equal(sent.length, 1);
    assert.equal(sent[0].flow, 'GET /healthz/deep');
    assert.match(sent[0].message, /^HTTP 503: HandlerResponse: /);

    sent.length = 0;
    r = await start({ phone_number: PHONE });
    await settle();
    assert.equal(r.status, 503);
    assert.equal(sent.length, 1);
    assert.equal(sent[0].message, 'HTTP 503: Error: otp_delivery_not_configured');
    assert.equal(sent[0].context.cls, 'not-configured');
    s.behaviour.configured = true;

    sent.length = 0;
    s.behaviour.failDelivery = true; // Twilio 21211: a mistyped number
    assert.equal((await start({ phone_number: PHONE })).status, 502);
    s.behaviour.failDelivery = false;
    s.behaviour.deliveryError = Object.assign(new Error(`Authenticate ${PHONE}`), { code: 20003, status: 401 });
    assert.equal((await start({ phone_number: PHONE })).status, 502);
    await settle();
    assert.equal(sent.length, 1, 'the typo is not reported, the account failure is');
    assert.equal(sent[0].message, 'HTTP 502: Error: message withheld [20003]');
    assert.equal(sent[0].context.twilioCode, '20003');
    s.behaviour.deliveryError = null;

    await linkLegacy(s, PHONE, RELAY_TOKEN);
    const f = await oauthFlow(s, PHONE);
    sent.length = 0;
    assert.equal((await mcp(s, f.tokens.access_token, { not: 'jsonrpc' })).status, 503);
    assert.equal((await mcp(s, null)).status, 401);
    assert.equal((await fetch(`${s.base}/nope`)).status, 404);
    await settle();
    assert.equal(sent.length, 0);
  } finally { await s.close(); }
});

test('process errors and crashes are backend_error / crash with no message text', async () => {
  const { sent, monitor } = realMonitor();
  monitor.processError('unhandledRejection', new RangeError('bad range\nmore'));
  await monitor.crash('uncaughtException', Object.assign(new Error(`boom ${PHONE}`), { code: 'ECONNRESET' }));
  await settle();
  assert.deepEqual(sent.map((x) => [x.kind, x.flow, x.message]), [
    ['backend_error', 'process unhandledRejection', 'unhandledRejection: RangeError: bad range'],
    ['crash', 'uncaughtException', 'uncaughtException: Error: message withheld [ECONNRESET]'],
  ]);
  assert.equal(safeLine(new Error('relay_timeout')), 'relay_timeout');
});

test('under the test runner the real fetch is never used, even with a key', async () => {
  const realFetch = globalThis.fetch;
  let called = 0;
  globalThis.fetch = async () => { called++; return { ok: true }; };
  try {
    createMonitor({ env: { FAILURE_REPORTER_KEY: 'k', NODE_ENV: 'production' } }).backendError('GET', '/x', new Error('y'), 500, 'r');
    await settle();
    assert.equal(called, 0);
  } finally { globalThis.fetch = realFetch; }
});
