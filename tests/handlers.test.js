// Service-worker message handlers, run in Node against an in-memory chrome.* (tests/fake-chrome.js).
// Covers the message router's trust rules, the v0.9 handlers and the save/update offers.
import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { PAGE, tab, resetStorage, notifications } from './fake-chrome.js';

const { route, FRAME_HANDLERS } = await import('../background/handlers.js');
const { lock } = await import('../background/core.js');
const { runNudge } = await import('../background/health.js');
const { accountFor, pendingView } = await import('../background/together.js');

const PW = 'correct-horse-battery-7';
const page = (type, payload = {}) => route({ type, ...payload }, PAGE);

async function freshVault() {
  await lock({ full: true });
  await resetStorage();
  await page('setup', { password: PW });
}

beforeEach(freshVault);

test('router: pages, top frames and iframes each get only their own handlers', async () => {
  const top = tab(7, 'https://example.com/login');
  const frame = tab(7, 'https://example.com/', 3, 'https://auth.example.net/widget');
  await assert.rejects(route({ type: 'list' }, top), /FORBIDDEN/); // a page message from a website
  await assert.rejects(route({ type: 'cs:offer', password: 'x' }, frame), /FORBIDDEN/); // save offers: top only
  await assert.rejects(route({ type: 'cs:phishCheck' }, frame), /FORBIDDEN/);
  const r = await route({ type: 'cs:query', kind: 'login' }, frame);
  assert.equal(r.unlocked, true);
  await assert.rejects(route({ type: 'cs:query' }, { ...frame, url: 'http://auth.example.net/' }), /FORBIDDEN/); // HTTPS only
  await assert.rejects(route({ type: 'cs:query' }, { ...frame, id: 'other' }), /FORBIDDEN/);
  assert.ok(FRAME_HANDLERS.has('cs:fill') && !FRAME_HANDLERS.has('cs:save'));
});

test('a frame sees logins for its own site only, never the page around it', async () => {
  await page('save', { entry: { url: 'https://auth.example.net', username: 'me', password: 'frame-pw-123' } });
  await page('save', { entry: { url: 'https://example.com', username: 'top', password: 'top-pw-12345' } });
  const frame = tab(8, 'https://example.com/', 2, 'https://auth.example.net/sso');
  const q = await route({ type: 'cs:query', kind: 'login' }, frame);
  assert.equal(q.matches.length, 1);
  const fill = await route({ type: 'cs:fill', id: q.matches[0].id }, frame);
  assert.equal(fill.password, 'frame-pw-123');
  const topId = (await page('list')).entries.find((e) => e.username === 'top').id;
  await assert.rejects(route({ type: 'cs:fill', id: topId }, frame), /SITE_MISMATCH/);
});

test('new item types: summaries hide secrets; wallet seeds need the master password', async () => {
  const { entry: w } = await page('save', { entry: { type: 'wallet', network: 'Bitcoin', seed: 'one two three four' } });
  const { entry: wifi } = await page('save', { entry: { type: 'wifi', ssid: 'Home', password: 'wifi-secret' } });
  const list = (await page('list')).entries;
  assert.ok(!JSON.stringify(list).includes('wifi-secret'));
  assert.ok(!JSON.stringify(list).includes('one two'));
  assert.equal(list.find((e) => e.id === wifi.id).copyKey, 'password');

  const got = (await page('get', { id: w.id })).entry;
  assert.equal(got.seed, undefined);
  assert.equal(got.protectedSet.seed, true);
  await assert.rejects(page('entry:reveal', { id: w.id, field: 'seed', password: 'wrong-password-1' }), /WRONG_PASSWORD/);
  await chrome.storage.local.set({ lockout: { failures: 0, nextAllowedAt: 0 } });
  assert.equal((await page('entry:reveal', { id: w.id, field: 'seed', password: PW })).value, 'one two three four');
  await assert.rejects(page('entry:reveal', { id: w.id, field: 'network', password: PW }), /NOT_FOUND/);

  // Editing without the seed keeps it.
  await page('save', { entry: { ...got, network: 'BTC' } });
  assert.equal((await page('entry:reveal', { id: w.id, field: 'seed', password: PW })).value, 'one two three four');
});

test('attachments: stored in the item, data only through attachment:get', async () => {
  const data = Buffer.from('hello file').toString('base64');
  const { entry } = await page('save', { entry: { type: 'note', title: 'Docs', attachments: [{ name: 'a.txt', mime: 'text/plain', data }] } });
  assert.equal(entry.attachments, 1);
  const got = (await page('get', { id: entry.id })).entry;
  assert.equal(got.attachments[0].data, undefined);
  const { attachment } = await page('attachment:get', { id: entry.id, attId: got.attachments[0].id });
  assert.equal(attachment.data, data);
  // a save from the editor sends ids only; the file stays
  await page('save', { entry: { ...got, title: 'Docs 2' } });
  assert.equal((await page('attachment:get', { id: entry.id, attId: got.attachments[0].id })).attachment.data, data);
});

test('2FA backup codes can be ticked off', async () => {
  const { entry } = await page('save', { entry: { type: 'otp', issuer: 'GitHub', secret: 'JBSWY3DPEHPK3PXP', recoveryCodes: 'aaaa-1111\nbbbb-2222' } });
  assert.equal(entry.recoveryTotal, 2);
  const r = await page('otp:useRecovery', { id: entry.id, code: 'aaaa-1111' });
  assert.equal(r.entry.recoveryLeft, 1);
  const { accounts } = await page('otp:list');
  assert.equal(accounts[0].recoveryLeft, 1);
  await assert.rejects(page('otp:useRecovery', { id: entry.id, code: 'nope' }), /NOT_FOUND/);
});

test('change-password forms update the right login, found by its old password', async () => {
  await page('save', { entry: { url: 'https://shop.example', username: 'ana', password: 'old-pass-1234' } });
  await page('save', { entry: { url: 'https://shop.example', username: 'bob', password: 'bobs-pass-999' } });
  const sender = tab(9, 'https://shop.example/account/password');
  const offer = await route({ type: 'cs:offer', username: '', password: 'new-pass-5678', oldPassword: 'old-pass-1234' }, sender);
  assert.equal(offer.show, true);
  assert.equal(offer.mode, 'update');
  assert.equal(offer.username, 'ana');
  const saved = await route({ type: 'cs:save' }, sender);
  assert.equal(saved.updated, true);
  const ana = (await page('list')).entries.find((e) => e.username === 'ana');
  const full = (await page('get', { id: ana.id })).entry;
  assert.equal(full.password, 'new-pass-5678');
  assert.equal(full.passwordHistory[0].password, 'old-pass-1234');
});

test('accountFor: by username, else by a unique old password on the site', () => {
  const L = (id, username, password, url = 'https://a.example') => ({ id, type: 'login', url, username, password });
  const entries = [L('1', 'x', 'p1'), L('2', 'y', 'p2'), L('3', 'z', 'p1', 'https://b.example')];
  assert.equal(accountFor(entries, { site: 'a.example', username: 'y', password: 'n' }).id, '2');
  assert.equal(accountFor(entries, { site: 'a.example', username: '', password: 'n', oldPassword: 'p1' }).id, '1');
  assert.equal(accountFor(entries, { site: 'a.example', username: 'nobody', password: 'n' }), null);
  const twins = [L('1', 'x', 'same'), L('2', 'y', 'same')];
  assert.equal(accountFor(twins, { site: 'a.example', username: '', password: 'n', oldPassword: 'same' }), null); // ambiguous
  assert.equal(pendingView({ site: 'a.example', username: '', password: 'n', oldPassword: 'p1' }, null).mode, 'update');
});

test('generated passwords follow the field rules', async () => {
  const sender = tab(10, 'https://bank.example/signup');
  const { password } = await route({ type: 'cs:generate', rules: 'maxlength: 12; required: digit; required: lower; allowed: upper' }, sender);
  assert.equal(password.length, 12);
  assert.match(password, /^[A-Za-z0-9]+$/);
  assert.equal((await route({ type: 'cs:generate', maxLength: 16 }, sender)).password.length, 16);
});

test('settings: weekly nudge schedules an alarm and notifies from saved counts', async () => {
  await page('setSettings', { weeklyNudge: true });
  assert.ok(await chrome.alarms.get('nudge'));
  await page('save', { entry: { url: 'https://weak.example', username: 'u', password: 'abc' } });
  await page('securityReport');
  const counts = (await chrome.storage.local.get('nudgeCounts')).nudgeCounts;
  assert.ok(counts.weak >= 1);
  await lock({ full: true }); // works while locked: only the saved numbers are read
  assert.equal(await runNudge(), true);
  assert.match(notifications.at(-1).message, /weak/); // English is the default
  assert.equal(await runNudge(), false); // not again within a week
  await page('setSettings', { weeklyNudge: false });
  assert.equal(await chrome.alarms.get('nudge'), undefined);
});

// ---------- Windows Hello quick unlock ----------

const helloOrigin = chrome.runtime.getURL('').replace(/\/$/, '');
const sha = async (s) => new Uint8Array(await crypto.subtle.digest('SHA-256', typeof s === 'string' ? new TextEncoder().encode(s) : s));
const b64 = (b) => Buffer.from(b).toString('base64');

function rawSigToDer(raw) {
  const int = (v) => {
    let i = 0;
    while (i < v.length - 1 && v[i] === 0) i++;
    v = v.slice(i);
    if (v[0] & 0x80) v = new Uint8Array([0, ...v]);
    return [0x02, v.length, ...v];
  };
  const body = [...int(raw.slice(0, 32)), ...int(raw.slice(32))];
  return new Uint8Array([0x30, body.length, ...body]);
}

async function helloKey() {
  const kp = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  return { kp, spki: b64(new Uint8Array(await crypto.subtle.exportKey('spki', kp.publicKey))) };
}

/** What Windows Hello hands back for navigator.credentials.get(), signed with `kp`. */
async function helloAssertion(kp, challengeB64, rpIdHash) {
  const challenge = Buffer.from(challengeB64, 'base64').toString('base64url');
  const clientDataJSON = new TextEncoder().encode(JSON.stringify({ type: 'webauthn.get', challenge, origin: helloOrigin, crossOrigin: false }));
  const authenticatorData = new Uint8Array([...rpIdHash, 0x05, 0, 0, 0, 1]); // user present + verified
  const signed = new Uint8Array([...authenticatorData, ...(await sha(clientDataJSON))]);
  const sig = new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, kp.privateKey, signed));
  return { authenticatorData: b64(authenticatorData), clientDataJSON: b64(clientDataJSON), signature: b64(rawSigToDer(sig)) };
}

async function helloUnlockWith(kp, rpIdHash) {
  const { challenge } = await page('helloChallenge');
  return page('unlockHello', { assertion: await helloAssertion(kp, challenge, rpIdHash) });
}

test('Windows Hello: the RP ID hash reported at setup is the one checked, not sha256(extension ID)', async () => {
  const { kp, spki } = await helloKey();
  const reported = await sha(helloOrigin); // what Chrome on Windows may report instead of sha256(id)
  await page('helloRegister', { credentialId: b64(new Uint8Array(16)), publicKey: spki, alg: -7, rpId: chrome.runtime.id, rpIdHash: b64(reported) });
  await lock();
  await helloUnlockWith(kp, reported);
  assert.equal((await page('status')).unlocked, true);

  await lock();
  await assert.rejects(helloUnlockWith(kp, await sha('evil.example')), /HELLO_FAILED/);
});

test('Windows Hello: a setup saved without rpIdHash unlocks and then keeps the hash it saw', async () => {
  const { kp, spki } = await helloKey();
  await page('helloRegister', { credentialId: b64(new Uint8Array(16)), publicKey: spki, alg: -7, rpId: chrome.runtime.id });
  assert.equal((await chrome.storage.local.get('quick')).quick.hello.rpIdHash, undefined);
  await lock();
  const reported = await sha(helloOrigin);
  await helloUnlockWith(kp, reported);
  assert.equal((await chrome.storage.local.get('quick')).quick.hello.rpIdHash, b64(reported));

  await lock();
  await assert.rejects(helloUnlockWith(kp, await sha(chrome.runtime.id)), /HELLO_FAILED/);
  await helloUnlockWith(kp, reported);
  assert.equal((await page('status')).unlocked, true);
});

test('Windows Hello: a bad rpIdHash at setup is refused', async () => {
  const { spki } = await helloKey();
  await assert.rejects(page('helloRegister', { credentialId: 'AA==', publicKey: spki, alg: -7, rpIdHash: 'AAAA' }), /HELLO_UNSUPPORTED/);
  await assert.rejects(page('helloRegister', { credentialId: 'AA==', publicKey: spki, alg: -7, rpIdHash: '%%%' }), /HELLO_UNSUPPORTED/);
});
