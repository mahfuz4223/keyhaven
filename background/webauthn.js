// WebAuthn: Windows Hello quick-unlock verification and passkeys saved in the vault.
// Split out of service-worker.js; see that file for how the pieces fit.
import { fromB64, randomBytes, toB64 } from '../lib/crypto.js';
import { entryUrls, hostOf } from '../lib/domain.js';
import { rpIdAllowed } from '../lib/passkey.js';
import { VaultError, getSession, getSettings, localGet, localSet, logins, sameBytes } from './core.js';

// ---------- Windows Hello / passkey (WebAuthn) verification ----------

export const sha256 = async (bytes) => new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
export const bytesToB64url = (b) => toB64(b).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

/** ECDSA signatures arrive DER-encoded; Web Crypto wants r‖s (32 bytes each). */
export function derToRaw(der) {
  let i = 2;
  const parts = [];
  for (let k = 0; k < 2; k++) {
    i++; // 0x02
    const len = der[i++];
    let v = der.slice(i, i + len);
    i += len;
    while (v.length > 32 && v[0] === 0) v = v.slice(1);
    const out = new Uint8Array(32);
    out.set(v, 32 - v.length);
    parts.push(out);
  }
  const raw = new Uint8Array(64);
  raw.set(parts[0]);
  raw.set(parts[1], 32);
  return raw;
}

/**
 * Check a Windows Hello assertion against the credential saved at setup.
 * The RP ID hash is compared with the one the authenticator itself reported at setup
 * (`hello.rpIdHash`), not with sha256(extension ID): Chrome on Windows does not always
 * report that. Setups saved before rpIdHash was recorded skip this check; for them the
 * signature by the saved key (over our challenge and our origin) is what binds the assertion.
 */
export async function verifyAssertion(hello, challengeB64, a) {
  const clientData = JSON.parse(new TextDecoder().decode(fromB64(a.clientDataJSON)));
  if (clientData.type !== 'webauthn.get') return false;
  if (clientData.challenge !== bytesToB64url(fromB64(challengeB64))) return false;
  if (clientData.origin !== chrome.runtime.getURL('').replace(/\/$/, '')) return false;
  const authData = fromB64(a.authenticatorData);
  if (authData.length < 37) return false;
  if (hello.rpIdHash && !sameBytes(authData.slice(0, 32), fromB64(hello.rpIdHash))) return false;
  const flags = authData[32];
  if (!(flags & 0x01) || !(flags & 0x04)) return false; // user present + user verified (PIN / face / finger)
  const signed = new Uint8Array([...authData, ...(await sha256(fromB64(a.clientDataJSON)))]);
  const spki = fromB64(hello.publicKey);
  if (hello.alg === -7) {
    const key = await crypto.subtle.importKey('spki', spki, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
    return crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, derToRaw(fromB64(a.signature)), signed);
  }
  if (hello.alg === -257) {
    const key = await crypto.subtle.importKey('spki', spki, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
    return crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, fromB64(a.signature), signed);
  }
  return false;
}

// ---------- passkeys (WebAuthn) ----------
// A site's navigator.credentials.create()/get() reaches here from content/passkey-page.js.
// The user decides in Keyhaven's own popup window (passkey/passkey.html), which a page
// cannot cover or click for them. Whatever Keyhaven does not handle goes back to the
// browser's own passkey dialog ({ fallback: true }).

export const PK_TIMEOUT_DEFAULT = 5 * 60 * 1000;
export const pkRequests = new Map(); // window key → request
export let pkKeepAlive = null;

export function passkeysFor(entries, rpId, allow = null) {
  const out = [];
  for (const e of logins(entries)) {
    for (const p of e.passkeys || []) {
      if (p.rpId === rpId && (!allow || !allow.length || allow.includes(p.credentialId))) out.push({ entry: e, passkey: p });
    }
  }
  return out;
}

// While locked the vault cannot be read, so a salted hash of each site that has a passkey
// lets a sign-in request know whether to offer Keyhaven at all.
export async function pkSiteHash(salt, rpId) {
  return toB64(await sha256(new TextEncoder().encode(`${salt}|${rpId}`))).slice(0, 24);
}

export async function updatePasskeyIndex(entries) {
  const rps = [...new Set(logins(entries).flatMap((e) => (e.passkeys || []).map((p) => p.rpId)))];
  const prev = await localGet('pkIndex');
  if (!rps.length && !prev) return;
  const salt = prev?.salt || toB64(randomBytes(16));
  await localSet('pkIndex', { salt, hashes: await Promise.all(rps.map((r) => pkSiteHash(salt, r))) });
}

export async function lockedVaultHasPasskeyFor(rpId) {
  const idx = await localGet('pkIndex');
  return !!idx?.salt && idx.hashes.includes(await pkSiteHash(idx.salt, rpId));
}

export const b64urlIds = (list) => (Array.isArray(list) ? list : [])
  .map((c) => c?.id).filter((id) => typeof id === 'string' && /^[A-Za-z0-9_-]{1,1400}$/.test(id)).slice(0, 100);

export async function openPasskeyWindow(req, tab) {
  const width = 440;
  const height = 620;
  const parent = tab?.windowId != null ? await chrome.windows.get(tab.windowId).catch(() => null) : null;
  const where = parent && parent.left != null
    ? { left: Math.max(0, parent.left + Math.round((parent.width - width) / 2)), top: Math.max(0, parent.top + 70) }
    : {};
  const win = await chrome.windows.create({
    url: chrome.runtime.getURL(`passkey/passkey.html#${req.key}`), type: 'popup', width, height, focused: true, ...where,
  });
  req.windowId = win.id;
}

export async function passkeyRequest({ reqId, kind, options }, sender) {
  const settings = await getSettings();
  if (settings.passkeys === false || !(await localGet('vault'))) return { fallback: true };
  if (kind !== 'create' && kind !== 'get') return { fallback: true };
  const o = options && typeof options === 'object' ? options : {};
  const page = new URL(sender.url);
  const host = page.hostname.toLowerCase();
  if (typeof o.challenge !== 'string' || !/^[A-Za-z0-9_-]{16,1400}$/.test(o.challenge)) return { fallback: true };
  const rpId = String((kind === 'create' ? o.rp?.id : o.rpId) || host).toLowerCase();
  if (!rpIdAllowed(rpId, host)) {
    return { error: 'SecurityError', message: 'The relying party ID is not a registrable domain suffix of, nor equal to the current domain.' };
  }
  const req = {
    key: toB64(randomBytes(18)).replace(/[+/=]/g, ''), reqId: String(reqId || '').slice(0, 80), tabId: sender.tab.id,
    kind, origin: page.origin, rpId, challenge: o.challenge, createdAt: Date.now(),
  };
  const s = await getSession();

  if (kind === 'create') {
    const params = Array.isArray(o.pubKeyCredParams) ? o.pubKeyCredParams : [];
    if (params.length && !params.some((p) => (p.type || 'public-key') === 'public-key' && p.alg === -7)) return { fallback: true };
    if (o.authenticatorSelection?.authenticatorAttachment === 'cross-platform') return { fallback: true }; // wants a security key
    if (typeof o.user?.id !== 'string' || !/^[A-Za-z0-9_-]{1,100}$/.test(o.user.id)) return { fallback: true };
    Object.assign(req, {
      rpName: String(o.rp?.name || '').slice(0, 200),
      user: { id: o.user.id, name: String(o.user.name || '').slice(0, 500), displayName: String(o.user.displayName || '').slice(0, 500) },
      exclude: b64urlIds(o.excludeCredentials),
      credProps: o.credProps === true,
    });
  } else {
    if (o.mediation === 'silent') return { fallback: true };
    req.allow = b64urlIds(o.allowCredentials);
    const has = s ? passkeysFor(s.entries, rpId, req.allow).length > 0 : await lockedVaultHasPasskeyFor(rpId);
    if (!has) return { fallback: true };
    // Conditional mediation: the site asks for passkeys to be offered in its login field's
    // autofill list. No window: the request waits until the user picks a passkey in
    // Keyhaven's list under the field (cs:passkeyUse), or goes back to the browser.
    req.conditional = o.mediation === 'conditional';
  }

  // One open request per tab: a newer one replaces the older.
  for (const r of pkRequests.values()) if (r.tabId === req.tabId) r.finish(r.conditional ? { fallback: true } : { error: 'NotAllowedError' });

  const wait = req.conditional ? 10 * 60 * 1000 : Math.min(Math.max(Number(o.timeout) || PK_TIMEOUT_DEFAULT, 30 * 1000), 10 * 60 * 1000);
  return new Promise((resolve) => {
    req.finish = (answer) => {
      if (req.done) return;
      req.done = true;
      clearTimeout(req.timer);
      pkRequests.delete(req.key);
      if (!pkRequests.size) { clearInterval(pkKeepAlive); pkKeepAlive = null; }
      if (req.windowId != null) chrome.windows.remove(req.windowId).catch(() => {});
      resolve(answer);
    };
    // A conditional request that was never used goes back to the browser's own autofill.
    req.timer = setTimeout(() => req.finish(req.conditional ? { fallback: true } : { error: 'NotAllowedError' }), wait);
    pkRequests.set(req.key, req);
    // The worker would otherwise stop after 30 s without events while the user decides.
    pkKeepAlive ??= setInterval(() => chrome.runtime.getPlatformInfo?.(() => {}), 20 * 1000);
    if (!req.conditional) openPasskeyWindow(req, sender.tab).catch(() => req.finish({ fallback: true }));
  });
}

/** The waiting conditional (autofill-list) passkey request of a tab, if any. */
export function conditionalRequestFor(tabId) {
  for (const r of pkRequests.values()) if (r.conditional && r.tabId === tabId && !r.done) return r;
  return null;
}

export function pkRequestFor(key) {
  const req = pkRequests.get(String(key || ''));
  if (!req) throw new VaultError('PASSKEY_GONE');
  return req;
}

/** Logins on the requesting site that a new passkey could be added to. */
export function passkeyTargets(entries, req) {
  return logins(entries)
    .filter((e) => entryUrls(e).some((u) => { const h = hostOf(u); return h && rpIdAllowed(req.rpId, h); }))
    .map((e) => ({ id: e.id, title: e.title, username: e.username, passkeys: (e.passkeys || []).length }))
    .sort((a, b) => (b.username === req.user.name) - (a.username === req.user.name));
}
