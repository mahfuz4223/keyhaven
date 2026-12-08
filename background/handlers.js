// Message handlers for extension pages, content scripts and cloud actions, and the router.
// Split out of service-worker.js; see that file for how the pieces fit.
import { fromB64, importDataKey, randomBytes, toB64 } from '../lib/crypto.js';
import { parsePasswordCsv } from '../lib/csv.js';
import { entryMatchesPage, entryUrls, hostOf, siteKey } from '../lib/domain.js';
import { checkCodes, createEmergency, emergencyInfo, unlockWithCodes } from '../lib/emergency.js';
import { addMember, checkFamilyFile, fingerprint, memberId, memberList, newFamily, openFamily, parseInvite, removeMember } from '../lib/family.js';
import { generateWithRules, rulesFor } from '../lib/pwrules.js';
import { maskUsername } from '../lib/mask.js';
import { checkVersion, migrateRecord } from '../lib/migrate.js';
import { otpCodes, parseOtpImport, parseOtpUri } from '../lib/otp.js';
import { createPasskey, passkeyView, signAssertion } from '../lib/passkey.js';
import { findLookalike } from '../lib/phish.js';
import { RISK_KINDS } from '../lib/security.js';
import { newPassphrase, openShare, packShare } from '../lib/share.js';
import { totpCode } from '../lib/totp.js';
import { addToTrash, daysLeft, restoreFromTrash } from '../lib/trash.js';
import { ATTACH_MAX_TOTAL, attachmentView, attachmentsSize } from '../lib/attachments.js';
import { protectedKeys, withoutProtected } from '../lib/itemtypes.js';
import { cleanEntry, createVault, readData, setMasterPassword, tombstone, unlockWithPassword, unlockWithRecovery } from '../lib/vault.js';
import { CLIPBOARD_ALARM, PIN_ITERATIONS, VaultError, checkLockout, chromeSavingState, disableChromeSaving, getSession, getSettings, localGet, localSet, lock, logins, otps, panicLock, persistEntries, pinHash, quickConfig, quickFailed, quickState, quickUnlock, readTrash, requireSession, sameBytes, sendFill, sessGet, sessSet, session, startSession, summary, touch, typeOf, upgradeRecord, withLockout, writeTrash } from './core.js';
import { breachError, breachRun, clearBreachError, computeReport, maybeAutoBreach, scheduleNudge, startBreachRefresh } from './health.js';
import { setupMenus } from './menus.js';
import { byOtpOrder, byTitle, codesForPage, fillCodeFor, hotpNext } from './otp.js';
import { autoBackup, backupFile, checkSyncFile, cloudState, joinSyncFile, mergeSyncFile, scheduleAutoBackup, syncFile } from './sync.js';
import { DAY_MS, addMany, dropFamilyItems, dupKey, ensureIdentity, familyMerge, familyOf, familyView, getPending, lib, meView, pendingView, putFamily, savePending, setPending } from './together.js';
import { conditionalRequestFor, passkeyTargets, passkeysFor, pkRequestFor, pkRequests, verifyAssertion } from './webauthn.js';

// ---------- message handlers ----------

export const pageHandlers = {
  async status() {
    const record = await localGet('vault');
    const s = record ? await getSession() : null;
    let lockoutWaitMs = 0;
    try { await checkLockout(); } catch (e) { lockoutWaitMs = e.extra?.waitMs || 0; }
    return {
      hasVault: !!record,
      unlocked: !!s,
      count: s ? s.entries.filter((e) => typeOf(e) !== 'otp').length : null,
      otpCount: s ? otps(s.entries).length : null,
      chromeSaving: await chromeSavingState(),
      settings: await getSettings(),
      lockoutWaitMs,
      quick: record ? await quickState() : { pin: false, hello: false, available: false },
      sync: (await localGet('syncState')) || null,
      changedAt: (await localGet('changedAt')) || 0,
    };
  },

  async setup({ password }) {
    if (await localGet('vault')) throw new VaultError('VAULT_EXISTS');
    const { record, dataKeyRaw, recoveryWords } = await createVault(password);
    await chrome.storage.local.remove('trash');
    await localSet('vault', record);
    await startSession(dataKeyRaw, record);
    const chromeSaving = await disableChromeSaving();
    return { recoveryWords, chromeSaving };
  },

  /** New computer: start from the vault in a sync file (its master password and recovery key). */
  async setupFromSync({ file, password }) {
    if (await localGet('vault')) throw new VaultError('VAULT_EXISTS');
    const record = checkSyncFile(file);
    const raw = await withLockout(() => unlockWithPassword(record, String(password ?? '')));
    await chrome.storage.local.remove('trash');
    await localSet('vault', record);
    await startSession(raw, record);
    await localSet('syncState', { at: Date.now() });
    return { chromeSaving: await disableChromeSaving(), count: session.entries.length };
  },

  async unlock({ password }) {
    let record = await localGet('vault');
    if (!record) throw new VaultError('NO_VAULT');
    checkVersion(record);
    const pw = String(password ?? '');
    const raw = await withLockout(() => unlockWithPassword(record, pw));
    record = await upgradeRecord(record, raw, pw);
    await startSession(raw, record);
    return {};
  },

  async recover({ words, newPassword }) {
    const record = await localGet('vault');
    if (!record) throw new VaultError('NO_VAULT');
    const raw = await withLockout(() => unlockWithRecovery(record, words));
    const updated = await setMasterPassword(record, raw, newPassword);
    await localSet('vault', updated);
    await startSession(raw, updated);
    return {};
  },

  async changePassword({ current, next }) {
    await requireSession();
    const record = await localGet('vault');
    const raw = await withLockout(() => unlockWithPassword(record, String(current ?? '')));
    await localSet('vault', await setMasterPassword(record, raw, next));
    await localSet('changedAt', Date.now());
    raw.fill(0);
    await touch();
    return {};
  },

  async lock({ full } = {}) {
    await lock({ full: full === true });
    return {};
  },

  async panicLock() {
    await panicLock();
    return {};
  },

  // ----- quick unlock: PIN -----

  async setPin({ pin }) {
    await requireSession();
    const p = String(pin ?? '');
    if (!/^\d{4,12}$/.test(p)) throw new VaultError('PIN_FORMAT');
    const salt = randomBytes(16);
    const hash = await pinHash(p, salt, PIN_ITERATIONS);
    const q = await quickConfig();
    await localSet('quick', { ...q, pin: { salt: toB64(salt), iterations: PIN_ITERATIONS, hash: toB64(hash) } });
    if (!(await sessGet('quickSince'))) await sessSet('quickSince', Date.now());
    await touch();
    return { quick: await quickState() };
  },

  async removePin() {
    await requireSession();
    const { pin: _drop, ...rest } = await quickConfig();
    await localSet('quick', rest);
    return { quick: await quickState() };
  },

  async unlockPin({ pin }) {
    const q = await quickConfig();
    if (!q.pin || !(await quickState()).available) throw new VaultError('QUICK_UNAVAILABLE');
    const hash = await pinHash(String(pin ?? ''), fromB64(q.pin.salt), q.pin.iterations);
    if (!sameBytes(hash, fromB64(q.pin.hash))) {
      const left = await quickFailed();
      throw new VaultError('WRONG_PIN', { triesLeft: left });
    }
    await quickUnlock();
    return {};
  },

  // ----- quick unlock: Windows Hello / passkey -----

  async helloChallenge() {
    const challenge = toB64(randomBytes(32));
    await sessSet('helloChallenge', { challenge, at: Date.now() });
    const q = await quickConfig();
    return { challenge, credentialId: q.hello?.credentialId || null, rpId: q.hello?.rpId || chrome.runtime.id };
  },

  async helloRegister({ credentialId, publicKey, alg, rpId, rpIdHash }) {
    await requireSession();
    if (![-7, -257].includes(alg) || typeof publicKey !== 'string' || typeof credentialId !== 'string') throw new VaultError('HELLO_UNSUPPORTED');
    const hello = { credentialId, publicKey, alg, rpId: String(rpId || chrome.runtime.id) };
    // The RP ID hash the authenticator reported at setup; later assertions must carry the same.
    if (rpIdHash !== undefined) {
      let ok = false;
      try { ok = typeof rpIdHash === 'string' && fromB64(rpIdHash).length === 32; } catch { /* not base64 */ }
      if (!ok) throw new VaultError('HELLO_UNSUPPORTED');
      hello.rpIdHash = rpIdHash;
    }
    const q = await quickConfig();
    await localSet('quick', { ...q, hello });
    if (!(await sessGet('quickSince'))) await sessSet('quickSince', Date.now());
    await touch();
    return { quick: await quickState() };
  },

  async removeHello() {
    await requireSession();
    const { hello: _drop, ...rest } = await quickConfig();
    await localSet('quick', rest);
    return { quick: await quickState() };
  },

  async unlockHello({ assertion }) {
    const q = await quickConfig();
    if (!q.hello || !(await quickState()).available) throw new VaultError('QUICK_UNAVAILABLE');
    const ch = await sessGet('helloChallenge');
    await chrome.storage.session.remove('helloChallenge');
    if (!ch || Date.now() - ch.at > 2 * 60 * 1000) throw new VaultError('HELLO_FAILED');
    let ok;
    try { ok = await verifyAssertion(q.hello, ch.challenge, assertion || {}); } catch { ok = false; }
    if (!ok) { await quickFailed(); throw new VaultError('HELLO_FAILED'); }
    if (!q.hello.rpIdHash) {
      // A setup saved before rpIdHash was recorded: keep the hash this verified assertion carries.
      const rpIdHash = toB64(fromB64(assertion.authenticatorData).slice(0, 32));
      await localSet('quick', { ...q, hello: { ...q.hello, rpIdHash } });
    }
    await quickUnlock();
    return {};
  },

  // ----- entries -----

  async list() {
    const s = await requireSession();
    await touch();
    // Authenticator accounts have their own list (otp:list).
    return { entries: s.entries.filter((e) => typeOf(e) !== 'otp').map(summary).sort(byTitle) };
  },

  async get({ id }) {
    const s = await requireSession();
    const e = s.entries.find((x) => x.id === id);
    if (!e) throw new VaultError('NOT_FOUND');
    await touch();
    // File data comes separately (attachment:get), only when the user opens or saves a file.
    const view = e.attachments ? { ...e, attachments: e.attachments.map(attachmentView) } : { ...e };
    if (typeOf(e) === 'otp') {
      // The secret only leaves through otp:export, after the master password is entered again.
      const { secret, ...rest } = view;
      return { entry: { ...rest, hasSecret: !!secret } };
    }
    // Passkey private keys never leave the service worker.
    if (e.passkeys) return { entry: { ...view, passkeys: e.passkeys.map(passkeyView) } };
    // A wallet's seed phrase only through entry:reveal, after the master password again.
    return { entry: withoutProtected(view) };
  },

  /** A protected field (wallet seed phrase, private key). Needs the master password again. */
  async 'entry:reveal'({ id, field, password }) {
    const s = await requireSession();
    const e = s.entries.find((x) => x.id === id);
    if (!e || !protectedKeys(typeOf(e)).includes(field)) throw new VaultError('NOT_FOUND');
    const record = await localGet('vault');
    const raw = await withLockout(() => unlockWithPassword(record, String(password ?? '')));
    raw.fill(0);
    await touch();
    return { value: e[field] || '' };
  },

  /** One attachment's file data (base64), to open or save it. */
  async 'attachment:get'({ id, attId }) {
    const s = await requireSession();
    const a = s.entries.find((x) => x.id === id)?.attachments?.find((x) => x.id === attId);
    if (!a) throw new VaultError('NOT_FOUND');
    await touch();
    return { attachment: a };
  },

  /** Ticks a 2FA backup code as used (or not used). */
  async 'otp:useRecovery'({ id, code, used = true }) {
    const s = await requireSession();
    const e = s.entries.find((x) => x.id === id && typeOf(x) === 'otp');
    const c = e?.recoveryCodes?.find((r) => r.code === code);
    if (!c) throw new VaultError('NOT_FOUND');
    const clean = cleanEntry({ ...e, recoveryCodes: e.recoveryCodes.map((r) => (r.code === code ? { ...r, used: used === true } : r)) }, e);
    await persistEntries(s.entries.map((x) => (x.id === id ? clean : x)));
    await touch();
    return { entry: summary(clean) };
  },

  async save({ entry }) {
    const s = await requireSession();
    const existing = entry.id ? s.entries.find((x) => x.id === entry.id) : null;
    if (entry.id && !existing) throw new VaultError('NOT_FOUND');
    const clean = cleanEntry(entry, existing);
    const entries = existing ? s.entries.map((x) => (x.id === clean.id ? clean : x)) : [...s.entries, clean];
    if (attachmentsSize(entries) > ATTACH_MAX_TOTAL && attachmentsSize(entries) > attachmentsSize(s.entries)) throw new VaultError('ATTACH_FULL');
    await persistEntries(entries);
    await touch();
    return { entry: summary(clean) };
  },

  async delete({ id }) {
    const s = await requireSession();
    const gone = s.entries.find((x) => x.id === id);
    await persistEntries(s.entries.filter((x) => x.id !== id), [...(s.deleted || []), tombstone(id)]);
    if (gone) await writeTrash(s, addToTrash(await readTrash(s), gone));
    await touch();
    return {};
  },

  // ----- trash (deleted items, kept TRASH_DAYS on this computer) -----

  async 'trash:list'() {
    const s = await requireSession();
    const trash = await readTrash(s);
    await touch();
    return { items: trash.map((t) => ({ ...summary(t.entry), deletedAt: t.deletedAt, daysLeft: daysLeft(t.deletedAt) })) };
  },

  async 'trash:restore'({ id }) {
    const s = await requireSession();
    const r = restoreFromTrash(await readTrash(s), id);
    if (!r.entry) throw new VaultError('NOT_FOUND');
    if (!s.entries.some((x) => x.id === id)) {
      await persistEntries([...s.entries, r.entry], (s.deleted || []).filter((t) => t.id !== id));
    }
    await writeTrash(s, r.trash);
    await touch();
    return { entry: summary(r.entry) };
  },

  /** Remove for good: one item ({ id }) or the whole trash ({}). */
  async 'trash:purge'({ id } = {}) {
    const s = await requireSession();
    const trash = id ? (await readTrash(s)).filter((t) => t.entry.id !== id) : [];
    await writeTrash(s, trash);
    await touch();
    return { count: trash.length };
  },

  async totp({ id }) {
    const s = await requireSession();
    const e = s.entries.find((x) => x.id === id);
    if (!e?.totp) throw new VaultError('NOT_FOUND');
    const r = await totpCode(e.totp);
    if (!r) throw new VaultError('TOTP_FORMAT');
    await touch();
    return r;
  },

  // ----- passkeys: Keyhaven's passkey window -----

  async 'pk:view'({ key }) {
    const req = pkRequestFor(key);
    const s = await getSession();
    const view = {
      kind: req.kind, rpId: req.rpId, origin: req.origin, rpName: req.rpName || '', user: req.user || null,
      unlocked: !!s, quick: s ? null : await quickState(), settings: await getSettings(),
    };
    if (!s) return view;
    await touch();
    if (req.kind === 'get') {
      view.choices = passkeysFor(s.entries, req.rpId, req.allow).map(({ entry, passkey }) => ({
        credentialId: passkey.credentialId, userName: passkey.userName || entry.username,
        displayName: passkey.userDisplayName, title: entry.title, createdAt: passkey.createdAt,
      }));
    } else {
      view.excluded = req.exclude.length > 0 && passkeysFor(s.entries, req.rpId, req.exclude).length > 0;
      view.replaces = passkeysFor(s.entries, req.rpId).some(({ passkey }) => passkey.userHandle === req.user.id);
      view.targets = passkeyTargets(s.entries, req);
    }
    return view;
  },

  /** create: { target: loginId | 'new' }   get: { credentialId } */
  async 'pk:approve'({ key, target, credentialId }) {
    const req = pkRequestFor(key);
    const s = await requireSession();
    if (req.kind === 'get') {
      const hit = passkeysFor(s.entries, req.rpId, req.allow).find(({ passkey }) => passkey.credentialId === credentialId);
      if (!hit) throw new VaultError('NOT_FOUND');
      const result = await signAssertion(hit.passkey, { challenge: req.challenge, origin: req.origin });
      await touch();
      req.finish({ result });
      return { done: true };
    }
    if (req.exclude.length && passkeysFor(s.entries, req.rpId, req.exclude).length) {
      req.finish({ error: 'InvalidStateError', message: 'The user attempted to register an authenticator that contains one of the credentials already registered with the relying party.' });
      return { done: true };
    }
    const { passkey, response } = await createPasskey({
      rpId: req.rpId, rpName: req.rpName, userHandle: req.user.id, userName: req.user.name,
      userDisplayName: req.user.displayName, challenge: req.challenge, origin: req.origin, credProps: req.credProps,
    });
    // A site has one passkey per account here: a new one for the same account replaces the old.
    const sameAccount = (p) => p.rpId === req.rpId && p.userHandle === req.user.id;
    let entries = s.entries.map((e) => (typeOf(e) === 'login' && (e.passkeys || []).some(sameAccount)
      ? { ...e, passkeys: e.passkeys.filter((p) => !sameAccount(p)), updatedAt: Date.now() } : e));
    const into = target && target !== 'new' ? entries.find((e) => e.id === target && typeOf(e) === 'login') : null;
    if (target && target !== 'new' && !into) throw new VaultError('NOT_FOUND');
    if (into && !passkeyTargets(entries, req).some((x) => x.id === into.id)) throw new VaultError('SITE_MISMATCH');
    let title;
    if (into) {
      const updated = cleanEntry({ ...into, passkeys: [...(into.passkeys || []), passkey] }, into);
      entries = entries.map((e) => (e.id === into.id ? updated : e));
      title = updated.title;
    } else {
      const created = cleanEntry({
        title: req.rpName || req.rpId, url: `https://${req.rpId}`, username: req.user.name, password: '', passkeys: [passkey],
      });
      entries = [...entries, created];
      title = created.title;
    }
    // A login left with neither a password nor a passkey after a replacement is removed.
    const emptied = entries.filter((e) => typeOf(e) === 'login' && !e.password && !(e.passkeys || []).length).map((e) => e.id);
    entries = entries.filter((e) => !emptied.includes(e.id));
    await persistEntries(entries, [...(s.deleted || []), ...emptied.map((id) => tombstone(id))]);
    await touch();
    req.finish({ result: response });
    return { done: true, title };
  },

  /** "Use another device": the browser's own passkey dialog takes over. */
  async 'pk:fallback'({ key }) {
    pkRequestFor(key).finish({ fallback: true });
    return {};
  },

  async 'pk:cancel'({ key }) {
    pkRequestFor(key).finish({ error: 'NotAllowedError' });
    return {};
  },

  // ----- authenticator -----

  /** All authenticator accounts with their current and next codes (never the secrets). */
  async 'otp:list'({ refresh = false } = {}) {
    const s = await requireSession();
    const { otpOffsetSeconds } = await getSettings();
    const now = Date.now();
    const list = otps(s.entries).sort(byOtpOrder);
    const accounts = await Promise.all(list.map(async (e) => {
      const sm = summary(e);
      if (e.kind === 'hotp') return { ...sm, code: null };
      const r = await otpCodes(e, now + otpOffsetSeconds * 1000);
      return { ...sm, ...(r || { code: null }) };
    }));
    if (!refresh) await touch(); // a timer refreshing codes must not keep the vault open
    const secrets = new Set(list.map((e) => e.secret));
    const unmoved = logins(s.entries).filter((e) => {
      const p = e.totp ? parseOtpUri(e.totp) : null;
      return p && !secrets.has(p.secret);
    }).length;
    return { accounts, now, offset: otpOffsetSeconds, unmoved };
  },

  async 'otp:hotpNext'({ id }) {
    const code = await hotpNext(id);
    await touch();
    return { code };
  },

  /** Add accounts from pasted links, scanned QR codes or another app's export file. */
  async 'otp:import'({ texts = [] }) {
    const s = await requireSession();
    const all = [];
    let invalid = 0;
    let encrypted = false;
    const formats = new Set();
    const batches = [];
    for (const text of [].concat(texts).slice(0, 200)) {
      const r = parseOtpImport(String(text).slice(0, 2_000_000));
      all.push(...r.accounts);
      invalid += r.invalid;
      encrypted = encrypted || r.encrypted;
      formats.add(r.format);
      batches.push(...r.batches);
    }
    if (encrypted && !all.length) throw new VaultError('OTP_ENCRYPTED');
    let order = Math.max(0, ...otps(s.entries).map((e) => e.order ?? 0)) + 1;
    const r = await addMany(s, all, (a) => ({ ...a, type: 'otp', title: a.issuer || a.account, order: order++ }));
    await touch();
    return { added: r.added, duplicates: r.duplicates, invalid: invalid + r.invalid, formats: [...formats], batches, encrypted };
  },

  /** Secrets for export / "show QR". Needs the master password again. */
  async 'otp:export'({ password, ids }) {
    const s = await requireSession();
    const record = await localGet('vault');
    const raw = await withLockout(() => unlockWithPassword(record, String(password ?? '')));
    raw.fill(0);
    const want = Array.isArray(ids) && ids.length ? new Set(ids) : null;
    const accounts = otps(s.entries).sort(byOtpOrder).filter((e) => !want || want.has(e.id)).map((e) => ({
      id: e.id, issuer: e.issuer, account: e.account, secret: e.secret, kind: e.kind,
      algorithm: e.algorithm, digits: e.digits, period: e.period, counter: e.counter,
    }));
    await touch();
    return { accounts };
  },

  async 'otp:reorder'({ ids }) {
    const s = await requireSession();
    const pos = new Map((Array.isArray(ids) ? ids : []).map((id, i) => [id, i + 1]));
    const now = Date.now();
    const entries = s.entries.map((e) => (typeOf(e) === 'otp' && pos.has(e.id) && e.order !== pos.get(e.id)
      ? { ...e, order: pos.get(e.id), updatedAt: now } : e));
    await persistEntries(entries);
    await touch();
    return {};
  },

  /** Copy the 2FA secrets kept on logins into authenticator accounts linked to those logins. */
  async 'otp:fromLogins'() {
    const s = await requireSession();
    const have = new Set(otps(s.entries).map((e) => e.secret));
    let order = Math.max(0, ...otps(s.entries).map((e) => e.order ?? 0)) + 1;
    const rows = [];
    for (const e of logins(s.entries)) {
      const p = e.totp ? parseOtpUri(e.totp) : null;
      if (!p || have.has(p.secret)) continue;
      have.add(p.secret);
      const site = siteKey(e.url);
      rows.push({
        ...p, type: 'otp', issuer: p.issuer || e.title || site || '', account: p.account || e.username || '',
        linkedLoginId: e.id, domains: site ? [site] : [], order: order++,
      });
    }
    const r = await addMany(s, rows, (row) => row);
    await touch();
    return { added: r.added };
  },

  async importCsv({ text }) {
    const s = await requireSession();
    const { entries: rows, skipped, source } = parsePasswordCsv(text);
    const r = await addMany(s, rows, (row) => ({ ...row, title: row.title || siteKey(row.url) || row.url }));
    await touch();
    return { ...r, skipped: skipped + r.invalid, source };
  },

  async setSettings(changes) {
    const next = await getSettings();
    const intIn = (k, lo, hi) => {
      if (!(k in changes)) return;
      const n = Math.round(Number(changes[k]));
      if (!(n >= lo && n <= hi)) throw new VaultError('BAD_SETTING');
      next[k] = n;
    };
    intIn('autoLockMinutes', 1, 60);
    intIn('clipboardSeconds', 30, 600);
    intIn('oldPasswordDays', 30, 3650);
    intIn('quickUnlockHours', 1, 168);
    intIn('otpOffsetSeconds', -300, 300);
    if ('autoBackupDays' in changes) {
      if (![0, 1, 7, 14, 30].includes(Number(changes.autoBackupDays))) throw new VaultError('BAD_SETTING');
      next.autoBackupDays = Number(changes.autoBackupDays);
    }
    if ('autoBackupTo' in changes) {
      if (!['downloads', 'gdrive', 'folder'].includes(changes.autoBackupTo)) throw new VaultError('BAD_SETTING');
      next.autoBackupTo = changes.autoBackupTo;
    }
    for (const k of ['showUsernames', 'phishWarnings', 'signupSuggest', 'autoBreachCheck', 'passkeys', 'whatsNew', 'weeklyNudge']) if (k in changes) next[k] = changes[k] === true;
    if ('language' in changes) {
      if (!['bn', 'en'].includes(changes.language)) throw new VaultError('BAD_SETTING');
      next.language = changes.language;
    }
    await localSet('settings', next);
    if ('language' in changes) await setupMenus();
    if ('autoBackupDays' in changes || 'autoBackupTo' in changes) await scheduleAutoBackup(true);
    if ('weeklyNudge' in changes) await scheduleNudge();
    if (await getSession()) await touch();
    return { settings: next };
  },

  /** A password was copied: wipe the clipboard after the configured delay (F11). */
  async clipboardCopied() {
    const { clipboardSeconds } = await getSettings();
    await chrome.alarms.create(CLIPBOARD_ALARM, { when: Date.now() + clipboardSeconds * 1000 });
    return { seconds: clipboardSeconds };
  },

  /** The whole security check (F12): risks per login, score, groups, breach status. */
  async securityReport() {
    const s = await requireSession();
    const report = await computeReport(s);
    await maybeAutoBreach(s, report);
    await touch();
    return {
      report: {
        ...report,
        breachRunning: !!breachRun,
        breachError: breachError?.code || null,
        autoBreachCheck: (await getSettings()).autoBreachCheck,
      },
    };
  },

  /** Short version for the popup. */
  async securitySummary() {
    const s = await requireSession();
    const r = await computeReport(s);
    return { score: r.score, grade: r.grade, total: r.total, counts: r.counts, atRisk: r.atRisk, trend: r.trend };
  },

  /** Run the breach check now, in the background; the page polls securityReport. */
  async breachCheck() {
    const s = await requireSession();
    if (!logins(s.entries).length) return { running: false };
    clearBreachError();
    startBreachRefresh({ full: true });
    await touch();
    return { running: true };
  },

  /** Mark a risk of a login as accepted (it stops lowering the score), or undo that. */
  async securityIgnore({ id, kind, ignore = true }) {
    const s = await requireSession();
    if (!RISK_KINDS.includes(kind)) throw new VaultError('BAD_SETTING');
    const e = s.entries.find((x) => x.id === id && typeOf(x) === 'login');
    if (!e) throw new VaultError('NOT_FOUND');
    const set = new Set(e.healthIgnore || []);
    if (ignore) set.add(kind); else set.delete(kind);
    const clean = cleanEntry({ ...e, healthIgnore: [...set] }, e);
    await persistEntries(s.entries.map((x) => (x.id === id ? clean : x)));
    await touch();
    return {};
  },

  /** Encrypted backup (F14): the vault exactly as stored — still locked by the master password. */
  async exportBackup() {
    const s = await requireSession();
    await touch();
    await localSet('lastBackupAt', Date.now());
    return { backup: backupFile(await localGet('vault'), s.entries.length) };
  },

  async backupStatus() {
    const { autoBackupDays, autoBackupTo } = await getSettings();
    return {
      lastBackupAt: (await localGet('lastBackupAt')) || 0,
      lastAutoBackupAt: (await localGet('lastAutoBackupAt')) || 0,
      autoBackupDays,
      autoBackupTo: autoBackupTo || 'downloads',
      canDownload: !!chrome.downloads,
      gdriveConnected: !!(await cloudState()),
    };
  },

  /** "Back up now" for the automatic backup (works while locked: the file is already encrypted). */
  async autoBackupNow() {
    return { ok: await autoBackup({ force: true }) };
  },

  async importBackup({ backup, password }) {
    const s = await requireSession();
    if (backup?.format !== 'keyhaven-backup' || !backup.vault?.password || !backup.vault?.data) throw new VaultError('BACKUP_FORMAT');
    checkVersion(backup.vault);
    const raw = await unlockWithPassword(backup.vault, String(password ?? ''));
    const { entries: rows } = await readData(backup.vault, await importDataKey(raw));
    raw.fill(0);
    const r = await addMany(s, rows, (row) => ({ ...row, id: undefined }));
    await touch();
    return { added: r.added, duplicates: r.duplicates };
  },

  // ----- folder sync -----

  async syncExport() {
    await requireSession();
    await localSet('syncState', { at: Date.now() });
    return { file: syncFile(await localGet('vault')) };
  },

  /**
   * Merge the sync file into this vault. Returns { file } when the file must be rewritten.
   * The file must hold the same vault (same data key); otherwise the page asks to join it.
   */
  async syncMerge({ file }) {
    const s = await requireSession();
    const r = await mergeSyncFile(s, file);
    await touch();
    return r;
  },

  /**
   * Join another computer's vault from its sync file: this vault's items are merged into it,
   * and from now on its master password and recovery key are used here too.
   */
  async syncJoin({ file, password }) {
    return joinSyncFile(await requireSession(), file, password);
  },

  // ----- emergency access (K of N printed codes) -----

  async 'emergency:status'() {
    const record = await localGet('vault');
    return record ? emergencyInfo(record) : { enabled: false };
  },

  /** Make a new set of codes (older codes stop working). Needs the master password again. */
  async 'emergency:create'({ password, threshold, total }) {
    await requireSession();
    const record = await localGet('vault');
    const raw = await withLockout(() => unlockWithPassword(record, String(password ?? '')));
    try {
      const { emergency, codes } = await lib(() => createEmergency(raw, { threshold, total }));
      await localSet('vault', { ...migrateRecord(await localGet('vault')), emergency, keysUpdatedAt: Date.now() });
      await touch();
      return { codes, info: emergencyInfo({ emergency }) };
    } finally {
      raw.fill(0);
    }
  },

  async 'emergency:remove'({ password }) {
    await requireSession();
    const record = await localGet('vault');
    const raw = await withLockout(() => unlockWithPassword(record, String(password ?? '')));
    raw.fill(0);
    const { emergency, ...rest } = record;
    await localSet('vault', { ...rest, keysUpdatedAt: Date.now() });
    await touch();
    return { info: { enabled: false } };
  },

  /** While locked: how many good codes have been typed so far (no secrets involved). */
  async 'emergency:check'({ codes }) {
    const record = await localGet('vault');
    if (!record?.emergency) throw new VaultError('EMERGENCY_OFF');
    const r = checkCodes(record.emergency, Array.isArray(codes) ? codes.slice(0, 10) : []);
    return { need: r.need, have: r.have, total: record.emergency.total, problems: r.problems };
  },

  /** K codes + a new master password. The used set is removed: make a new one afterwards. */
  async 'emergency:recover'({ codes, newPassword }) {
    const record = await localGet('vault');
    if (!record) throw new VaultError('NO_VAULT');
    checkVersion(record);
    const raw = await withLockout(() => lib(() => unlockWithCodes(record, Array.isArray(codes) ? codes.slice(0, 10) : [])));
    const { emergency, ...rest } = await setMasterPassword(migrateRecord(record), raw, newPassword);
    const updated = { ...rest, keysUpdatedAt: Date.now() };
    await localSet('vault', updated);
    await startSession(raw, updated);
    return { emergencyCleared: true };
  },

  // ----- share one item -----

  async 'share:create'({ id, expiresDays = 7 }) {
    const s = await requireSession();
    const e = s.entries.find((x) => x.id === id);
    if (!e) throw new VaultError('NOT_FOUND');
    const days = [0, 1, 7, 30].includes(Number(expiresDays)) ? Number(expiresDays) : 7;
    const expiresAt = days ? Date.now() + days * DAY_MS : 0;
    const passphrase = newPassphrase();
    const text = await packShare(e, passphrase, { from: s.meta?.identity?.name || '', expiresAt });
    await touch();
    return { text, passphrase, expiresAt, title: e.title };
  },

  /** Open a shared item to show what it is, without saving it. */
  async 'share:open'({ text, passphrase }) {
    const s = await requireSession();
    const r = await lib(() => openShare(text, passphrase));
    const clean = await lib(() => cleanEntry({ ...r.entry }));
    await touch();
    return { preview: summary(clean), from: r.from, sharedAt: r.sharedAt, expiresAt: r.expiresAt, duplicate: s.entries.some((x) => dupKey(x) === dupKey(clean)) };
  },

  async 'share:import'({ text, passphrase }) {
    const s = await requireSession();
    const r = await lib(() => openShare(text, passphrase));
    const clean = await lib(() => cleanEntry({ ...r.entry }));
    await persistEntries([...s.entries, clean]);
    await touch();
    return { entry: summary(clean) };
  },

  // ----- family vault -----

  async 'family:list'() {
    const s = await requireSession();
    const families = [];
    for (const f of s.meta?.families || []) families.push(await familyView(s, f));
    await touch();
    return { me: s.meta?.identity ? await meView(s.meta.identity) : null, families };
  },

  /** Make (or rename) this vault's family identity. */
  async 'family:setName'({ name }) {
    const s = await requireSession();
    const clean = String(name ?? '').replace(/\s+/g, ' ').trim().slice(0, 60);
    if (!clean) throw new VaultError('ENTRY_NEEDS_TITLE');
    return { me: await meView(await ensureIdentity(s, clean)) };
  },

  async 'family:create'({ name }) {
    const s = await requireSession();
    const me = s.meta?.identity;
    if (!me) throw new VaultError('FAMILY_NO_IDENTITY');
    const { file, keyRaw } = await newFamily(name, me);
    await putFamily(s, { id: file.id, name: file.name, key: toB64(keyRaw), keyId: file.keyId, role: 'owner' });
    await touch();
    return { file, family: await familyView(s, familyOf(s, file.id)) };
  },

  /** Before adding someone: who is this code, and which six words should they read out? */
  async 'family:invitePreview'({ code }) {
    await requireSession();
    const info = await lib(() => parseInvite(code));
    return { name: info.name, words: await fingerprint(info.publicKey), id: await memberId(info.publicKey) };
  },

  async 'family:members'({ file }) {
    await requireSession();
    await lib(() => checkFamilyFile(file));
    return { members: await memberList(file) };
  },

  async 'family:addMember'({ id, file, code }) {
    const s = await requireSession();
    const fam = familyOf(s, id);
    if (!fam || file?.id !== id) throw new VaultError('FAMILY_OTHER');
    if (file.keyId !== fam.keyId) throw new VaultError('FAMILY_KEY_CHANGED'); // merge first
    const out = await lib(async () => addMember(file, fromB64(fam.key), await parseInvite(code)));
    await touch();
    return { file: out, members: await memberList(out) };
  },

  async 'family:removeMember'({ id, file, memberId: who }) {
    const s = await requireSession();
    const fam = familyOf(s, id);
    if (!fam || file?.id !== id) throw new VaultError('FAMILY_OTHER');
    if (file.keyId !== fam.keyId) throw new VaultError('FAMILY_KEY_CHANGED');
    const r = await lib(() => removeMember(file, fromB64(fam.key), who));
    await putFamily(s, { ...fam, key: toB64(r.keyRaw), keyId: r.file.keyId });
    await touch();
    return { file: r.file, members: await memberList(r.file) };
  },

  /** Join from a family file someone added this vault to. Then merges right away. */
  async 'family:join'({ file }) {
    const s = await requireSession();
    const me = s.meta?.identity;
    if (!me) throw new VaultError('FAMILY_NO_IDENTITY');
    const opened = await lib(() => openFamily(file, me));
    await putFamily(s, { id: file.id, name: file.name, key: toB64(opened.keyRaw), keyId: file.keyId, role: opened.me.role });
    return familyMerge(s, file.id, file);
  },

  /**
   * Exchange items with the family file. Returns { file } when the page must write it back,
   * { removed: true } when this vault is no longer a member (its family items go to the trash).
   */
  async 'family:merge'({ id, file }) {
    return familyMerge(await requireSession(), id, file);
  },

  /** Leave a family. With its file, this vault is also taken off it (and the key changes). */
  async 'family:leave'({ id, file }) {
    const s = await requireSession();
    const fam = familyOf(s, id);
    if (!fam) throw new VaultError('FAMILY_OTHER');
    let out = null;
    if (file?.id === id && file.keyId === fam.keyId && s.meta?.identity) {
      const mine = await memberId(s.meta.identity.publicKey);
      if (file.members.length > 1 && file.members.some((m) => m.id === mine)) {
        out = (await removeMember(file, fromB64(fam.key), mine)).file;
      }
    }
    await putFamily(s, { ...fam, removed: true, key: '' });
    const dropped = await dropFamilyItems(s, id);
    await touch();
    return { file: out, dropped };
  },

  async disableChromeSaving() {
    return { chromeSaving: await disableChromeSaving() };
  },

  /** For the popup: entries that may be filled into this tab, plus any save offer. */
  async forTab({ tabId }) {
    const tab = await chrome.tabs.get(tabId);
    const s = await getSession();
    const pending = await getPending(tabId);
    const matches = s ? s.entries.filter((e) => entryMatchesPage(e, tab.url)).map(summary).sort(byTitle) : [];
    if (s) await touch();
    const https = !!tab.url?.startsWith('https:');
    return {
      site: https ? siteKey(tab.url) : null,
      origin: https ? new URL(tab.url).origin : null,
      matches,
      pending: pending ? pendingView(pending, s) : null,
    };
  },

  async fillTab({ tabId, id }) {
    const s = await requireSession();
    const tab = await chrome.tabs.get(tabId);
    const e = s.entries.find((x) => x.id === id);
    if (!e) throw new VaultError('NOT_FOUND');
    if (!entryMatchesPage(e, tab.url)) throw new VaultError('SITE_MISMATCH');
    await sendFill(tabId, e, tab.url);
    await touch();
    return {};
  },

  async pendingAction({ tabId, action }) {
    if (action === 'save') return savePending(tabId);
    await setPending(tabId, null);
    return {};
  },
};

// Content scripts only ever learn about entries for the page they run on.
export const contentHandlers = {
  async 'cs:query'({ kind = 'login' } = {}, sender) {
    const hasVault = !!(await localGet('vault'));
    const s = hasVault ? await getSession() : null;
    const settings = await getSettings();
    const label = (u) => (u ? (settings.showUsernames ? u : maskUsername(u)) : '');
    let matches = [];
    if (s) {
      if (kind === 'card' || kind === 'identity') {
        matches = s.entries.filter((e) => typeOf(e) === kind).map((e) => {
          const sm = summary(e);
          return { id: e.id, label: e.title, title: sm.sub || '' };
        });
      } else if (kind === 'otp') {
        matches = codesForPage(s.entries, sender.url).map((e) => (typeOf(e) === 'otp'
          ? { id: e.id, label: label(e.account) || e.issuer, title: e.issuer || e.title }
          : { id: e.id, label: label(e.username), title: e.title }));
      } else {
        matches = s.entries.filter((e) => entryMatchesPage(e, sender.url)).map((e) => ({ id: e.id, label: label(e.username), title: e.title }));
      }
    }
    // Passkeys, when the page is waiting for one from its login field's list (conditional mediation).
    const pkReq = kind === 'login' && sender.frameId === 0 ? conditionalRequestFor(sender.tab.id) : null;
    const passkeys = s && pkReq && new URL(sender.url).origin === pkReq.origin
      ? passkeysFor(s.entries, pkReq.rpId, pkReq.allow).map(({ entry, passkey }) => ({
        id: passkey.credentialId, label: label(passkey.userName || entry.username) || passkey.userDisplayName || '', title: entry.title,
      }))
      : [];
    // The page-side list only ever gets the label to display, masked unless the user chose otherwise.
    return { hasVault, unlocked: !!s, matches, passkeys, lang: settings.language, signupSuggest: settings.signupSuggest };
  },

  /** The user picked a passkey in Keyhaven's list under the login field: answer the page's request. */
  async 'cs:passkeyUse'({ credentialId }, sender) {
    const s = await requireSession();
    const req = conditionalRequestFor(sender.tab.id);
    if (!req || new URL(sender.url).origin !== req.origin) throw new VaultError('PASSKEY_GONE');
    const hit = passkeysFor(s.entries, req.rpId, req.allow).find(({ passkey }) => passkey.credentialId === credentialId);
    if (!hit) throw new VaultError('NOT_FOUND');
    const result = await signAssertion(hit.passkey, { challenge: req.challenge, origin: req.origin });
    await touch();
    req.finish({ result });
    return {};
  },

  async 'cs:fill'({ id }, sender) {
    const s = await requireSession();
    const e = s.entries.find((x) => x.id === id);
    if (!e || !entryMatchesPage(e, sender.url)) throw new VaultError('SITE_MISMATCH');
    await touch();
    return { username: e.username, password: e.password };
  },

  async 'cs:fillTotp'({ id }, sender) {
    const s = await requireSession();
    const e = codesForPage(s.entries, sender.url).find((x) => x.id === id);
    if (!e) throw new VaultError('SITE_MISMATCH');
    const code = await fillCodeFor(e);
    await touch();
    return { code };
  },

  /** Card and address details are filled only after the user picks one on the page. */
  async 'cs:fillCard'({ id }) {
    const s = await requireSession();
    const e = s.entries.find((x) => x.id === id && typeOf(x) === 'card');
    if (!e) throw new VaultError('NOT_FOUND');
    await touch();
    return { card: { cardholder: e.cardholder, number: e.number.replace(/\D/g, ''), expMonth: e.expMonth, expYear: e.expYear, cvv: e.cvv } };
  },

  async 'cs:fillIdentity'({ id }) {
    const s = await requireSession();
    const e = s.entries.find((x) => x.id === id && typeOf(x) === 'identity');
    if (!e) throw new VaultError('NOT_FOUND');
    await touch();
    const { fullName, email, phone, company, address1, address2, city, state, postcode, country } = e;
    return { identity: { fullName, email, phone, company, address1, address2, city, state, postcode, country } };
  },

  /** The page aborted its passkey request (AbortSignal): close Keyhaven's window. */
  async 'cs:passkeyCancel'({ reqId }, sender) {
    for (const r of pkRequests.values()) if (r.tabId === sender.tab.id && r.reqId === reqId) r.finish({ error: 'AbortError' });
    return {};
  },

  /** A strong password that keeps the field's / site's password rules (lib/pwrules.js). */
  async 'cs:generate'({ rules, minLength, maxLength } = {}, sender) {
    const r = rulesFor({ attribute: typeof rules === 'string' ? rules : '', host: hostOf(sender.url), minLength, maxLength });
    return { password: generateWithRules(r, { length: 20 }) };
  },

  /** Is this page pretending to be one of the user's sites? Only answered while unlocked. */
  async 'cs:phishCheck'(_msg, sender) {
    const settings = await getSettings();
    const s = settings.phishWarnings ? await getSession() : null;
    if (!s) return { warn: null };
    const host = hostOf(sender.url);
    const ignored = (await localGet('phishIgnored')) || [];
    if (!host || ignored.includes(host)) return { warn: null };
    if (s.entries.some((e) => entryMatchesPage(e, sender.url))) return { warn: null };
    const hosts = logins(s.entries).flatMap((e) => entryUrls(e).map(hostOf));
    return { warn: findLookalike(host, hosts), lang: settings.language };
  },

  async 'cs:phishIgnore'(_msg, sender) {
    const host = hostOf(sender.url);
    const ignored = (await localGet('phishIgnored')) || [];
    if (host && !ignored.includes(host)) await localSet('phishIgnored', [...ignored, host].slice(-500));
    return {};
  },

  /** A login, sign-up or change-password form was sent (oldPassword: the change form's current one). */
  async 'cs:offer'({ username, password, oldPassword }, sender) {
    if (!(await localGet('vault'))) return { show: false };
    if (typeof password !== 'string' || !password || password.length > 1000) return { show: false };
    const url = new URL(sender.url);
    const p = {
      site: siteKey(sender.url),
      origin: url.origin,
      username: String(username ?? '').slice(0, 500),
      password,
      at: Date.now(),
    };
    if (typeof oldPassword === 'string' && oldPassword && oldPassword.length <= 1000 && oldPassword !== password) p.oldPassword = oldPassword;
    const s = await getSession();
    const view = pendingView(p, s);
    if (view.mode === 'same') return { show: false };
    await setPending(sender.tab.id, p);
    return { show: true, ...view, lang: (await getSettings()).language };
  },

  async 'cs:pending'(_msg, sender) {
    const p = await getPending(sender.tab.id);
    if (!p || p.site !== siteKey(sender.url)) return { show: false };
    const view = pendingView(p, await getSession());
    if (view.mode === 'same') { await setPending(sender.tab.id, null); return { show: false }; }
    return { show: true, ...view, lang: (await getSettings()).language };
  },

  async 'cs:save'(_msg, sender) {
    return savePending(sender.tab.id);
  },

  async 'cs:dismiss'(_msg, sender) {
    await setPending(sender.tab.id, null);
    return {};
  },
};

export function isExtensionPage(sender) {
  return sender.id === chrome.runtime.id && typeof sender.url === 'string' && sender.url.startsWith(chrome.runtime.getURL(''));
}

export function isTopFrameContentScript(sender) {
  return isContentScript(sender) && sender.frameId === 0;
}

/** Our content script in an HTTPS page or one of its HTTPS frames. */
export function isContentScript(sender) {
  return sender.id === chrome.runtime.id && !!sender.tab && Number.isInteger(sender.frameId) && sender.frameId >= 0
    && typeof sender.url === 'string' && sender.url.startsWith('https://');
}

// What the content script in an iframe may ask: the fill list and filling, always matched
// against the frame's own address (sender.url), never the page around it. Save offers,
// lookalike warnings and passkeys stay with the top frame.
export const FRAME_HANDLERS = new Set(['cs:query', 'cs:fill', 'cs:fillTotp', 'cs:fillCard', 'cs:fillIdentity', 'cs:generate']);

export async function route(msg, sender) {
  const type = msg?.type;
  if (isExtensionPage(sender) && Object.hasOwn(pageHandlers, type)) return pageHandlers[type](msg, sender);
  if (Object.hasOwn(contentHandlers, type)
      && (isTopFrameContentScript(sender) || (FRAME_HANDLERS.has(type) && isContentScript(sender)))) {
    return contentHandlers[type](msg, sender);
  }
  throw new VaultError('FORBIDDEN');
}
