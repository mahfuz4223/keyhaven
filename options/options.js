import { installErrorLog } from '../lib/errorlog.js';
import {
  send, h, $, show, icon, iconButton, avatar, displayTitle, entrySub,
  errorText, flash, copyText, toast, toBn, formatDate, bindReveal, locale,
  t, getLang, setLang, translateDom, TYPE_LABEL,
} from '../lib/ui.js';
import { passwordStrength, STRENGTH_LABELS, generatePassword } from '../lib/generator.js';
import { changePasswordUrl } from '../lib/security.js';
import { buildEditor } from '../lib/editor.js';
import { FIELD_TYPES } from '../lib/itemtypes.js';
import { toB64, fromB64 } from '../lib/crypto.js';
import { mountAuthenticator } from '../lib/authenticator.js';
import { mountTogether, renderTogether, showEmergencyUnlock, familyChoices, shareItem } from './together.js';

import { downloadJson, paintLastBackup, renderRestoreSources, readSyncFile, SYNC_TYPES, syncSupported, idbGet, idbSet, askPassword, scheduleSync, autoSync, renderCloud, renderSync } from './data.js';

installErrorLog('options');

export const flashEl = $('#flash');
let entries = [];
export let settings = { showUsernames: false, autoLockMinutes: 5, clipboardSeconds: 30 };
let quick = { pin: false, hello: false, available: false };
let editingId = null;
let editor = null;
export let current = null; // 'setup' | 'locked' | 'app'
export let page = 'entries';
let filter = 'all';
let otpApp = null; // the mounted authenticator, only while its page is open
export function setSettingsState(v) { settings = v; }

// Static text, icons and reveal buttons in the HTML.
translateDom(document.body);
document.querySelectorAll('[data-icon]').forEach((s) => s.replaceWith(icon(s.dataset.icon, Number(s.dataset.size) || 18)));
document.querySelectorAll('[data-reveal]').forEach((b) => bindReveal(b, document.getElementById(b.dataset.reveal)));
$('#langPick').value = getLang();

// ---------- view switching ----------

function setView(name) {
  current = name;
  show($('#viewSetup'), name === 'setup');
  show($('#viewLocked'), name === 'locked');
  show($('#viewApp'), name === 'app');
  show($('#lockBtn'), name === 'app');
  if (name !== 'app') {
    // Remove decrypted data from the page whenever we leave the unlocked view.
    entries = [];
    $('#entryList').replaceChildren();
    $('#healthBody').replaceChildren();
    closeOtp();
    stopSecPoll();
    secReport = null;
    fix = null;
    sec.open.clear();
    if ($('#editor').open) closeEditor();
  }
}

async function render() {
  const st = await send('status');
  settings = st.settings;
  quick = st.quick || quick;
  if (settings.language !== getLang()) {
    setLang(settings.language);
    location.reload();
    return;
  }
  if (!st.hasVault) {
    setView('setup');
    setStep(1);
    $('#newPw').focus();
    return;
  }
  if (!st.unlocked) {
    setView('locked');
    const recovering = location.hash === '#recover';
    const emergency = location.hash === '#emergency';
    show($('#unlockForm'), !recovering && !emergency);
    show($('#recoverForm'), recovering);
    showEmergencyUnlock(emergency);
    paintQuickUnlock();
    if (st.lockoutWaitMs > 0) flash(flashEl, errorText({ code: 'WAIT', waitMs: st.lockoutWaitMs }), 'err', 0);
    if (!emergency) (recovering ? $('#recWords') : quick.available && quick.pin ? $('#pinInput') : $('#unlockPw')).focus();
    if (location.hash === '#hello' && quick.available && quick.hello) helloUnlock();
    return;
  }
  setView('app');
  renderChromeStatus(st.chromeSaving);
  renderSettings();
  await loadEntries();
  const fromHash = location.hash.slice(1);
  $('#otpCount').textContent = st.otpCount ? toBn(st.otpCount) : '';
  navigate(['otp', 'health', 'import', 'backup', 'settings', 'sync', 'trash', 'family'].includes(fromHash) ? fromHash : 'entries');
  autoSync();
  renderCloud();
}

export function handleError(e, target = flashEl) {
  if (e?.code === 'LOCKED') {
    flash(flashEl, errorText(e), 'warn');
    return render();
  }
  flash(target, errorText(e), 'err', 0);
}

// Notice auto-lock while the page stays open, and hide the data.
setInterval(async () => {
  if (current !== 'app') return;
  try {
    const st = await send('status');
    if (!st.unlocked) {
      flash(flashEl, t('নিষ্ক্রিয় থাকায় vault লক হয়ে গেছে।'), 'warn', 0);
      await render();
    }
  } catch { /* service worker restarting */ }
}, 10000);

async function changeLanguage(lang) {
  try {
    await send('setSettings', { language: lang });
  } catch { /* still switch this page */ }
  setLang(lang);
  location.reload();
}
$('#langPick').addEventListener('change', (ev) => changeLanguage(ev.target.value));
$('#langSetting').addEventListener('change', (ev) => changeLanguage(ev.target.value));

// ---------- strength meters ----------

function bindMeter(inputSel, meterSel, labelSel) {
  const update = () => {
    const v = $(inputSel).value;
    const { score } = passwordStrength(v);
    $(meterSel).dataset.score = v ? score : '';
    if (labelSel) $(labelSel).textContent = v ? `${t('শক্তি')}: ${t(STRENGTH_LABELS[score])}` : '';
  };
  $(inputSel).addEventListener('input', update);
  return update;
}
bindMeter('#newPw', '#newPwMeter', '#newPwLabel');
bindMeter('#chPw', '#chPwMeter');

function checkNewPassword(a, b) {
  if (a.length < 12) return t('Master password কমপক্ষে ১২ অক্ষরের হতে হবে।');
  if (a !== b) return t('দুইবার লেখা password মেলেনি।');
  if (passwordStrength(a).score < 2) return t('Password টা খুব দুর্বল। আরও লম্বা করুন বা কয়েকটা এলোমেলো শব্দ জুড়ুন।');
  return null;
}

// ---------- setup wizard ----------

function setStep(n) {
  [1, 2, 3].forEach((i) => show($(`#setupStep${i}`), i === n));
  document.querySelectorAll('.steps li').forEach((li) => {
    const i = Number(li.dataset.step);
    li.className = i === n ? 'active' : i < n ? 'done' : '';
  });
}

function chromeStatusMessage(cs) {
  return cs.enabled === false
    ? t('✓ Chrome-এর নিজের পাসওয়ার্ড সেভিং বন্ধ করা হয়েছে। এখন থেকে নতুন পাসওয়ার্ড Keyhaven-এ সেভ হবে।')
    : t('Chrome-এর পাসওয়ার্ড সেভিং বন্ধ করা যায়নি (হয়তো অফিসের policy আটকাচ্ছে)। সেটিংস পেজে বিস্তারিত দেখুন।');
}

$('#setupStep1').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const pw = $('#newPw').value;
  const problem = checkNewPassword(pw, $('#newPw2').value);
  if (problem) return flash(flashEl, problem, 'err', 0);
  const btn = $('#setupCreate');
  const label = btn.textContent;
  btn.disabled = true;
  btn.textContent = t('তৈরি হচ্ছে…');
  try {
    const r = await send('setup', { password: pw });
    $('#newPw').value = '';
    $('#newPw2').value = '';
    flashEl.hidden = true;
    $('#recoveryWords').replaceChildren(...r.recoveryWords.map((w) => h('li', {}, w)));
    $('#setupChromeStatus').textContent = chromeStatusMessage(r.chromeSaving);
    setStep(2);
  } catch (e) {
    handleError(e);
  } finally {
    btn.disabled = false;
    btn.textContent = label;
  }
});

$('#wroteDown').addEventListener('change', () => { $('#setupStep2Next').disabled = !$('#wroteDown').checked; });
$('#setupStep2Next').addEventListener('click', () => {
  $('#recoveryWords').replaceChildren(); // never show the words again
  setStep(3);
});
$('#setupGoImport').addEventListener('click', () => { location.hash = '#import'; render(); });
$('#setupSkip').addEventListener('click', () => { location.hash = ''; render(); });

$('#setupFromSync').addEventListener('click', async () => {
  try {
    if (!syncSupported()) throw Object.assign(new Error(), { code: 'SYNC_UNSUPPORTED' });
    const [handle] = await window.showOpenFilePicker({ types: SYNC_TYPES, multiple: false });
    if ((await handle.requestPermission({ mode: 'readwrite' })) !== 'granted') throw Object.assign(new Error(), { code: 'SYNC_PERMISSION' });
    const file = await readSyncFile(handle);
    const password = await askPassword(t('Sync ফাইলের vault খুলুন'), t('অন্য কম্পিউটারে যে master password দিয়ে Keyhaven খোলেন, সেটা দিন।'));
    if (password == null) return;
    const r = await send('setupFromSync', { file, password });
    await idbSet('syncHandle', handle);
    toast(t('{n}টা আইটেম নিয়ে vault চালু হয়েছে', { n: r.count }));
    location.hash = '';
    await render();
  } catch (e) {
    if (e?.name === 'AbortError') return;
    handleError(e);
  }
});

// ---------- unlock, quick unlock & recovery ----------

$('#unlockForm').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const btn = $('#unlockBtn');
  const label = btn.textContent;
  btn.disabled = true;
  btn.textContent = t('খোলা হচ্ছে…');
  try {
    await send('unlock', { password: $('#unlockPw').value });
    $('#unlockPw').value = '';
    flashEl.hidden = true;
    await render();
  } catch (e) {
    handleError(e);
    $('#unlockPw').select();
  } finally {
    btn.disabled = false;
    btn.textContent = label;
  }
});

function paintQuickUnlock() {
  show($('#quickBox'), quick.available);
  show($('#pinBox'), quick.available && quick.pin);
  show($('#helloBtn'), quick.available && quick.hello && !!window.PublicKeyCredential);
}

async function pinUnlock() {
  try {
    await send('unlockPin', { pin: $('#pinInput').value });
    $('#pinInput').value = '';
    flashEl.hidden = true;
    await render();
  } catch (e) {
    $('#pinInput').select();
    if (e.code === 'QUICK_LOCKED_OUT' || e.code === 'QUICK_UNAVAILABLE') {
      quick.available = false;
      paintQuickUnlock();
      $('#unlockPw').focus();
    }
    handleError(e);
  }
}
$('#pinBtn').addEventListener('click', pinUnlock);
$('#pinInput').addEventListener('keydown', (ev) => { if (ev.key === 'Enter') { ev.preventDefault(); pinUnlock(); } });

async function helloUnlock() {
  try {
    const { challenge, credentialId } = await send('helloChallenge');
    const cred = await navigator.credentials.get({
      publicKey: {
        challenge: fromB64(challenge),
        allowCredentials: [{ type: 'public-key', id: fromB64(credentialId) }],
        userVerification: 'required',
        timeout: 60000,
      },
    });
    const r = cred.response;
    await send('unlockHello', {
      assertion: {
        authenticatorData: toB64(new Uint8Array(r.authenticatorData)),
        clientDataJSON: toB64(new Uint8Array(r.clientDataJSON)),
        signature: toB64(new Uint8Array(r.signature)),
      },
    });
    history.replaceState(null, '', location.pathname);
    flashEl.hidden = true;
    await render();
  } catch (e) {
    if (e?.name === 'NotAllowedError' || e?.name === 'AbortError') return; // cancelled
    handleError(typeof e?.code === 'string' ? e : { code: 'HELLO_UNSUPPORTED' });
  }
}
$('#helloBtn').addEventListener('click', helloUnlock);

$('#toRecover').addEventListener('click', (ev) => {
  ev.preventDefault();
  location.hash = '#recover';
  render();
});
$('#backToUnlock').addEventListener('click', () => { location.hash = ''; render(); });

$('#recoverForm').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const problem = checkNewPassword($('#recPw').value, $('#recPw2').value);
  if (problem) return flash(flashEl, problem, 'err', 0);
  const btn = $('#recoverBtn');
  btn.disabled = true;
  try {
    await send('recover', { words: $('#recWords').value, newPassword: $('#recPw').value });
    ['#recWords', '#recPw', '#recPw2'].forEach((s) => { $(s).value = ''; });
    location.hash = '';
    toast(t('Vault খোলা হয়েছে, নতুন master password সেট হয়েছে'));
    await render();
  } catch (e) {
    handleError(e);
  } finally {
    btn.disabled = false;
  }
});

$('#lockBtn').addEventListener('click', async () => {
  await send('lock');
  await render();
});

// ---------- navigation ----------

export function navigate(to) {
  page = to;
  document.querySelectorAll('[data-nav]').forEach((b) => {
    if (b.dataset.nav === to) b.setAttribute('aria-current', 'page'); else b.removeAttribute('aria-current');
  });
  document.querySelectorAll('[data-page]').forEach((s) => show(s, s.dataset.page === to));
  history.replaceState(null, '', to === 'entries' ? location.pathname : `#${to}`);
  if (to === 'health') renderHealth(); else stopSecPoll();
  if (to === 'sync') renderSync();
  if (to === 'backup') { paintLastBackup(); renderRestoreSources(); }
  if (to === 'trash') renderTrash();
  if (to === 'family') renderTogether();
  if (to === 'otp') openOtp(); else closeOtp();
  if (to === 'entries') $('#search').focus();
}
document.querySelectorAll('[data-nav]').forEach((b) => b.addEventListener('click', () => navigate(b.dataset.nav)));

document.addEventListener('keydown', (ev) => {
  if (ev.key === '/' && current === 'app' && !$('#editor').open && !['INPUT', 'TEXTAREA', 'SELECT'].includes(document.activeElement?.tagName)) {
    ev.preventDefault();
    const otpSearch = page === 'otp' && $('#otpRoot .otp-search input');
    if (otpSearch) otpSearch.focus(); else navigate('entries');
  }
});

// ---------- trash ----------

async function renderTrash() {
  const box = $('#trashList');
  try {
    const { items } = await send('trash:list');
    $('#trashCount').textContent = items.length ? toBn(items.length) : '';
    show($('#trashEmptyAll'), items.length > 0);
    if (!items.length) {
      box.replaceChildren(h('div', { class: 'empty-state' }, icon('trash', 36), h('p', {}, t('ট্র্যাশ খালি।'))));
      return;
    }
    box.replaceChildren(...items.map((e) => h('div', { class: 'entry trash-row' },
      avatar(e),
      h('div', { style: 'min-width:0' },
        h('div', { class: 'name' }, displayTitle(e)),
        h('div', { class: 'site' }, (e.type || 'login') === 'login' ? e.site || e.url || '' : t(TYPE_LABEL[e.type]))),
      h('div', { class: 'user user-col small muted', style: 'white-space:normal;line-height:1.35' },
        h('div', {}, `${t('মোছা হয়েছে')}: ${formatDate(e.deletedAt)}`), h('div', {}, t('আর {n} দিন', { n: e.daysLeft }))),
      h('div', { class: 'actions', style: 'opacity:1' },
        h('button', { onclick: () => restoreTrash(e) }, icon('undo', 15), t('ফেরত আনুন')),
        iconButton('trash', t('স্থায়ীভাবে মুছুন'), () => purgeTrash(e))))));
  } catch (e) { handleError(e); }
}

async function restoreTrash(e) {
  try {
    await send('trash:restore', { id: e.id });
    toast(t('“{name}” ফেরত আনা হয়েছে', { name: displayTitle(e) }));
    await loadEntries();
    scheduleSync();
    renderTrash();
  } catch (err) { handleError(err); }
}

async function purgeTrash(e) {
  const ok = e
    ? confirm(t('“{name}” স্থায়ীভাবে মুছে ফেলবেন? এটা আর ফেরত আনা যাবে না।', { name: displayTitle(e) }))
    : confirm(t('ট্র্যাশের সব আইটেম স্থায়ীভাবে মুছে ফেলবেন? এগুলো আর ফেরত আনা যাবে না।'));
  if (!ok) return;
  try {
    await send('trash:purge', e ? { id: e.id } : {});
    toast(t('স্থায়ীভাবে মুছে ফেলা হয়েছে'));
    renderTrash();
  } catch (err) { handleError(err); }
}
$('#trashEmptyAll').addEventListener('click', () => purgeTrash(null));

// ---------- authenticator (2FA codes) ----------

function openOtp() {
  closeOtp();
  otpApp = mountAuthenticator($('#otpRoot'), {
    copyValue,
    onLocked: () => render(),
    onCount: (n) => { $('#otpCount').textContent = n ? toBn(n) : ''; },
  });
}

function closeOtp() {
  otpApp?.destroy();
  otpApp = null;
  $('#otpRoot').replaceChildren();
}

// ---------- Chrome password saving status (F5) ----------

function renderChromeStatus(cs) {
  const banner = $('#chromeBanner');
  const off = cs.enabled === false;
  const policy = cs.control === 'not_controllable' || cs.control === 'controlled_by_other_extensions';
  $('#chromeStatusText').textContent = off
    ? t('✓ বন্ধ আছে। Chrome আর নতুন পাসওয়ার্ড সেভ করবে না।')
    : policy
      ? t('চালু আছে, আর অফিসের policy বা অন্য কোনো extension এটা নিয়ন্ত্রণ করছে, তাই বন্ধ করা যাচ্ছে না।')
      : t('চালু আছে — Chrome এখনো নিজে পাসওয়ার্ড সেভ করার প্রস্তাব দেবে।');
  show($('#disableChrome'), !off && !policy);
  if (off) { show(banner, false); return; }
  banner.className = 'banner warn';
  banner.replaceChildren(...[icon('shield'),
    h('p', {}, t('Chrome-এর নিজের পাসওয়ার্ড সেভিং এখনো চালু আছে।')),
    !policy && h('button', { onclick: disableChrome }, t('বন্ধ করুন'))].filter(Boolean));
  show(banner, true);
}

async function disableChrome() {
  try {
    const r = await send('disableChromeSaving');
    renderChromeStatus(r.chromeSaving);
    if (r.chromeSaving.enabled === false) toast(t('Chrome-এর পাসওয়ার্ড সেভিং বন্ধ হয়েছে'));
  } catch (e) { handleError(e); }
}
$('#disableChrome').addEventListener('click', disableChrome);

// ---------- entries (F7) ----------

let familyNames = new Map(); // family id → name, for the badge on shared items

export async function loadEntries() {
  const r = await send('list');
  entries = r.entries;
  familyNames = new Map((await familyChoices()).map((f) => [f.id, f.name]));
  $('#navCount').textContent = toBn(entries.length);
  renderEntries();
}

const TYPE_FILTERS = [['all', 'সব'], ['fav', 'প্রিয়'], ['login', 'লগইন'], ['passkey', 'Passkey'], ['card', 'কার্ড'], ['note', 'নোট'], ['identity', 'ঠিকানা'],
  ...Object.entries(FIELD_TYPES).map(([k, v]) => [k, v.label])];

function passesFilter(e) {
  if (filter === 'all') return true;
  if (filter === 'fav') return e.favorite;
  if (filter === 'passkey') return e.passkeys > 0;
  if (filter.startsWith('tag:')) return (e.tags || []).includes(filter.slice(4));
  return (e.type || 'login') === filter;
}

function renderChips() {
  const tagCounts = new Map();
  entries.forEach((e) => (e.tags || []).forEach((tag) => tagCounts.set(tag, (tagCounts.get(tag) || 0) + 1)));
  const tags = [...tagCounts].sort((a, b) => b[1] - a[1]).slice(0, 12).map(([tag]) => tag);
  const chip = (key, label, ic) => h('button', {
    type: 'button', class: 'chip', 'aria-pressed': String(filter === key),
    onclick: () => { filter = filter === key && key !== 'all' ? 'all' : key; renderEntries(); },
  }, ic && icon(ic, 13), label);
  $('#filterChips').replaceChildren(
    ...TYPE_FILTERS.filter(([k]) => k === 'all' || k === 'passkey' || entries.some((e) => (k === 'fav' ? e.favorite : (e.type || 'login') === k)))
      .map(([k, label]) => (k === 'passkey'
        ? chip(k, `${t(label)} ${toBn(entries.filter((e) => e.passkeys > 0).length)}`, 'passkey')
        : chip(k, t(label)))),
    ...tags.map((tag) => chip(`tag:${tag}`, tag, 'tag')));
}

function renderEntries() {
  renderChips();
  const q = $('#search').value.trim().toLowerCase();
  const rows = entries.filter(passesFilter).filter((e) => !q
    || [e.title, e.site, e.username, e.url, e.sub, ...(e.tags || []), ...(e.urls || [])].some((v) => v?.toLowerCase().includes(q)));
  $('#entryList').replaceChildren(...rows.map(entryRow));
  const empty = $('#entryEmpty');
  show(empty, !rows.length);
  if (!rows.length && filter === 'passkey' && !q) {
    empty.replaceChildren(icon('passkey', 36),
      h('p', {}, h('b', {}, t('এখনো কোনো passkey সেভ করা নেই'))),
      h('p', { class: 'muted', style: 'max-width:52ch;margin:0 auto 10px' }, settings.passkeys === false
        ? t('Passkey বন্ধ করা আছে। সেটিংসে “Passkey সেভ ও ব্যবহার” চালু করুন।')
        : t('কোনো সাইটের অ্যাকাউন্ট সেটিংসে “Passkey যোগ করুন” (Add a passkey) চাপুন। Keyhaven-এর উইন্ডো খুলবে, “সেভ করুন” চাপলেই passkey এখানে চলে আসবে। পরে সেই সাইটে “Sign in with a passkey” চাপলে Keyhaven দিয়ে ঢুকতে পারবেন।')),
      settings.passkeys === false ? h('div', { class: 'row', style: 'justify-content:center' },
        h('button', { class: 'primary', onclick: () => navigate('settings') }, icon('settings'), t('সেটিংসে যান'))) : '');
  } else if (!rows.length) {
    empty.replaceChildren(icon(entries.length ? 'search' : 'shield', 36),
      h('p', {}, entries.length ? t('কিছু পাওয়া যায়নি।') : t('ভল্ট এখনো খালি।')),
      !entries.length && h('div', { class: 'row', style: 'justify-content:center' },
        h('button', { class: 'primary', onclick: () => navigate('import') }, icon('upload'), t('Import করুন')),
        h('button', { onclick: () => openEditor(null) }, icon('plus'), t('নিজে যোগ করুন'))));
  }
}

function entryRow(e) {
  const type = e.type || 'login';
  const row = h('div', {
    class: 'entry', tabindex: 0, role: 'button', 'aria-label': t('{name} এডিট করুন', { name: displayTitle(e) }),
    onclick: () => openEditor(e.id),
    onkeydown: (ev) => { if (ev.target === row && ev.key === 'Enter') openEditor(e.id); },
  },
  avatar(e),
  h('div', { style: 'min-width:0' },
    h('div', { class: 'name' }, e.favorite && h('span', { class: 'fav' }, icon('star', 13)), displayTitle(e)),
    h('div', { class: 'site' }, type === 'login' ? e.site || e.url || '' : t(TYPE_LABEL[type]),
      type === 'login' && e.passkeys > 0 && h('span', { class: 'badge ok', style: 'margin-left:6px', title: t('Passkey আছে') }, icon('passkey', 12), 'passkey'),
      e.collectionId && familyNames.has(e.collectionId) && h('span', { class: 'badge ok', style: 'margin-left:6px', title: t('পরিবার-ভল্টে শেয়ার করা') }, icon('user', 12), familyNames.get(e.collectionId)),
      ...(e.tags || []).slice(0, 3).map((tag) => h('span', { class: 'badge tag' }, tag)))),
  h('div', { class: 'user user-col' }, entrySub(e, settings.showUsernames)),
  h('div', { class: 'actions' },
    type === 'login' && e.username && iconButton('user', t('ইউজারনেম কপি'), (ev) => { ev.stopPropagation(); copyField(e.id, 'username'); }),
    type === 'login' && e.hasPassword !== false && iconButton('key', t('পাসওয়ার্ড কপি'), (ev) => { ev.stopPropagation(); copyField(e.id, 'password'); }),
    type === 'login' && e.hasTotp && iconButton('code', t('2FA কোড কপি'), (ev) => { ev.stopPropagation(); copyTotp(e.id); }),
    type === 'login' && e.url && iconButton('external', t('সাইট খুলুন'), (ev) => { ev.stopPropagation(); openSite(e.url); }),
    type === 'card' && iconButton('copy', t('কার্ড নম্বর কপি'), (ev) => { ev.stopPropagation(); copyField(e.id, 'number'); }),
    e.copyKey && iconButton('copy', t('কপি'), (ev) => { ev.stopPropagation(); copyField(e.id, e.copyKey); }),
    e.attachments > 0 && h('span', { class: 'badge', title: t('ফাইল সংযুক্তি') }, icon('paperclip', 12), toBn(e.attachments))));
  return row;
}

function openSite(url) {
  const u = /^https?:\/\//i.test(url) ? url : `https://${url}`;
  try {
    const p = new URL(u);
    if (p.protocol === 'https:' || p.protocol === 'http:') chrome.tabs.create({ url: p.href });
  } catch { /* not a web address */ }
}

async function copyValue(value, kind) {
  if (kind === 'password' || kind === 'secret' || kind === 'totp') {
    const secs = await copyText(value, { secret: true });
    const what = kind === 'totp' ? t('2FA কোড') : kind === 'password' ? t('পাসওয়ার্ড') : t('গোপন তথ্য');
    toast(secs ? t('{what} কপি হয়েছে · {n} সেকেন্ড পর clipboard মুছে যাবে', { what, n: secs }) : t('{what} কপি হয়েছে', { what }));
  } else {
    await copyText(value);
    toast(kind === 'username' ? t('ইউজারনেম কপি হয়েছে') : t('কপি হয়েছে'));
  }
}

async function copyField(id, field) {
  try {
    const { entry } = await send('get', { id });
    const kind = field === 'password' ? 'password' : field === 'username' ? 'username' : 'secret';
    await copyValue(field === 'number' ? String(entry.number).replace(/\s/g, '') : entry[field], kind);
  } catch (e) { handleError(e); }
}

async function copyTotp(id) {
  try {
    const r = await send('totp', { id });
    await copyValue(r.code, 'totp');
  } catch (e) { handleError(e); }
}

$('#search').addEventListener('input', renderEntries);
$('#addEntry').addEventListener('click', () => openEditor(null));

async function openEditor(id, { fix: fixInfo = null } = {}) {
  editingId = id;
  $('#editorError').hidden = true;
  let e = null;
  if (id) {
    try { e = (await send('get', { id })).entry; } catch (err) { fix = null; return handleError(err); }
  }
  // Fix flow: a fresh strong password is already filled in (the old one goes to the history on save).
  if (fixInfo?.newPassword && e?.type === 'login') e = { ...e, password: generatePassword({ length: 20 }) };
  const newType = ['login', 'card', 'note', 'identity', ...Object.keys(FIELD_TYPES)].includes(filter) ? filter : 'login'; // passkeys come from sites, not this form
  editor = buildEditor(e, { defaults: { type: newType }, onCopy: copyValue });
  $('#editorBody').replaceChildren(...[fixInfo && fixBanner(fixInfo), editor.node].filter(Boolean));
  $('#editorTitle').textContent = id ? t('আইটেম এডিট') : t('নতুন আইটেম');
  $('#editorMeta').textContent = id ? `${t('তৈরি')}: ${formatDate(e.createdAt)} · ${t('শেষ বদল')}: ${formatDate(e.updatedAt)}` : '';
  show($('#editorDelete'), !!id);
  show($('#editorShare'), !!id);
  const fams = await familyChoices();
  show($('#editorPlaceRow'), fams.length > 0);
  $('#editorPlace').replaceChildren(h('option', { value: '' }, t('শুধু আমার ভল্টে')),
    ...fams.map((f) => h('option', { value: f.id }, t('পরিবার: {name}', { name: f.name }))));
  $('#editorPlace').value = e?.collectionId && fams.some((f) => f.id === e.collectionId) ? e.collectionId : '';
  $('#editor').showModal();
  editor.focus();
}

function closeEditor({ keepFix = false } = {}) {
  if (!keepFix) fix = null;
  $('#editorBody').replaceChildren();
  editor = null;
  editingId = null;
  if ($('#editor').open) $('#editor').close();
}

// The close event arrives a moment later; by then the fix flow may have opened the next item.
$('#editor').addEventListener('close', () => { if (!$('#editor').open) $('#editorBody').replaceChildren(); });
$('#editorCancel').addEventListener('click', () => closeEditor());
$('#editorShare').addEventListener('click', () => { if (editingId) shareItem(editingId); });
$('#editorClose').addEventListener('click', () => closeEditor());
$('#editor').addEventListener('cancel', () => { fix = null; }); // Esc ends the fix flow

$('#editorForm').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  try {
    const entry = editor.read();
    if (!$('#editorPlaceRow').hidden) entry.collectionId = $('#editorPlace').value;
    await send('save', { entry });
    const wasNew = !editingId;
    closeEditor({ keepFix: true });
    toast(wasNew ? t('নতুন আইটেম যোগ হয়েছে') : t('সেভ হয়েছে'));
    await loadEntries();
    scheduleSync();
    if (page === 'health') renderHealth();
    if (fix) nextFix();
  } catch (e) {
    if (e.code === 'LOCKED') { closeEditor(); return handleError(e); }
    flash($('#editorError'), errorText(e), 'err', 0);
  }
});

$('#editorDelete').addEventListener('click', async () => {
  if (!editingId || !confirm(t('এই আইটেমটা ট্র্যাশে পাঠাবেন? ৩০ দিনের মধ্যে “ট্র্যাশ” থেকে ফেরত আনা যাবে।'))) return;
  try {
    await send('delete', { id: editingId });
    closeEditor({ keepFix: true });
    toast(t('ট্র্যাশে পাঠানো হয়েছে'));
    await loadEntries();
    scheduleSync();
    if (page === 'health') renderHealth();
    if (fix) nextFix();
  } catch (e) { handleError(e); }
});

// ---------- security check (F12) ----------
//
// One list of logins sorted by risk; every problem of a site shows on its row.
// The report is built (and cached) in the service worker; the breach check runs there in
// the background once a day, and this page polls while it runs.

const SEV_LABEL = { critical: 'জরুরি', high: 'বেশি', medium: 'মাঝারি', low: 'কম', info: 'তথ্য' };
const SEV_CLASS = { critical: 'err', high: 'err', medium: 'warn', low: '', info: 'ok' };
const RISK_CHIP = {
  critical: 'জরুরি', leaked: 'ফাঁস হওয়া', hackedAfter: 'হ্যাক হওয়া সাইট', weak: 'দুর্বল', reused: 'একই পাসওয়ার্ড',
  similar: 'প্রায় একই', no2fa: '2FA নেই', old: 'পুরোনো', insecure: 'অনিরাপদ (http)', duplicate: 'ডুপ্লিকেট',
};
const CHIP_ORDER = ['critical', 'leaked', 'hackedAfter', 'weak', 'reused', 'similar', 'no2fa', 'old', 'insecure', 'duplicate'];
// Risks that are fixed by giving the site a new password.
const NEEDS_NEW_PASSWORD = new Set(['leaked', 'hackedAfter', 'weak', 'reused', 'similar', 'old']);
const PAGE_SIZE = 60;

const sec = { filter: 'all', q: '', sort: 'risk', limit: PAGE_SIZE, open: new Set() };
let secReport = null;
let secPoll = null;
let fix = null; // { queue: [ids], total, step } while the fix flow runs

function riskBadge(r) {
  const label = {
    leaked: () => t('ফাঁস · {n}', { n: shortCount(r.count) }),
    hackedAfter: () => t('সাইট হ্যাক হয়েছে'),
    hackedBefore: () => t('পুরোনো হ্যাক'),
    weak: () => t(STRENGTH_LABELS[r.score]),
    reused: () => t('একই পাসওয়ার্ড ×{n}', { n: r.others + 1 }),
    similar: () => t('প্রায় একই'),
    insecure: () => 'http',
    old: () => t('পুরোনো'),
    no2fa: () => t('2FA নেই'),
    duplicate: () => t('ডুপ্লিকেট'),
  }[r.kind]();
  return h('span', { class: `badge ${r.ignored ? 'ignored' : SEV_CLASS[r.sev]}`, title: r.ignored ? t('ঠিক আছে বলে রাখা') : t(SEV_LABEL[r.sev]) }, label);
}

function riskText(r, e) {
  switch (r.kind) {
    case 'leaked': return t('এই পাসওয়ার্ড হ্যাকারদের তালিকায় {n} বার পাওয়া গেছে। হ্যাকাররা এগুলো দিয়েই সবার আগে চেষ্টা করে — এখনই বদলান।', { n: bigCount(r.count) });
    case 'hackedAfter': return t('এই সাইট হ্যাক হয়েছিল ({date}), আর আপনি তারপর পাসওয়ার্ড বদলাননি।', { date: longDate(r.latest) });
    case 'hackedBefore': return t('এই সাইট হ্যাক হয়েছিল ({date}), তবে আপনি তারপর পাসওয়ার্ড বদলেছেন — ঠিক আছে।', { date: longDate(r.latest) });
    case 'weak': return t('ছোট বা সহজে আন্দাজ করা যায় ({label})।', { label: t(STRENGTH_LABELS[r.score]) });
    case 'reused': return t('আরও {n}টা সাইটে একই পাসওয়ার্ড। একটা ফাঁস হলে সবগুলো খোলা যায়।', { n: r.others });
    case 'similar': return t('আরও {n}টা পাসওয়ার্ডের প্রায় একই রকম (যেমন শুধু শেষের সংখ্যা আলাদা)। একটা জানলে বাকিগুলো আন্দাজ করা সহজ।', { n: r.others });
    case 'insecure': return t('লগইন পেজ http:// — পাসওয়ার্ড encrypt না হয়ে যায়। https:// চলে কিনা দেখুন।');
    case 'old': return t('{date} থেকে বদলানো হয়নি ({n} দিনের বেশি)।', { date: formatDate(r.changedAt), n: r.days });
    case 'no2fa': return t('এই সাইটে 2FA চালু করা যায়, কিন্তু এখানে কোনো 2FA কোড সেভ নেই। চালু করলে পাসওয়ার্ড ফাঁস হলেও অ্যাকাউন্ট নিরাপদ থাকে।');
    case 'duplicate': return t('একই সাইট আর ইউজারনেমের আরও {n}টা আইটেম আছে। পুরোনোটা মুছে ফেলুন।', { n: r.others });
    default: return e.title || '';
  }
}

const shortCount = (n) => Number(n).toLocaleString(locale(), { notation: 'compact', maximumFractionDigits: 1 });

function ago(ms) {
  const min = Math.round((Date.now() - ms) / 60000);
  if (min < 1) return t('এইমাত্র');
  if (min < 60) return t('{n} মিনিট আগে', { n: min });
  if (min < 48 * 60) return t('{n} ঘণ্টা আগে', { n: Math.round(min / 60) });
  return t('{n} দিন আগে', { n: Math.round(min / 1440) });
}

function stopSecPoll() {
  clearTimeout(secPoll);
  secPoll = null;
}

async function renderHealth() {
  stopSecPoll();
  const body = $('#healthBody');
  let r;
  try { r = (await send('securityReport')).report; } catch (e) { return handleError(e); }
  if (page !== 'health') return;
  secReport = r;
  // While the background breach check runs, look again shortly.
  if (r.breachRunning) secPoll = setTimeout(() => { if (page === 'health' && current === 'app') renderHealth(); }, 1500);

  if (!r.total) {
    body.replaceChildren(h('div', { class: 'empty-state' }, icon('shield', 36), h('p', {}, t('ভল্টে এখনো কোনো লগইন নেই।'))));
    return;
  }
  const keepFocus = document.activeElement?.id === 'secSearch';
  body.replaceChildren(secHero(r), secToolbar(r), h('div', { id: 'secList' }), secFooter(r));
  paintSecList();
  if (keepFocus) { const el = $('#secSearch'); el.focus(); el.setSelectionRange(el.value.length, el.value.length); }
}

function secHero(r) {
  const color = r.score >= 80 ? 'var(--ok)' : r.score >= 50 ? 'var(--warn)' : 'var(--err)';
  const critical = r.items.filter((e) => e.sev === 'critical');
  const trend = r.trend ? h('span', { class: `trend ${r.trend > 0 ? 'up' : 'down'}`, title: t('গতবারের তুলনায়') }, `${r.trend > 0 ? '▲' : '▼'} ${toBn(Math.abs(r.trend))}`) : null;

  const breachBtn = h('button', { class: 'ghost-btn', disabled: r.breachRunning || null, onclick: async () => {
    breachBtn.disabled = true;
    try { await send('breachCheck'); renderHealth(); } catch (e) { breachBtn.disabled = false; handleError(e); }
  } }, icon('refresh', 15), r.breachRunning ? t('চেক করা হচ্ছে…') : t('এখনই চেক করুন'));

  let breachLine;
  if (r.breachRunning) breachLine = h('span', { class: 'muted small' }, h('span', { class: 'spinner' }), t('Have I Been Pwned-এ মেলানো হচ্ছে…'));
  else if (r.breachError) breachLine = h('span', { class: 'small', style: 'color:var(--err)' }, t('ইন্টারনেট সমস্যা — চেক করা যায়নি'));
  else if (r.breachCheckedAt) {
    breachLine = h('span', { class: 'muted small' }, t('Breach চেক: {when}', { when: ago(r.breachCheckedAt) }),
      r.breachUnchecked ? ` · ${t('{n}টা নতুন পাসওয়ার্ড এখনো চেক হয়নি', { n: r.breachUnchecked })}` : '',
      r.autoBreachCheck ? ` · ${t('প্রতিদিন নিজে থেকে চেক হয়')}` : '');
  } else breachLine = h('span', { class: 'muted small' }, t('ফাঁস হওয়া পাসওয়ার্ড এখনো চেক করা হয়নি'));

  const sevs = ['critical', 'high', 'medium', 'low'].map((k) => h('div', { class: `sev-pill ${k}`, role: 'button', tabindex: 0,
    onclick: () => { if (k === 'critical') setSecFilter('critical'); } },
  h('b', {}, toBn(r.counts[k])), h('span', {}, t(SEV_LABEL[k]))));

  return h('div', { class: 'card sec-hero' },
    h('div', { class: 'sec-score' },
      h('div', { class: 'score-ring big', style: `--p:${r.score};--c:${color}` },
        h('span', {}, h('b', {}, toBn(r.score)), h('small', {}, t('গ্রেড {g}', { g: r.grade })))),
      trend),
    h('div', { class: 'sec-main' },
      h('h2', {}, r.atRisk ? t('{n}টা লগইনের মধ্যে {m}টায় সমস্যা আছে', { n: r.total, m: r.atRisk }) : t('✓ সব ঠিক আছে')),
      h('p', { class: 'muted small' }, r.atRisk
        ? t('সবচেয়ে ঝুঁকির গুলো সবার উপরে। “ঠিক করুন” চাপলে সাইটের পাসওয়ার্ড বদলানোর পেজ খুলবে আর নতুন শক্ত পাসওয়ার্ড তৈরি থাকবে।')
        : t('কোনো দুর্বল, ফাঁস হওয়া, পুরোনো বা একাধিক জায়গায় ব্যবহার করা পাসওয়ার্ড পাওয়া যায়নি।')),
      h('div', { class: 'sev-row' }, ...sevs),
      h('div', { class: 'sec-actions' },
        critical.length ? h('button', { class: 'primary', onclick: () => startFix(critical.map((e) => e.id)) },
          icon('bolt', 15), t('জরুরিগুলো ঠিক করুন ({n})', { n: critical.length })) : null,
        breachBtn, breachLine)));
}

function secToolbar(r) {
  const ignoredCount = r.items.filter((e) => e.risks.some((x) => x.ignored)).length;
  const chip = (key, label, n) => h('button', {
    class: 'chip', type: 'button', 'data-filter': key, 'aria-pressed': String(sec.filter === key), onclick: () => setSecFilter(key),
  }, label, h('span', { class: 'chip-n' }, toBn(n)));
  const chips = [chip('all', t('সব সমস্যা'), r.atRisk)];
  for (const k of CHIP_ORDER) if (r.counts[k]) chips.push(chip(k, t(RISK_CHIP[k]), r.counts[k]));
  if (ignoredCount) chips.push(chip('ignored', t('ঠিক আছে বলে রাখা'), ignoredCount));

  const search = h('input', { type: 'search', id: 'secSearch', placeholder: t('সাইট বা নাম খুঁজুন…'), value: sec.q,
    oninput: (ev) => { sec.q = ev.target.value; sec.limit = PAGE_SIZE; paintSecList(); } });
  const sort = h('select', { 'aria-label': t('সাজান'), onchange: (ev) => { sec.sort = ev.target.value; paintSecList(); } },
    h('option', { value: 'risk' }, t('সাজান: ঝুঁকি')),
    h('option', { value: 'name' }, t('সাজান: নাম')),
    h('option', { value: 'oldest' }, t('সাজান: পুরোনো আগে')));
  sort.value = sec.sort;
  return h('div', { class: 'sec-toolbar' },
    h('div', { class: 'chips', role: 'group', 'aria-label': t('ফিল্টার') }, ...chips),
    h('div', { class: 'sec-search' }, h('div', { class: 'search-box' }, icon('search', 16), search), sort));
}

function setSecFilter(key) {
  sec.filter = key;
  sec.limit = PAGE_SIZE;
  document.querySelectorAll('.sec-toolbar [data-filter]').forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.filter === key)));
  paintSecList();
}

function secVisible() {
  const r = secReport;
  const q = sec.q.trim().toLowerCase();
  let list = r.items.filter((e) => {
    if (sec.filter === 'ignored') return e.risks.some((x) => x.ignored);
    if (!e.sev) return false; // only ignored / info risks left
    if (sec.filter === 'all') return true;
    if (sec.filter === 'critical') return e.sev === 'critical';
    return e.risks.some((x) => x.kind === sec.filter && !x.ignored);
  });
  if (q) list = list.filter((e) => [e.title, e.site, e.url, e.username].some((v) => String(v || '').toLowerCase().includes(q)));
  if (sec.sort === 'name') list = [...list].sort((a, b) => displayTitle(a).localeCompare(displayTitle(b)));
  if (sec.sort === 'oldest') {
    const changed = (e) => e.risks.find((x) => x.kind === 'old')?.changedAt ?? e.updatedAt ?? 0;
    list = [...list].sort((a, b) => changed(a) - changed(b));
  }
  return list;
}

function paintSecList() {
  const box = $('#secList');
  if (!box || !secReport) return;
  const list = secVisible();
  if (!list.length) {
    box.replaceChildren(h('div', { class: 'card sec-empty' }, icon('check', 22),
      h('p', {}, sec.q ? t('কিছু পাওয়া যায়নি।') : t('এই তালিকায় কিছু নেই।'))));
    return;
  }
  const shown = list.slice(0, sec.limit);
  const more = list.length - shown.length;
  box.replaceChildren(...[
    h('div', { class: 'list sec-list' }, ...shown.map(secRow)),
    more > 0 && h('button', { class: 'ghost-btn sec-more', onclick: () => { sec.limit += PAGE_SIZE * 2; paintSecList(); } },
      t('আরও দেখান ({n})', { n: more })),
  ].filter(Boolean));
}

function secRow(e) {
  const open = sec.open.has(e.id);
  const active = e.risks.filter((r) => !r.ignored && r.sev !== 'info');
  const toggle = () => {
    if (sec.open.has(e.id)) sec.open.delete(e.id); else sec.open.add(e.id);
    row.replaceWith(secRow(e));
  };
  const row = h('div', { class: `sec-row sev-${e.sev || 'none'}${open ? ' open' : ''}` },
    h('div', { class: 'entry', tabindex: 0, role: 'button', 'aria-expanded': String(open), onclick: toggle,
      onkeydown: (ev) => { if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); toggle(); } } },
    avatar(e),
    h('div', { style: 'min-width:0' },
      h('div', { class: 'name' }, displayTitle(e)),
      h('div', { class: 'site' }, e.site || e.url || '', settings.showUsernames && e.username ? ` · ${e.username}` : '')),
    h('div', { class: 'sec-badges' }, ...e.risks.filter((r) => r.sev !== 'info' || r.kind === 'hackedBefore').slice(0, 4).map(riskBadge),
      e.risks.length > 4 ? h('span', { class: 'badge' }, `+${toBn(e.risks.length - 4)}`) : null),
    h('div', { class: 'actions' },
      active.length ? h('button', { class: 'primary', style: 'height:32px', onclick: (ev) => { ev.stopPropagation(); startFix([e.id]); } }, t('ঠিক করুন')) : null,
      h('span', { class: 'chev' }, icon('chevron', 16)))),
    open ? secDetails(e) : null);
  return row;
}

function secDetails(e) {
  const r = secReport;
  const nameOf = (id) => {
    const x = r.items.find((i) => i.id === id) || entries.find((i) => i.id === id);
    return x ? displayTitle(x) : '?';
  };
  const lines = e.risks.map((x) => {
    const group = (x.kind === 'reused' || x.kind === 'similar') ? r.groups[x.kind][x.group] || [] : [];
    const others = group.filter((id) => id !== e.id);
    return h('div', { class: `sec-risk${x.ignored ? ' is-ignored' : ''}` },
      h('span', { class: `sev-dot ${x.sev}` }),
      h('div', { class: 'grow' },
        h('div', {}, h('b', {}, t(RISK_CHIP[x.kind] || (x.kind === 'hackedBefore' ? 'পুরোনো হ্যাক' : x.kind))), ' — ', riskText(x, e)),
        others.length ? h('div', { class: 'muted small sec-group' }, t('একই/প্রায় একই পাসওয়ার্ড: '), others.slice(0, 8).map(nameOf).join(', '),
          others.length > 8 ? ` +${toBn(others.length - 8)}` : '',
          h('button', { class: 'link-btn', onclick: () => startFix(group) }, t('এই গ্রুপের সব ঠিক করুন ({n})', { n: group.length }))) : null,
        x.breaches?.length ? h('div', { class: 'sec-breaches' }, ...x.breaches.map((b) => h('div', { class: 'breach-item' },
          h('div', { class: 'breach-title' },
            h('strong', {}, b.title),
            b.verified ? h('span', { class: 'badge ok' }, t('যাচাই করা')) : h('span', { class: 'badge warn' }, t('যাচাই হয়নি')),
            b.dataClasses.includes('Passwords') ? h('span', { class: 'badge err' }, t('পাসওয়ার্ড ফাঁস')) : null),
          h('div', { class: 'muted small' },
            t('হ্যাক হয়েছিল: {a} · প্রকাশ পেয়েছে: {b} · {n}টা অ্যাকাউন্ট', { a: longDate(b.breachDate), b: longDate(b.addedDate), n: bigCount(b.pwnCount) })),
          b.dataClasses.length ? h('div', { class: 'muted small' }, t('যা বেরিয়েছে: '), b.dataClasses.map(dataClass).join(', ')) : null,
          h('a', { class: 'small', href: `https://haveibeenpwned.com/PwnedWebsites#${encodeURIComponent(b.name)}`, target: '_blank', rel: 'noopener noreferrer' },
            t('বিস্তারিত (haveibeenpwned.com) ↗'))))) : null),
      x.sev === 'info' ? null : h('button', { class: 'ghost-btn small-btn', onclick: () => setIgnore(e.id, x.kind, !x.ignored) },
        x.ignored ? t('আবার দেখান') : t('ঠিক আছে বলে রাখুন')));
  });
  return h('div', { class: 'sec-details' }, ...lines,
    h('div', { class: 'sec-detail-actions' },
      h('button', { class: 'ghost-btn small-btn', onclick: () => openEditor(e.id) }, icon('edit', 14), t('এডিট')),
      e.url ? h('button', { class: 'ghost-btn small-btn', onclick: () => openSite(e.url) }, icon('external', 14), t('সাইট খুলুন')) : null));
}

async function setIgnore(id, kind, ignore) {
  try {
    await send('securityIgnore', { id, kind, ignore });
    toast(ignore ? t('ঠিক আছে বলে রাখা হয়েছে — স্কোরে আর গোনা হবে না') : t('আবার দেখানো হচ্ছে'));
    scheduleSync();
    await renderHealth();
  } catch (e) { handleError(e); }
}

// ----- fix flow: change-password page + editor with a fresh strong password, then the next one -----

function startFix(ids) {
  const queue = [...new Set(ids)].filter(Boolean);
  if (!queue.length) return;
  fix = { queue, total: queue.length, step: 0 };
  nextFix();
}

function endFix(done) {
  const wasRunning = !!fix;
  fix = null;
  if (wasRunning && done) toast(t('সব ঠিক করা শেষ'));
}

async function nextFix() {
  if (!fix) return;
  const id = fix.queue.shift();
  if (!id) { endFix(true); if (page === 'health') renderHealth(); return; }
  fix.step++;
  const item = secReport?.items.find((x) => x.id === id);
  const kinds = new Set((item?.risks || []).filter((r) => !r.ignored).map((r) => r.kind));
  const newPassword = !item || [...kinds].some((k) => NEEDS_NEW_PASSWORD.has(k));
  const url = item?.url && changePasswordUrl(item.url);
  if (newPassword && url) chrome.tabs.create({ url, active: false });
  await openEditor(id, { fix: { step: fix.step, total: fix.total, newPassword, url, kinds } });
}

function fixBanner({ step, total, newPassword, url, kinds }) {
  let text;
  if (newPassword) text = t('নতুন শক্ত পাসওয়ার্ড তৈরি করে বসানো হয়েছে। ১) পাসওয়ার্ড কপি করুন ২) সাইটে গিয়ে পাসওয়ার্ড বদলান ৩) এখানে সেভ করুন। পুরোনো পাসওয়ার্ড ইতিহাসে থাকবে।');
  else if (kinds.has('no2fa')) text = t('সাইটের সেটিংসে 2FA চালু করুন, তারপর QR কোডের secret এখানে 2FA ঘরে দিয়ে সেভ করুন।');
  else if (kinds.has('insecure')) text = t('ঠিকানাটা https:// দিয়ে শুরু করে দেখুন, কাজ করলে সেভ করুন।');
  else if (kinds.has('duplicate')) text = t('একই লগইন দুইবার সেভ আছে। যেটা লাগবে না সেটা “মুছে ফেলুন” দিয়ে সরান।');
  else text = t('দরকারি পরিবর্তন করে সেভ করুন।');
  return h('div', { class: 'fix-banner' },
    h('div', { class: 'fix-head' },
      h('b', {}, total > 1 ? t('ঠিক করা {i}/{n}', { i: step, n: total }) : t('ঠিক করুন')),
      total > 1 ? h('button', { type: 'button', class: 'link-btn', onclick: () => { closeEditor({ keepFix: true }); nextFix(); } }, t('বাদ দিন →')) : null),
    h('p', { class: 'small' }, text),
    url ? h('button', { type: 'button', class: 'ghost-btn small-btn', onclick: () => chrome.tabs.create({ url }) },
      icon('external', 14), t('পাসওয়ার্ড বদলানোর পেজ খুলুন ↗')) : null);
}

function secFooter() {
  return h('details', { class: 'sec-about' },
    h('summary', {}, t('এই পরীক্ষা কীভাবে কাজ করে?')),
    h('p', { class: 'muted small' },
      t('তথ্যের উৎস: Have I Been Pwned (haveibeenpwned.com) — নিরাপত্তা গবেষক Troy Hunt-এর সার্ভিস, যেটা Firefox, 1Password ও বিভিন্ন দেশের সরকার ব্যবহার করে। '),
      t('দুটো জিনিস দেখা হয়: (১) আপনার পাসওয়ার্ড কোনো ফাঁস হওয়া তালিকায় আছে কিনা — পাসওয়ার্ড পাঠানো হয় না, শুধু hash-এর প্রথম ৫ অক্ষর যায়; '),
      t('(২) আপনার সেভ করা কোন সাইট কবে হ্যাক হয়েছিল আর কী কী তথ্য বেরিয়েছিল — পুরো তালিকা নামিয়ে এনে আপনার কম্পিউটারেই মেলানো হয়।')),
    h('p', { class: 'muted small' }, t('ফলাফল আপনার vault-এর চাবি দিয়ে encrypt করে রাখা হয়, তাই পেজ খুলতেই দেখা যায়। নিজে থেকে প্রতিদিনের চেক সেটিংসে বন্ধ করা যায়।')),
    h('p', { class: 'muted small' }, t('স্কোর: প্রতিটা লগইনের সবচেয়ে বড় ঝুঁকি গোনা হয় (জরুরি > বেশি > মাঝারি > কম), সাথে বাকিগুলোর অল্প অংশ। “ঠিক আছে বলে রাখা” ঝুঁকি গোনা হয় না।')),
    h('p', { class: 'muted small' }, t('আপনার ইমেইল নিজে কোন কোন হ্যাকে ছিল জানতে haveibeenpwned.com-এ গিয়ে ইমেইল দিয়ে খুঁজুন।')));
}

// Breach catalog data classes, translated.
const DATA_CLASS_BN = {
  'Passwords': 'পাসওয়ার্ড', 'Email addresses': 'ইমেইল', 'Usernames': 'ইউজারনেম', 'Names': 'নাম',
  'Phone numbers': 'ফোন নম্বর', 'IP addresses': 'IP ঠিকানা', 'Dates of birth': 'জন্মতারিখ',
  'Physical addresses': 'ঠিকানা', 'Genders': 'লিঙ্গ', 'Geographic locations': 'লোকেশন',
  'Credit cards': 'ক্রেডিট কার্ড', 'Partial credit card data': 'কার্ডের আংশিক তথ্য',
  'Password hints': 'পাসওয়ার্ড হিন্ট', 'Security questions and answers': 'সিকিউরিটি প্রশ্ন-উত্তর',
  'Social media profiles': 'সোশ্যাল প্রোফাইল', 'Job titles': 'পদবি', 'Employers': 'কর্মস্থল',
  'Private messages': 'ব্যক্তিগত মেসেজ', 'Government issued IDs': 'সরকারি আইডি',
};
const dataClass = (c) => (getLang() === 'en' ? c : DATA_CLASS_BN[c] || c);
const longDate = (iso) => (iso ? new Date(iso).toLocaleDateString(locale(), { year: 'numeric', month: 'long', day: 'numeric' }) : '?');
const bigCount = (n) => Number(n).toLocaleString(locale());

// ---------- settings ----------

function selectValue(sel, value, label) {
  const el = $(sel);
  el.value = String(value);
  if (el.value !== String(value)) {
    el.append(h('option', { value }, label));
    el.value = String(value);
  }
}

function renderSettings() {
  $('#showUsernames').checked = !!settings.showUsernames;
  $('#phishWarnings').checked = settings.phishWarnings !== false;
  $('#signupSuggest').checked = settings.signupSuggest !== false;
  $('#passkeys').checked = settings.passkeys !== false;
  $('#autoBreachCheck').checked = settings.autoBreachCheck !== false;
  $('#whatsNew').checked = settings.whatsNew !== false;
  $('#weeklyNudge').checked = settings.weeklyNudge === true;
  $('#langSetting').value = getLang();
  selectValue('#autoLockMin', settings.autoLockMinutes, t('{n} মিনিট', { n: settings.autoLockMinutes }));
  selectValue('#clipboardSeconds', settings.clipboardSeconds, t('{n} সেকেন্ড', { n: settings.clipboardSeconds }));
  selectValue('#oldPasswordDays', settings.oldPasswordDays, t('{n} দিন', { n: settings.oldPasswordDays }));
  selectValue('#quickUnlockHours', settings.quickUnlockHours, t('{n} ঘণ্টা', { n: settings.quickUnlockHours }));
  paintQuickSettings();
}

function paintQuickSettings() {
  $('#pinState').textContent = quick.pin ? t('চালু') : t('বন্ধ');
  $('#pinState').className = `badge ${quick.pin ? 'ok' : ''}`;
  $('#pinSave').textContent = quick.pin ? t('PIN বদলান') : t('সেট করুন');
  show($('#pinRemove'), quick.pin);
  $('#helloState').textContent = quick.hello ? t('চালু') : t('বন্ধ');
  $('#helloState').className = `badge ${quick.hello ? 'ok' : ''}`;
  show($('#helloSetup'), !quick.hello);
  show($('#helloRemove'), quick.hello);
  if (!window.PublicKeyCredential) {
    $('#helloSetup').disabled = true;
    $('#helloNote').textContent = t(errorText({ code: 'HELLO_UNSUPPORTED' }));
  }
}

async function saveSetting(changes, message) {
  try {
    const r = await send('setSettings', changes);
    settings = r.settings;
    renderSettings();
    renderEntries();
    toast(message);
  } catch (e) { handleError(e); }
}

$('#showUsernames').addEventListener('change', (ev) => saveSetting({ showUsernames: ev.target.checked },
  ev.target.checked ? t('পুরো ইউজারনেম দেখানো হবে') : t('ইউজারনেম আধা-লুকানো থাকবে')));
$('#phishWarnings').addEventListener('change', (ev) => saveSetting({ phishWarnings: ev.target.checked },
  ev.target.checked ? t('নকল সাইটের সতর্কতা চালু') : t('নকল সাইটের সতর্কতা বন্ধ')));
$('#signupSuggest').addEventListener('change', (ev) => saveSetting({ signupSuggest: ev.target.checked }, t('সেভ হয়েছে')));
$('#passkeys').addEventListener('change', (ev) => saveSetting({ passkeys: ev.target.checked }, t('সেভ হয়েছে')));
$('#autoBreachCheck').addEventListener('change', (ev) => saveSetting({ autoBreachCheck: ev.target.checked }, t('সেভ হয়েছে')));
$('#whatsNew').addEventListener('change', (ev) => saveSetting({ whatsNew: ev.target.checked }, t('সেভ হয়েছে')));
$('#weeklyNudge').addEventListener('change', async (ev) => {
  const on = ev.target.checked;
  // Notifications are an optional permission: asked for only when the user turns this on.
  if (on && !(await chrome.permissions.request({ permissions: ['notifications'] }).catch(() => false))) {
    ev.target.checked = false;
    toast(t('Notification-এর অনুমতি না দিলে মনে করানো যাবে না।'), 'err', 4000);
    return;
  }
  if (!on) chrome.permissions.remove({ permissions: ['notifications'] }).catch(() => {});
  saveSetting({ weeklyNudge: on }, on ? t('প্রতি সপ্তাহে মনে করানো হবে') : t('সাপ্তাহিক মনে করানো বন্ধ'));
});
$('#autoLockMin').addEventListener('change', (ev) => saveSetting({ autoLockMinutes: ev.target.value },
  t('{n} মিনিট নিষ্ক্রিয় থাকলে vault লক হবে', { n: Number(ev.target.value) })));
$('#clipboardSeconds').addEventListener('change', (ev) => saveSetting({ clipboardSeconds: ev.target.value },
  t('Clipboard মোছার সময় সেভ হয়েছে')));
$('#oldPasswordDays').addEventListener('change', (ev) => saveSetting({ oldPasswordDays: ev.target.value }, t('সেভ হয়েছে')));
$('#quickUnlockHours').addEventListener('change', (ev) => saveSetting({ quickUnlockHours: ev.target.value }, t('সেভ হয়েছে')));
$('#openShortcuts').addEventListener('click', () => chrome.tabs.create({ url: 'chrome://extensions/shortcuts' }));

$('#pinSave').addEventListener('click', async () => {
  try {
    const r = await send('setPin', { pin: $('#pinNew').value });
    $('#pinNew').value = '';
    quick = r.quick;
    paintQuickSettings();
    toast(t('PIN সেট হয়েছে। লক হওয়ার পর PIN দিয়ে খোলা যাবে।'));
  } catch (e) { handleError(e); }
});
$('#pinRemove').addEventListener('click', async () => {
  try {
    quick = (await send('removePin')).quick;
    paintQuickSettings();
    toast(t('PIN বন্ধ হয়েছে'));
  } catch (e) { handleError(e); }
});

$('#helloSetup').addEventListener('click', async () => {
  try {
    const { challenge } = await send('helloChallenge');
    const cred = await navigator.credentials.create({
      publicKey: {
        challenge: fromB64(challenge),
        rp: { name: 'Keyhaven' },
        user: { id: crypto.getRandomValues(new Uint8Array(16)), name: 'Keyhaven', displayName: 'Keyhaven' },
        pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
        authenticatorSelection: { authenticatorAttachment: 'platform', userVerification: 'required', residentKey: 'discouraged' },
        attestation: 'none',
        timeout: 60000,
      },
    });
    const spki = cred.response.getPublicKey?.();
    if (!spki) throw Object.assign(new Error(), { code: 'HELLO_UNSUPPORTED' });
    const authData = cred.response.getAuthenticatorData?.();
    const r = await send('helloRegister', {
      credentialId: toB64(new Uint8Array(cred.rawId)),
      publicKey: toB64(new Uint8Array(spki)),
      alg: cred.response.getPublicKeyAlgorithm(),
      rpId: location.hostname,
      // The authenticator's own RP ID hash: on Windows it is not always sha256(extension ID).
      rpIdHash: authData ? toB64(new Uint8Array(authData).slice(0, 32)) : undefined,
    });
    quick = r.quick;
    paintQuickSettings();
    toast(t('Windows Hello চালু হয়েছে'));
  } catch (e) {
    if (e?.name === 'NotAllowedError' || e?.name === 'AbortError') return;
    handleError(typeof e?.code === 'string' ? e : { code: 'HELLO_UNSUPPORTED' });
  }
});
$('#helloRemove').addEventListener('click', async () => {
  try {
    quick = (await send('removeHello')).quick;
    paintQuickSettings();
    toast(t('Windows Hello বন্ধ হয়েছে'));
  } catch (e) { handleError(e); }
});

$('#changePwForm').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const problem = checkNewPassword($('#chPw').value, $('#chPw2').value);
  if (problem) return flash(flashEl, problem, 'err', 0);
  const btn = $('#changePwBtn');
  btn.disabled = true;
  try {
    await send('changePassword', { current: $('#curPw').value, next: $('#chPw').value });
    ['#curPw', '#chPw', '#chPw2'].forEach((s) => { $(s).value = ''; });
    $('#chPwMeter').dataset.score = '';
    toast(t('Master password বদলানো হয়েছে'));
    scheduleSync();
  } catch (e) {
    handleError(e);
  } finally {
    btn.disabled = false;
  }
});

mountTogether({ idbGet, idbSet, askPassword, loadEntries, handleError, downloadJson, checkNewPassword, render, flashEl });
$('#meCopy').addEventListener('click', () => { navigator.clipboard.writeText($('#meCode').value); toast(t('কপি হয়েছে')); });

render().catch(handleError);
