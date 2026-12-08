# Changelog

All notable changes to Keyhaven (named SecureVault up to 0.9.0; 0.10.0 is the first Keyhaven release). Versions before 0.7 were never tagged, so they have no date. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and versions follow [Semantic Versioning](https://semver.org/). The version in `manifest.json` and
`package.json` must match the newest entry here (CI checks it).

## [Unreleased]

### Fixed
- Windows Hello quick unlock always failed with "Windows Hello could not verify you." even after a correct PIN, face or fingerprint: Chrome on Windows does not report the RP ID hash as sha256 of the extension ID. Keyhaven now keeps the hash the authenticator reported at setup and checks against that; an existing setup records it on its next successful unlock.

## [0.10.2] - 2026-12-01

### Changed
- Clearer name: "Keyhaven: Password Manager & 2FA Authenticator" (Bangla: "Keyhaven: পাসওয়ার্ড ম্যানেজার ও 2FA অথেনটিকেটর"), in the browser and the store listings.

### Fixed
- English save prompt read "Save the password for this account’s on …" when the login had no username; it now reads naturally.

## [0.10.1] - 2026-12-01

### Changed
- The extension is now called "Keyhaven: Password Manager & Authenticator" in the browser and the stores, with a matching short description.
- Google Drive sync is set up out of the box (Keyhaven's own Google OAuth client ID is now built in), so "Connect Google Drive" no longer says "not set up".
- "What's new" lists every release since the version you updated from (each with its date), with older releases folded underneath. Opened by hand it shows the installed release. Notes for 0.10 (the Keyhaven rename) added.
- English is now the default language for new installs (pages, popup, right-click menu, in-page prompts, notifications and the store listing). Bengali is one click away in the language picker, and anyone who already picked a language keeps it. English is listed first in the pickers.

### Fixed
- The weekly nudge says "1 weak password" instead of "1 weak passwords".

## [0.10.0] - 2026-11-30

### Changed
- Renamed from SecureVault to Keyhaven everywhere: extension name, Firefox add-on id (`keyhaven@mahfuz4223.github.io`), file types (`.khvault`, `.khshare`, `.khfamily`), code prefixes (`KHE-`, `KHID1:`, `khshare1:`) and internal format and crypto labels. Files and codes made by SecureVault 0.9.0 and earlier do not open in Keyhaven.

## [0.9.0] - 2026-11-30

### Added
- New item types: SSH key, API key / token, Wi-Fi (with a "join" QR code), software licence, crypto wallet and bank / mobile banking (bKash, Nagad, Rocket, Upay). Identities gain NID, date of birth and passport fields. One schema (`lib/itemtypes.js`) drives validation, lists, the editor and the popup's detail view.
- Protected fields: a wallet's seed phrase, passphrase and private key never reach the popup or vault page with the item; seeing or copying one needs the master password again.
- Encrypted attachments: up to 10 small files per item (2 MB each, 25 MB in all) kept inside the vault data, so they sync, back up and go to the trash with the item. Adds the `unlimitedStorage` permission.
- 2FA backup (recovery) codes on authenticator accounts, with a "used" tick for each.
- "Update password?" on change-password forms: the new password is offered for the login whose old password matches, even without a username box.
- Generated passwords follow the field's `passwordrules`, `minlength` / `maxlength` and a built-in site list (`lib/pwrules.js`).
- Autofill inside HTTPS iframes (bank, payment and sign-in widgets), matched to the frame's own address. Before filling, the browser confirms the frame is visible (IntersectionObserver v2); Firefox cannot, so it does not fill in frames.
- Passkeys in the login field's list when a site uses conditional mediation.
- Optional weekly security reminder (notification with leaked / weak counts; optional `notifications` permission).
- `LICENSE`, `CHANGELOG.md`, `PRIVACY.md`; store listings (bn / en), permission justifications, Firefox reviewer notes and store images in `store/`.
- Help page (FAQ, links, version, error log) reachable from the popup, the vault page and the lock screen.
- "What's new" page, shown once after a feature update (can be turned off in Settings).
- Local error log: unexpected errors only, scrubbed of URLs, e-mail addresses, tokens and long numbers, never sent anywhere.
- Release workflow: a `v*` tag builds Chrome, Edge and Firefox zips and publishes them with SHA-256 sums and notes from this file.
- `npm run check` (versions, locales, vendored hash-wasm, page files), ESLint, `tsc --checkJs` on `lib/`, coverage thresholds, CodeQL, Dependabot, issue and PR templates.
- End-to-end tests in real Chrome (Puppeteer) with login-page fixtures (including two clickjacking tricks), frames, change-password forms, password rules and the passkey list.
- Tests for the service worker's message handlers in Node (`tests/fake-chrome.js`).
- `npm run store-images`: screenshots and promo tiles from a demo vault.

### Changed
- Builds are deterministic (sorted zip entries, fixed timestamps, LF line endings), so anyone can rebuild a release and compare hashes.
- The service worker is split into modules (`background/core.js`, `handlers.js`, `sync.js`, …); behaviour is unchanged.
- The vault page's import, backup, restore and sync code moved to `options/data.js` (`options.js`: 1,778 → about 1,140 lines).
- The coverage gate applies to `lib/`; the handler tests also run `background/` but are not part of the percentage.
- Filter chips, generator modes and the item-type bar are toggle buttons for screen readers; the popup announces view changes.
- Firefox add-on id is now `keyhaven@mahfuz4223.github.io`.

### Fixed
- The "vault is locked" hint under a login field no longer blocks clicks on the password field below it.
- CodeQL workflow: added the missing `actions: read` permission and moved to CodeQL Action v4; on a private repository the results are kept as an artifact instead of failing the run.
- Type check passes with TypeScript 7 and lint with ESLint 10; Dependabot now updates `eslint` and `@eslint/js` together.

### Removed
- Dead code found by the linter (unused imports, an unused sync-file writer and helper).

## [0.8.0] - 2026-11-29

### Security
- The master password is stretched with **Argon2id** (64 MiB, 3 passes, 4 lanes) instead of PBKDF2. Older vaults are re-wrapped on the next unlock (vault format 4; v0.7 refuses a v4 vault).
- Every AES-GCM box is bound to its purpose with associated data (AAD).
- KDF parameters read from storage, backups or sync files are range-checked, so a tampered file cannot freeze the browser.

## [0.7.0] - 2026-11-29

### Added
- Emergency access: a secret split into K-of-N printed codes (Shamir).
- Share one item as `khshare1:` text or a `.khshare` file, locked with a 6-word passphrase and an expiry.
- Family vault: a shared encrypted `.khfamily` file with P-256 ECDH key wrapping and key rotation on removal.
- Google Drive (`appDataFolder`) cloud sync with dated backups.

## [0.5.0]

### Added
- Clickjacking hardening for autofill (`content/guard.js`) and an attack test page with 17 cases.
- Panic lock, 30-day trash, automatic encrypted backups, printable emergency kit.
- Vault format version with migrations, `SECURITY.md`, GitHub Actions CI.

## [0.4.0]

### Added
- Passkeys (ES256) saved and used from the vault, with fallback to the browser's own dialog.
- Full authenticator: TOTP / HOTP / Steam, QR scan, Google Authenticator import and export, Aegis / 2FAS / andOTP / Bitwarden import.

## [0.3.0]

### Added
- TOTP on logins, subdomain option, several URLs per login, Bangla / English UI.
- Secure notes, cards, addresses, custom fields, tags, favourites, password history.
- PIN and Windows Hello quick unlock, old-password report, look-alike (phishing) site warning.
- Keyboard shortcuts, context menu, signup password suggestion, more CSV importers, folder sync.
- Edge and Firefox builds.

## [0.2.0]

### Added
- Masked usernames, new popup, clipboard auto-clear, security check, encrypted backup and restore.

## [0.1.0]

### Added
- First version: master password, 24-word recovery key, lock / auto-lock, Chrome password saving off, Chrome CSV import, strict HTTPS-only autofill, save prompt, password generator.

[Unreleased]: https://github.com/mahfuz4223/keyhaven/compare/v0.10.1...HEAD
[0.10.1]: https://github.com/mahfuz4223/keyhaven/compare/v0.10.0...v0.10.1
[0.10.0]: https://github.com/mahfuz4223/keyhaven/releases/tag/v0.10.0
