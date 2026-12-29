# Changelog

All notable changes to `@epicauth/sdk` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.2.0] - 2026-12-29

### Added
- **Opt-In Session Export & Restoration**:
  - Added `exportSession(): EpicAuthSessionSnapshot | null` on `EpicAuthCore` (keeps `#sessionId` private and redacted in `toJSON()`, `util.inspect()`, and logs).
  - Added `restoreSession(session: string | EpicAuthSessionSnapshot): void` to restore authenticated sessions across stateless server requests or browser reloads without calling `init()`.
  - Added `clearSession(): void` to reset local session state without a network call.
  - Added `restoreAndVerify(session, { reinitOnFail = true }): Promise<boolean>` to restore and validate a saved session via `check()`, automatically clearing and re-initializing on expiration/failure.
  - Exported `EpicAuthSessionSnapshot` from both `@epicauth/sdk` and `@epicauth/sdk/browser`.
- **Documentation**: Documented BFF (`HttpOnly; Secure; SameSite=Lax` cookie) and static SPA (`sessionStorage` + `restoreAndVerify`) persistence patterns in `docs/browser.md`, `docs/session-lifecycle.md`, and `docs/api-reference.md`.

## [1.1.0] - 2026-12-29

### Added
- **Universal Browser + Node.js/Bun Support**:
  - Split client into pure browser-safe `EpicAuthCore` (`src/core.ts`), browser entrypoint (`@epicauth/sdk/browser` / `dist/browser.js`), and Node.js/Bun entrypoint (`dist/index.js`).
  - Configured dual ESM + CJS + Browser conditional `exports` in `package.json` with `sideEffects: false`.
  - Zero Node.js built-ins (`fs`, `os`, `path`, `child_process`, `readline`, `crypto`, `Buffer`) in the browser bundle — works out of the box with Next.js App Router (`output: "export"`), React, Vite, Turbopack, and Webpack.
- **Single-Instance Session Lifecycle & Safety**:
  - Encapsulated `#sessionId`, `#initialized`, `#userData`, and `#appData` in true private fields.
  - Added concurrent `init()` deduplication via an in-flight promise guard.
  - Returned shallow-cloned `Object.freeze(...)` snapshots from `userData` / `user_data` and `appData` / `app_data` accessors.
  - Added redacted `toJSON()` and `[Symbol.for("nodejs.util.inspect.custom")]()` helpers so session tokens are never leaked in logs or dumps.
- **Typed Error Hierarchy**:
  - Added `InvalidConfigError`, `InvalidApplicationError`, `NotInitializedError`, `AlreadyInitializedError`, `SignatureError`, `MissingSignatureHeadersError`, `ClockDesyncError`, `SignatureVerificationError`, `MissingSubscriptionsError`, `BlacklistedError`, `OutdatedVersionError`, `ApiError` (`APIError`), and `NetworkError` extending `EpicAuthError`.
- **Resilient Parsing & Cross-SDK Parity**:
  - Resilient numeric parsing (`"N/A"`, `null`, numeric strings, floats), server typo tolerance (`sucess`), and camelCase response aliases (`sessionId`, `appInfo`, `twoFactor`).
  - Added camelCase method aliases (`checkInit`, `checkBlacklist`, `getVar`, `setVar`, `isInitialized`), `Client` class alias, and `UserInfo` / `AppData` / `TwoFactorData` type aliases.
  - Added `verifySignature`, `fetch`, `clock`, and `publicKey` options to `EpicAuthOptions`.
  - Exported all public types (`EpicAuthOptions`, `EpicAuthUserData`, `EpicAuthSubscription`, `EpicAuthAppData`, `LoginOptions`, `RegisterOptions`, `LicenseOptions`, `UpgradeOptions`, `WebhookOptions`, etc.) from both root and browser entrypoints.
- **AI-Friendly Documentation & CI/Release Automation**:
  - Added `AGENTS.md`, `llms.txt`, `docs/getting-started.md`, `docs/session-lifecycle.md`, `docs/api-reference.md`, and `CHANGELOG.md`.
  - Added comprehensive `bun test` unit/integration test suite and GitHub Actions CI + npm Trusted Publishing (OIDC) release workflows.

### Fixed
- Fixed Node.js ESM `ERR_MODULE_NOT_FOUND` by emitting explicit `.js` extensions on all relative ESM imports in `dist/`.
- Removed top-level `readline.createInterface` on module load (now created lazily in Node CLI 2FA prompts and closed immediately), preventing Node processes and Next.js static exports from hanging on import.
- Replaced Bun-only `crypto.randomUUIDv7()` fallback in `getHWID()` with standard `crypto.randomUUID()`.

## [1.0.3] - Previous Release

- Initial TypeScript SDK release for Node.js and Bun.
