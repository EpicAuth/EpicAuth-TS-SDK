# API Reference (`@epicauth/sdk`)

## Constructor

```ts
import EpicAuth, { type EpicAuthOptions } from "@epicauth/sdk";
// Alias: import { Client } from "@epicauth/sdk";
// Browser explicit import: import EpicAuth from "@epicauth/sdk/browser";

const auth = new EpicAuth(options: EpicAuthOptions);
```

### `EpicAuthOptions`

| Option | Type | Default | Description |
|---|---|---|---|
| `name` | `string` | *(required)* | Application name from https://epicauth.cc/app |
| `ownerid` | `string` | *(required)* | Owner ID from https://epicauth.cc/app |
| `version` | `string` | *(required)* | Application version (e.g. `"1.0.0"`) |
| `hash_to_check` | `string` | `undefined` | Optional binary checksum for hash verification |
| `url` | `string` | `"https://epicauth.cc/api/1.3/"` | Custom EpicAuth API endpoint |
| `path` | `string` | `undefined` | Optional token file path (Node.js/Bun only) |
| `exitOnError` | `boolean` | `true` (Node) / `false` (Browser) | In Node, exit process on error; when `false`, throw typed `EpicAuthError` |
| `loggingEnabled` | `boolean` | `false` | Enable debug logging (console + file in Node; console only in Browser) |
| `verifySignature` | `boolean` | `true` (Node) / auto (Browser) | Control Ed25519 signature verification |
| `fetch` | `typeof fetch` | `globalThis.fetch` | Custom HTTP fetch transport (testing, proxies, custom timeouts) |
| `clock` | `() => number` | `Date.now` | Custom epoch-ms clock for deterministic anti-replay testing |
| `publicKey` | `string` | Official EpicAuth key | Optional Ed25519 public key hex override |

---

## State Accessors

- `auth.initialized: boolean` / `auth.isInitialized(): boolean`
- `auth.userData: Readonly<EpicAuthUserData> | null` (alias: `auth.user_data`)
- `auth.appData: Readonly<EpicAuthAppData> | null` (alias: `auth.app_data`)
- `auth.toJSON()` — redacted JSON summary (never exposes `#sessionId` or `ownerid`).

---

## Methods

### Session & Authentication
- `init(): Promise<void>` — Initializes the session (deduplicates concurrent calls).
- `checkinit()` / `checkInit(): Promise<void>` — Throws `NotInitializedError` if not initialized.
- `exportSession(): EpicAuthSessionSnapshot | null` — Opt-in export of `{ sessionId, userData }` when initialized (or `null`).
- `restoreSession(session: string | EpicAuthSessionSnapshot): void` — Restores a previously exported session locally without calling `init()` (throws `InvalidConfigError` if `sessionId` is empty).
- `clearSession(): void` — Resets local session state (`#sessionId`, `#initialized`, `#userData`) without making a network request.
- `restoreAndVerify(session: string | EpicAuthSessionSnapshot, options?: { reinitOnFail?: boolean }): Promise<boolean>` — Restores the session and verifies it via `check()`. If invalid, clears local state and (unless `reinitOnFail: false`) calls `init()` so the client is ready for a fresh login.
- `login({ username, password, code?, hwid? }: LoginOptions): Promise<Readonly<EpicAuthUserData>>`
- `license({ license, code?, hwid? }: LicenseOptions): Promise<Readonly<EpicAuthUserData>>`
- `register({ username, password, license, hwid? }: RegisterOptions): Promise<Readonly<EpicAuthUserData>>`
- `upgrade({ username, license }: UpgradeOptions): Promise<boolean>`
- `check(): Promise<boolean>` — Validates the current session.
- `checkblacklist(options?: { hwid?: string })` / `checkBlacklist(options?: { hwid?: string }): Promise<boolean>`
- `logout(): Promise<boolean>` — Closes the server session and clears local state.

### Variables, Files, Webhooks & Logging
- `var({ name }: { name: string }): Promise<string>` — Reads a global application variable.
- `getvar({ name })` / `getVar({ name }: { name: string }): Promise<string>` — Reads a user variable.
- `setvar({ name, value })` / `setVar({ name, value }: { name: string; value: string }): Promise<boolean>` — Writes a user variable.
- `file({ id }: { id: string }): Promise<Uint8Array>` (`Promise<Buffer>` in Node.js/Bun).
- `webhook({ id, param, body?, conttype? }: WebhookOptions): Promise<string>`
- `log({ message, pcuser? }: { message: string; pcuser?: string }): Promise<void>`
- `ban(): Promise<boolean>`

### Stats, Chat & Account
- `fetchOnline(): Promise<number | null | false>`
- `fetchStats(): Promise<Readonly<EpicAuthAppData> | null>`
- `chatGet({ channel }: { channel: string }): Promise<readonly ChatMessage[] | null | false>`
- `chatSend({ channel, message }: { channel: string; message: string }): Promise<boolean>`
- `changeUsername({ username }: { username: string }): Promise<boolean>`

### Two-Factor Authentication (2FA)
- `enable2fa(options?: { code?: string }): Promise<Enable2faResult | boolean | void>`
  - **Browser**: calling without `code` returns `{ secret_code, QRCode }`; calling with `{ code }` confirms and returns `true`.
  - **Node.js/Bun**: calling without `code` displays QR code and prompts via stdin; calling with `{ code }` confirms directly.
- `disable2fa(options?: { code?: string }): Promise<boolean | void>`

---

## Typed Error Hierarchy

All errors extend `EpicAuthError` (with optional `status?: number`):

| Class | When Thrown |
|---|---|
| `InvalidConfigError` | Missing `name`, `ownerid`, or `version` in constructor |
| `InvalidApplicationError` | Server returns `EpicAuth_Invalid` |
| `NotInitializedError` | Session-bound method called before `init()` |
| `AlreadyInitializedError` | `init()` called after already initialized |
| `SignatureError` | Base class for signature/timestamp verification failures |
| `MissingSignatureHeadersError` | Required `x-signature-ed25519` / `x-signature-timestamp` headers absent |
| `ClockDesyncError` | Server timestamp differs from local UTC by `> 25s` (`err.clockDiff`) |
| `SignatureVerificationError` | Ed25519 signature verification fails or header hex is invalid |
| `MissingSubscriptionsError` | Auth response contains no subscriptions |
| `BlacklistedError` | Client HWID or IP is blacklisted |
| `OutdatedVersionError` | App version is outdated (`err.downloadUrl`) |
| `ApiError` (`APIError`) | Non-2xx HTTP status or API `success: false` response |
| `NetworkError` | Fetch transport failure or invalid JSON body |
