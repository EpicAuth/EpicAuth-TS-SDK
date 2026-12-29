# Session Lifecycle & Safety

`@epicauth/sdk` enforces a strict **single-instance session lifecycle** so your application maintains one clean, verified EpicAuth session per application.

---

## 1. Construct Once, `init()` Once

Every EpicAuth session is created on the server during `await auth.init()` and identified by a server-issued `sessionid`.

- **Create one `EpicAuth` instance per EpicAuth application** at startup (or inside a React `AuthProvider` / module singleton).
- **Call `await auth.init()` once**, then perform all subsequent operations (`login`, `license`, `register`, `var`, `getVar`, `setVar`, `file`, `check`, `logout`, etc.) on that **same** instance.
- **Never recreate `new EpicAuth(...)` per request** and **never pass `sessionid` manually** — the client manages it privately.

> **Multi-app exception**: Only create multiple `EpicAuth` instances when the same process intentionally connects to *different* EpicAuth applications.

---

## 2. Concurrent `init()` Deduplication

In React Strict Mode, Next.js hydration, or parallel async startup tasks, `auth.init()` may accidentally be invoked concurrently from two places before the first request resolves.

`@epicauth/sdk` guards against this with an internal in-flight promise (`#initPromise`):

- Concurrent calls to `auth.init()` while initialization is already in progress **share the exact same in-flight promise** and send only **one** `type=init` network request.
- Calling `auth.init()` again *after* initialization has already completed throws `AlreadyInitializedError`.
- If `auth.init()` fails (e.g., due to a transient `NetworkError`), the in-flight guard clears so you can safely retry `await auth.init()`.

---

## 3. Private Session State & Redaction

Internal session state (`#sessionId`, `#initialized`, `#userData`, `#appData`) is stored in JavaScript private fields (`#...`):

- `Object.keys(auth)` and `JSON.stringify(auth)` **never** expose `#sessionId` or `ownerid`.
- `auth.toJSON()` returns a redacted summary (`ownerid: "[REDACTED]"`, `hasSession: boolean`).
- Node.js `util.inspect(auth)` uses `[Symbol.for("nodejs.util.inspect.custom")]` to print a redacted summary (`session: "[REDACTED]"`).

---

## 4. Immutable State Snapshots

Reading `auth.userData` / `auth.user_data` or `auth.appData` / `auth.app_data` returns a **shallow-cloned, deeply frozen snapshot** (`Object.freeze`):

- Mutating a returned snapshot (e.g., `(user as any).username = "hacked"` or pushing into `user.subscriptions`) throws a `TypeError` in strict mode and can **never** corrupt the client's internal state.
- Calling `await auth.logout()` resets `#sessionId`, `#initialized`, and `#userData` so the instance can be cleanly re-initialized if needed.

---

## 5. Ed25519 Signature Verification & Anti-Replay

For all non-exempt API responses (`file`, `log`, `2faenable`, `2fadisable` are server-exempt), the SDK verifies:

1. Presence of `x-signature-ed25519` and `x-signature-timestamp` headers (throws `MissingSignatureHeadersError` when `verifySignature: true`, or gracefully skips in browser default mode if CORS does not expose them).
2. Anti-replay clock-skew check: `|serverTimestamp - localUtcSeconds| <= 25s` (throws `ClockDesyncError` with `clockDiff` otherwise).
3. RFC 8032 Ed25519 signature over `timestamp + rawResponseBody` against the EpicAuth public key (throws `SignatureVerificationError` on tampering).
