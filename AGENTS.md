# AI Assistant Integration Guide (`@epicauth/sdk`)

This document defines strict rules for AI coding assistants (Cursor, Antigravity, GitHub Copilot, Claude, ChatGPT, etc.) integrating `@epicauth/sdk` into a TypeScript or JavaScript project (Node.js, Bun, React, Next.js, Vite).

---

## 1. Mandatory Rule: Ask the User for Real Credentials First

**NEVER silently hardcode fake or placeholder credentials and present the integration as ready-to-run.**

Before generating final working integration code, you **MUST ask the user** for their EpicAuth application credentials:

1. **`name`** — Application Name
2. **`ownerid`** — Owner ID (exact property name is `ownerid`, **not** `ownerId` or `owner_id`)
3. **`version`** — Application Version (e.g., `"1.0.0"`)

*(Note: EpicAuth API v1.3 used by `@epicauth/sdk` does **not** require a `secret` field.)*

If the user has not provided real credentials yet, you may show a structural skeleton reading from environment variables accompanied by an explicit note asking them to supply their real values from **https://epicauth.cc/app**, but never present it as ready-to-run without asking first.

Direct the user to obtain these values from the EpicAuth Dashboard:

> **https://epicauth.cc/app**
> - **App Name (`name`)**: Manage Applications → Application Name
> - **Owner ID (`ownerid`)**: Account Settings → OwnerID
> - **Version (`version`)**: Your application's configured version (e.g., `1.0.0`)

### Credential Storage Best Practice

- **Prefer environment variables** rather than committing credentials to source control:
  - **Node.js / Bun**: `EPICAUTH_APP_NAME`, `EPICAUTH_OWNER_ID`, `EPICAUTH_APP_VERSION`
  - **Next.js (Browser / `"use client"`)**: `NEXT_PUBLIC_EPICAUTH_APP_NAME`, `NEXT_PUBLIC_EPICAUTH_OWNER_ID`, `NEXT_PUBLIC_EPICAUTH_APP_VERSION`
  - **Vite (Browser)**: `VITE_EPICAUTH_APP_NAME`, `VITE_EPICAUTH_OWNER_ID`, `VITE_EPICAUTH_APP_VERSION`
- Ensure `.env` / `.env.local` are listed in `.gitignore`.

---

## 2. Mandatory Rule: Single-Instance Session Lifecycle

`EpicAuth` (also aliased as `Client`) encapsulates server-side session state (`#sessionId`, `#initialized`, `#userData`, `#appData`) privately inside the client instance.

- **Construct once, `init()` once**: Create `new EpicAuth(...)` once at startup (or once in a React `AuthProvider` / module singleton), call `await auth.init()` once, and reuse that **same** instance for every subsequent call (`license`, `login`, `register`, `var`, `getVar`, `setVar`, `file`, `check`, `logout`, etc.).
- **Concurrent `init()` calls are safe**: In-flight `init()` calls on the same instance are automatically deduplicated via an internal promise guard.
- **Never recreate `EpicAuth` per request or per handler**: Constructing a new `EpicAuth` starts an uninitialized instance with no session ID. Re-running `init()` creates duplicate server sessions and risks rate-limiting or session invalidation.
- **Multi-app exception**: The single-instance rule means **one `EpicAuth` instance per EpicAuth application**. Only construct separate instances if the same process intentionally connects to *different* EpicAuth applications.
- **Never pass `session_id` / `sessionid` manually**: `#sessionId` is a private field and is automatically attached to every session-bound request.

---

## 3. Verified TypeScript API Quick-Check (Avoid Common Hallucinations)

Always verify your generated TypeScript/JavaScript code against these exact names and signatures:

| Concept | Correct `@epicauth/sdk` API | Common Mistake to Avoid |
|---|---|---|
| Package import | `import EpicAuth, { EpicAuthError, type EpicAuthUserData } from "@epicauth/sdk"` | Importing internal files like `@epicauth/sdk/dist/client` |
| Explicit browser import | `import EpicAuth from "@epicauth/sdk/browser"` (automatic via `"browser"` export condition in bundlers) | Adding Node polyfills (`fs`, `crypto`, `os`) to Next.js/Vite config |
| Constructor options | `new EpicAuth({ name, ownerid, version })` | Passing `ownerId`, `owner_id`, or `secret` |
| Initialize session | `await auth.init()` | Calling `init()` before every API call |
| Reading user data | `auth.userData` or `auth.user_data` (returns frozen snapshot or `null`) | Mutating `auth.userData.username` or `auth.userData.subscriptions` |
| Reading app stats | `auth.appData` or `auth.app_data` (returns frozen snapshot or `null`) | Accessing `auth.sessionid` (private field) |
| Checking init state | `auth.initialized` or `auth.isInitialized()` or `await auth.checkInit()` | Checking `auth.sessionid` |
| License auth | `await auth.license({ license: key })` | Passing raw string `auth.license(key)` |
| User login + 2FA | `await auth.login({ username, password, code })` | Passing positional arguments |
| Error handling | `catch (err) { if (err instanceof ApiError) ... }` | Checking `auth.response.success` |

---

## 4. Reference Integration Templates

### Node.js / Bun

```ts
import EpicAuth, { ApiError, EpicAuthError } from "@epicauth/sdk";

const auth = new EpicAuth({
  name: process.env.EPICAUTH_APP_NAME!,
  ownerid: process.env.EPICAUTH_OWNER_ID!,
  version: process.env.EPICAUTH_APP_VERSION!,
  exitOnError: false,
});

await auth.init();
const user = await auth.license({ license: process.env.EPICAUTH_LICENSE! });
console.log(`Authenticated as ${user.username} (${user.subscription})`);
```

### Browser / Next.js (`"use client"`)

```tsx
"use client";

import EpicAuth, { type EpicAuthUserData, type EpicAuthAppData } from "@epicauth/sdk";

// Bundlers automatically resolve the browser-safe build (zero Node built-ins, exitOnError: false).
const auth = new EpicAuth({
  name: process.env.NEXT_PUBLIC_EPICAUTH_APP_NAME!,
  ownerid: process.env.NEXT_PUBLIC_EPICAUTH_OWNER_ID!,
  version: process.env.NEXT_PUBLIC_EPICAUTH_APP_VERSION!,
});

await auth.init();
const stats: EpicAuthAppData | null = await auth.fetchStats();
const user: EpicAuthUserData = await auth.login({ username, password });
```

For full details, see [docs/getting-started.md](docs/getting-started.md), [docs/browser.md](docs/browser.md), [docs/session-lifecycle.md](docs/session-lifecycle.md), and [docs/api-reference.md](docs/api-reference.md).
