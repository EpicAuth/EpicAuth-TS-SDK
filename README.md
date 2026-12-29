# `@epicauth/sdk`

Official TypeScript & JavaScript SDK for [EpicAuth](https://epicauth.cc) API v1.3. Works in **Node.js**, **Bun**, and **Browsers** (React, Next.js App Router including `output: "export"`, Vite, etc.).

## Installation

```bash
bun add @epicauth/sdk
# or
npm install @epicauth/sdk
```

## Quick Start

Get your `name`, `ownerid`, and `version` from the EpicAuth Dashboard at **https://epicauth.cc/app**.

### Node.js / Bun

```ts
import EpicAuth, { ApiError, type EpicAuthUserData } from "@epicauth/sdk";

const auth = new EpicAuth({
  name: process.env.EPICAUTH_APP_NAME!,
  ownerid: process.env.EPICAUTH_OWNER_ID!,
  version: process.env.EPICAUTH_APP_VERSION!,
  exitOnError: false,
});

await auth.init();

const stats = await auth.fetchStats();
console.log(`Users: ${stats?.numUsers}, Online: ${stats?.onlineUsers}`);

try {
  const user: EpicAuthUserData = await auth.license({
    license: process.env.EPICAUTH_LICENSE!,
  });
  console.log(`Welcome ${user.username} (${user.subscription})`);
} catch (err) {
  if (err instanceof ApiError) {
    console.error("Auth failed:", err.message);
  }
}
```

### Browser / React / Next.js (`"use client"`)

Bundlers resolve `@epicauth/sdk` to the browser build (`@epicauth/sdk/browser`) automatically with no Node polyfills required:

```tsx
"use client";

import EpicAuth, {
  type EpicAuthAppData,
  type EpicAuthUserData,
} from "@epicauth/sdk";

const auth = new EpicAuth({
  name: process.env.NEXT_PUBLIC_EPICAUTH_APP_NAME!,
  ownerid: process.env.NEXT_PUBLIC_EPICAUTH_OWNER_ID!,
  version: process.env.NEXT_PUBLIC_EPICAUTH_APP_VERSION!,
});

await auth.init();
const stats: EpicAuthAppData | null = await auth.fetchStats();
const user: EpicAuthUserData = await auth.login({
  username: "alice",
  password: "secret",
});
```

## Key Details

- Supports ESM, CommonJS, and browser conditional exports with full TypeScript declarations.
- Keeps session state (`#sessionId`, `#initialized`, `#userData`, `#appData`) private inside the client instance and deduplicates concurrent `init()` calls.
- Returns frozen snapshots from `auth.userData` / `auth.appData` and redacts sensitive fields in `toJSON()` and `util.inspect`.
- Verifies Ed25519 response signatures and anti-replay timestamps (`x-signature-ed25519` / `x-signature-timestamp`).
- Throws typed `EpicAuthError` subclasses (`ApiError`, `SignatureVerificationError`, `ClockDesyncError`, `NotInitializedError`, `OutdatedVersionError`, `NetworkError`, etc.).

## Docs

- [Getting Started](docs/getting-started.md)
- [Browser & Web Guide](docs/browser.md)
- [Session Lifecycle](docs/session-lifecycle.md)
- [API Reference](docs/api-reference.md)
- [Changelog](CHANGELOG.md)
- [AI Integration Guide](AGENTS.md)

## License

Elastic-2.0 — see [LICENSE](LICENSE).
