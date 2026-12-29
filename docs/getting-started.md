# Getting Started with `@epicauth/sdk`

## 1. Install the Package

```bash
bun add @epicauth/sdk
# or
npm install @epicauth/sdk
```

## 2. Retrieve Your Application Credentials

Open the EpicAuth Dashboard at **https://epicauth.cc/app**:

- **App Name (`name`)**: Manage Applications → Application Name
- **Owner ID (`ownerid`)**: Account Settings → OwnerID
- **Version (`version`)**: Your application's configured version (e.g., `"1.0.0"`)

> EpicAuth API v1.3 does **not** require a `secret` field.

### Recommended Environment Variables

Store credentials in `.env` / `.env.local` (and ensure `.env*` is in `.gitignore`):

```dotenv
# Node.js / Bun
EPICAUTH_APP_NAME=MyApp
EPICAUTH_OWNER_ID=your_owner_id
EPICAUTH_APP_VERSION=1.0.0

# Next.js ("use client")
NEXT_PUBLIC_EPICAUTH_APP_NAME=MyApp
NEXT_PUBLIC_EPICAUTH_OWNER_ID=your_owner_id
NEXT_PUBLIC_EPICAUTH_APP_VERSION=1.0.0
```

---

## 3. Node.js / Bun Example

```ts
import EpicAuth, {
  ApiError,
  EpicAuthError,
  type EpicAuthUserData,
} from "@epicauth/sdk";

const auth = new EpicAuth({
  name: process.env.EPICAUTH_APP_NAME!,
  ownerid: process.env.EPICAUTH_OWNER_ID!,
  version: process.env.EPICAUTH_APP_VERSION!,
  exitOnError: false,
});

// Initialize once at startup
await auth.init();

// Authenticate with a license key (or use auth.login / auth.register)
const user: EpicAuthUserData = await auth.license({
  license: process.env.EPICAUTH_LICENSE!,
});

console.log(`Logged in as ${user.username} (${user.subscription})`);
```

---

## 4. Browser / Next.js App Router (`output: "export"`) Example

Bundlers automatically select the browser entrypoint (`@epicauth/sdk/browser`) via `package.json` `"exports"`. No Node.js polyfills are needed.

```tsx
"use client";

import { useEffect, useRef, useState } from "react";
import EpicAuth, {
  EpicAuthError,
  type EpicAuthAppData,
  type EpicAuthUserData,
} from "@epicauth/sdk";

export function AuthDemo() {
  const authRef = useRef<EpicAuth | null>(null);
  const [stats, setStats] = useState<EpicAuthAppData | null>(null);
  const [user, setUser] = useState<EpicAuthUserData | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const client = new EpicAuth({
      name: process.env.NEXT_PUBLIC_EPICAUTH_APP_NAME!,
      ownerid: process.env.NEXT_PUBLIC_EPICAUTH_OWNER_ID!,
      version: process.env.NEXT_PUBLIC_EPICAUTH_APP_VERSION!,
    });
    authRef.current = client;

    client
      .init()
      .then(() => client.fetchStats())
      .then((appStats) => setStats(appStats))
      .catch((err) => {
        setError(err instanceof EpicAuthError ? err.message : String(err));
      });
  }, []);

  async function onLogin(username: string, password: string) {
    if (!authRef.current) return;
    const data = await authRef.current.login({ username, password });
    setUser(data);
  }

  return (
    <div>
      {stats && <p>Online users: {stats.onlineUsers}</p>}
      {user && <p>Welcome, {user.username}</p>}
      {error && <p>Error: {error}</p>}
    </div>
  );
}
```

### Browser Runtime Differences

| Feature | Node.js / Bun (`@epicauth/sdk`) | Browser (`@epicauth/sdk/browser`) |
|---|---|---|
| `exitOnError` default | `true` (legacy CLI behavior; set `false` for library/server code) | `false` (always throws `EpicAuthError`) |
| `verifySignature` default | `true` (requires signature headers) | Auto-verifies when CORS exposes headers; set `true` or `false` to override |
| `file({ id })` return type | `Buffer` (`Uint8Array` subclass) | `Uint8Array` |
| `hwid` default | Auto-detected from OS | Omitted unless caller passes `hwid` |
| `enable2fa()` without `code` | Saves QR PNG + prompts via stdin | Returns `{ secret_code, QRCode }` directly |
| `loggingEnabled` | Console + redacted log file in `~/.epicauth/logs` | `console.log` only |
