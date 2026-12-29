# Browser & Web Integration Guide (`@epicauth/sdk`)

`@epicauth/sdk` ships a pure browser-safe build (`@epicauth/sdk/browser`) with **zero Node.js built-ins** (`fs`, `os`, `path`, `crypto`, `child_process`, `readline`, `Buffer`). Modern bundlers (Next.js Turbopack/Webpack, Vite, Parcel, Rollup, esbuild) automatically select it via `package.json` `"exports"` (`"browser"` condition).

---

## 1. Environment Variables & Bundler Setup

- **Next.js (`"use client"`)**: `NEXT_PUBLIC_EPICAUTH_APP_NAME`, `NEXT_PUBLIC_EPICAUTH_OWNER_ID`, `NEXT_PUBLIC_EPICAUTH_APP_VERSION`
- **Vite**: `VITE_EPICAUTH_APP_NAME`, `VITE_EPICAUTH_OWNER_ID`, `VITE_EPICAUTH_APP_VERSION`
- **Do NOT add Node polyfills** (`resolve.fallback` for `fs`/`crypto`/`os`) to `next.config.*` or `vite.config.*`. If you ever need to force the browser build explicitly, import from `"@epicauth/sdk/browser"`.

---

## 2. Single-Instance Pattern in React / Next.js (`AuthProvider`)

In React Strict Mode, effects run twice in development. Create **one** `EpicAuth` instance per application (in a module singleton or `useRef` inside an `AuthProvider`) and call `auth.init()` once — concurrent `init()` calls on the same instance are deduplicated automatically.

```tsx
"use client";

import { createContext, useContext, useEffect, useRef, useState } from "react";
import EpicAuth, {
  EpicAuthError,
  type EpicAuthAppData,
  type EpicAuthUserData,
} from "@epicauth/sdk";

interface AuthContextValue {
  auth: EpicAuth | null;
  user: EpicAuthUserData | null;
  stats: EpicAuthAppData | null;
  ready: boolean;
  error: string | null;
  login: (username: string, password: string, code?: string) => Promise<void>;
  logout: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const authRef = useRef<EpicAuth | null>(null);
  const [user, setUser] = useState<EpicAuthUserData | null>(null);
  const [stats, setStats] = useState<EpicAuthAppData | null>(null);
  const [ready, setReady] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;

    if (!authRef.current) {
      authRef.current = new EpicAuth({
        name: process.env.NEXT_PUBLIC_EPICAUTH_APP_NAME!,
        ownerid: process.env.NEXT_PUBLIC_EPICAUTH_OWNER_ID!,
        version: process.env.NEXT_PUBLIC_EPICAUTH_APP_VERSION!,
      });
    }

    const client = authRef.current;

    (async () => {
      try {
        if (!client.initialized) {
          await client.init();
        }
        const appStats = await client.fetchStats();
        if (active) setStats(appStats);
      } catch (err) {
        if (active) {
          setError(err instanceof EpicAuthError ? err.message : String(err));
        }
      } finally {
        if (active) setReady(true);
      }
    })();

    return () => {
      active = false;
    };
  }, []);

  async function login(username: string, password: string, code?: string) {
    if (!authRef.current) return;
    const data = await authRef.current.login({ username, password, code });
    setUser(data);
  }

  async function logout() {
    if (!authRef.current?.initialized) return;
    await authRef.current.logout();
    setUser(null);
  }

  return (
    <AuthContext.Provider
      value={{ auth: authRef.current, user, stats, ready, error, login, logout }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used inside AuthProvider");
  return ctx;
}
```

### Next.js App Router (`output: "export"`)
- Always place browser auth hooks/providers in `"use client"` files.
- Never call `auth.init()` at top-level during SSR prerendering; run it inside `useEffect` or a client event handler.

---

## 3. Browser-Specific Behaviors

### Error Handling
- `exitOnError` defaults to `false` in browsers; every failure throws a typed `EpicAuthError` (`ApiError`, `NetworkError`, `NotInitializedError`, etc.) that you can catch in `try/catch`.

### CORS & `verifySignature`
- By default in the browser (`verifySignature: undefined`), the SDK verifies Ed25519 signatures whenever `x-signature-ed25519` and `x-signature-timestamp` are exposed via `Access-Control-Expose-Headers`, and skips verification gracefully if CORS hides them.
- Set `verifySignature: true` if your proxy/backend exposes those headers and you want strict enforcement, or `verifySignature: false` to disable verification.

### HWID in Browsers
- `hwid` is omitted automatically unless you pass a custom `hwid` in `login`, `license`, `register`, or `checkBlacklist`.

### Downloading Files (`Uint8Array` → `Blob`)
`auth.file({ id })` returns a `Uint8Array` (not Node `Buffer`):

```ts
const bytes = await auth.file({ id: "FILE_ID" });
const blob = new Blob([bytes], { type: "application/octet-stream" });
const url = URL.createObjectURL(blob);
```

### Two-Factor Authentication (2FA) in UI
In browsers, `enable2fa()` never writes files or prompts stdin:

```ts
// Step 1: Request 2FA secret & otpauth QR URI
const twoFa = await auth.enable2fa();
if (twoFa && typeof twoFa === "object") {
  // Display twoFa.secret_code or render twoFa.QRCode with any React QR component
}

// Step 2: Confirm with the 6-digit code from the user's authenticator app
await auth.enable2fa({ code: "123456" });

// Disable 2FA
await auth.disable2fa({ code: "123456" });
```

---

## 4. Common Mistakes to Avoid in Web Apps

| Mistake | Correct Approach |
|---|---|
| Creating `new EpicAuth(...)` inside a login button `onClick` | Create one instance in `AuthProvider` / `useRef` and reuse it |
| Using `Buffer.from(...)` on `auth.file()` result | Use `Uint8Array`, `TextDecoder`, or `new Blob([bytes])` |
| Calling `auth.init()` in a Next.js Server Component | Use `"use client"` and initialize inside `useEffect` |
| Mutating `auth.userData` or `auth.appData` in React state | Treat snapshots as read-only (`Object.freeze`) |
| Passing `sessionid` manually | Let the `EpicAuth` instance manage `#sessionId` internally |
