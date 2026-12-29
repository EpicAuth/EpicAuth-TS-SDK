export interface EpicAuthOptions {
    name: string;
    ownerid: string;
    version: string;
    hash_to_check?: string;
    url?: string;
    path?: string;
    exitOnError?: boolean;
    loggingEnabled?: boolean;
    /**
     * Whether to verify Ed25519 response signatures.
     * - In Node.js/Bun: defaults to `true`.
     * - In browsers: defaults to automatic verification when CORS exposes the
     *   `x-signature-ed25519` and `x-signature-timestamp` headers; set to `true`
     *   to require signature headers strictly, or `false` to skip verification.
     */
    verifySignature?: boolean;
    /**
     * Optional custom `fetch` implementation (e.g. for testing, proxies, or custom timeouts).
     */
    fetch?: typeof globalThis.fetch;
    /**
     * Optional clock function returning epoch milliseconds (defaults to `Date.now`).
     * Useful for deterministic testing of anti-replay timestamp checks.
     */
    clock?: () => number;
    /**
     * Optional Ed25519 public key hex override (defaults to the official EpicAuth API v1.3 public key).
     */
    publicKey?: string;
}

export interface ResolvedEpicAuthOptions extends EpicAuthOptions {
    exitOnError: boolean;
    loggingEnabled: boolean;
    url: string;
    public_key: string;
}

export interface Enable2faResult {
    secret_code: string;
    QRCode: string;
}

export interface ApiResponse<T = unknown> {
    success: boolean;
    message: string;
    data: T;
}

export interface EpicAuthUserData {
    readonly username: string;
    readonly ip: string;
    readonly hwid: string;
    readonly expires: number;
    readonly createdate: number;
    readonly lastlogin: number;
    readonly subscription: string;
    readonly subscriptions: readonly EpicAuthSubscription[];
}

export interface EpicAuthSubscription {
    readonly subscription: string;
    readonly key: string;
    readonly expiry: string;
    readonly timeleft: number;
    readonly level: string;
}

export interface EpicAuthAppData {
    readonly numUsers: number;
    readonly numKeys: number;
    readonly app_ver: string;
    readonly customer_panel: string;
    readonly onlineUsers: number;
}

export interface ChatMessage {
    readonly author: string;
    readonly message: string;
    readonly timestamp: number;
}

export interface EpicAuthSessionSnapshot {
    readonly sessionId: string;
    readonly userData?: Readonly<EpicAuthUserData> | null;
}

/** Backward-compatible / cross-SDK type aliases */
export type UserInfo = EpicAuthUserData;
export type AppData = EpicAuthAppData;
export type TwoFactorData = Enable2faResult;
