import type {
    ChatMessage,
    Enable2faResult,
    EpicAuthAppData,
    EpicAuthOptions,
    EpicAuthSessionSnapshot,
    EpicAuthSubscription,
    EpicAuthUserData,
} from "./types/types.js";
import type {
    LicenseOptions,
    LoginOptions,
    RegisterOptions,
    UpgradeOptions,
    WebhookOptions,
} from "./types/inputs.js";
import type {
    BanResponse,
    ChangeUsernameResponse,
    ChatGetResponse,
    ChatSendResponse,
    CheckBlacklistResponse,
    CheckResponse,
    Disable2faResponse,
    DownloadResponse,
    Enable2faResponse,
    FileResponse,
    GetvarResponse,
    InitResponse,
    LicenseResponse,
    LoginResponse,
    LogoutResponse,
    RegisterResponse,
    SetvarResponse,
    UpgradeResponse,
    VarResponse,
    WebhookResponse,
    fetchOnlineResponse,
    fetchOnlineResponse2,
    fetchStatsResponse,
} from "./types/responses.js";
import {
    AlreadyInitializedError,
    ApiError,
    ClockDesyncError,
    EpicAuthError,
    InvalidApplicationError,
    InvalidConfigError,
    MissingSignatureHeadersError,
    MissingSubscriptionsError,
    NetworkError,
    NotInitializedError,
    OutdatedVersionError,
    SignatureVerificationError,
} from "./errors.js";
import * as ed from "@noble/ed25519";
import { sha512 } from "@noble/hashes/sha2.js";

ed.hashes.sha512 = (...msgs) => sha512(ed.etc.concatBytes(...msgs));

export const DEFAULT_API_URL = "https://epicauth.cc/api/1.3/";
export const DEFAULT_PUBLIC_KEY =
    "95b38710f40927b16528a073b87d942e03bd4578d49963a19ebae177945f89ac";
const MAX_CLOCK_SKEW_SECONDS = 25;

export interface InitTokenData {
    token: string;
    thash: string;
}

function parseNumeric(value: unknown, fallback: number = 0): number {
    if (typeof value === "number") {
        return Number.isFinite(value) ? value : fallback;
    }
    if (typeof value === "string") {
        const trimmed = value.trim();
        if (!trimmed || trimmed.toUpperCase() === "N/A") {
            return fallback;
        }
        const parsed = Number(trimmed);
        return Number.isFinite(parsed) ? parsed : fallback;
    }
    return fallback;
}

export function isResponseSuccess(raw: unknown): boolean {
    if (!raw || typeof raw !== "object") return false;
    const obj = raw as Record<string, unknown>;
    return obj.success === true || obj.sucess === true;
}

function freezeAppData(data: EpicAuthAppData): Readonly<EpicAuthAppData> {
    return Object.freeze({ ...data });
}

function freezeUserData(data: EpicAuthUserData): Readonly<EpicAuthUserData> {
    const subscriptions: readonly EpicAuthSubscription[] = Object.freeze(
        data.subscriptions.map((sub) => Object.freeze({ ...sub }))
    );
    return Object.freeze({
        ...data,
        subscriptions,
    });
}

export class EpicAuthCore {
    protected name: string;
    protected ownerid: string;
    protected version: string;
    protected hash_to_check?: string;
    protected url: string;
    protected path?: string;
    protected exitOnError: boolean;
    protected verifySignature?: boolean;
    protected loggingEnabled: boolean;

    #sessionId?: string;
    #initialized: boolean = false;
    #initPromise: Promise<void> | null = null;
    #publicKey: string;
    #fetchImpl: typeof globalThis.fetch;
    #clock: () => number;
    #userData: EpicAuthUserData | null = null;
    #appData: EpicAuthAppData | null = null;

    constructor(
        options: EpicAuthOptions,
        defaults: { exitOnError: boolean; verifySignature?: boolean } = {
            exitOnError: false,
            verifySignature: undefined,
        }
    ) {
        if (!options?.name?.trim() || !options?.ownerid?.trim() || !options?.version?.trim()) {
            throw new InvalidConfigError("Name, ownerid, and version are required");
        }

        this.name = options.name.trim();
        this.ownerid = options.ownerid.trim();
        this.version = options.version.trim();
        this.hash_to_check = options.hash_to_check;
        this.url = options.url ?? DEFAULT_API_URL;
        this.path = options.path;
        this.loggingEnabled = options.loggingEnabled ?? false;
        this.exitOnError = options.exitOnError ?? defaults.exitOnError;
        this.verifySignature =
            options.verifySignature !== undefined
                ? options.verifySignature
                : defaults.verifySignature;

        this.#publicKey = options.publicKey ?? DEFAULT_PUBLIC_KEY;
        this.#fetchImpl = options.fetch ?? globalThis.fetch.bind(globalThis);
        this.#clock = options.clock ?? Date.now;
    }

    /**
     * Whether the client has completed `init()` and holds an active session.
     */
    get initialized(): boolean {
        return this.#initialized;
    }

    /**
     * Method form of `initialized` for parity with Rust/Go/Python SDKs.
     */
    isInitialized(): boolean {
        return this.#initialized;
    }

    /**
     * Immutable shallow-cloned snapshot of the authenticated user's data, or `null`.
     */
    get user_data(): Readonly<EpicAuthUserData> | null {
        return this.#userData ? freezeUserData(this.#userData) : null;
    }

    /**
     * CamelCase alias for `user_data` returning an immutable snapshot.
     */
    get userData(): Readonly<EpicAuthUserData> | null {
        return this.user_data;
    }

    /**
     * Immutable shallow-cloned snapshot of the application stats, or `null`.
     */
    get app_data(): Readonly<EpicAuthAppData> | null {
        return this.#appData ? freezeAppData(this.#appData) : null;
    }

    /**
     * CamelCase alias for `app_data` returning an immutable snapshot.
     */
    get appData(): Readonly<EpicAuthAppData> | null {
        return this.app_data;
    }

    /**
     * Explicit opt-in export of the active session snapshot for persistence
     * (e.g., server-side `HttpOnly` cookies or browser `sessionStorage`).
     * Returns `null` when the client is not initialized.
     */
    exportSession(): EpicAuthSessionSnapshot | null {
        if (!this.#initialized || !this.#sessionId) {
            return null;
        }
        return Object.freeze({
            sessionId: this.#sessionId,
            userData: this.userData,
        });
    }

    /**
     * Restore a previously exported session without calling `init()`.
     * Accepts either a raw `sessionId` string or an `EpicAuthSessionSnapshot`.
     *
     * @throws {InvalidConfigError} If `sessionId` is empty or missing.
     */
    restoreSession(session: string | EpicAuthSessionSnapshot): void {
        const rawSessionId = typeof session === "string" ? session : session?.sessionId;
        if (typeof rawSessionId !== "string" || rawSessionId.trim().length === 0) {
            throw new InvalidConfigError("A non-empty sessionId is required to restore a session");
        }

        this.#sessionId = rawSessionId.trim();
        this.#initialized = true;
        this.#initPromise = null;

        if (typeof session === "object" && session !== null && "userData" in session) {
            this.#userData = session.userData ? freezeUserData(session.userData) : null;
        }
    }

    /**
     * Clear local session state without making a network request.
     */
    clearSession(): void {
        this.#sessionId = undefined;
        this.#initialized = false;
        this.#initPromise = null;
        this.#userData = null;
    }

    /**
     * Restore a previously saved session and verify it against the EpicAuth server.
     *
     * - Returns `true` if the restored session is still valid.
     * - If invalid or verification throws, clears local state, optionally re-initializes
     *   a fresh session (default `reinitOnFail: true`), and returns `false`.
     */
    async restoreAndVerify(
        session: string | EpicAuthSessionSnapshot,
        options?: { reinitOnFail?: boolean }
    ): Promise<boolean> {
        this.restoreSession(session);
        try {
            const valid = await this.check();
            if (valid === true) {
                return true;
            }
        } catch {
            // Session expired, invalidated, or verification failed
        }

        this.clearSession();
        if (options?.reinitOnFail !== false) {
            await this.init();
        }
        return false;
    }

    /**
     * Redacted JSON representation that never exposes session tokens or secrets.
     */
    toJSON(): Record<string, unknown> {
        return {
            name: this.name,
            ownerid: "[REDACTED]",
            version: this.version,
            url: this.url,
            initialized: this.#initialized,
            hasSession: Boolean(this.#sessionId),
            userData: this.user_data,
            appData: this.app_data,
        };
    }

    /**
     * Redacted Node.js `util.inspect` representation.
     */
    [Symbol.for("nodejs.util.inspect.custom")](): string {
        return `EpicAuth { name: ${JSON.stringify(this.name)}, version: ${JSON.stringify(this.version)}, initialized: ${this.#initialized}, session: ${this.#sessionId ? '"[REDACTED]"' : "null"} }`;
    }

    /**
     * Initialize EpicAuth authentication service.
     *
     * Concurrent calls to `init()` while an initialization request is already
     * in-flight are deduplicated and share the same promise.
     *
     * @throws {AlreadyInitializedError} If `init()` is called after already initialized.
     * @throws {InvalidApplicationError} If the application does not exist.
     * @throws {OutdatedVersionError} If the application version is outdated.
     */
    async init(): Promise<void> {
        if (this.#initPromise) {
            return this.#initPromise;
        }
        if (this.#initialized && this.#sessionId) {
            return this.fail(new AlreadyInitializedError("Application already initialized"), 0);
        }

        const run = this.#performInit();
        this.#initPromise = run;
        try {
            await run;
        } finally {
            if (this.#initPromise === run) {
                this.#initPromise = null;
            }
        }
    }

    async #performInit(): Promise<void> {
        const tokenData = await this.getInitToken();

        const body: Record<string, unknown> = {
            type: "init",
            ownerid: this.ownerid,
            version: this.version,
            name: this.name,
            hash: this.hash_to_check,
            ...(tokenData && {
                token: tokenData.token,
                thash: tokenData.thash,
            }),
        };

        const response = await this.request<
            InitResponse | DownloadResponse | "EpicAuth_Invalid"
        >(body);

        if (response === "EpicAuth_Invalid") {
            return this.fail(new InvalidApplicationError("This application does not exist"));
        }

        const raw = response as unknown as Record<string, unknown>;
        const message = typeof raw.message === "string" ? raw.message : "";

        if (message === "invalidver") {
            const download =
                typeof raw.download === "string" && raw.download.length > 0
                    ? raw.download
                    : undefined;
            if (download) {
                return this.handleOutdatedVersion(download);
            }
            return this.fail(new OutdatedVersionError());
        }

        if (!isResponseSuccess(raw)) {
            return this.fail(new ApiError(message || "Initialization failed", parseNumeric(raw.code, 0) || undefined));
        }

        const sessionId =
            (typeof raw.sessionid === "string" && raw.sessionid) ||
            (typeof raw.sessionId === "string" && raw.sessionId) ||
            undefined;

        if (!sessionId) {
            return this.fail(new ApiError("Missing sessionid in init response"));
        }

        this.#sessionId = sessionId;
        this.#initialized = true;

        const appInfo = (raw.appinfo ?? raw.appInfo) as Record<string, unknown> | undefined;
        if (appInfo && typeof appInfo === "object") {
            this.load_app_data(appInfo);
        }
    }

    /**
     * Login to EpicAuth using a username and password.
     */
    async login({ username, password, code, hwid }: LoginOptions): Promise<Readonly<EpicAuthUserData>> {
        await this.checkinit();
        const resolvedHwid = hwid ?? this.getHWID();
        const body: Record<string, unknown> = {
            type: "login",
            name: this.name,
            ownerid: this.ownerid,
            sessionid: this.#sessionId,
            username,
            pass: password,
            ...(resolvedHwid !== undefined && { hwid: resolvedHwid }),
            ...(code && { code }),
        };
        const response = await this.request<LoginResponse>(body);
        if (isResponseSuccess(response)) {
            this.logEvent(response.message);
            return this.load_user_data(response.info);
        } else {
            this.logEvent(response.message);
            return this.fail(new ApiError(response.message, response.code));
        }
    }

    /**
     * Login to EpicAuth using a license key.
     */
    async license({ license, code, hwid }: LicenseOptions): Promise<Readonly<EpicAuthUserData>> {
        await this.checkinit();
        const resolvedHwid = hwid ?? this.getHWID();
        const body: Record<string, unknown> = {
            type: "license",
            name: this.name,
            ownerid: this.ownerid,
            sessionid: this.#sessionId,
            key: license,
            ...(resolvedHwid !== undefined && { hwid: resolvedHwid }),
            ...(code && { code }),
        };
        const response = await this.request<LicenseResponse>(body);
        if (isResponseSuccess(response)) {
            this.logEvent(response.message);
            return this.load_user_data(response.info);
        } else {
            this.logEvent(response.message);
            return this.fail(new ApiError(response.message, response.code));
        }
    }

    /**
     * Register to EpicAuth using a username, password, and license key.
     */
    async register({ username, password, license, hwid }: RegisterOptions): Promise<Readonly<EpicAuthUserData>> {
        await this.checkinit();
        const resolvedHwid = hwid ?? this.getHWID();
        const body: Record<string, unknown> = {
            type: "register",
            name: this.name,
            ownerid: this.ownerid,
            sessionid: this.#sessionId,
            username,
            pass: password,
            key: license,
            ...(resolvedHwid !== undefined && { hwid: resolvedHwid }),
        };
        const response = await this.request<RegisterResponse>(body);
        if (isResponseSuccess(response)) {
            this.logEvent(response.message);
            return this.load_user_data(response.info);
        } else {
            this.logEvent(response.message);
            return this.fail(new ApiError(response.message, response.code));
        }
    }

    /**
     * Upgrade a user by an unused license key.
     */
    async upgrade({ username, license }: UpgradeOptions): Promise<boolean> {
        await this.checkinit();

        const body = {
            type: "upgrade",
            name: this.name,
            ownerid: this.ownerid,
            sessionid: this.#sessionId,
            username,
            key: license,
        };
        const response = await this.request<UpgradeResponse>(body);
        if (isResponseSuccess(response)) {
            this.logEvent(response.message ?? "Upgraded successfully");
            if (this.exitOnError) {
                return this.fail(new ApiError("Restart the application to apply the changes."));
            }
            return true;
        } else {
            this.logEvent(response.message ?? "upgrade error");
            return this.fail(new ApiError(response.message ?? "upgrade error", response.code));
        }
    }

    /**
     * Get global variable.
     */
    async var({ name }: { name: string }): Promise<string> {
        await this.checkinit();
        const body = {
            type: "var",
            name: this.name,
            ownerid: this.ownerid,
            sessionid: this.#sessionId,
            varid: name,
        };
        const response = await this.request<VarResponse>(body);
        if (isResponseSuccess(response)) {
            this.logEvent(response.message);
            return response.message;
        } else {
            return this.fail(new ApiError(response.message ?? "var error", response.code));
        }
    }

    /**
     * Get user variable.
     */
    async getvar({ name }: { name: string }): Promise<string> {
        await this.checkinit();
        const body = {
            type: "getvar",
            name: this.name,
            ownerid: this.ownerid,
            sessionid: this.#sessionId,
            var: name,
        };
        const response = await this.request<GetvarResponse>(body);
        if (isResponseSuccess(response)) {
            this.logEvent(response.message);
            return response.response;
        } else {
            return this.fail(new ApiError(response.message ?? "getvar error", response.code));
        }
    }

    /**
     * CamelCase alias for `getvar`.
     */
    async getVar(options: { name: string }): Promise<string> {
        return this.getvar(options);
    }

    /**
     * Set user variable.
     */
    async setvar({ name, value }: { name: string; value: string }): Promise<boolean> {
        await this.checkinit();
        const body = {
            type: "setvar",
            name: this.name,
            ownerid: this.ownerid,
            sessionid: this.#sessionId,
            varid: name,
            data: value,
        };
        const response = await this.request<SetvarResponse>(body);
        if (isResponseSuccess(response)) {
            return true;
        } else {
            return this.fail(new ApiError(response.message ?? "setvar error", response.code));
        }
    }

    /**
     * CamelCase alias for `setvar`.
     */
    async setVar(options: { name: string; value: string }): Promise<boolean> {
        return this.setvar(options);
    }

    /**
     * Ban current user.
     */
    async ban(): Promise<boolean> {
        await this.checkinit();
        const body = {
            type: "ban",
            name: this.name,
            ownerid: this.ownerid,
            sessionid: this.#sessionId,
        };
        const response = await this.request<BanResponse>(body);
        if (isResponseSuccess(response)) {
            return true;
        } else {
            return this.fail(new ApiError(response.message, response.code));
        }
    }

    /**
     * Download file by ID as a `Uint8Array` (or `Buffer` in Node.js).
     */
    async file({ id }: { id: string }): Promise<Uint8Array> {
        await this.checkinit();
        const body = {
            type: "file",
            name: this.name,
            ownerid: this.ownerid,
            sessionid: this.#sessionId,
            fileid: id,
        };
        const response = await this.request<FileResponse>(body);
        if (isResponseSuccess(response)) {
            return this.encodeFileContents(response.contents);
        } else {
            return this.fail(new ApiError(response.message, response.code));
        }
    }

    /**
     * Invoke an EpicAuth webhook.
     */
    async webhook({ id, param, body, conttype }: WebhookOptions): Promise<string> {
        await this.checkinit();
        const data = {
            type: "webhook",
            name: this.name,
            ownerid: this.ownerid,
            sessionid: this.#sessionId,
            webid: id,
            params: param,
            body,
            conttype,
        };
        const response = await this.request<WebhookResponse>(data);
        if (isResponseSuccess(response)) {
            return response.message;
        } else {
            return this.fail(new ApiError(response.message, response.code));
        }
    }

    /**
     * Check auth for current session.
     */
    async check(): Promise<boolean> {
        await this.checkinit();
        const body = {
            type: "check",
            name: this.name,
            ownerid: this.ownerid,
            sessionid: this.#sessionId,
        };
        const response = await this.request<CheckResponse>(body);
        if (isResponseSuccess(response)) {
            return true;
        } else {
            return this.fail(new ApiError(response.message, response.code));
        }
    }

    /**
     * Check if user/HWID is blacklisted.
     */
    async checkblacklist(options?: { hwid?: string }): Promise<boolean> {
        await this.checkinit();
        const hwid = options?.hwid ?? this.getHWID();
        const body: Record<string, unknown> = {
            type: "checkblacklist",
            name: this.name,
            ownerid: this.ownerid,
            sessionid: this.#sessionId,
            ...(hwid !== undefined && { hwid }),
        };
        const response = await this.request<CheckBlacklistResponse>(body);
        if (isResponseSuccess(response)) {
            return true;
        } else {
            return this.fail(new ApiError(response.message, response.code));
        }
    }

    /**
     * CamelCase alias for `checkblacklist`.
     */
    async checkBlacklist(options?: { hwid?: string }): Promise<boolean> {
        return this.checkblacklist(options);
    }

    /**
     * Send log to EpicAuth or configured webhook.
     */
    async log({ message, pcuser }: { message: string; pcuser?: string }): Promise<void> {
        await this.checkinit();
        const body = {
            type: "log",
            name: this.name,
            ownerid: this.ownerid,
            sessionid: this.#sessionId,
            message,
            pcuser: pcuser ?? this.getPcUser(),
        };
        await this.request(body);
    }

    /**
     * Get number of online users.
     */
    async fetchOnline(): Promise<number | null | false> {
        await this.checkinit();
        const body = {
            type: "fetchOnline",
            name: this.name,
            ownerid: this.ownerid,
            sessionid: this.#sessionId,
        };
        const response = await this.request<fetchOnlineResponse | fetchOnlineResponse2>(body);
        if (isResponseSuccess(response)) {
            if ("users" in response) {
                if (Array.isArray(response.users)) {
                    return response.users.length;
                }
                return parseNumeric(response.users, 0);
            }
            return null;
        }
        return false;
    }

    /**
     * Fetch application statistics and populate `app_data` / `appData`.
     */
    async fetchStats(): Promise<Readonly<EpicAuthAppData> | null> {
        await this.checkinit();
        const body = {
            type: "fetchStats",
            name: this.name,
            ownerid: this.ownerid,
            sessionid: this.#sessionId,
        };
        const response = await this.request<fetchStatsResponse>(body);
        if (isResponseSuccess(response)) {
            const raw = response as unknown as Record<string, unknown>;
            const appInfo = (raw.appinfo ?? raw.appInfo) as Record<string, unknown> | undefined;
            if (appInfo && typeof appInfo === "object") {
                this.load_app_data(appInfo);
            }
            return this.app_data;
        }
        return null;
    }

    /**
     * Retrieve chat messages for a channel.
     */
    async chatGet({
        channel,
    }: {
        channel: string;
    }): Promise<readonly ChatMessage[] | null | false> {
        await this.checkinit();
        const body = {
            type: "chatget",
            name: this.name,
            ownerid: this.ownerid,
            sessionid: this.#sessionId,
            channel,
        };
        const response = await this.request<ChatGetResponse>(body);
        if (isResponseSuccess(response)) {
            if (!Array.isArray(response.messages)) {
                return null;
            }
            return Object.freeze(
                response.messages.map((msg) =>
                    Object.freeze({
                        author: String(msg.author ?? ""),
                        message: String(msg.message ?? ""),
                        timestamp: parseNumeric(msg.timestamp, 0),
                    })
                )
            );
        }
        return false;
    }

    /**
     * Send a message to a chat channel.
     */
    async chatSend({ message, channel }: { message: string; channel: string }): Promise<boolean> {
        await this.checkinit();
        const body = {
            type: "chatsend",
            name: this.name,
            ownerid: this.ownerid,
            sessionid: this.#sessionId,
            channel,
            message,
        };
        const response = await this.request<ChatSendResponse>(body);
        return isResponseSuccess(response);
    }

    /**
     * Change the current user's username.
     */
    async changeUsername({ username }: { username: string }): Promise<boolean> {
        await this.checkinit();
        const body = {
            type: "changeUsername",
            newUsername: username,
            name: this.name,
            ownerid: this.ownerid,
            sessionid: this.#sessionId,
        };
        const response = await this.request<ChangeUsernameResponse>(body);
        if (isResponseSuccess(response)) {
            this.logEvent("Username changed successfully");
            return true;
        }
        return false;
    }

    /**
     * Logout and close the current session.
     */
    async logout(): Promise<boolean> {
        await this.checkinit();
        const body = {
            type: "logout",
            name: this.name,
            ownerid: this.ownerid,
            sessionid: this.#sessionId,
        };
        const response = await this.request<LogoutResponse>(body);
        if (isResponseSuccess(response)) {
            this.#sessionId = undefined;
            this.#initialized = false;
            this.#userData = null;
            if (this.exitOnError) {
                return this.fail(new ApiError("Logged out successfully"));
            }
            return true;
        } else {
            return this.fail(new ApiError(response.message, response.code));
        }
    }

    /**
     * Enable 2FA.
     * - When called without `code`, returns `{ secret_code, QRCode }` so the caller can render the QR code / secret.
     * - When called with `code`, confirms and enables 2FA and returns `true`.
     */
    async enable2fa(options?: { code?: string }): Promise<Enable2faResult | boolean | void> {
        await this.checkinit();
        const code = options?.code;
        const post_data: Record<string, unknown> = {
            type: "2faenable",
            name: this.name,
            ownerid: this.ownerid,
            sessionid: this.#sessionId,
            ...(code && { code }),
        };

        const response = await this.request<Enable2faResponse>(post_data);

        if (isResponseSuccess(response)) {
            if (!code) {
                const raw = response as unknown as Record<string, unknown>;
                const twoFa = (raw["2fa"] ?? raw.twoFactor) as Enable2faResult | undefined;
                if (!twoFa) {
                    return this.fail(new ApiError("Missing 2FA payload in response"));
                }
                return Object.freeze({
                    secret_code: twoFa.secret_code,
                    QRCode: twoFa.QRCode,
                });
            }
            return true;
        } else {
            this.logEvent(response.message);
            return this.fail(new ApiError(response.message, response.code));
        }
    }

    /**
     * Disable 2FA using the authenticator code.
     */
    async disable2fa(options?: { code?: string }): Promise<boolean | void> {
        await this.checkinit();
        const code = options?.code;
        if (!code) {
            return this.fail(new ApiError("2FA code is required to disable 2FA"));
        }
        const post_data = {
            type: "2fadisable",
            name: this.name,
            ownerid: this.ownerid,
            sessionid: this.#sessionId,
            code,
        };
        const response = await this.request<Disable2faResponse>(post_data);
        this.logEvent(response.message);
        if (isResponseSuccess(response)) {
            return true;
        }
        return this.fail(new ApiError(response.message, response.code));
    }

    async checkinit(): Promise<void> {
        if (!this.#sessionId || !this.#initialized) {
            return this.fail(new NotInitializedError());
        }
    }

    /**
     * CamelCase alias for `checkinit`.
     */
    async checkInit(): Promise<void> {
        return this.checkinit();
    }

    /**
     * Returns hardware ID when available in the current runtime.
     * In browser environments, returns `undefined` unless overridden.
     */
    getHWID(): string | undefined {
        return undefined;
    }

    protected getSessionId(): string | undefined {
        return this.#sessionId;
    }

    protected async getInitToken(): Promise<InitTokenData | null> {
        return null;
    }

    protected async handleOutdatedVersion(downloadUrl: string): Promise<never> {
        return this.fail(new OutdatedVersionError(downloadUrl));
    }

    protected getPcUser(): string {
        return "browser";
    }

    protected encodeFileContents(contents: string): Uint8Array {
        return new TextEncoder().encode(contents);
    }

    protected async fail(error: string | EpicAuthError, _ms: number = 5000): Promise<never> {
        if (error instanceof EpicAuthError) {
            throw error;
        }
        throw new EpicAuthError(error);
    }

    protected async sleep(ms: number): Promise<void> {
        return new Promise((resolve) => setTimeout(resolve, ms));
    }

    protected async request<T>(body: Record<string, unknown>): Promise<T> {
        try {
            const params = new URLSearchParams();

            for (const [key, value] of Object.entries(body)) {
                if (value !== undefined) {
                    params.append(key, String(value));
                }
            }

            let response: Response;
            try {
                response = await this.#fetchImpl(this.url, {
                    method: "POST",
                    headers: {
                        "Content-Type": "application/x-www-form-urlencoded",
                    },
                    body: params.toString(),
                });
            } catch (networkErr) {
                return this.fail(
                    new NetworkError(
                        `Network request failed: ${networkErr instanceof Error ? networkErr.message : String(networkErr)}`
                    )
                );
            }

            if (!response.ok) {
                return this.fail(new ApiError(`HTTP ${response.status}`, response.status));
            }

            const rawBody = await response.text();
            if (rawBody === "EpicAuth_Invalid") {
                return rawBody as T;
            }

            let data: T;
            try {
                data = JSON.parse(rawBody) as T;
            } catch (parseErr) {
                return this.fail(
                    new NetworkError(
                        `Invalid JSON response: ${parseErr instanceof Error ? parseErr.message : String(parseErr)}`
                    )
                );
            }

            const excludedfuncs = ["file", "log", "2faenable", "2fadisable"];
            if (excludedfuncs.includes(body.type as string) || this.verifySignature === false) {
                this.logEvent(JSON.stringify(data) + "\n");
                return data;
            }

            const signature = response.headers.get("x-signature-ed25519");
            const timestamp = response.headers.get("x-signature-timestamp");

            if (!signature || !timestamp) {
                if (this.verifySignature === true) {
                    return this.fail(new MissingSignatureHeadersError());
                }
                this.logEvent(
                    "Skipping signature verification: x-signature-ed25519 / x-signature-timestamp headers not exposed"
                );
                this.logEvent(JSON.stringify(data) + "\n");
                return data;
            }

            const serverTimestamp = Number(timestamp);
            if (!Number.isFinite(serverTimestamp)) {
                return this.fail(new SignatureVerificationError("Invalid signature timestamp header"));
            }

            const nowSeconds = this.#clock() / 1000;
            const timeDifference = Math.abs(serverTimestamp - nowSeconds);

            if (timeDifference > MAX_CLOCK_SKEW_SECONDS) {
                return this.fail(new ClockDesyncError(Math.round(timeDifference)));
            }

            let valid = false;
            try {
                const message = new TextEncoder().encode(timestamp + rawBody);
                const signatureBytes = ed.etc.hexToBytes(signature);
                const publicKeyBytes = ed.etc.hexToBytes(this.#publicKey);
                valid = await ed.verify(signatureBytes, message, publicKeyBytes);
            } catch {
                valid = false;
            }

            if (!valid) {
                return this.fail(new SignatureVerificationError(), 3000);
            }

            this.logEvent(JSON.stringify(data) + "\n");
            return data;
        } catch (error) {
            if (error instanceof EpicAuthError) {
                throw error;
            }
            return this.fail(new NetworkError(`Unexpected error: ${error}`));
        }
    }

    protected logEvent(message: string): void {
        if (!this.loggingEnabled) return;
        console.log(message);
    }

    protected redactField(content: string, field: string): string {
        const regex = new RegExp(`"${field}":\\s*".*?"`, "g");
        return content.replace(regex, `"${field}": "[REDACTED]"`);
    }

    protected load_app_data(data: Record<string, unknown>): void {
        this.#appData = {
            numUsers: parseNumeric(data.numUsers, 0),
            numKeys: parseNumeric(data.numKeys, 0),
            app_ver: String(data.version ?? data.app_ver ?? ""),
            customer_panel: String(data.customerPanelLink ?? data.customer_panel ?? ""),
            onlineUsers: parseNumeric(data.numOnlineUsers ?? data.onlineUsers, 0),
        };
    }

    protected async load_user_data(
        data: LoginResponse["info"]
    ): Promise<Readonly<EpicAuthUserData>> {
        const raw = data as unknown as Record<string, unknown>;
        const rawSubs = Array.isArray(data?.subscriptions) ? data.subscriptions : [];
        const firstSub = rawSubs[0];
        if (!firstSub) {
            return this.fail(new MissingSubscriptionsError("User has no subscriptions."));
        }

        const subscriptions: EpicAuthSubscription[] = rawSubs.map((sub) => ({
            subscription: String(sub.subscription ?? ""),
            key: String(sub.key ?? ""),
            expiry: String(sub.expiry ?? "0"),
            timeleft: parseNumeric(sub.timeleft, 0),
            level: String(sub.level ?? ""),
        }));

        this.#userData = {
            username: String(data.username ?? ""),
            ip: String(data.ip ?? ""),
            hwid: data.hwid ?? "N/A",
            expires: parseNumeric(firstSub.expiry, 0),
            createdate: parseNumeric(raw.createdate ?? raw.createDate, 0),
            lastlogin: parseNumeric(raw.lastlogin ?? raw.lastLogin, 0),
            subscription: subscriptions[0]!.subscription,
            subscriptions,
        };

        return freezeUserData(this.#userData);
    }
}
