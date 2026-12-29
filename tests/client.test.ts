import { describe, expect, test } from "bun:test";
import { inspect } from "node:util";
import * as ed from "@noble/ed25519";
import { sha512 } from "@noble/hashes/sha2.js";

import NodeEpicAuth, {
    AlreadyInitializedError,
    ApiError,
    Client,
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
} from "../src/index.js";
import BrowserEpicAuth, {
    type Enable2faResult,
} from "../src/browser.js";

ed.hashes.sha512 = (...msgs) => sha512(ed.etc.concatBytes(...msgs));

const FIXED_NOW_MS = 1_750_000_000_000;
const FIXED_NOW_SEC = Math.floor(FIXED_NOW_MS / 1000);

async function createTestKeypair() {
    const priv = ed.utils.randomSecretKey();
    const pub = await ed.getPublicKey(priv);
    return {
        privateKey: priv,
        publicKeyHex: ed.etc.bytesToHex(pub),
    };
}

async function signResponse(
    payload: unknown,
    privateKey: Uint8Array,
    timestampSec: number = FIXED_NOW_SEC
): Promise<Response> {
    const rawBody = typeof payload === "string" ? payload : JSON.stringify(payload);
    const ts = String(timestampSec);
    const msg = new TextEncoder().encode(ts + rawBody);
    const sig = await ed.sign(msg, privateKey);
    return new Response(rawBody, {
        status: 200,
        headers: {
            "content-type": "application/json",
            "x-signature-ed25519": ed.etc.bytesToHex(sig),
            "x-signature-timestamp": ts,
        },
    });
}

function makeMockFetch(
    handler: (params: URLSearchParams, callIndex: number) => Promise<Response> | Response
): typeof globalThis.fetch {
    let callIndex = 0;
    const fn = async (_input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
        const body = typeof init?.body === "string" ? init.body : "";
        const params = new URLSearchParams(body);
        return handler(params, callIndex++);
    };
    return fn as typeof globalThis.fetch;
}

describe("EpicAuth SDK - Lifecycle, Crypto, Snapshots & API v1.3", () => {
    test("validates required constructor options", () => {
        expect(
            () => new BrowserEpicAuth({ name: "", ownerid: "own", version: "1.0" })
        ).toThrow(InvalidConfigError);
        expect(
            () => new NodeEpicAuth({ name: "app", ownerid: "   ", version: "1.0" })
        ).toThrow(InvalidConfigError);
        expect(Client).toBe(NodeEpicAuth);
    });

    test("deduplicates concurrent init() calls and prevents double init()", async () => {
        const { privateKey, publicKeyHex } = await createTestKeypair();
        let initCalls = 0;

        const mockFetch = makeMockFetch(async (params) => {
            if (params.get("type") === "init") {
                initCalls++;
                await new Promise((r) => setTimeout(r, 25));
                return signResponse(
                    {
                        success: true,
                        code: 200,
                        message: "Initialized",
                        sessionid: "sess_dedup_1",
                        appinfo: {
                            numUsers: "42",
                            numOnlineUsers: "7",
                            numKeys: "12",
                            version: "1.0.0",
                            customerPanelLink: "https://epicauth.cc/panel",
                        },
                        newSession: true,
                        nonce: "n1",
                        ownerid: "owner123",
                    },
                    privateKey
                );
            }
            throw new Error(`Unexpected type ${params.get("type")}`);
        });

        const client = new BrowserEpicAuth({
            name: "DemoApp",
            ownerid: "owner123",
            version: "1.0.0",
            verifySignature: true,
            publicKey: publicKeyHex,
            clock: () => FIXED_NOW_MS,
            fetch: mockFetch,
        });

        await Promise.all([client.init(), client.init(), client.init()]);
        expect(initCalls).toBe(1);
        expect(client.initialized).toBe(true);
        expect(client.isInitialized()).toBe(true);
        expect(client.appData?.numUsers).toBe(42);
        expect(client.app_data?.onlineUsers).toBe(7);

        await expect(client.init()).rejects.toBeInstanceOf(AlreadyInitializedError);
    });

    test("allows retrying init() after a transient failure", async () => {
        let attempts = 0;
        const mockFetch = makeMockFetch(async () => {
            attempts++;
            if (attempts === 1) {
                throw new Error("ECONNRESET");
            }
            return Response.json({
                success: true,
                code: 200,
                message: "Initialized",
                sessionid: "sess_retry_ok",
                nonce: "n",
                ownerid: "owner123",
            });
        });

        const client = new BrowserEpicAuth({
            name: "DemoApp",
            ownerid: "owner123",
            version: "1.0.0",
            fetch: mockFetch,
        });

        await expect(client.init()).rejects.toBeInstanceOf(NetworkError);
        expect(client.initialized).toBe(false);

        await client.init();
        expect(client.initialized).toBe(true);
        expect(attempts).toBe(2);
    });

    test("throws NotInitializedError before init() and preserves session continuity after init()", async () => {
        const seenSessions: (string | null)[] = [];
        const mockFetch = makeMockFetch(async (params) => {
            const type = params.get("type");
            if (type !== "init") {
                seenSessions.push(params.get("sessionid"));
            }
            if (type === "init") {
                return Response.json({
                    success: true,
                    code: 200,
                    message: "ok",
                    sessionid: "secret_session_token_xyz",
                });
            }
            if (type === "check" || type === "logout") {
                return Response.json({ success: true, code: 200, message: "ok" });
            }
            return Response.json({ success: false, code: 400, message: "bad" });
        });

        const client = new BrowserEpicAuth({
            name: "DemoApp",
            ownerid: "secret_owner_id_999",
            version: "1.0.0",
            fetch: mockFetch,
        });

        await expect(client.check()).rejects.toBeInstanceOf(NotInitializedError);
        await expect(client.checkInit()).rejects.toBeInstanceOf(NotInitializedError);

        await client.init();
        expect(await client.check()).toBe(true);
        expect(seenSessions).toEqual(["secret_session_token_xyz"]);

        // Redaction checks
        const jsonDump = JSON.stringify(client);
        const inspectDump = inspect(client);
        expect(jsonDump).not.toContain("secret_session_token_xyz");
        expect(jsonDump).not.toContain("secret_owner_id_999");
        expect(inspectDump).not.toContain("secret_session_token_xyz");
        expect(inspectDump).toContain("[REDACTED]");

        expect(await client.logout()).toBe(true);
        expect(client.initialized).toBe(false);
        expect(client.userData).toBeNull();
        await expect(client.check()).rejects.toBeInstanceOf(NotInitializedError);
    });

    test("returns frozen immutable snapshots for userData and appData", async () => {
        const mockFetch = makeMockFetch(async (params) => {
            const type = params.get("type");
            if (type === "init") {
                return Response.json({
                    success: true,
                    code: 200,
                    message: "ok",
                    sessionid: "s1",
                    appinfo: {
                        numUsers: "10",
                        numOnlineUsers: "2",
                        numKeys: "5",
                        version: "1.0",
                        customerPanelLink: "https://epicauth.cc/p",
                    },
                });
            }
            return Response.json({
                success: true,
                code: 200,
                message: "Logged in",
                info: {
                    username: "alice",
                    ip: "127.0.0.1",
                    hwid: "HWID-1",
                    createdate: "1700000000",
                    lastlogin: "1700000100",
                    subscriptions: [
                        {
                            subscription: "pro",
                            key: "KEY-1",
                            expiry: "1893456000",
                            timeleft: 9999,
                            level: "1",
                        },
                    ],
                },
            });
        });

        const client = new BrowserEpicAuth({
            name: "DemoApp",
            ownerid: "owner",
            version: "1.0",
            fetch: mockFetch,
        });

        await client.init();
        const user = await client.login({ username: "alice", password: "pw" });

        expect(Object.isFrozen(user)).toBe(true);
        expect(Object.isFrozen(user.subscriptions)).toBe(true);
        expect(Object.isFrozen(user.subscriptions[0])).toBe(true);
        expect(Object.isFrozen(client.appData)).toBe(true);

        expect(() => {
            (user as unknown as Record<string, unknown>).username = "tampered";
        }).toThrow(TypeError);
        expect(() => {
            (client.appData as unknown as Record<string, unknown>).numUsers = 9999;
        }).toThrow(TypeError);
        expect(client.userData?.username).toBe("alice");
        expect(client.appData?.numUsers).toBe(10);
    });

    test("enforces Ed25519 signature verification and anti-replay clock window", async () => {
        const { privateKey, publicKeyHex } = await createTestKeypair();

        // 1. Tampered signature -> SignatureVerificationError
        const badSigFetch = makeMockFetch(async () => {
            const rawBody = JSON.stringify({ success: true, sessionid: "s1" });
            return new Response(rawBody, {
                status: 200,
                headers: {
                    "x-signature-ed25519": "00".repeat(64),
                    "x-signature-timestamp": String(FIXED_NOW_SEC),
                },
            });
        });

        const badSigClient = new BrowserEpicAuth({
            name: "App",
            ownerid: "owner",
            version: "1.0",
            verifySignature: true,
            publicKey: publicKeyHex,
            clock: () => FIXED_NOW_MS,
            fetch: badSigFetch,
        });
        await expect(badSigClient.init()).rejects.toBeInstanceOf(SignatureVerificationError);

        // 2. Clock skew > 25s -> ClockDesyncError
        const skewedFetch = makeMockFetch(async () =>
            signResponse({ success: true, sessionid: "s1" }, privateKey, FIXED_NOW_SEC - 60)
        );
        const skewedClient = new BrowserEpicAuth({
            name: "App",
            ownerid: "owner",
            version: "1.0",
            verifySignature: true,
            publicKey: publicKeyHex,
            clock: () => FIXED_NOW_MS,
            fetch: skewedFetch,
        });
        try {
            await skewedClient.init();
            throw new Error("Expected ClockDesyncError");
        } catch (err) {
            expect(err).toBeInstanceOf(ClockDesyncError);
            expect((err as ClockDesyncError).clockDiff).toBe(60);
        }

        // 3. Missing headers -> MissingSignatureHeadersError when verifySignature: true
        const noHeaderFetch = makeMockFetch(async () =>
            Response.json({ success: true, sessionid: "s1" })
        );
        const strictNode = new NodeEpicAuth({
            name: "App",
            ownerid: "owner",
            version: "1.0",
            exitOnError: false,
            fetch: noHeaderFetch,
        });
        await expect(strictNode.init()).rejects.toBeInstanceOf(MissingSignatureHeadersError);
    });

    test("handles malformed/legacy payloads, aliases, and specific error classes", async () => {
        // Resilient parsing: "N/A" numbers, camelCase aliases, server typo `sucess`
        const legacyFetch = makeMockFetch(async (params) => {
            const type = params.get("type");
            if (type === "init") {
                return Response.json({
                    sucess: true,
                    code: 200,
                    message: "ok",
                    sessionId: "camel_sess",
                    appInfo: {
                        numUsers: "N/A",
                        onlineUsers: "14.5",
                        numKeys: null,
                        app_ver: "2.0",
                        customer_panel: "https://panel.example",
                    },
                });
            }
            if (type === "login") {
                return Response.json({
                    sucess: true,
                    code: 200,
                    message: "ok",
                    info: {
                        username: "legacy_user",
                        ip: "1.2.3.4",
                        createDate: "N/A",
                        lastLogin: "1700000500",
                        subscriptions: [
                            {
                                subscription: "basic",
                                key: "K",
                                expiry: "N/A",
                                timeleft: "N/A",
                                level: "1",
                            },
                        ],
                    },
                });
            }
            if (type === "2faenable") {
                return Response.json({
                    success: true,
                    code: 200,
                    message: "ok",
                    twoFactor: { secret_code: "SEC", QRCode: "otpauth://totp/x" },
                });
            }
            return Response.json({ success: false, code: 400, message: "bad" });
        });

        const client = new BrowserEpicAuth({
            name: "App",
            ownerid: "owner",
            version: "1.0",
            fetch: legacyFetch,
        });

        await client.init();
        expect(client.appData).toEqual({
            numUsers: 0,
            onlineUsers: 14.5,
            numKeys: 0,
            app_ver: "2.0",
            customer_panel: "https://panel.example",
        });

        const user = await client.login({ username: "legacy_user", password: "pw" });
        expect(user.expires).toBe(0);
        expect(user.createdate).toBe(0);
        expect(user.lastlogin).toBe(1700000500);
        expect(user.hwid).toBe("N/A");

        const twoFa = (await client.enable2fa()) as Enable2faResult;
        expect(twoFa.secret_code).toBe("SEC");

        // Error classes: EpicAuth_Invalid, invalidver, HTTP 500, empty subscriptions
        const invalidApp = new BrowserEpicAuth({
            name: "App",
            ownerid: "owner",
            version: "1.0",
            fetch: makeMockFetch(() => new Response("EpicAuth_Invalid", { status: 200 })),
        });
        await expect(invalidApp.init()).rejects.toBeInstanceOf(InvalidApplicationError);

        const outdatedApp = new BrowserEpicAuth({
            name: "App",
            ownerid: "owner",
            version: "1.0",
            fetch: makeMockFetch(() =>
                Response.json({
                    success: false,
                    message: "invalidver",
                    download: "https://example.com/v2.exe",
                })
            ),
        });
        try {
            await outdatedApp.init();
            throw new Error("Expected OutdatedVersionError");
        } catch (err) {
            expect(err).toBeInstanceOf(OutdatedVersionError);
            expect((err as OutdatedVersionError).downloadUrl).toBe("https://example.com/v2.exe");
        }

        const http500 = new BrowserEpicAuth({
            name: "App",
            ownerid: "owner",
            version: "1.0",
            fetch: makeMockFetch(() => new Response("Internal Error", { status: 500 })),
        });
        try {
            await http500.init();
            throw new Error("Expected ApiError");
        } catch (err) {
            expect(err).toBeInstanceOf(ApiError);
            expect((err as ApiError).status).toBe(500);
        }

        const noSubs = new BrowserEpicAuth({
            name: "App",
            ownerid: "owner",
            version: "1.0",
            fetch: makeMockFetch((params) =>
                params.get("type") === "init"
                    ? Response.json({ success: true, sessionid: "s" })
                    : Response.json({
                          success: true,
                          message: "ok",
                          info: { username: "u", ip: "1.1.1.1", subscriptions: [] },
                      })
            ),
        });
        await noSubs.init();
        await expect(noSubs.login({ username: "u", password: "p" })).rejects.toBeInstanceOf(
            MissingSubscriptionsError
        );
    });

    test("supports file() Uint8Array in browser vs Buffer in Node and all API aliases", async () => {
        const mockFetch = makeMockFetch((params) => {
            const type = params.get("type");
            if (type === "init") return Response.json({ success: true, sessionid: "s1" });
            if (type === "file") return Response.json({ success: true, contents: "payload-data" });
            if (type === "getvar") return Response.json({ success: true, message: "ok", response: "v_out" });
            if (type === "setvar" || type === "checkblacklist") return Response.json({ success: true, message: "ok" });
            return Response.json({ success: true, message: "ok" });
        });

        const browser = new BrowserEpicAuth({
            name: "App",
            ownerid: "owner",
            version: "1.0",
            fetch: mockFetch,
        });
        await browser.init();
        const bytes = await browser.file({ id: "f1" });
        expect(bytes).toBeInstanceOf(Uint8Array);
        expect(new TextDecoder().decode(bytes)).toBe("payload-data");
        expect(await browser.getVar({ name: "k" })).toBe("v_out");
        expect(await browser.setVar({ name: "k", value: "v" })).toBe(true);
        expect(await browser.checkBlacklist()).toBe(true);

        const node = new NodeEpicAuth({
            name: "App",
            ownerid: "owner",
            version: "1.0",
            exitOnError: false,
            verifySignature: false,
            fetch: mockFetch,
        });
        await node.init();
        const buf = await node.file({ id: "f1" });
        expect(Buffer.isBuffer(buf)).toBe(true);
        expect(buf.toString("utf-8")).toBe("payload-data");
        expect(node.getHWID().length).toBeGreaterThan(0);
    });
});
