// src/index.ts
import EpicAuth from "./client.js";

export { EpicAuth, EpicAuth as Client };
export default EpicAuth;

export {
    APIError,
    AlreadyInitializedError,
    ApiError,
    BlacklistedError,
    ClockDesyncError,
    EpicAuthError,
    InvalidApplicationError,
    InvalidConfigError,
    MissingSignatureHeadersError,
    MissingSubscriptionsError,
    NetworkError,
    NotInitializedError,
    OutdatedVersionError,
    SignatureError,
    SignatureVerificationError,
} from "./errors.js";

export type {
    ApiResponse,
    AppData,
    ChatMessage,
    Enable2faResult,
    EpicAuthAppData,
    EpicAuthOptions,
    EpicAuthSessionSnapshot,
    EpicAuthSubscription,
    EpicAuthUserData,
    ResolvedEpicAuthOptions,
    TwoFactorData,
    UserInfo,
} from "./types/types.js";

export type {
    LicenseOptions,
    LoginOptions,
    RegisterOptions,
    UpgradeOptions,
    WebhookOptions,
} from "./types/inputs.js";

export type * from "./types/responses.js";
