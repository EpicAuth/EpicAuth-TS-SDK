import { EpicAuthCore } from "./core.js";
import type { EpicAuthOptions } from "./types/types.js";

export class EpicAuth extends EpicAuthCore {
    constructor(options: EpicAuthOptions) {
        super(options, {
            exitOnError: false,
            verifySignature: undefined,
        });
    }
}

export { EpicAuth as Client };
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
