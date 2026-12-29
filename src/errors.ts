/**
 * Base error class for all EpicAuth SDK errors.
 */
export class EpicAuthError extends Error {
    public status?: number;

    constructor(message: string, status?: number) {
        super(message);
        this.name = "EpicAuthError";
        this.status = status;
        Object.setPrototypeOf(this, new.target.prototype);
    }
}

/**
 * Thrown when required client configuration fields are missing or invalid.
 */
export class InvalidConfigError extends EpicAuthError {
    constructor(message: string = "Name, ownerid, and version are required") {
        super(message);
        this.name = "InvalidConfigError";
    }
}

/**
 * Thrown when the server reports `EpicAuth_Invalid` (application does not exist).
 */
export class InvalidApplicationError extends EpicAuthError {
    constructor(message: string = "This application does not exist") {
        super(message);
        this.name = "InvalidApplicationError";
    }
}

/**
 * Thrown when a session-bound method is called before `init()`.
 */
export class NotInitializedError extends EpicAuthError {
    constructor(
        message: string = "You need to run the EpicAuthApp.init(); function before any other EpicAuth functions"
    ) {
        super(message);
        this.name = "NotInitializedError";
    }
}

/**
 * Thrown when `init()` is called on an already-initialized client.
 */
export class AlreadyInitializedError extends EpicAuthError {
    constructor(message: string = "Application already initialized") {
        super(message);
        this.name = "AlreadyInitializedError";
    }
}

/**
 * Base error for Ed25519 signature and anti-replay verification failures.
 */
export class SignatureError extends EpicAuthError {
    constructor(message: string) {
        super(message);
        this.name = "SignatureError";
    }
}

/**
 * Thrown when a non-exempt API response omits required signature headers.
 */
export class MissingSignatureHeadersError extends SignatureError {
    constructor(message: string = "Missing signature or timestamp in response headers") {
        super(message);
        this.name = "MissingSignatureHeadersError";
    }
}

/**
 * Thrown when the server timestamp differs from local UTC time by more than 25 seconds.
 */
export class ClockDesyncError extends SignatureError {
    public readonly clockDiff: number;

    constructor(clockDiff: number, message?: string) {
        super(
            message ??
                `Time difference is too large: ${clockDiff} seconds, try syncing your date and time settings.`
        );
        this.name = "ClockDesyncError";
        this.clockDiff = clockDiff;
    }
}

/**
 * Thrown when Ed25519 signature verification fails.
 */
export class SignatureVerificationError extends SignatureError {
    constructor(
        message: string = "Signature checksum failed. Request was tampered with or session ended most likely."
    ) {
        super(message);
        this.name = "SignatureVerificationError";
    }
}

/**
 * Thrown when an authentication response lacks user subscription data.
 */
export class MissingSubscriptionsError extends EpicAuthError {
    constructor(message: string = "User has no subscriptions.") {
        super(message);
        this.name = "MissingSubscriptionsError";
    }
}

/**
 * Thrown when the client's HWID or IP is blacklisted.
 */
export class BlacklistedError extends EpicAuthError {
    constructor(message: string = "Client is blacklisted") {
        super(message);
        this.name = "BlacklistedError";
    }
}

/**
 * Thrown when the application version is outdated.
 */
export class OutdatedVersionError extends EpicAuthError {
    public readonly downloadUrl?: string;

    constructor(downloadUrl?: string, message?: string) {
        const finalMsg =
            message ??
            (downloadUrl
                ? `Your application is outdated. Download the latest version at: ${downloadUrl}`
                : "Your application is outdated and no download link was provided, contact the owner for the latest app version.");
        super(finalMsg);
        this.name = "OutdatedVersionError";
        this.downloadUrl = downloadUrl || undefined;
    }
}

/**
 * Thrown for general EpicAuth API errors or non-2xx HTTP responses.
 */
export class ApiError extends EpicAuthError {
    constructor(message: string = "EpicAuth API error", status?: number) {
        super(message, status);
        this.name = "ApiError";
    }
}

/**
 * Convenience alias matching Go/Ruby/Python naming conventions.
 */
export const APIError = ApiError;

/**
 * Thrown when an HTTP transport or JSON decoding failure occurs.
 */
export class NetworkError extends EpicAuthError {
    constructor(message: string, status?: number) {
        super(message, status);
        this.name = "NetworkError";
    }
}
