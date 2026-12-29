import crypto from "crypto";
import fs from "fs";
import { execSync, exec } from "child_process";
import os from "os";
import { createInterface } from "readline";
import path from "node:path";
import * as QRCode from "qrcode";
import { EpicAuthCore, isResponseSuccess, type InitTokenData } from "./core.js";
import { ApiError, EpicAuthError, OutdatedVersionError } from "./errors.js";
import type { Enable2faResult, EpicAuthOptions } from "./types/types.js";
import type { Disable2faResponse, Enable2faResponse } from "./types/responses.js";

function promptQuestion(question: string): Promise<string> {
    return new Promise((resolve) => {
        const rl = createInterface({
            input: process.stdin,
            output: process.stdout,
            terminal: false,
        });
        rl.question(question, (input: string) => {
            rl.close();
            resolve(input);
        });
    });
}

export default class EpicAuth extends EpicAuthCore {
    constructor(options: EpicAuthOptions) {
        super(options, {
            exitOnError: true,
            verifySignature: true,
        });
    }

    override async file({ id }: { id: string }): Promise<Buffer> {
        const bytes = await super.file({ id });
        return Buffer.isBuffer(bytes) ? bytes : Buffer.from(bytes);
    }

    override async enable2fa(options?: { code?: string }): Promise<Enable2faResult | boolean | void> {
        await this.checkinit();
        const code = options?.code;
        const post_data: Record<string, unknown> = {
            type: "2faenable",
            name: this.name,
            ownerid: this.ownerid,
            sessionid: this.getSessionId(),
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
                console.log(response);
                console.log("Your 2fa secret code is: " + twoFa.secret_code);

                await this.displayQrCode(twoFa.QRCode);
                console.log("Please enter the code you received in your authenticator app.");

                const userCode = await promptQuestion("Enter the code: ");
                await this.enable2fa({ code: userCode });
            } else {
                console.log("2FA enabled successfully");
                return true;
            }
        } else {
            this.logEvent(response.message);
            if (this.exitOnError) {
                await this.sleep(5000);
                process.exit(0);
            }
            return this.fail(new ApiError(response.message, response.code));
        }
    }

    override async disable2fa(options?: { code?: string }): Promise<boolean | void> {
        await this.checkinit();
        const code = options?.code ?? (await promptQuestion("Enter the code: "));
        const post_data = {
            type: "2fadisable",
            name: this.name,
            ownerid: this.ownerid,
            sessionid: this.getSessionId(),
            code,
        };
        const response = await this.request<Disable2faResponse>(post_data);
        this.logEvent(response.message);
        if (this.exitOnError) {
            await this.sleep(5000);
        }
        if (isResponseSuccess(response)) {
            return true;
        }
        return this.fail(new ApiError(response.message, response.code));
    }

    override getHWID(): string {
        const platform = os.platform();
        try {
            switch (platform) {
                case "linux":
                    try {
                        const machineId = fs.readFileSync("/etc/machine-id", "utf-8").trim();
                        if (machineId && machineId.length > 10) {
                            return machineId;
                        }
                    } catch {
                        try {
                            const dbus = fs.readFileSync("/var/lib/dbus/machine-id", "utf-8").trim();
                            if (dbus) return dbus;
                        } catch {}
                    }
                    break;

                case "win32":
                    try {
                        const guid = execSync(
                            'reg query "HKLM\\SOFTWARE\\Microsoft\\Cryptography" /v MachineGuid',
                            { stdio: "pipe" }
                        ).toString();

                        const match = guid.match(/MachineGuid\s+REG_SZ\s+([a-zA-Z0-9-]+)/);
                        if (match && match[1]) {
                            return match[1];
                        }
                    } catch {}
                    try {
                        const user = os.userInfo().username;
                        const sidOutput = execSync(
                            `wmic useraccount where name='${user}' get sid`,
                            { stdio: "pipe" }
                        ).toString();

                        const sid = sidOutput.split("\n")[1]?.trim();
                        if (sid && sid.length > 10) return sid;
                    } catch {}
                    break;

                case "darwin":
                    try {
                        const serial = execSync(
                            "ioreg -rd1 -c IOPlatformExpertDevice | grep IOPlatformSerialNumber"
                        )
                            .toString()
                            .split("=")[1]
                            ?.trim()
                            .replace(/"/g, "");

                        if (serial) return serial;
                    } catch {}
                    break;
            }
        } catch {
            console.warn("⚠️ Primary HWID method failed, using fallback");
        }
        const fallback = [
            os.hostname(),
            os.userInfo().username,
            os.arch(),
            os.cpus()[0]?.model || "",
            crypto.randomUUID(),
        ].join("|");

        return crypto
            .createHash("sha256")
            .update(fallback)
            .digest("hex")
            .substring(0, 32);
    }

    async displayQrCode(qrCodeUrl: string): Promise<void> {
        try {
            const qrCode = await QRCode.toDataURL(qrCodeUrl);

            const base64Data = qrCode.split(",")[1];
            if (!base64Data) {
                throw new Error("Invalid QR code data");
            }
            const img = Buffer.from(base64Data, "base64");

            const outputPath = this.path ?? "qrcode.png";
            fs.writeFileSync(outputPath, img);

            const platform = os.platform();
            let openCommand: string;

            if (platform === "win32") {
                openCommand = `start ${outputPath}`;
            } else if (platform === "darwin") {
                openCommand = `open ${outputPath}`;
            } else if (platform === "linux") {
                openCommand = `xdg-open ${outputPath}`;
            } else {
                console.error("Unsupported platform for opening the QR code image");
                return;
            }

            exec(openCommand, (error) => {
                if (error) {
                    console.error("Failed to display the QR code image:", error);
                }
            });
        } catch (error) {
            console.error("Failed to generate QR code:", error);
        }
    }

    protected override async getInitToken(): Promise<InitTokenData | null> {
        if (!this.path) return null;
        try {
            const token = fs.readFileSync(this.path, "utf-8").trim();
            const thash = crypto.createHash("sha256").update(token).digest("hex");
            return { token, thash };
        } catch (error) {
            return this.fail(`Failed to read file at path ${this.path}: ${error}`, 0);
        }
    }

    protected override async handleOutdatedVersion(downloadUrl: string): Promise<never> {
        console.log("Your application is outdated.");
        if (this.exitOnError) {
            exec(`start ${downloadUrl}`, (error) => {
                if (error) {
                    console.error(`Failed to open the download link:${error}`);
                }
            });
        }
        return this.fail(new OutdatedVersionError(downloadUrl, "use latest update"));
    }

    protected override getPcUser(): string {
        return os.userInfo().username;
    }

    protected override encodeFileContents(contents: string): Buffer {
        return Buffer.from(contents);
    }

    protected override async fail(
        error: string | EpicAuthError,
        ms: number = 5000
    ): Promise<never> {
        const err = error instanceof EpicAuthError ? error : new EpicAuthError(error);
        if (this.exitOnError) {
            console.error(err.message);
            await this.sleep(ms);
            process.exit(1);
        }
        throw err;
    }

    protected override logEvent(message: string): void {
        if (!this.loggingEnabled) return;
        console.log(message);
        const executable = process.argv[1] ?? "unknown";
        const exeName =
            executable.split("\\").pop() ?? executable.split("/").pop() ?? "unknown";
        const logDirectory = path.join(os.homedir(), ".epicauth", "logs", exeName);
        try {
            if (!fs.existsSync(logDirectory)) {
                fs.mkdirSync(logDirectory, { recursive: true });
            }

            const logFileName = `${new Date()
                .toLocaleDateString("en-US", {
                    month: "short",
                    day: "2-digit",
                    year: "numeric",
                })
                .replace(/ /g, "_")}_logs.txt`;
            const logFilePath = `${logDirectory}/${logFileName}`;

            message = this.redactField(message, "sessionid");
            message = this.redactField(message, "ownerid");
            message = this.redactField(message, "app");
            message = this.redactField(message, "version");
            message = this.redactField(message, "fileid");
            message = this.redactField(message, "webhooks");
            message = this.redactField(message, "nonce");

            const logMessage = `[${new Date().toISOString()}] [${exeName}] ${message}\n`;
            fs.appendFileSync(logFilePath, logMessage, "utf-8");
        } catch (error) {
            if (error instanceof Error) {
                console.error(`Error logging data: ${error.message}`);
            } else {
                console.error("Error logging data: Unknown error");
            }
        }
    }
}
