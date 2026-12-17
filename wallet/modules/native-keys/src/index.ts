// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

import { Platform } from 'react-native';
import { requireNativeModule } from 'expo-modules-core';
import { markVerified } from './signing-window';
import type { AttestedKeyInfo, KeyInfo, KeyKind, SignatureResult } from './NativeKeys.types.js';

// On both platforms a failed key operation rejects, with the platform's
// reason in the message; a result that resolves is always a success.
const NativeKeys = Platform.OS !== 'web' ? requireNativeModule('NativeKeys') : null;

/**
 * Generate a P-256 key pair in the platform's secure hardware.
 *
 * - iOS: Secure Enclave via `SecKeyCreateRandomKey` with
 *   `kSecAttrTokenIDSecureEnclave`.
 * - Android: StrongBox or TEE via `KeyPairGenerator` with
 *   `setIsStrongBoxBacked(true)` (falls back to TEE).
 *
 * The private key never leaves the hardware — only signatures are returned.
 *
 * @param keyId  A unique identifier / alias for the key. If a key with this
 *               ID already exists, the existing key is returned.
 * @param requireBiometric  Whether signing must require biometric auth.
 * @returns Key metadata including the base64url public key.
 */
export async function generateKey(keyId: string, requireBiometric = true): Promise<KeyInfo> {
    if (!NativeKeys) throw new Error('NativeKeys is not available on web');
    const json: string = await NativeKeys.generateKey(keyId, requireBiometric);
    return JSON.parse(json) as KeyInfo;
}

/**
 * Sign arbitrary data with a hardware-backed key.
 *
 * Uses ECDSA with SHA-256. On both platforms, biometric authentication is
 * required if the key was created with `requireBiometric = true`.
 *
 * @param keyId  Key identifier (must have been created with `generateKey`).
 * @param data   Base64url-encoded data to sign.
 * @returns Base64url-encoded DER ECDSA signature.
 * @throws if the key is unavailable or the hardware refuses to sign. Callers
 *   that can proceed without a signature must catch; none may treat a missing
 *   `signature` as an empty one.
 */
export async function sign(keyId: string, data: string): Promise<SignatureResult> {
    if (!NativeKeys) throw new Error('NativeKeys is not available on web');
    const json: string = await NativeKeys.sign(keyId, data);
    markVerified();
    return JSON.parse(json) as SignatureResult;
}

/**
 * Check whether a key exists in the secure hardware.
 *
 * @param keyId  Key identifier.
 * @param kind   Which kind of key; a signing key when omitted.
 * @returns `true` if the key exists.
 */
export async function keyExists(keyId: string, kind?: KeyKind): Promise<boolean> {
    if (!NativeKeys) throw new Error('NativeKeys is not available on web');
    return kind === undefined ? NativeKeys.keyExists(keyId) : NativeKeys.keyExists(keyId, kind);
}

/**
 * Delete a key from the secure hardware.
 *
 * @param keyId  Key identifier.
 * @param kind   Which kind of key; a signing key when omitted.
 */
export async function deleteKey(keyId: string, kind?: KeyKind): Promise<void> {
    if (!NativeKeys) throw new Error('NativeKeys is not available on web');
    await (kind === undefined ? NativeKeys.deleteKey(keyId) : NativeKeys.deleteKey(keyId, kind));
}

/**
 * Get the public key for an existing key.
 *
 * @param keyId  Key identifier.
 * @param kind   Which kind of key; a signing key when omitted.
 * @returns Key metadata, or throws if the key doesn't exist.
 */
export async function getPublicKey(keyId: string, kind?: KeyKind): Promise<KeyInfo> {
    if (!NativeKeys) throw new Error('NativeKeys is not available on web');
    const json: string =
        kind === undefined ? await NativeKeys.getPublicKey(keyId) : await NativeKeys.getPublicKey(keyId, kind);
    return JSON.parse(json) as KeyInfo;
}

// ── Attested keys (Android) ──────────────────────────────────────────────
// A signing key whose Keystore attestation certificate carries a challenge
// the caller names, so a verifier can check from Google's roots that the key
// was made in this phone's secure hardware, for this app, for that challenge.
// iOS proves its keys with App Attest instead and has none of these.

function androidOnly(): void {
    if (!NativeKeys) throw new Error('NativeKeys is not available on web');
    if (Platform.OS !== 'android') throw new Error('attested keys are made on Android only');
}

/**
 * Make an attested key under `keyId`, replacing any attested key already
 * there (a challenge is fixed when a key is made). P-256, signing only, in
 * StrongBox or the TEE, usable for `authSeconds` (1 to 75) after a strong
 * biometric or the device passcode. Never touches a signing, approval or
 * receive key of the same id.
 *
 * @param challenge  base64url of the raw challenge bytes (1 to 128).
 * @returns The key's info and its attestation chain, leaf first.
 */
export async function generateAttestedKey(keyId: string, challenge: string, authSeconds: number): Promise<AttestedKeyInfo> {
    androidOnly();
    const json: string = await NativeKeys.generateAttestedKey(keyId, challenge, authSeconds);
    const info = JSON.parse(json) as AttestedKeyInfo;
    if (!info.publicKey || !Array.isArray(info.chain) || info.chain.length < 2) {
        throw new Error('the attested key came back without its chain');
    }
    return info;
}

/** The attestation chain of an existing attested key, leaf first (standard base64 DER). */
export async function attestationChain(keyId: string): Promise<string[]> {
    androidOnly();
    const json: string = await NativeKeys.attestationChain(keyId);
    return (JSON.parse(json) as { chain: string[] }).chain;
}

/** Sign with an attested key: ECDSA P-256 with SHA-256 over the given bytes (base64url), DER. */
export async function signAttested(keyId: string, data: string): Promise<SignatureResult> {
    androidOnly();
    const json: string = await NativeKeys.signAttested(keyId, data);
    markVerified();
    return JSON.parse(json) as SignatureResult;
}

// ── ML-DSA-65 holder keys ────────────────────────────────────────────────
// Verifier credentials' holder keys where the phone's secure hardware has
// ML-DSA: the Secure Enclave on iOS 26 and later, the Keystore on Android 17
// phones that support it. Everywhere else the wallet makes P-256 ones.

/** Whether this phone may make ML-DSA-65 holder keys (it can still refuse one). */
export async function mlDsaHolderKeysAvailable(): Promise<boolean> {
    if (!NativeKeys || typeof NativeKeys.mlDsaHolderKeysAvailable !== 'function') return false;
    try {
        return (await NativeKeys.mlDsaHolderKeysAvailable()) === true;
    } catch {
        return false;
    }
}

/**
 * Make an ML-DSA-65 holder key. Android: attested with `challenge` and usable
 * for `authSeconds` after the holder authenticates, its chain returned. iOS: a
 * Secure Enclave key on the holder keys' own 30 s context. `publicKey` is the
 * raw 1952-byte key, base64url.
 */
export async function generateMlDsaHolderKey(
    keyId: string,
    challenge: string,
    authSeconds: number,
): Promise<{ publicKey: string; chain?: string[] }> {
    if (!NativeKeys) throw new Error('NativeKeys is not available on web');
    const json: string =
        Platform.OS === 'android'
            ? await NativeKeys.generateAttestedMlDsaKey(keyId, challenge, authSeconds)
            : await NativeKeys.generateMlDsaHolderKey(keyId);
    const info = JSON.parse(json) as { publicKey?: string; chain?: string[] };
    if (!info.publicKey) throw new Error('the ML-DSA key came back without its public key');
    if (Platform.OS === 'android' && (!Array.isArray(info.chain) || info.chain.length < 2)) {
        throw new Error('the ML-DSA key came back without its chain');
    }
    return { publicKey: info.publicKey, chain: info.chain };
}

/** Sign with an ML-DSA-65 holder key (FIPS 204, empty context): base64url, raw. */
export async function signMlDsaHolderKey(keyId: string, data: string): Promise<SignatureResult> {
    if (!NativeKeys) throw new Error('NativeKeys is not available on web');
    const json: string =
        Platform.OS === 'android'
            ? await NativeKeys.signAttestedMlDsa(keyId, data)
            : await NativeKeys.signMlDsaHolderKey(keyId, data);
    markVerified();
    return JSON.parse(json) as SignatureResult;
}

/** Delete an ML-DSA-65 holder key. */
export async function deleteMlDsaHolderKey(keyId: string): Promise<void> {
    if (!NativeKeys) throw new Error('NativeKeys is not available on web');
    await (Platform.OS === 'android' ? NativeKeys.deleteKey(keyId, 'attested') : NativeKeys.deleteMlDsaHolderKey(keyId));
}

// ── Approval and receive keys ────────────────────────────────────────────
// A phone's approval key signs the texts the wallet builds for an approval,
// and nothing else; its receive key does key agreement only. The holder
// record pins both public keys (SEC1 uncompressed, 65 bytes).

/**
 * The first lines an approval text may start with. The approval key signs
 * nothing else, so no text chosen by anyone but the wallet, and no other
 * form, can be passed off as an approval.
 */
export const APPROVAL_TEXT_DOMAINS: readonly string[] = [
    'privasys-vault-approval/v2',
    'privasys-vault-approval-batch/v2',
    'privasys-holder-statement/v1',
    'privasys-issuer-record/v1',
];

/** The code a rejection carries when the holder dismissed the authentication. */
export const APPROVAL_CANCELLED = 'ERR_APPROVAL_CANCELLED';

/** Whether an error from `signApproval` means the holder dismissed the authentication. */
export function isApprovalCancelled(error: unknown): boolean {
    return typeof error === 'object' && error !== null && (error as { code?: unknown }).code === APPROVAL_CANCELLED;
}

/**
 * Generate this phone's approval key: P-256 in the secure hardware (Secure
 * Enclave; StrongBox, else the TEE), non-exportable, usable only after the
 * holder authenticates for each signature, with a biometric or, on a phone
 * without one, the device passcode or PIN. If a key with this id exists, it is
 * returned as it is.
 *
 * iOS reports `protection` (`biometric` or `passcode`). On Android 11 and
 * later either a strong biometric or the device credential unlocks it; on
 * Android 8 to 10 only a strong biometric does, and a phone with none enrolled
 * cannot create it.
 */
export async function generateApprovalKey(keyId: string): Promise<KeyInfo> {
    if (!NativeKeys) throw new Error('NativeKeys is not available on web');
    const json: string = await NativeKeys.generateApprovalKey(keyId);
    return JSON.parse(json) as KeyInfo;
}

/**
 * Sign one approval text with the approval key. The phone asks for the
 * holder's authentication for this signature alone, showing `reason`, then
 * signs with ECDSA P-256 and SHA-256 over the text's bytes. Not WebAuthn: no
 * client data, origin or relying party.
 *
 * @param keyId       The approval key's id.
 * @param textB64url  The text, base64url. Its first line must be one of
 *                    `APPROVAL_TEXT_DOMAINS`, followed by a newline.
 * @param reason      What the prompt says the authentication is for.
 * @returns The base64url DER signature.
 * @throws with code `ERR_APPROVAL_CANCELLED` (see `isApprovalCancelled`) when
 *   the holder dismisses the prompt; with the platform's reason otherwise.
 */
export async function signApproval(keyId: string, textB64url: string, reason: string): Promise<SignatureResult> {
    if (!NativeKeys) throw new Error('NativeKeys is not available on web');
    if (reason.trim() === '') throw new Error('an approval needs a reason to show');
    const domain = firstLine(textB64url);
    if (domain === null || !APPROVAL_TEXT_DOMAINS.includes(domain)) {
        throw new Error('refused: the approval key signs only approval texts');
    }
    const json: string = await NativeKeys.signApproval(keyId, textB64url, reason);
    return JSON.parse(json) as SignatureResult;
}

/**
 * Generate this phone's receive key: P-256 for key agreement (ECDH) only, in
 * the same secure hardware, never used to sign. It is usable while the phone
 * is unlocked, with no authentication of its own. If a key with this id
 * exists, it is returned as it is.
 *
 * Android needs Android 12 (API 31) or later, where the Keystore does key
 * agreement; on older phones this rejects.
 */
export async function generateReceiveKey(keyId: string): Promise<KeyInfo> {
    if (!NativeKeys) throw new Error('NativeKeys is not available on web');
    const json: string = await NativeKeys.generateReceiveKey(keyId);
    return JSON.parse(json) as KeyInfo;
}

const B64URL_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

/**
 * The first line of a base64url text, or null when the text is not
 * base64url or has no newline. Domain lines are ASCII, so each byte is one
 * character.
 */
function firstLine(textB64url: string): string | null {
    if (!/^[A-Za-z0-9_-]*$/.test(textB64url) || textB64url.length % 4 === 1) return null;
    let line = '';
    let acc = 0;
    let bits = 0;
    for (const c of textB64url) {
        acc = ((acc << 6) | B64URL_ALPHABET.indexOf(c)) & 0xffff;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            const byte = (acc >> bits) & 0xff;
            if (byte === 0x0a) return line;
            line += String.fromCharCode(byte);
        }
    }
    return null;
}

/**
 * iOS only. Force a fresh biometric bound to the signing context so that a
 * hardware signature issued immediately afterwards rides the same
 * authentication instead of prompting again. Use this for a sensitive step-up
 * that needs exactly one, guaranteed-fresh, clearly-labelled biometric before a
 * single signature (e.g. a vault approval). Returns `false` if the user cancels
 * or biometry is unavailable.
 *
 * On Android the hardware signature does not present its own prompt, so callers
 * should gate with the OS biometric directly rather than calling this.
 *
 * `allowPasscode` lets the phone's passcode stand in, for the app lock only.
 */
export async function authenticateForSigning(reason: string, allowPasscode = false, forHolderKeys = false): Promise<boolean> {
    if (!NativeKeys) throw new Error('NativeKeys is not available on web');
    // forHolderKeys: a sign-in presenting verifier credentials. On iOS the same
    // Face ID then covers its holder keys for 30 s at most; nothing else ever
    // does. On Android the holder keys' own 30 s Keystore window applies.
    const ok: boolean = await NativeKeys.authenticateForSigning(reason, allowPasscode, forHolderKeys);
    if (ok) markVerified();
    return ok;
}

/**
 * Delete every holder key of verifier credentials, and nothing else (the
 * native side matches its own fixed prefix). Returns how many went.
 */
export async function deleteAllHolderKeys(): Promise<number> {
    if (!NativeKeys) throw new Error('NativeKeys is not available on web');
    return (await NativeKeys.deleteAllHolderKeys()) as number;
}

/**
 * iOS: close the holder keys' window (verifier credentials), so the next
 * holder-key signature asks for its own Face ID. Called after every pool fill.
 * Android: nothing to close; each holder key has its own Keystore window.
 */
export async function endHolderKeyWindow(): Promise<void> {
    if (!NativeKeys || Platform.OS !== 'ios') return;
    await NativeKeys.endHolderKeyWindow();
}

// ── Website passkeys (modules/passkey-provider) ──────────────────────────
// The passkey provider derives "synced" website passkeys from a root the
// wallet gives it (services/website-passkeys); these read and write the one
// store of passkey records and root that the provider uses too.

/** Hand the passkey provider its root (base64url, 32 bytes). */
export async function setPasskeyRoot(rootB64url: string): Promise<void> {
    if (!NativeKeys) throw new Error('NativeKeys is not available on web');
    await NativeKeys.setPasskeyRoot(rootB64url);
}

/** Forget the passkey root (the wipe). */
export async function clearPasskeyRoot(): Promise<void> {
    if (!NativeKeys) throw new Error('NativeKeys is not available on web');
    await NativeKeys.clearPasskeyRoot();
}

/** Every website passkey on this device, as a JSON array. */
export async function listWebsitePasskeys(): Promise<string> {
    if (!NativeKeys) throw new Error('NativeKeys is not available on web');
    return NativeKeys.listWebsitePasskeys();
}

/** Take in synced website passkeys made on another device (a JSON array). Returns how many were new. */
export async function importWebsitePasskeys(json: string): Promise<number> {
    if (!NativeKeys) throw new Error('NativeKeys is not available on web');
    return NativeKeys.importWebsitePasskeys(json);
}

/** Forget one website passkey. */
export async function deleteWebsitePasskey(rpId: string, credentialIdB64url: string): Promise<void> {
    if (!NativeKeys) throw new Error('NativeKeys is not available on web');
    await NativeKeys.deleteWebsitePasskey(rpId, credentialIdB64url);
}

export type { AttestedKeyInfo, KeyInfo, KeyKind, SignatureResult } from './NativeKeys.types.js';
