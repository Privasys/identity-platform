// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * What the holder does with their phones: add one, revoke one, remove this one,
 * and make every identity safe after a phrase recovery. The building blocks are
 * in services/devices.ts; the IdP side in idp/internal/recovery/devices.go.
 *
 * Adding a phone (no phrase needed):
 *   1. the new phone opens a pairing slot at privasys.id and shows a QR code
 *      naming it and an X25519 key it just made;
 *   2. the old phone scans it, the holder confirms with Face ID, and the old
 *      phone puts into the slot, sealed to that key, what makes the new phone
 *      the same wallet: the seed, the data root, the recovery epochs, the
 *      registry, the profile, and a one-time ticket to add a passkey to the
 *      main account;
 *   3. both phones show the same six digits; the holder checks them on the new
 *      phone, which then registers its own passkey on the main account and on
 *      each identity (enrolment, which keeps the old phone's), and its own push
 *      targets.
 *
 * Revoking a phone: for each identity, one request signed by its recovery key
 * removes that phone's passkey and push target and moves the key to a new
 * epoch; then the main account, with this phone's session; then the registry
 * records the phone as revoked, with the new epoch, which the revoked phone
 * never receives.
 *
 * When the holder has a holder record (services/holder), each of these also
 * changes it: the new phone's pairing code carries its approval and receive
 * keys, and the old phone signs an add_device for them and sends the record
 * in the transfer; revoking a phone, or removing this one, first signs a
 * remove_device. None of them goes ahead without the record: an add this
 * phone cannot sign sends nothing, and a removal it cannot sign asks for the
 * recovery phrase. Without a record, all of it runs as before.
 */

import * as Crypto from 'expo-crypto';

import { profileName } from '@/services/attributes';
import {
    MAX_DEVICES,
    deviceTagFor,
    emptyRegistry,
    ensureDevice,
    loadEpochs,
    mainAccountUserId,
    mergeRegistries,
    openTransfer,
    openTransferV2,
    pairingCode,
    pairingCodeV2,
    keyMatchesHash,
    sealTransferV2,
    XWING_ENC_LEN,
    type PairingLink,
    remoteDevices,
    pairingKeys,
    revokeMessage,
    saveLocalRegistry,
    sealTransfer,
    linkText,
    pairingCheckCode,
    sameCode,
    signWith,
    storeRegistry,
    syncRegistry,
    type PairingHolderKeys,
    type RecoveryEpoch,
    type Registry,
    type RegistryDevice,
    type RegistryIdentity,
} from '@/services/devices';
import { endAddDevice, scannedPairing } from '@/services/add-device-intent';
import {
    adoptHolderRecord,
    ownHolderDeviceId,
    pairingHolderKeys,
    prepareAddDevice,
    removeFromRecord,
    type HolderTransfer,
} from '@/services/holder';
import { sha256, xwing } from '@/services/crypto';
import { generateCanonicalDid, generateDid, ensureDeviceKey } from '@/services/did';
import { getDeviceLocale } from '@/services/device-locale';
import * as fido2 from '@/services/fido2';
import {
    IDP_HOST,
    deriveRecoveryKey,
    epochCandidates,
    identityChallenge,
    enrolIdentity,
    restoreIdentityIndex,
    serverIdOf,
} from '@/services/identities';
import { idpJson } from '@/services/idp-json';
import { identitySealPub, mainAccountSealPub } from '@/services/notify-seal';
import { ensurePrivasysSession } from '@/services/privasys-id';
import { cancelIdentityMarks } from '@/services/account-deletion';
import { collectContents, restoreContents, type BackupContents } from '@/services/profile-backup';
import { ensureDataRoot, installDataRoot } from '@/services/sovereign';
import { registerPushTokenWithIdp } from '@/services/push-registration';
import { whileAddingIdentities } from '@/services/push-prune';
import { getPushToken } from '@/services/push-token';
import { useAuthStore } from '@/stores/auth';
import { useProfileStore } from '@/stores/profile';
import { deviceId as holderDeviceIdOf } from '@/services/holder-record/ids';
import { base64urlToBytes, bytesToBase64url, bytesToHex, hexToBytes } from '@/utils/encoding';
import * as SecureStore from '@/utils/storage';

const PRIVASYS_ORIGIN = 'privasys.id';
const SESSION_TTL_MS = 25 * 60 * 1000;
const PAIRING_POLL_MS = 2000;
/**
 * The pairing a new phone offers. Version 2 (X-Wing) is read only by wallets
 * that have this code, so new phones offer it once those are the minimum;
 * until then they offer version 1, and every wallet answers both.
 */
export const PAIRING_VERSION: 1 | 2 = 1;
/** How often the sending device looks for the new one. */
const NEW_DEVICE_POLL_MS = 3000;

export class DeviceError extends Error {
    constructor(
        public readonly reason: 'limit' | 'expired' | 'used' | 'network' | 'not-ours' | 'no-seed' | 'not-started' | 'check',
        message: string,
    ) {
        super(message);
    }
}

/** What the old phone sends the new one. */
interface Transfer {
    v: 1;
    seed: string;
    dataRoot: string;
    epochs: RecoveryEpoch[];
    registry: Registry;
    contents: BackupContents;
    ticket: string;
    from: string;
    /** The holder record, with the new phone added when it could be: only when the holder has one. */
    holder?: HolderTransfer;
}

/** A privasys.id call; a fetch that fails is a DeviceError('network'). */
async function idp<T>(path: string, init: RequestInit = {}): Promise<{ status: number; body: T | null }> {
    try {
        return await idpJson<T>(path, init);
    } catch (e: any) {
        throw new DeviceError('network', e?.message ?? 'privasys.id could not be reached');
    }
}

const json = (session?: string): HeadersInit => ({
    'Content-Type': 'application/json',
    ...(session ? { Authorization: `Bearer wallet:${session}` } : {}),
});

function aliasFor(rpId: string): string {
    return `fido2-${rpId}-${bytesToHex(Crypto.getRandomBytes(4))}`;
}

// ---------------------------------------------------------------- the old phone

/** What the sending device keeps once it has sent: the code to show, and what
 *  it needs to notice the new device has finished. */
export interface SentTransfer {
    code: string;
    session: string;
    /** The devices the account had before. */
    known: string[];
}

/**
 * Send this wallet to a new device whose QR code was scanned. Asks for the
 * holder's biometric (the main account's session), and, when the holder has a
 * holder record, for this phone's approval key too, showing `reason`, to add
 * the new device to it. Returns the six digits the holder types on the new
 * device.
 *
 * Sends nothing, before anything is asked or fetched, unless:
 * - `link` is the code the wallet's own scanner read inside an "Add a
 *   device" the holder started on this device a moment ago
 *   (services/add-device-intent): a link that opened the wallet from outside
 *   never is. This is what stops someone who is not there;
 * - the holder typed `typedCheck`, the code the new device shows under its
 *   QR code. That makes sure the code scanned is the one on the device in
 *   the holder's hand (not one laid over it, or on someone else's screen);
 *   on its own it would not stop a remote attacker, who can hand over a
 *   code with a link.
 */
export async function sendToNewPhone(link: PairingLink, typedCheck: string, reason = 'Add a device'): Promise<SentTransfer> {
    const scanned = scannedPairing();
    if (!scanned || linkText(scanned) !== linkText(link)) {
        throw new DeviceError('not-started', 'add a device from Devices on this device, and scan the new device with the wallet');
    }
    if (!sameCode(typedCheck, pairingCheckCode(linkText(link)))) {
        throw new DeviceError('check', 'the code is not the one the new device shows');
    }
    const profile = useProfileStore.getState().profile;
    if (!profile?.pairwiseSeed) throw new DeviceError('no-seed', 'this wallet is not set up');
    // Version 2: the new phone's X-Wing key, from the slot, checked against
    // the hash its QR code carries before anything else is asked or sealed.
    let xwingKey: Uint8Array | null = null;
    if (link.v === 2) {
        const res = await idp<{ public_key?: string }>(`/devices/pair/${encodeURIComponent(link.slot)}/key`);
        if (res.status === 404) throw new DeviceError('expired', 'the code on the new phone has expired');
        if (res.status !== 200 || !res.body?.public_key) throw new DeviceError('network', `could not reach the new phone (HTTP ${res.status})`);
        const pk = base64urlToBytes(res.body.public_key);
        if (!keyMatchesHash(pk, link.key)) throw new DeviceError('not-ours', 'the new phone’s key is not the one its code names');
        xwingKey = pk;
    }
    const { sessionToken } = await ensurePrivasysSession();
    const reg = await syncRegistry(sessionToken);
    if (reg.devices.length >= MAX_DEVICES) {
        throw new DeviceError('limit', `you already have ${MAX_DEVICES} phones`);
    }
    const ticket = await idp<{ ticket?: string; error?: string }>('/devices/enrol-ticket', {
        method: 'POST',
        headers: json(sessionToken),
    });
    if (ticket.status !== 200 || !ticket.body?.ticket) {
        throw new DeviceError('network', ticket.body?.error ?? `could not prepare the new phone (HTTP ${ticket.status})`);
    }
    const me = await ensureDevice();
    const holder = await prepareAddDevice(link.holderKeys, reason);
    const payload: Transfer = {
        v: 1,
        seed: profile.pairwiseSeed,
        dataRoot: bytesToBase64url(await ensureDataRoot()),
        epochs: await loadEpochs(),
        registry: reg,
        contents: await collectContents(),
        ticket: ticket.body.ticket,
        from: me.name,
        ...(holder ? { holder: holder.transfer } : {}),
    };
    let body: string;
    let code: string;
    if (xwingKey) {
        const sealed = sealTransferV2(link.slot, xwingKey, payload);
        body = JSON.stringify({ version: 2, blob: bytesToBase64url(sealed) });
        code = pairingCodeV2(xwingKey, sealed.slice(0, XWING_ENC_LEN));
    } else {
        const { senderPub, blob } = sealTransfer(link.key, payload);
        body = JSON.stringify({ sender_public_key: senderPub, blob });
        code = pairingCode(link.key, senderPub);
    }
    const put = await idp<{ error?: string }>(`/devices/pair/${encodeURIComponent(link.slot)}`, {
        method: 'PUT',
        headers: json(sessionToken),
        body,
    });
    if (put.status === 404) throw new DeviceError('expired', 'the code on the new phone has expired');
    if (put.status === 409) throw new DeviceError('used', 'that code was already used');
    if (put.status !== 200) throw new DeviceError('network', put.body?.error ?? `could not send (HTTP ${put.status})`);
    // Kept only once it was sent: a send that failed added no phone.
    endAddDevice();
    await holder?.commit();
    return { code, session: sessionToken, known: reg.devices.map((d) => d.id) };
}

/**
 * On the sending device: wait for the new one to finish. Its install ends by
 * adding itself to the account's devices, so a device the account did not
 * have before means it is done. Returns its name, or null on abort or after
 * the wait runs out (the holder can always leave sooner).
 */
export async function waitForNewDevice(
    sent: SentTransfer,
    signal?: { aborted: boolean },
    waitMs = 15 * 60 * 1000,
): Promise<string | null> {
    const known = new Set(sent.known);
    const until = Date.now() + waitMs;
    while (!signal?.aborted && Date.now() < until) {
        await new Promise((r) => setTimeout(r, NEW_DEVICE_POLL_MS));
        if (signal?.aborted) break;
        try {
            const fresh = (await remoteDevices(sent.session))?.find((d) => !known.has(d.id));
            if (fresh) {
                // This phone's list takes the new one now, while the session
                // is open: later it syncs only when one happens to be.
                await syncRegistry(sent.session).catch((e: any) =>
                    console.warn('[devices] the list was not refreshed:', e?.message ?? e),
                );
                return fresh.name;
            }
        } catch {
            // A missed read: the next one tries again.
        }
    }
    return null;
}

// ---------------------------------------------------------------- the new phone

export interface PairingSession {
    /** 1: an X25519 key in JavaScript; 2: an X-Wing key in the native module. */
    version: 1 | 2;
    slot: string;
    /** What the QR code carries: the X25519 key (v1) or the X-Wing key's SHA-256 (v2), base64url. */
    publicKey: string;
    /** Version 1 only. */
    secretKey?: Uint8Array;
    /** Version 2 only: the native module's handle, the key, and the slot's read token. */
    handle?: string;
    xwingPublicKey?: Uint8Array;
    readToken?: string;
    expiresAt: number;
    /** This phone's approval and receive keys, for the QR code; null when it could not make them. */
    holderKeys: PairingHolderKeys | null;
}

/**
 * Open a slot and make the key the QR code carries, with this phone's
 * approval and receive keys, which the old phone pins in the holder record
 * when the holder has one.
 */
export async function openPairing(version: 1 | 2 = PAIRING_VERSION): Promise<PairingSession> {
    if (version === 2) return openPairingV2();
    const keys = pairingKeys();
    const holderKeys = await pairingHolderKeys();
    const publicKey = bytesToBase64url(keys.publicKey);
    const res = await idp<{ slot?: string; expires_in?: number; error?: string }>('/devices/pair', {
        method: 'POST',
        headers: json(),
        body: JSON.stringify({ public_key: publicKey }),
    });
    if (res.status !== 200 || !res.body?.slot) {
        throw new DeviceError('network', res.body?.error ?? `could not start (HTTP ${res.status})`);
    }
    return {
        version: 1,
        slot: res.body.slot,
        publicKey,
        secretKey: keys.secretKey,
        expiresAt: Date.now() + (res.body.expires_in ?? 600) * 1000,
        holderKeys,
    };
}

/** The key lives a little longer than the slot (10 minutes at privasys.id). */
const PAIRING_KEY_TTL_S = 15 * 60;

async function openPairingV2(): Promise<PairingSession> {
    const key = xwing.newKey(PAIRING_KEY_TTL_S, false);
    try {
        const holderKeys = await pairingHolderKeys();
        const res = await idp<{ slot?: string; expires_in?: number; read_token?: string; error?: string }>('/devices/pair', {
            method: 'POST',
            headers: json(),
            body: JSON.stringify({ version: 2, public_key: bytesToBase64url(key.pk) }),
        });
        if (res.status !== 200 || !res.body?.slot || !res.body.read_token) {
            throw new DeviceError('network', res.body?.error ?? `could not start (HTTP ${res.status})`);
        }
        return {
            version: 2,
            slot: res.body.slot,
            publicKey: bytesToBase64url(sha256(key.pk)),
            handle: key.handle,
            xwingPublicKey: key.pk,
            readToken: res.body.read_token,
            expiresAt: Date.now() + (res.body.expires_in ?? 600) * 1000,
            holderKeys,
        };
    } catch (e) {
        xwing.forget(key.handle);
        throw e;
    }
}

/** Forget a pairing's key: once what arrived is open, or the pairing is given up. */
export function closePairing(p: PairingSession): void {
    if (p.handle) {
        try {
            xwing.forget(p.handle);
        } catch {
            // Gone already: it lives in memory and expires by itself.
        }
    }
}

export interface ReceivedTransfer {
    code: string;
    from: string;
    payload: Transfer;
}

/** Wait for the old phone. Resolves with what it sent, or rejects on expiry or abort. */
export async function waitForTransfer(p: PairingSession, signal?: { aborted: boolean }): Promise<ReceivedTransfer> {
    if (p.version === 2) {
        try {
            return await waitForTransferV2(p, signal);
        } finally {
            closePairing(p);
        }
    }
    while (!signal?.aborted) {
        if (Date.now() > p.expiresAt) break;
        const res = await idp<{ sender_public_key?: string; blob?: string }>(`/devices/pair/${encodeURIComponent(p.slot)}`);
        if (res.status === 200 && res.body?.sender_public_key && res.body.blob) {
            let payload: Transfer;
            try {
                payload = openTransfer<Transfer>(p.secretKey!, res.body.sender_public_key, res.body.blob);
            } catch {
                throw new DeviceError('not-ours', 'what arrived does not open with this phone’s key');
            }
            if (payload?.v !== 1 || !payload.seed || !payload.dataRoot || !payload.ticket) {
                throw new DeviceError('not-ours', 'what arrived is not a Privasys Wallet');
            }
            return { code: pairingCode(p.publicKey, res.body.sender_public_key), from: payload.from, payload };
        }
        if (res.status === 404) break;
        await new Promise((r) => setTimeout(r, PAIRING_POLL_MS));
    }
    throw new DeviceError('expired', 'the code expired before the other phone sent anything');
}

async function waitForTransferV2(p: PairingSession, signal?: { aborted: boolean }): Promise<ReceivedTransfer> {
    const pk = p.xwingPublicKey!;
    while (!signal?.aborted) {
        if (Date.now() > p.expiresAt) break;
        const res = await idp<{ version?: number; blob?: string }>(`/devices/pair/${encodeURIComponent(p.slot)}`, {
            headers: { 'X-Pairing-Token': p.readToken! },
        });
        if (res.status === 200 && res.body?.version === 2 && res.body.blob) {
            let payload: Transfer;
            let sealed: Uint8Array;
            try {
                sealed = base64urlToBytes(res.body.blob);
                payload = openTransferV2<Transfer>(p.handle!, p.slot, pk, sealed);
            } catch {
                throw new DeviceError('not-ours', 'what arrived does not open with this phone’s key');
            }
            if (payload?.v !== 1 || !payload.seed || !payload.dataRoot || !payload.ticket) {
                throw new DeviceError('not-ours', 'what arrived is not a Privasys Wallet');
            }
            return { code: pairingCodeV2(pk, sealed.slice(0, XWING_ENC_LEN)), from: payload.from, payload };
        }
        if (res.status === 404) break;
        await new Promise((r) => setTimeout(r, PAIRING_POLL_MS));
    }
    throw new DeviceError('expired', 'the code expired before the other phone sent anything');
}

export interface InstallProgress {
    identities: number;
    done: number;
    failed: number;
}

/**
 * Make this phone the holder's wallet, once they have checked the six digits.
 * Registers this phone's passkey on the main account and on every identity.
 */
export function installTransfer(
    received: ReceivedTransfer,
    onProgress?: (p: InstallProgress) => void,
): Promise<InstallProgress> {
    // Identities are registered for pushes while they are still being added:
    // no stale-registration run drops anything meanwhile (services/push-prune).
    return whileAddingIdentities(() => installTransferNow(received, onProgress));
}

async function installTransferNow(
    received: ReceivedTransfer,
    onProgress?: (p: InstallProgress) => void,
): Promise<InstallProgress> {
    const t = received.payload;
    const profiles = useProfileStore.getState();
    if (profiles.profile) throw new DeviceError('not-ours', 'this phone already has a wallet');

    // 1. The same wallet: seed, data root, epochs and registry, then the profile.
    await ensureDeviceKey();
    const did = await generateDid();
    profiles.createProfile({
        avatarUri: '',
        locale: getDeviceLocale(),
        did,
        canonicalDid: await generateCanonicalDid(t.seed),
        pairwiseSeed: t.seed,
        linkedProviders: [],
        attributes: [],
    });
    await installDataRoot(base64urlToBytes(t.dataRoot));
    await saveLocalRegistry(mergeRegistries(t.registry, { ...emptyRegistry(), epochs: t.epochs }));
    await restoreContents(t.contents);
    await ensureDevice();
    if (t.holder) {
        // A record that does not hold leaves this phone unpinned; the rest of
        // the wallet is still the holder's.
        await adoptHolderRecord(t.holder).catch((e: any) =>
            console.warn('[devices] the holder record was not kept:', e?.message ?? e),
        );
    }

    // 2. A passkey on the main account, with the old phone's ticket.
    const redeemed = await idp<{ user_id?: string; error?: string }>('/devices/enrol', {
        method: 'POST',
        headers: json(),
        body: JSON.stringify({ ticket: t.ticket }),
    });
    if (redeemed.status !== 200 || !redeemed.body?.user_id) {
        throw new DeviceError('expired', redeemed.body?.error ?? 'the other phone’s permission has expired');
    }
    const keyAlias = `privasys-id-account-${aliasFor('x').slice(-8)}`;
    const name = profileName(useProfileStore.getState().profile) ?? 'Privasys Wallet';
    const main = await fido2.register(PRIVASYS_ORIGIN, keyAlias, '', name, redeemed.body.user_id, undefined, { clientPhrase: true });
    if (!main.sessionToken) throw new DeviceError('network', 'privasys.id did not open a session');
    const auth = useAuthStore.getState();
    auth.setPrivasysId({
        userId: main.userId || redeemed.body.user_id,
        credentialId: main.credentialId,
        keyAlias,
        sessionToken: main.sessionToken,
        sessionExpiresAt: Date.now() + SESSION_TTL_MS,
    });
    // The account's phrase was made, and kept, on the other phone.
    auth.setRecoveryPhraseSaved(true);
    auth.setOnboarded();
    await registerPush(main.sessionToken, main.userId || redeemed.body.user_id, mainAccountSealPub());

    // 3. This phone in the registry, then a passkey on every identity.
    await restoreIdentityIndex(main.sessionToken);
    const reg = await syncRegistry(main.sessionToken);
    const targets = reg.identities.filter((i) => i.rpId);
    const progress: InstallProgress = { identities: targets.length, done: 0, failed: 0 };
    onProgress?.(progress);
    for (const entry of targets) {
        try {
            await claimIdentity(entry);
            progress.done++;
        } catch (e: any) {
            // It comes back at its next sign-in instead (connect enrols).
            console.warn('[devices] identity not added now:', e?.message ?? e);
            progress.failed++;
        }
        onProgress?.({ ...progress });
    }
    return progress;
}

/** Register this phone's push token under one account, with the sealing key
 *  privasys.id seals that account's notifications to. */
async function registerPush(session: string, userId: string, encPub: string): Promise<void> {
    const token = getPushToken();
    if (!token) return;
    try {
        await registerPushTokenWithIdp(session, token, encPub, userId);
    } catch (e: any) {
        console.warn('[devices] push registration failed:', e?.message ?? e);
    }
}

/**
 * Put a passkey of this phone on one identity: prove it is the holder's
 * (keeping the other phones' passkeys), register, and register this phone's
 * push target.
 */
export function claimIdentity(entry: RegistryIdentity): Promise<void> {
    return whileAddingIdentities(() => claimIdentityNow(entry));
}

async function claimIdentityNow(entry: RegistryIdentity): Promise<void> {
    await enrolIdentity(entry.userHandle, entry.rpId);
    const keyAlias = aliasFor(entry.rpId);
    const name = profileName(useProfileStore.getState().profile) ?? entry.rpId;
    const r = await fido2.register(IDP_HOST, keyAlias, '', name, entry.userHandle, undefined, { clientPhrase: true });
    useAuthStore.getState().addCredential({
        credentialId: r.credentialId,
        rpId: entry.rpId,
        origin: IDP_HOST,
        keyAlias,
        userHandle: r.userHandle,
        userName: r.userName,
        registeredAt: Math.floor(Date.now() / 1000),
        serverRpId: r.serverRpId,
    });
    if (r.sessionToken) {
        const userId = r.userId || entry.userHandle;
        await registerPush(r.sessionToken, userId, identitySealPub(userId));
    }
}

// ---------------------------------------------------------------- revoking

export interface RevokeOutcome {
    identities: number;
    failed: number;
}

/** This phone's passkey on an identity, if it has one. */
function myCredentialOn(userHandle: string): string {
    const c = useAuthStore.getState().credentials.find((x) => x.origin === IDP_HOST && serverIdOf(x) === userHandle);
    return c?.credentialId ?? '';
}

/**
 * Remove phones from every identity, and move every identity to a new epoch.
 * `tagsFor` names the phones to remove on one identity ('*': every phone but
 * this one's passkey). Updates the registry's epochs as identities move.
 */
async function revokeEverywhere(
    reg: Registry,
    tagsFor: (userHandle: string) => string[],
    onProgress?: (p: InstallProgress) => void,
): Promise<{ reg: Registry; failed: number; moved: Set<string> }> {
    const seed = useProfileStore.getState().profile?.pairwiseSeed;
    if (!seed) throw new DeviceError('no-seed', 'this wallet is not set up');
    const next: RecoveryEpoch = {
        n: Math.max(0, ...reg.epochs.map((e) => e.n)) + 1,
        secret: bytesToBase64url(new Uint8Array(Crypto.getRandomBytes(32))),
    };
    // The new epoch is kept before any identity moves, so a crash halfway
    // leaves keys this phone can still derive.
    let working = mergeRegistries(reg, { ...emptyRegistry(), epochs: [next] });
    await saveLocalRegistry(working);
    let failed = 0;
    const movedHandles = new Set<string>();
    const progress: InstallProgress = { identities: working.identities.length, done: 0, failed: 0 };
    for (const entry of working.identities) {
        try {
            const keep = myCredentialOn(entry.userHandle);
            let moved = false;
            for (const [i, tag] of tagsFor(entry.userHandle).entries()) {
                // The first request moves the key; the rest are signed by the new one.
                const candidates = i === 0 ? await epochCandidates(entry.userHandle) : [next];
                let ok = false;
                for (const epoch of candidates) {
                    const challengeB64 = await identityChallenge(entry.userHandle);
                    const { secretKey } = deriveRecoveryKey(seed, entry.userHandle, epoch);
                    const newPub = i === 0 ? bytesToBase64url(deriveRecoveryKey(seed, entry.userHandle, next).publicKey) : '';
                    const res = await idp<{ error?: string }>('/recovery/identity/revoke-device', {
                        method: 'POST',
                        headers: json(),
                        body: JSON.stringify({
                            user_id: entry.userHandle,
                            device_tag: tag,
                            keep_credential_id: keep,
                            new_public_key: newPub,
                            challenge: challengeB64,
                            signature: signWith(secretKey, revokeMessage(entry.userHandle, base64urlToBytes(challengeB64), tag, newPub)),
                        }),
                    });
                    if (res.status === 200) {
                        ok = true;
                        break;
                    }
                    if (res.status !== 403) throw new Error(res.body?.error ?? `HTTP ${res.status}`);
                }
                if (!ok) throw new Error('no recovery key of this wallet opens this identity');
                if (i === 0) moved = true;
            }
            if (moved) {
                working = mergeRegistries(working, { ...emptyRegistry(), identities: [{ ...entry, epoch: next.n }] });
                await saveLocalRegistry(working);
                movedHandles.add(entry.userHandle);
            }
            progress.done++;
        } catch (e: any) {
            console.warn('[devices] an identity was not moved:', e?.message ?? e);
            failed++;
            progress.failed++;
        }
        onProgress?.({ ...progress });
    }
    return { reg: working, failed, moved: movedHandles };
}

/** A phone's device_id in the holder record: the one it noted, or the one its published keys make. */
function holderDeviceIdIn(reg: Registry, target: RegistryDevice): string | undefined {
    const listed = reg.devices.find((d) => d.id === target.id);
    const noted = listed?.holderDeviceId ?? target.holderDeviceId;
    if (noted) return noted;
    const keys = listed?.holderKeys ?? target.holderKeys;
    return keys ? holderDeviceIdOf(hexToBytes(keys.approvalKey)) : undefined;
}

/**
 * Revoke another phone of the holder. Asks for Face ID, and when the holder
 * has a holder record, for this phone's approval key too (or its unlock, for
 * the root), showing `reason`, to remove that phone from it first.
 */
export async function revokeDevice(
    target: RegistryDevice,
    onProgress?: (p: InstallProgress) => void,
    reason = 'Remove device',
): Promise<RevokeOutcome> {
    const me = await ensureDevice();
    if (target.id === me.id) throw new DeviceError('not-ours', 'use Remove this phone');
    const { sessionToken, userId } = await ensurePrivasysSession();
    const reg = await syncRegistry(sessionToken);
    // The record first: a phone the holder is removing must stop approving
    // whatever happens to the requests below.
    await removeFromRecord(holderDeviceIdIn(reg, target), reason);
    const { reg: moved, failed } = await revokeEverywhere(reg, (h) => [deviceTagFor(target.secret, h)], onProgress);

    // The main account: the session's own passkey is always kept.
    const mainRes = await idp<{ error?: string }>('/devices/revoke', {
        method: 'POST',
        headers: json(sessionToken),
        body: JSON.stringify({ device_tag: deviceTagFor(target.secret, mainAccountUserId(userId)) }),
    });
    if (mainRes.status !== 200) throw new DeviceError('network', mainRes.body?.error ?? `HTTP ${mainRes.status}`);

    // A phone some identity still lets in stays listed, so the holder can try again.
    await storeRegistry(
        sessionToken,
        failed > 0 ? moved : { ...moved, revoked: [...moved.revoked, target.id], devices: moved.devices.filter((d) => d.id !== target.id) },
    );
    return { identities: moved.identities.length, failed };
}

/**
 * Take this phone off the holder's account: its passkeys and push targets on
 * every identity and on the main account. The caller then clears the wallet.
 * The other phones keep everything, so no epoch moves: a phone leaving of its
 * own accord is not one the holder lost. When the holder has a holder record,
 * this phone first signs its own removal from it, showing `reason`.
 */
export async function removeThisPhone(reason = 'Remove this device'): Promise<void> {
    const me = await ensureDevice();
    const { sessionToken } = await ensurePrivasysSession();
    const reg = await syncRegistry(sessionToken);
    await removeFromRecord(await ownHolderDeviceId(), reason);
    const seed = useProfileStore.getState().profile?.pairwiseSeed;
    if (!seed) throw new DeviceError('no-seed', 'this wallet is not set up');
    for (const entry of reg.identities) {
        try {
            for (const epoch of await epochCandidates(entry.userHandle)) {
                const challengeB64 = await identityChallenge(entry.userHandle);
                const tag = deviceTagFor(me.secret, entry.userHandle);
                const res = await idp<{ error?: string }>('/recovery/identity/revoke-device', {
                    method: 'POST',
                    headers: json(),
                    body: JSON.stringify({
                        user_id: entry.userHandle,
                        device_tag: tag,
                        keep_credential_id: '*',
                        new_public_key: '',
                        challenge: challengeB64,
                        signature: signWith(
                            deriveRecoveryKey(seed, entry.userHandle, epoch).secretKey,
                            revokeMessage(entry.userHandle, base64urlToBytes(challengeB64), tag, ''),
                        ),
                    }),
                });
                if (res.status !== 403) break;
            }
        } catch (e: any) {
            console.warn('[devices] could not leave an identity:', e?.message ?? e);
        }
    }
    const own = useAuthStore.getState().privasysId?.credentialId;
    await storeRegistry(sessionToken, { ...reg, revoked: [...reg.revoked, me.id], devices: reg.devices.filter((d) => d.id !== me.id) });
    if (own) {
        await idp(`/devices?credential_id=${encodeURIComponent(own)}`, { method: 'DELETE', headers: json(sessionToken) });
    }
}

/**
 * After a phrase recovery: this phone is now the holder's only one. Every other
 * phone in the registry is revoked, every identity moves to a new epoch, and
 * this phone takes a passkey on each, so a lost phone is shut out of all of
 * them at once instead of one at a time as the holder signs in. The registry
 * must have been restored already (restoreIdentityIndex).
 */
export function secureAfterRecovery(
    onProgress?: (p: InstallProgress) => void,
    onPhones?: (names: string[]) => void,
): Promise<RevokeOutcome> {
    return whileAddingIdentities(() => secureAfterRecoveryNow(onProgress, onPhones));
}

async function secureAfterRecoveryNow(
    onProgress?: (p: InstallProgress) => void,
    onPhones?: (names: string[]) => void,
): Promise<RevokeOutcome> {
    const me = await ensureDevice();
    const { sessionToken } = await ensurePrivasysSession();
    const reg = await syncRegistry(sessionToken);
    const others = reg.devices.filter((d) => d.id !== me.id);
    // The phones shut out, named for the holder. A retry finds them gone from
    // the registry already, so the names of the first run are kept until done.
    if (others.length > 0) await SecureStore.setItemAsync(SECURE_PHONES_KEY, JSON.stringify(others.map((d) => d.name)));
    onPhones?.(await securedPhoneNames());
    // This phone's own passkeys are kept: it has none on a first run, and on a
    // retry they are the ones this phone took last time.
    const { reg: moved, failed, moved: shutOut } = await revokeEverywhere(reg, () => ['*'], onProgress);
    await storeRegistry(sessionToken, {
        ...moved,
        revoked: [...moved.revoked, ...others.map((d) => d.id)],
        devices: moved.devices.filter((d) => d.id === me.id),
    });
    // Only an identity the old phones are already shut out of takes this
    // phone's passkey here. Taking one on an identity still open to them would
    // be an enrolment, which keeps their passkeys: it waits for the next try.
    let claimFailed = 0;
    for (const entry of moved.identities.filter((i) => i.rpId && shutOut.has(i.userHandle) && !myCredentialOn(i.userHandle))) {
        try {
            await claimIdentity(entry);
        } catch (e: any) {
            console.warn('[devices] identity not taken now:', e?.message ?? e);
            claimFailed++;
        }
    }
    // A phrase recovery cancels a pending account deletion: privasys.id
    // unmarks the main account, and only this wallet can unmark the identities
    // (privasys.id cannot link them). A cancel of an unmarked identity is
    // harmless, and any left over are retried at each start.
    void cancelIdentityMarks().catch((e: any) => console.warn('[devices] deletion marks not cancelled yet:', e?.message ?? e));
    return { identities: moved.identities.length, failed: failed + claimFailed };
}

const SECURE_PENDING_KEY = 'privasys.devices.secure-pending';
const SECURE_PHONES_KEY = 'privasys.devices.secure-phones';

async function securedPhoneNames(): Promise<string[]> {
    try {
        const raw = await SecureStore.getItemAsync(SECURE_PHONES_KEY);
        const names = raw ? (JSON.parse(raw) as unknown) : [];
        return Array.isArray(names) ? names.filter((n): n is string => typeof n === 'string') : [];
    } catch {
        return [];
    }
}

/** A phrase recovery happened: shut the other phones out once this phone has a profile. */
export async function markSecurePending(): Promise<void> {
    await SecureStore.setItemAsync(SECURE_PENDING_KEY, '1');
}

/**
 * Where the securing after a phrase recovery stands, for the holder to see:
 * `running` while identities are being moved, `open` when some are still open
 * to the old phones (it runs again at the next start, or on a retry), `done`
 * once every identity has shut them out, until the holder dismisses it.
 */
export interface SecuringState {
    phase: 'idle' | 'running' | 'open' | 'done';
    /** The phones being shut out, by name. */
    phones: string[];
    /** Identities in all, moved, and not moved. */
    total: number;
    done: number;
    failed: number;
}

const IDLE: SecuringState = { phase: 'idle', phones: [], total: 0, done: 0, failed: 0 };
let securingState: SecuringState = IDLE;
const securingListeners = new Set<(s: SecuringState) => void>();

function setSecuring(next: SecuringState): void {
    securingState = next;
    for (const listener of securingListeners) listener(next);
}

export function getSecuringState(): SecuringState {
    return securingState;
}

/** Follow the securing's state; returns the function that stops following. */
export function onSecuringState(listener: (s: SecuringState) => void): () => void {
    securingListeners.add(listener);
    return () => securingListeners.delete(listener);
}

/** The holder has seen that it is done. */
export function dismissSecuring(): void {
    if (securingState.phase === 'done') setSecuring(IDLE);
}

/**
 * Run the after-recovery securing now if a recovery asked for it and the
 * profile exists. It stays asked for, and runs again at the next start or on
 * a retry, until every identity has shut the old phones out.
 */
export function runPendingSecure(): Promise<RevokeOutcome | null> {
    // One run at a time: start-up, the end of setup and a retry may all ask.
    securing ??= securePending().finally(() => {
        securing = null;
    });
    return securing;
}

let securing: Promise<RevokeOutcome | null> | null = null;

async function securePending(): Promise<RevokeOutcome | null> {
    if ((await SecureStore.getItemAsync(SECURE_PENDING_KEY)) !== '1') return null;
    if (!useProfileStore.getState().profile?.pairwiseSeed) return null;
    let state: SecuringState = { ...IDLE, phase: 'running', phones: securingState.phones };
    setSecuring(state);
    try {
        const r = await secureAfterRecovery(
            (p) => {
                state = { ...state, total: p.identities, done: p.done, failed: p.failed };
                setSecuring(state);
            },
            (phones) => {
                state = { ...state, phones };
                setSecuring(state);
            },
        );
        if (r.failed === 0) {
            await SecureStore.deleteItemAsync(SECURE_PENDING_KEY);
            await SecureStore.deleteItemAsync(SECURE_PHONES_KEY);
        }
        setSecuring({ ...state, total: r.identities, failed: r.failed, phase: r.failed === 0 ? 'done' : 'open' });
        return r;
    } catch (e: any) {
        console.warn('[devices] securing after recovery failed; will retry:', e?.message ?? e);
        // Nothing is known to be shut out: every identity counts as open.
        setSecuring({ ...state, phase: 'open', failed: Math.max(1, state.total - state.done) });
        return null;
    }
}

/** Part of Clear All Data. */
export async function clearDeviceFlowsLocalState(): Promise<void> {
    await SecureStore.deleteItemAsync(SECURE_PENDING_KEY);
    await SecureStore.deleteItemAsync(SECURE_PHONES_KEY);
    setSecuring(IDLE);
}
