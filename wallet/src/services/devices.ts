// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * One holder, several phones.
 *
 * Every phone of a holder holds the same seed and data root, so the same
 * identities and the same encrypted data, and its own passkey on each identity.
 * A phone is:
 *
 *   - an id, a name the holder sees, and a secret that never leaves the holder's
 *     phones;
 *   - on each identity, a device tag, HMAC(secret, "privasys-device-tag/v1" ‖ 0 ‖
 *     user id), which the IdP stores beside that phone's passkey and push target.
 *     Tags of one phone on two identities are unrelated values, so the IdP still
 *     cannot tell which identities belong together. Any phone of the holder knows
 *     every phone's secret, so it can name another phone's passkey on any
 *     identity, which is how one phone revokes another.
 *
 * The registry is the holder's list of phones and identities, kept encrypted on
 * the main account (it replaces the identity index, which listed only the
 * identities a seed cannot re-derive). It also carries the recovery epochs: each
 * identity's recovery key derives from the seed and the current epoch's secret,
 * and revoking a phone moves every identity to a new epoch, whose secret the
 * revoked phone never receives. Without that, a revoked phone, which still holds
 * the seed, could re-enrol itself.
 *
 * Phrase recovery is still the last resort and still removes every other phone.
 *
 * For pinned wallet keys (services/holder), the registry also carries each
 * phone's approval and receive public keys, which only that phone publishes,
 * and the holder record itself. Every phone puts its copy of the record on the
 * registry's at each sync and takes the registry's into its own, both by the
 * record's rules, so a statement one phone signs reaches the others.
 */

import { ed25519, hkdf, hmac, sha256, x25519, xchacha20poly1305, xwing } from '@/services/crypto';
import * as Crypto from 'expo-crypto';
import * as Device from 'expo-device';

import { demo, isDemo } from '@/services/demo/gate';
// The record's own modules, not its index: the index also brings the phrase
// derivation, which the registry never needs.
import { putStatements, resolveRecord } from '@/services/holder-record/conflicts';
import { deviceId as holderDeviceIdOf } from '@/services/holder-record/ids';
import type { SignedStatement } from '@/services/holder-record/statement';
import { addStatements, loadHolderRecord } from '@/services/holder-store';
import { ensureDataRoot } from '@/services/sovereign';
import { useAuthStore } from '@/stores/auth';
import { notify } from '@/stores/notice';
import { useProfileStore } from '@/stores/profile';
import { base64urlToBytes, bytesToBase64url, hexToBytes } from '@/utils/encoding';
import * as SecureStore from '@/utils/storage';

const IDP_BASE = process.env['EXPO_PUBLIC_IDP_URL'] || 'https://privasys.id';

/** How many phones one holder may have. The IdP enforces the same. */
export const MAX_DEVICES = 5;

const DEVICE_KEY = 'privasys.device';
const EPOCHS_KEY = 'privasys.recovery-epochs';
const REGISTRY_KEY = 'privasys.registry';
const REGISTRY_VERSION_KEY = 'privasys.registry.version';

const TAG_INFO = 'privasys-device-tag/v1';
const RELAY_ADDR_INFO = 'privasys-device-relay-addr/v1';
const REGISTRY_INFO = 'privasys-identity-index/v1';
const REGISTRY_AAD = 'privasys-identity-index';
const REGISTRY_FORMAT = 0x02;
const LEGACY_INDEX_FORMAT = 0x01;

const utf8 = (s: string) => new TextEncoder().encode(s);

function labelled(label: string, ...values: string[]): Uint8Array {
    return utf8([label, ...values].join('\x00'));
}

function random(n: number): Uint8Array {
    return new Uint8Array(Crypto.getRandomBytes(n));
}

async function readJson<T>(key: string, fallback: T): Promise<T> {
    try {
        const raw = await SecureStore.getItemAsync(key);
        return raw ? (JSON.parse(raw) as T) : fallback;
    } catch {
        return fallback;
    }
}

// ---------------------------------------------------------------- this phone

export interface LocalDevice {
    id: string;
    /** base64url, 32 bytes. */
    secret: string;
    name: string;
    createdAt: number;
    /** Set once the holder names this phone in the wallet; until then the name follows the OS. */
    renamed?: boolean;
    /** This phone's device_id in the holder record, once it is enrolled there (services/holder). */
    holderDeviceId?: string;
    /** This phone's approval and receive public keys, published to the holder's other phones. */
    holderKeys?: HolderKeys;
}

/**
 * A phone's approval and receive public keys, SEC1 uncompressed P-256 in
 * lowercase hex, as the holder record pins them. Each phone publishes its own
 * in the registry, so that turning pinning on can enrol every phone at once.
 */
export interface HolderKeys {
    approvalKey: string;
    receiveKey: string;
}

const SEC1_P256_HEX = /^04[0-9a-f]{128}$/;

/** Well-formed holder keys, or undefined. */
export function cleanHolderKeys(k: unknown): HolderKeys | undefined {
    const a = (k as HolderKeys | undefined)?.approvalKey;
    const r = (k as HolderKeys | undefined)?.receiveKey;
    return typeof a === 'string' && typeof r === 'string' && SEC1_P256_HEX.test(a) && SEC1_P256_HEX.test(r) && a !== r
        ? { approvalKey: a, receiveKey: r }
        : undefined;
}

/**
 * The name the OS gives this phone. Android returns the name the user set; iOS
 * 16 and later return only "iPhone" without an entitlement we do not ask for,
 * so a generic answer falls back to the model.
 */
function osDeviceName(): string {
    const n = Device.deviceName?.trim();
    if (n && !/^(iphone|ipad|ipod( touch)?)$/i.test(n)) return n.slice(0, 40);
    return Device.modelName || 'Phone';
}

/**
 * The icon for a device in the list: this one by what it is, another by its
 * name (the registry keeps no type), a phone when the name does not say.
 */
export function deviceIcon(name: string, isThis: boolean): 'tablet-portrait-outline' | 'phone-portrait-outline' {
    const tablet = isThis ? Device.deviceType === Device.DeviceType.TABLET : /(ipad|tablet|tab)/i.test(name);
    return tablet ? 'tablet-portrait-outline' : 'phone-portrait-outline';
}

let cachedDevice: LocalDevice | null = null;

/** This phone, made on first use. */
export async function ensureDevice(): Promise<LocalDevice> {
    if (cachedDevice) return cachedDevice;
    const held = await readJson<LocalDevice | null>(DEVICE_KEY, null);
    if (held?.id && held.secret) {
        cachedDevice = held;
        const os = osDeviceName();
        if (!held.renamed && os !== held.name) {
            // Renamed in the OS settings: follow it.
            cachedDevice = { ...held, name: os };
            await SecureStore.setItemAsync(DEVICE_KEY, JSON.stringify(cachedDevice));
            await saveLocalRegistry(upsertDevice(await localRegistry(), cachedDevice));
        }
        return cachedDevice;
    }
    const device: LocalDevice = {
        id: bytesToBase64url(random(16)),
        secret: bytesToBase64url(random(32)),
        name: osDeviceName(),
        createdAt: Math.floor(Date.now() / 1000),
    };
    await SecureStore.setItemAsync(DEVICE_KEY, JSON.stringify(device));
    cachedDevice = device;
    return device;
}

/** This phone's name, for a sign-in gate to show. Undefined if it cannot be read. */
export async function deviceLabel(): Promise<string | undefined> {
    try {
        return (await ensureDevice()).name;
    } catch {
        return undefined;
    }
}

/**
 * Rename this phone. Shown on the holder's other phones after the next sync,
 * and on the sign-in gate of browsers it signs in to. An empty name goes back
 * to following the OS.
 */
export async function renameDevice(name: string): Promise<void> {
    const d = await ensureDevice();
    const n = name.trim().slice(0, 40);
    cachedDevice = n ? { ...d, name: n, renamed: true } : { ...d, name: osDeviceName(), renamed: false };
    await SecureStore.setItemAsync(DEVICE_KEY, JSON.stringify(cachedDevice));
    const reg = await localRegistry();
    await saveLocalRegistry(upsertDevice(reg, cachedDevice));
}

/**
 * Note this phone's device_id in the holder record. The registry carries it to
 * the holder's other phones, which is how a phone that removes this one knows
 * which phone of the record to remove.
 */
export async function setHolderDeviceId(holderDeviceId: string): Promise<void> {
    const d = await ensureDevice();
    if (d.holderDeviceId === holderDeviceId) return;
    cachedDevice = { ...d, holderDeviceId };
    await SecureStore.setItemAsync(DEVICE_KEY, JSON.stringify(cachedDevice));
    await saveLocalRegistry(upsertDevice(await localRegistry(), cachedDevice));
}

/**
 * Publish this phone's approval and receive public keys in its own registry
 * entry. The registry carries them to the holder's other phones at the next
 * sync. Keys that are not well formed are not published.
 */
export async function setHolderKeys(keys: HolderKeys): Promise<void> {
    const clean = cleanHolderKeys(keys);
    if (!clean) return;
    const d = await ensureDevice();
    if (d.holderKeys?.approvalKey === clean.approvalKey && d.holderKeys.receiveKey === clean.receiveKey) return;
    cachedDevice = { ...d, holderKeys: clean };
    await SecureStore.setItemAsync(DEVICE_KEY, JSON.stringify(cachedDevice));
    await saveLocalRegistry(upsertDevice(await localRegistry(), cachedDevice));
}

/** A phone's tag on one identity. */
export function deviceTagFor(secretB64: string, userId: string): string {
    return bytesToBase64url(hmac(sha256, base64urlToBytes(secretB64), labelled(TAG_INFO, userId)).slice(0, 16));
}

/** This phone's tag on one identity. */
export async function myDeviceTag(userId: string): Promise<string> {
    return deviceTagFor((await ensureDevice()).secret, userId);
}

/** Where a phone reads what the holder's other phones send it. */
export function relayAddressFor(secretB64: string): string {
    return bytesToBase64url(hmac(sha256, base64urlToBytes(secretB64), utf8(RELAY_ADDR_INFO)).slice(0, 16));
}

// ---------------------------------------------------------------- recovery epochs

/** An epoch's secret; epoch 0 is the seed alone (keys made before devices). */
export interface RecoveryEpoch {
    n: number;
    secret: string;
}

export async function loadEpochs(): Promise<RecoveryEpoch[]> {
    return readJson<RecoveryEpoch[]>(EPOCHS_KEY, []);
}

async function saveEpochs(epochs: RecoveryEpoch[]): Promise<void> {
    await SecureStore.setItemAsync(EPOCHS_KEY, JSON.stringify(mergeEpochs(epochs, [])));
}

function mergeEpochs(a: RecoveryEpoch[], b: RecoveryEpoch[]): RecoveryEpoch[] {
    const byN = new Map<number, RecoveryEpoch>();
    for (const e of [...a, ...b]) if (e && typeof e.n === 'number' && e.secret) byN.set(e.n, e);
    return [...byN.values()].sort((x, y) => x.n - y.n);
}

/** The newest epoch this phone knows, or null (epoch 0). */
export async function currentEpoch(): Promise<RecoveryEpoch | null> {
    const all = await loadEpochs();
    return all.length ? all[all.length - 1] : null;
}

// ---------------------------------------------------------------- registry

export interface RegistryIdentity {
    rpId: string;
    /** The IdP's user id. */
    userHandle: string;
    /** The epoch its recovery key is on (0: the seed alone). */
    epoch: number;
}

export interface RegistryDevice {
    id: string;
    name: string;
    createdAt: number;
    secret: string;
    /** Its device_id in the holder record, when it is enrolled there. */
    holderDeviceId?: string;
    /** Its approval and receive public keys, which the phone itself publishes. */
    holderKeys?: HolderKeys;
}

/** The holder record as the registry carries it between the holder's phones. */
export interface RegistryHolder {
    holderId: string;
    statements: SignedStatement[];
}

export interface Registry {
    identities: RegistryIdentity[];
    devices: RegistryDevice[];
    /** Ids of revoked phones, so a stale copy cannot bring one back. */
    revoked: string[];
    epochs: RecoveryEpoch[];
    /** The holder record, when the holder has pinning on. */
    holder?: RegistryHolder;
}

export const emptyRegistry = (): Registry => ({ identities: [], devices: [], revoked: [], epochs: [] });

const HEX64 = /^[0-9a-f]{64}$/;

/** A holder record in the registry's shape, or undefined. Its statements are checked when merged. */
function cleanHolder(h: unknown): RegistryHolder | undefined {
    const holderId = (h as RegistryHolder | undefined)?.holderId;
    const statements = (h as RegistryHolder | undefined)?.statements;
    if (typeof holderId !== 'string' || !HEX64.test(holderId) || !Array.isArray(statements)) return undefined;
    const kept = statements
        .filter((s: any) => typeof s?.text === 'string' && typeof s?.signature === 'string')
        .map((s) => ({ text: s.text, signature: s.signature }));
    return kept.length ? { holderId, statements: kept } : undefined;
}

/**
 * Two copies of the holder record: `b`'s statements are put on `a`'s with the
 * record's own rules, so the head only moves to a line that extends or
 * out-ranks `a`'s, and statements that do not hold are dropped. A record of
 * another holder is not taken: `a` stays.
 */
function mergeHolder(a: RegistryHolder | undefined, b: RegistryHolder | undefined): RegistryHolder | undefined {
    const x = cleanHolder(a);
    const y = cleanHolder(b);
    if (!x || !y) return x ?? y;
    if (x.holderId !== y.holderId) return x;
    const known = new Set(x.statements.map((s) => s.text));
    if (y.statements.every((s) => known.has(s.text))) return x;
    try {
        const head = resolveRecord(x.holderId, x.statements).state?.head ?? '';
        const put = putStatements(x.holderId, { holderId: x.holderId, statements: x.statements, head }, y.statements);
        return { holderId: x.holderId, statements: put.record.statements };
    } catch {
        return x;
    }
}

/**
 * Combine two copies: union of everything, the newer epoch per identity,
 * revocations win. A phone's holder keys, once a copy has them, are never
 * dropped or replaced by another copy; the phone's own entry sets them
 * ({@link upsertDevice}).
 */
export function mergeRegistries(a: Registry, b: Registry): Registry {
    const revoked = [...new Set([...a.revoked, ...b.revoked])];
    const identities = new Map<string, RegistryIdentity>();
    for (const i of [...a.identities, ...b.identities]) {
        const prev = identities.get(i.userHandle);
        if (!prev || i.epoch > prev.epoch) identities.set(i.userHandle, { ...i, rpId: i.rpId || prev?.rpId || '' });
    }
    const devices = new Map<string, RegistryDevice>();
    for (const d of [...a.devices, ...b.devices]) {
        if (revoked.includes(d.id)) continue;
        const prev = devices.get(d.id);
        const holderDeviceId = d.holderDeviceId ?? prev?.holderDeviceId;
        const holderKeys = cleanHolderKeys(prev?.holderKeys) ?? cleanHolderKeys(d.holderKeys);
        const { holderKeys: _dropped, ...base } = prev ? { ...prev, name: d.name || prev.name } : d;
        devices.set(d.id, {
            ...base,
            ...(holderDeviceId ? { holderDeviceId } : {}),
            ...(holderKeys ? { holderKeys } : {}),
        });
    }
    const holder = mergeHolder(a.holder, b.holder);
    return {
        identities: [...identities.values()],
        devices: [...devices.values()].sort((x, y) => x.createdAt - y.createdAt),
        revoked,
        epochs: mergeEpochs(a.epochs, b.epochs),
        ...(holder ? { holder } : {}),
    };
}

function sameRegistry(a: Registry, b: Registry): boolean {
    const norm = (r: Registry) =>
        JSON.stringify({
            i: [...r.identities].sort((x, y) => x.userHandle.localeCompare(y.userHandle)),
            d: r.devices,
            r: [...r.revoked].sort(),
            e: r.epochs,
            h: r.holder ? [r.holder.holderId, r.holder.statements.map((s) => `${s.text}\n${s.signature}`)] : null,
        });
    return norm(a) === norm(b);
}

/** This phone's own entry: its name, its device_id in the record, and its holder keys, which no other copy overrides. */
function upsertDevice(reg: Registry, d: LocalDevice): Registry {
    const entry: RegistryDevice = { id: d.id, name: d.name, createdAt: d.createdAt, secret: d.secret };
    if (d.holderDeviceId) entry.holderDeviceId = d.holderDeviceId;
    const merged = mergeRegistries(reg, { ...emptyRegistry(), devices: [entry] });
    const keys = cleanHolderKeys(d.holderKeys);
    if (!keys) return merged;
    return { ...merged, devices: merged.devices.map((x) => (x.id === d.id ? { ...x, holderKeys: keys } : x)) };
}

export async function localRegistry(): Promise<Registry> {
    const r = await readJson<Registry | null>(REGISTRY_KEY, null);
    return r ? mergeRegistries(emptyRegistry(), r) : emptyRegistry();
}

export async function saveLocalRegistry(reg: Registry): Promise<void> {
    await SecureStore.setItemAsync(REGISTRY_KEY, JSON.stringify(reg));
    if (reg.epochs.length) await saveEpochs(mergeEpochs(await loadEpochs(), reg.epochs));
}

/** Record an identity this phone uses, on the epoch its key was registered under. */
export async function noteIdentity(rpId: string, userHandle: string, epoch: number): Promise<void> {
    const reg = await localRegistry();
    if (reg.identities.some((i) => i.userHandle === userHandle && i.epoch >= epoch)) return;
    await saveLocalRegistry(mergeRegistries(reg, { ...emptyRegistry(), identities: [{ rpId, userHandle, epoch }] }));
}

async function registryKey(): Promise<Uint8Array> {
    return hkdf(sha256, await ensureDataRoot(), undefined, utf8(REGISTRY_INFO), 32);
}

/** Encrypt the registry. Exported for tests. */
export function sealRegistry(key: Uint8Array, reg: Registry): string {
    const nonce = random(24);
    const ct = xchacha20poly1305(key, nonce, utf8(REGISTRY_AAD)).encrypt(utf8(JSON.stringify({ v: 2, ...reg })));
    const blob = new Uint8Array(1 + 24 + ct.length);
    blob[0] = REGISTRY_FORMAT;
    blob.set(nonce, 1);
    blob.set(ct, 25);
    return bytesToBase64url(blob);
}

/**
 * Decrypt the registry, or null when it does not open. Reads the identity index
 * it replaces too: its entries are identities on epoch 0.
 */
export function openRegistry(key: Uint8Array, blobB64: string): Registry | null {
    try {
        const raw = base64urlToBytes(blobB64);
        if (raw.length < 1 + 24 + 16 || (raw[0] !== REGISTRY_FORMAT && raw[0] !== LEGACY_INDEX_FORMAT)) return null;
        const pt = xchacha20poly1305(key, raw.slice(1, 25), utf8(REGISTRY_AAD)).decrypt(raw.slice(25));
        const parsed = JSON.parse(new TextDecoder().decode(pt)) as any;
        const ids = (Array.isArray(parsed.identities) ? parsed.identities : []).filter(
            (e: any) => typeof e?.rpId === 'string' && typeof e?.userHandle === 'string',
        );
        if (parsed.v === 1) {
            return { ...emptyRegistry(), identities: ids.map((e: any) => ({ rpId: e.rpId, userHandle: e.userHandle, epoch: 0 })) };
        }
        if (parsed.v !== 2) return null;
        return mergeRegistries(emptyRegistry(), {
            identities: ids.map((e: any) => ({ rpId: e.rpId, userHandle: e.userHandle, epoch: Number(e.epoch) || 0 })),
            devices: (parsed.devices ?? []).filter((d: any) => d?.id && d?.secret),
            revoked: (parsed.revoked ?? []).filter((x: any) => typeof x === 'string'),
            epochs: (parsed.epochs ?? []).filter((e: any) => typeof e?.n === 'number' && e?.secret),
            holder: cleanHolder(parsed.holder),
        });
    } catch {
        return null;
    }
}

function mainSession(): string | null {
    const a = useAuthStore.getState().privasysId;
    return a?.sessionToken && Date.now() < a.sessionExpiresAt ? a.sessionToken : null;
}

/** The main account's session when one is open, for a sync that must not ask for Face ID. */
export function registrySession(): string | null {
    return mainSession();
}

async function fetchRemote(session: string): Promise<{ reg: Registry | null; version: number }> {
    const res = await fetch(`${IDP_BASE}/recovery/identity-index`, { headers: { Authorization: `Bearer wallet:${session}` } });
    if (res.status === 404) return { reg: null, version: 0 };
    if (!res.ok) throw new Error(`the registry could not be read (HTTP ${res.status})`);
    const body = (await res.json()) as { blob: string; version?: number };
    const reg = openRegistry(await registryKey(), body.blob);
    if (!reg) throw new Error('the registry did not open with this data root');
    return { reg, version: body.version ?? 0 };
}

/** The devices the stored registry lists, read without writing anything; null
 *  when none is stored yet. */
export async function remoteDevices(session: string): Promise<RegistryDevice[] | null> {
    const { reg } = await fetchRemote(session);
    return reg?.devices ?? null;
}

/** Whether a typed code is the pairing code: its digits, spaces or not. */
export function sameCode(typed: string, code: string): boolean {
    const digits = (s: string) => s.replace(/\D/g, '');
    return digits(typed).length === 6 && digits(typed) === digits(code);
}

/**
 * Bring this phone's registry and the stored one together, and store the merge
 * when it adds anything. Uses the main account's session only if one is open,
 * unless `session` is given: this never asks for Face ID. Returns the merged
 * registry, or the local one when nothing could be reached.
 */
export async function syncRegistry(session: string | null = mainSession()): Promise<Registry> {
    if (isDemo()) return demo().syncRegistry();
    let local = await localRegistry();
    const me = useProfileStore.getState().profile ? await ensureDevice() : null;
    if (me) local = upsertDevice(local, me);
    // This phone's copy of the holder record travels with the registry, so a
    // statement signed here reaches the holder's other phones.
    const held = await loadHolderRecord();
    if (held) local = { ...local, holder: mergeHolder(held, local.holder) };
    if (!session) return local;
    for (let attempt = 0; attempt < 3; attempt++) {
        const { reg: remote, version } = await fetchRemote(session);
        let merged = remote ? keepRemoteNames(mergeRegistries(remote, local), remote) : local;
        if (me) merged = upsertDevice(merged, me);
        await saveLocalRegistry(merged);
        await SecureStore.setItemAsync(REGISTRY_VERSION_KEY, String(version));
        await adoptRegistryHolder(merged);
        if (remote && sameRegistry(merged, remote)) return merged;
        const res = await fetch(`${IDP_BASE}/recovery/identity-index`, {
            method: 'PUT',
            headers: { Authorization: `Bearer wallet:${session}`, 'Content-Type': 'application/json' },
            body: JSON.stringify({ blob: sealRegistry(await registryKey(), merged), version }),
        });
        if (res.ok) {
            const { version: next } = (await res.json()) as { version: number };
            await SecureStore.setItemAsync(REGISTRY_VERSION_KEY, String(next));
            return merged;
        }
        if (res.status !== 409) throw new Error(`the registry could not be stored (HTTP ${res.status})`);
        local = merged; // another phone wrote first: merge again
    }
    throw new Error('the registry kept changing; try again');
}

/**
 * Each phone owns its own name. The local copy merges last so this phone's name
 * wins, but its copies of the OTHER phones' names may be out of date, and must
 * not undo a rename made on that phone.
 */
function keepRemoteNames(merged: Registry, remote: Registry): Registry {
    const me = cachedDevice?.id;
    const names = new Map(remote.devices.map((d) => [d.id, d.name]));
    return {
        ...merged,
        devices: merged.devices.map((d) => (d.id !== me && names.get(d.id) ? { ...d, name: names.get(d.id)! } : d)),
    };
}

/**
 * Take the holder record the registry carries into this phone's holder store,
 * by the record's own rules: its statements are put on this phone's copy, and
 * the head only moves to a line that extends or out-ranks it. A record of
 * another holder, or one with a statement that does not hold, is not taken.
 * When the record enrols this phone by the keys it published, this phone
 * notes its device_id. A device that now approves and did not before, other
 * than this phone, is never added silently: the holder is told, and where to
 * remove it. Never throws.
 */
async function adoptRegistryHolder(reg: Registry): Promise<void> {
    if (!reg.holder) return;
    try {
        const held = await loadHolderRecord();
        if (held && held.holderId !== reg.holder.holderId) return;
        const before = held ? resolveRecord(held.holderId, held.statements).state?.devices : undefined;
        const { state } = await addStatements(reg.holder.holderId, reg.holder.statements, false, true);
        const keys = cleanHolderKeys((await ensureDevice()).holderKeys);
        const id = keys ? holderDeviceIdOf(hexToBytes(keys.approvalKey)) : undefined;
        if (id && state.devices.has(id)) await setHolderDeviceId(id);
        // Only against a record this phone held already: the first one it takes is the holder's own start.
        if (before && [...state.devices.keys()].some((d) => d !== id && !before.has(d))) {
            // Loaded here: this module also runs where the app's texts are not loaded.
            // eslint-disable-next-line @typescript-eslint/no-require-imports
            const { i18next } = require('@/i18n') as { i18next: { t: (key: string) => string } };
            notify(i18next.t('devices.approverJoined'), i18next.t('devices.approverJoinedBody'));
        }
    } catch (e: any) {
        console.warn('[devices] the holder record in the registry was not taken:', e?.message ?? e);
    }
}

/** Replace the registry outright (after a revocation), keeping the merge rules. */
export async function storeRegistry(session: string, reg: Registry): Promise<void> {
    await saveLocalRegistry(reg);
    await syncRegistry(session);
}

/** The holder's phones, this one first. */
export async function listDevices(): Promise<{ device: RegistryDevice; isThis: boolean }[]> {
    if (isDemo()) return demo().listDevices();
    const me = await ensureDevice();
    const reg = await localRegistry();
    const all = upsertDevice(reg, me).devices;
    return all
        .map((d) => ({ device: d, isThis: d.id === me.id }))
        .sort((a, b) => (a.isThis ? -1 : b.isThis ? 1 : a.device.createdAt - b.device.createdAt));
}

/** Part of Clear All Data. */
export async function clearDevicesLocalState(): Promise<void> {
    cachedDevice = null;
    for (const k of [DEVICE_KEY, EPOCHS_KEY, REGISTRY_KEY, REGISTRY_VERSION_KEY]) await SecureStore.deleteItemAsync(k);
}

// ---------------------------------------------------------------- pairing crypto

const PAIR_INFO = 'privasys-device-pairing/v1';
const PAIR_AAD = 'privasys-device-pairing';
const CODE_INFO = 'privasys-device-pairing-code/v1';

/** A fresh X25519 key pair for one pairing. */
export function pairingKeys(): { secretKey: Uint8Array; publicKey: Uint8Array } {
    const secretKey = random(32);
    return { secretKey, publicKey: x25519.getPublicKey(secretKey) };
}

function pairingKey(shared: Uint8Array, receiverPub: Uint8Array, senderPub: Uint8Array): Uint8Array {
    const salt = new Uint8Array(64);
    salt.set(receiverPub, 0);
    salt.set(senderPub, 32);
    return hkdf(sha256, shared, salt, utf8(PAIR_INFO), 32);
}

/** Seal the transfer to the new phone's key. Returns the sender's public key and the blob. */
export function sealTransfer(receiverPubB64: string, payload: unknown): { senderPub: string; blob: string } {
    const receiverPub = base64urlToBytes(receiverPubB64);
    const mine = pairingKeys();
    const key = pairingKey(x25519.getSharedSecret(mine.secretKey, receiverPub), receiverPub, mine.publicKey);
    const nonce = random(24);
    const ct = xchacha20poly1305(key, nonce, utf8(PAIR_AAD)).encrypt(utf8(JSON.stringify(payload)));
    const blob = new Uint8Array(24 + ct.length);
    blob.set(nonce, 0);
    blob.set(ct, 24);
    return { senderPub: bytesToBase64url(mine.publicKey), blob: bytesToBase64url(blob) };
}

/** Open the transfer on the new phone. Throws when it does not open. */
export function openTransfer<T>(receiverSecret: Uint8Array, senderPubB64: string, blobB64: string): T {
    const senderPub = base64urlToBytes(senderPubB64);
    const receiverPub = x25519.getPublicKey(receiverSecret);
    const key = pairingKey(x25519.getSharedSecret(receiverSecret, senderPub), receiverPub, senderPub);
    const raw = base64urlToBytes(blobB64);
    const pt = xchacha20poly1305(key, raw.slice(0, 24), utf8(PAIR_AAD)).decrypt(raw.slice(24));
    return JSON.parse(new TextDecoder().decode(pt)) as T;
}

/**
 * The six digits both phones show, so the holder can see that the phone that
 * sent is the one in their hand.
 */
export function pairingCode(receiverPubB64: string, senderPubB64: string): string {
    const d = sha256(labelled(CODE_INFO, receiverPubB64, senderPubB64));
    const n = ((d[0] << 24) | (d[1] << 16) | (d[2] << 8) | d[3]) >>> 0;
    return String(n % 1_000_000).padStart(6, '0').replace(/^(\d{3})(\d{3})$/, '$1 $2');
}

// Pairing v2: the new phone's key is an X-Wing key (HPKE profile: X-Wing,
// HKDF-SHA256, AES-256-GCM, base mode), held by the native module behind a
// handle for the one pairing. The QR code carries the slot and the full
// SHA-256 of the key (1216 bytes is too large for a QR code that scans
// reliably); the old phone fetches the key from the slot and refuses it unless
// the hash matches, so privasys.id cannot swap it.

const PAIR_INFO_V2 = 'privasys-device-pairing/v2';
const CODE_INFO_V2 = 'privasys-device-pairing-code/v2';
/** An X-Wing public key and encapsulation, in bytes. */
export const XWING_PK_LEN = 1216;
export const XWING_ENC_LEN = 1120;

/** The associated data of a v2 transfer: the slot, then SHA-256 of the key. */
function pairingAadV2(slot: string, pk: Uint8Array): Uint8Array {
    return join(utf8(slot), sha256(pk));
}

/** Seal the transfer to the new phone's X-Wing key: enc || ct. */
export function sealTransferV2(slot: string, pk: Uint8Array, payload: unknown): Uint8Array {
    return xwing.seal(pk, utf8(PAIR_INFO_V2), pairingAadV2(slot, pk), utf8(JSON.stringify(payload)));
}

/** Open a v2 transfer with the key the native module holds. Throws when it does not open. */
export function openTransferV2<T>(handle: string, slot: string, pk: Uint8Array, sealed: Uint8Array): T {
    const pt = xwing.open(handle, sealed, utf8(PAIR_INFO_V2), pairingAadV2(slot, pk));
    return JSON.parse(new TextDecoder().decode(pt)) as T;
}

/**
 * The six digits both phones show in v2: SHA-256 over the label, a zero byte,
 * the key and the encapsulation. With a KEM the sender has no key of its own
 * to show, so this is what tells the holder the wallet that arrived is the
 * one their old phone sealed.
 */
export function pairingCodeV2(pk: Uint8Array, enc: Uint8Array): string {
    const d = sha256(join(join(utf8(CODE_INFO_V2), new Uint8Array([0])), join(pk, enc)));
    const n = ((d[0] << 24) | (d[1] << 16) | (d[2] << 8) | d[3]) >>> 0;
    return String(n % 1_000_000).padStart(6, '0').replace(/^(\d{3})(\d{3})$/, '$1 $2');
}

/** Whether a key fetched from the slot is the one the QR code names. */
export function keyMatchesHash(pk: Uint8Array, hashB64: string): boolean {
    if (pk.length !== XWING_PK_LEN) return false;
    const want = base64urlToBytes(hashB64);
    const got = sha256(pk);
    if (want.length !== got.length) return false;
    let diff = 0;
    for (let i = 0; i < got.length; i++) diff |= got[i] ^ want[i];
    return diff === 0;
}

/**
 * The new phone's approval and receive public keys (base64url, SEC1
 * uncompressed P-256), which the old phone pins in the holder record when the
 * holder has one.
 */
export interface PairingHolderKeys {
    approvalKey: string;
    receiveKey: string;
}

const SEC1_P256_B64U = /^[A-Za-z0-9_-]{87}$/;

/**
 * The link the new phone's QR code carries; with its holder keys when it
 * could make them. Version 1 carries the X25519 key (k); version 2 the
 * SHA-256 of the X-Wing key (h).
 */
export function pairingLink(slot: string, key: string, holderKeys?: PairingHolderKeys | null, v: 1 | 2 = 1): string {
    const base =
        v === 2
            ? `privasys-wallet://pair?v=2&s=${encodeURIComponent(slot)}&h=${encodeURIComponent(key)}`
            : `privasys-wallet://pair?s=${encodeURIComponent(slot)}&k=${encodeURIComponent(key)}`;
    return holderKeys ? `${base}&a=${encodeURIComponent(holderKeys.approvalKey)}&r=${encodeURIComponent(holderKeys.receiveKey)}` : base;
}

/** The holder keys as route parameters, when there are any. */
export function holderKeyParams(keys: PairingHolderKeys | undefined): { a?: string; r?: string } {
    return keys ? { a: keys.approvalKey, r: keys.receiveKey } : {};
}

/** A parsed pairing link: `key` is the X25519 key (v1) or the X-Wing key's SHA-256 (v2). */
export interface PairingLink {
    slot: string;
    key: string;
    v?: 2;
    holderKeys?: PairingHolderKeys;
}

/**
 * Parse a pairing link, or null. Holder keys that are not both well formed
 * are left out. A link names one version: v=2 with h, or no v with k.
 */
export function parsePairingLink(text: string): PairingLink | null {
    const m = /^privasys-wallet:\/\/pair\?(.*)$/.exec(text.trim());
    if (!m) return null;
    const q = new URLSearchParams(m[1]);
    const slot = q.get('s');
    const version = q.get('v');
    if (version !== null && version !== '2') return null;
    const key = version === '2' ? (q.has('k') ? null : q.get('h')) : q.has('h') ? null : q.get('k');
    if (!slot || !key || !/^[A-Za-z0-9_-]{16,64}$/.test(slot) || !/^[A-Za-z0-9_-]{43}$/.test(key)) return null;
    const link: PairingLink = version === '2' ? { slot, key, v: 2 } : { slot, key };
    const a = q.get('a');
    const r = q.get('r');
    if (a && r && SEC1_P256_B64U.test(a) && SEC1_P256_B64U.test(r) && a !== r) {
        link.holderKeys = { approvalKey: a, receiveKey: r };
    }
    return link;
}

const CHECK_INFO = 'privasys-device-pairing-check/v1';

/**
 * The code a new device shows under its QR code, and that the holder types on
 * the device that sends before anything is sent: six digits of the whole
 * link. A code or link that is not the one on the device in the holder's
 * hand gives another code, and nothing goes.
 */
export function pairingCheckCode(link: string): string {
    const d = sha256(labelled(CHECK_INFO, link));
    const n = ((d[0] << 24) | (d[1] << 16) | (d[2] << 8) | d[3]) >>> 0;
    return String(n % 1_000_000).padStart(6, '0').replace(/^(\d{3})(\d{3})$/, '$1 $2');
}

/** The link a parsed pairing link was read from, as the new device writes it. */
export function linkText(link: PairingLink): string {
    return pairingLink(link.slot, link.key, link.holderKeys ?? null, link.v ?? 1);
}

/** A pairing link's route parameters (scan → pair → device-send). */
export function pairingParams(link: PairingLink): Record<string, string> {
    return { s: link.slot, k: link.key, ...(link.v === 2 ? { v: '2' } : {}), ...holderKeyParams(link.holderKeys) };
}

/** The pairing link back from route parameters, checked as the link itself is. */
export function pairingFromParams(params: { s?: unknown; k?: unknown; v?: unknown; a?: unknown; r?: unknown }): PairingLink | null {
    const v = String(params.v ?? '') === '2' ? 2 : 1;
    const holderKeys = params.a && params.r ? { approvalKey: String(params.a), receiveKey: String(params.r) } : null;
    return parsePairingLink(pairingLink(String(params.s ?? ''), String(params.k ?? ''), holderKeys, v));
}

// ---------------------------------------------------------------- signatures

/** Domain-separated messages for an identity's recovery key. Must match the IdP. */
export function enrolMessage(userId: string, challenge: Uint8Array): Uint8Array {
    return join(utf8('privasys-identity-enrol/v1\x00' + userId + '\x00'), challenge);
}

export function revokeMessage(userId: string, challenge: Uint8Array, deviceTag: string, newPublicKeyB64: string): Uint8Array {
    return join(join(utf8('privasys-identity-revoke/v1\x00' + userId + '\x00'), challenge), utf8('\x00' + deviceTag + '\x00' + newPublicKeyB64));
}

function join(a: Uint8Array, b: Uint8Array): Uint8Array {
    const out = new Uint8Array(a.length + b.length);
    out.set(a, 0);
    out.set(b, a.length);
    return out;
}

export function signWith(secretKey: Uint8Array, msg: Uint8Array): string {
    return bytesToBase64url(ed25519.sign(msg, secretKey));
}

/** The IdP's user id for the main account slot (which has held the raw 32-hex form too). */
export function mainAccountUserId(slotUserId: string): string {
    return /^[0-9a-f]{32}$/.test(slotUserId) ? bytesToBase64url(utf8(slotUserId)) : slotUserId;
}
