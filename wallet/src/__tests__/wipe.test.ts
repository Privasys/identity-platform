// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * "Clear All Data" must actually clear all data.
 *
 * The wipe used to be a hand-written list of store calls inside the Profile
 * screen's Alert handler, and it had fallen behind the wallet: sessions,
 * session traces, consent history, dependency approvals, Drive share requests,
 * the first-connect flag, the recovery-phrase acknowledgement, the KYC records,
 * the Wallet Instance Attestation, the platform token and the
 * notification-sealing key all survived it (2026-08-26).
 *
 * Two tests guard it. The behavioural one fills every store, wipes, and asserts
 * they are empty. The source-level one greps the tree for SecureStore keys and
 * fails when one appears that `wipe.ts` does not account for — so the next
 * feature to persist something cannot quietly reintroduce the bug.
 */

const storage: Record<string, string> = {};

jest.mock('@/utils/storage', () => ({
    getItemAsync: jest.fn(async (key: string) => storage[key] ?? null),
    setItemAsync: jest.fn(async (key: string, value: string) => {
        storage[key] = value;
    }),
    deleteItemAsync: jest.fn(async (key: string) => {
        delete storage[key];
    }),
}));

// The wipe pulls in kyc.ts, wia.ts and platform-token.ts, which reach through
// to native modules at import time. Only their clear functions matter here, so
// stub each to delete the key it owns — which is exactly the contract wipe.ts
// relies on.
const mockClearLogs = jest.fn();
jest.mock('@/utils/logs', () => ({ clearLogs: () => mockClearLogs() }));
jest.mock('@/services/kyc', () => ({
    clearKycRecords: jest.fn(async () => {
        delete storage['privasys.kyc.records'];
    }),
}));
jest.mock('@/services/wia', () => ({
    clearWia: jest.fn(async () => {
        delete storage['privasys.wia'];
    }),
}));
jest.mock('@/services/platform-token', () => ({
    clearPlatformToken: jest.fn(async () => {
        delete storage['privasys.platform-token'];
    }),
}));
jest.mock('@/services/grants-index', () => ({
    clearGrantsIndexLocalState: jest.fn(async () => {
        delete storage['privasys.grants-index.synced'];
    }),
}));
// The automatic profile copy is a file the phone's own backup carries; the
// next identity on this device must not inherit it.
const mockClearProfileBackup = jest.fn(async () => undefined);
const mockWipeStore = jest.fn(async () => undefined);
jest.mock('@/services/credential-store', () => ({ wipeStore: () => mockWipeStore() }));
const mockClearHolderKeys = jest.fn(async () => undefined);
jest.mock('@/services/credential-reset', () => ({ clearCredentialResetLocalState: () => mockClearHolderKeys() }));
jest.mock('@/services/profile-backup', () => ({
    clearProfileBackupLocalState: () => mockClearProfileBackup(),
}));
// The pending after-recovery securing is this wallet's, and pulls in the whole
// sign-in stack; its one key is cleared like any other.
const mockClearDeviceFlows = jest.fn(async () => undefined);
jest.mock('@/services/device-flows', () => ({
    clearDeviceFlowsLocalState: () => mockClearDeviceFlows(),
}));
// A pending account deletion and its marks still to send are this wallet's;
// the module pulls in the sign-in stack, so it is mocked like device-flows.
const mockClearAccountDeletion = jest.fn(async () => undefined);
jest.mock('@/services/account-deletion', () => ({
    clearAccountDeletionLocalState: () => mockClearAccountDeletion(),
}));

// Hardware keys live outside SecureStore, so they get their own ledger.
const mockHardwareKeys = new Set<string>();
jest.mock('../../modules/native-keys/src/index', () => ({
    deleteKey: jest.fn(async (alias: string) => {
        mockHardwareKeys.delete(alias);
    }),
    sign: jest.fn(),
    generateKey: jest.fn(),
    getPublicKey: jest.fn(),
    keyExists: jest.fn(async () => true),
}));

// sovereign.ts is exercised for real (it owns two of the keys the wipe must
// clear), so give it the same test-only randomness sovereign.test.ts uses.
jest.mock('expo-crypto', () => ({
    getRandomBytes: jest.fn((n: number) => new Uint8Array(n)),
    getRandomBytesAsync: jest.fn(async (n: number) => new Uint8Array(n)),
}));

// The vault-approvals store holds nothing on disk (its pendings expire
// server-side in minutes), so it is out of scope for a storage wipe. It is
// stubbed rather than loaded because its API client drags in the FIDO2 stack
// and, through it, the whole React Native runtime.
jest.mock('@/stores/vaultApprovals', () => {
    const state = { knownOps: [] as string[], pending: [] as unknown[], clearAll: jest.fn() };
    return { useVaultApprovalsStore: { getState: () => state } };
});

// Sign-ins kept for Access: in memory only. Stubbed, its expiry rule comes
// from the notification service, which loads React Native.
jest.mock('@/stores/pendingSignIns', () => {
    const state = { pending: [] as unknown[], clearAll: jest.fn() };
    return { usePendingSignInsStore: { getState: () => state } };
});

// Open access requests: in memory only, refilled from the IdP. Stubbed for the
// same reason, its token helper pulls in the FIDO2 stack.
jest.mock('@/stores/capability-asks', () => {
    const state = { asks: [] as unknown[], clearAll: jest.fn() };
    return { useCapabilityAsksStore: { getState: () => state } };
});

// Recovery requests waiting on a guardian: in memory only, refilled from the
// IdP, and its API module is not under test here.
jest.mock('@/stores/guardian-requests', () => {
    const state = { requests: [] as unknown[], heard: false, clearAll: jest.fn() };
    return { useGuardianRequestsStore: { getState: () => state } };
});

import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';

import { wipeWallet } from '@/services/wipe';
import { useAuthStore } from '@/stores/auth';
import { useConsentStore } from '@/stores/consent';
import { useDependencyApprovalsStore } from '@/stores/dependency-approvals';
import { useDriveNotificationsStore } from '@/stores/drive-notifications';
import { useProfileStore } from '@/stores/profile';
import { useServiceSessionsStore } from '@/stores/service-sessions';
import { useSessionsStore } from '@/stores/sessions';
import { useSettingsStore } from '@/stores/settings';
import { useTrustedAppsStore } from '@/stores/trusted-apps';

describe('wipeWallet', () => {
    it('empties every store the wallet persists', async () => {
        useAuthStore.getState().setOnboarded();
        useAuthStore.getState().addCredential({
            credentialId: 'cred-1',
            rpId: 'privasys.id',
            keyAlias: 'alias-1',
            userHandle: 'user-1',
            createdAt: 1,
        } as never);
        useAuthStore.getState().setRecoveryPhraseSaved(true);
        useProfileStore.getState().createProfile({
            displayName: 'Test',
            email: '',
            avatarUri: '',
            locale: 'en-GB',
            did: 'did:key:zTest',
            canonicalDid: 'did:web:privasys.id:u:test',
            pairwiseSeed: 'ff'.repeat(32),
            linkedProviders: [],
            attributes: [],
        } as never);
        useTrustedAppsStore.getState().addOrUpdate({
            rpId: 'app.example.org',
            teeType: 'tdx',
            credentialId: 'cred-1',
        } as never);
        useSessionsStore.getState().add({
            sessionId: 'sess-1',
            expiresAt: Date.now() + 600_000,
        } as never);
        useServiceSessionsStore.getState().record({
            serviceKey: 'app.example.org',
            kind: 'connect',
            at: 1,
        } as never);
        useConsentStore.getState().addRecord({ id: 'rec-1', rpId: 'app.example.org' } as never);
        useDependencyApprovalsStore.getState().record({
            appId: 'confidential-ai',
            identity: 'tdx:11',
            decision: 'approved',
            parentRpId: 'app.example.org',
        });
        useDriveNotificationsStore.getState().addRequest(
            { requestId: 'req-1', requesterSub: 'sub-1', nodeId: 'n1', nodeName: 'f', scope: [] } as never,
            {},
        );
        useSettingsStore.getState().setSeenFirstConnect(true);
        mockHardwareKeys.add('privasys-wallet-default');
        mockHardwareKeys.add('alias-1');

        await wipeWallet();

        expect(useAuthStore.getState().credentials).toEqual([]);
        expect(useAuthStore.getState().isOnboarded).toBe(false);
        expect(useAuthStore.getState().privasysId).toBeNull();
        // The nudge that sends a cleared wallet back through the recovery-phrase
        // step. Leaving this true is what made a wiped wallet claim the phrase
        // was already saved.
        expect(useAuthStore.getState().recoveryPhraseSaved).toBe(false);
        expect(useProfileStore.getState().profile).toBeNull();
        expect(useTrustedAppsStore.getState().apps).toEqual([]);
        expect(useSessionsStore.getState().sessions).toEqual([]);
        expect(useServiceSessionsStore.getState().traces).toEqual([]);
        expect(useConsentStore.getState().records).toEqual([]);
        expect(useDependencyApprovalsStore.getState().list()).toEqual([]);
        expect(useDriveNotificationsStore.getState().requests).toEqual([]);
        expect(useDriveNotificationsStore.getState().subjects).toEqual({});
        // The explainer must play again for the first connection of the next
        // identity on this device.
        expect(useSettingsStore.getState().seenFirstConnect).toBe(false);

        // The device signing key and every credential's key. This is the ONLY
        // action allowed to delete them, so a wipe that left them behind would
        // hand the next identity a key it never generated: on one tester's
        // iPhone an inherited key the hardware had retired made the identity
        // verifier permanently unreachable, and the device key's public half
        // travels in the WIA, linking two identities on one phone.
        expect([...mockHardwareKeys]).toEqual([]);
    });

    it('leaves nothing behind in secure storage', async () => {
        storage['privasys.kyc.records'] = '[{"jti":"kyc-1"}]';
        storage['privasys.wia'] = '{"jwt":"x"}';
        storage['privasys.platform-token'] = '{"token":"x"}';
        storage['privasys.recovery-state'] = '{"requestId":"r"}';

        await wipeWallet();

        for (const key of Object.keys(storage)) {
            // Stores persist an empty shape rather than deleting their key;
            // what matters is that nothing still holds identity data.
            expect(storage[key]).not.toMatch(/kyc-1|"jwt"|"token"|requestId/);
        }
        expect(storage['privasys.kyc.records']).toBeUndefined();
        expect(storage['privasys.wia']).toBeUndefined();
        expect(storage['privasys.platform-token']).toBeUndefined();
        expect(storage['privasys.recovery-state']).toBeUndefined();
    });
});

/**
 * Every SecureStore key in the tree must be accounted for by the wipe.
 *
 * `wipe.ts` clears stores through their `clearAll()` and services through their
 * own clear functions, so this cannot compare key strings directly. What it can
 * check is ownership: a module that both DECLARES a storage key and writes to
 * it must be imported by the wipe, or be on the documented keep-list. A module
 * that writes under a key declared elsewhere (the recovery screen, which takes
 * RECOVERY_STATE_KEY from services/recovery-api) is covered through the module
 * that owns the key.
 *
 * So a new persisted key in a new file fails this test until someone decides
 * whether it should survive a wipe.
 */
describe('wipe coverage', () => {
    /** Files whose persisted state deliberately survives a wipe. */
    const EXEMPT = new Set([
        // Names the hardware, not the person; the push token beside it is
        // device-scoped and a wipe does not change it either.
        'src/hooks/useDeviceUuid.ts',
        // A cache of allowed values for profile attributes. No personal data.
        'src/services/value-sets.ts',
        // The minimum-supported-version verdict. It describes the BUILD, not the
        // person, so it is not the user's to erase; and clearing it would let a
        // wipe lift a required-update wall on a device that is offline, which is
        // the one bypass the gate exists to close.
        'src/services/app-version.ts',
        // The platforms privasys.id publishes (audience and domains). The same
        // for every holder, no personal data.
        'src/services/platforms.ts',
        // The published Enclave Vault releases GitHub confirmed (build to
        // release tag). Public, the same for every holder.
        'src/services/vault-reshare.ts',
        // The generic SecureStore/localStorage shim itself.
        'src/utils/storage.ts',
    ]);

    function sourceFiles(dir: string, out: string[] = []): string[] {
        for (const entry of readdirSync(dir)) {
            const full = join(dir, entry);
            if (statSync(full).isDirectory()) {
                if (entry !== '__tests__') sourceFiles(full, out);
            } else if (/\.tsx?$/.test(entry)) {
                out.push(full);
            }
        }
        return out;
    }

    /** `const SOMETHING_KEY = 'literal';` — a module declaring its own key. */
    const DECLARES_KEY = /const\s+\w*(?:KEY|STORE)\w*\s*(?::[^=]+)?=\s*'[^']+'/;

    it('imports every module that owns a secure-storage key', () => {
        const root = join(__dirname, '..');
        const wipeSource = readFileSync(join(root, 'services/wipe.ts'), 'utf8');

        const unaccounted: string[] = [];
        for (const file of sourceFiles(root)) {
            const rel = `src/${file.slice(root.length + 1).split('\\').join('/')}`;
            if (EXEMPT.has(rel)) continue;
            const source = readFileSync(file, 'utf8');
            if (!/setItemAsync\s*\(/.test(source)) continue;
            if (!DECLARES_KEY.test(source)) continue;

            const moduleName = rel.replace(/^src\//, '@/').replace(/\.tsx?$/, '');
            if (!wipeSource.includes(`'${moduleName}'`)) unaccounted.push(rel);
        }

        expect(unaccounted).toEqual([]);
    });
});

it('forgets a pending account deletion', async () => {
    const { wipeWallet } = require('@/services/wipe');
    mockClearAccountDeletion.mockClear();
    await wipeWallet();
    expect(mockClearAccountDeletion).toHaveBeenCalledTimes(1);
});

it('deletes the automatic profile backup', async () => {
    const { wipeWallet } = require('@/services/wipe');
    mockClearProfileBackup.mockClear();
    await wipeWallet();
    expect(mockClearProfileBackup).toHaveBeenCalledTimes(1);
});

it('forgets the push-binding key, which the deleted device secret derived', async () => {
    const pushBind = require('@/services/push-bind');
    const spy = jest.spyOn(pushBind, 'clearPushBindLocalState');
    const { wipeWallet } = require('@/services/wipe');
    await wipeWallet();
    expect(spy).toHaveBeenCalledTimes(1);
    spy.mockRestore();
});

it('deletes the log kept on disk, which can name the last identity details', async () => {
    const { wipeWallet } = require('@/services/wipe');
    mockClearLogs.mockClear();
    await wipeWallet();
    expect(mockClearLogs).toHaveBeenCalledTimes(1);
});

it('deletes the approval and receive keys and the holder record', async () => {
    storage['privasys.holder.aliases'] = JSON.stringify({ approval: 'privasys-approval-x', receive: 'privasys-receive-x' });
    storage['privasys.holder.id'] = 'ab'.repeat(32);
    storage['privasys.holder.count'] = '1';
    storage['privasys.holder.statement.0'] = '{"text":"t","signature":"s"}';
    const NativeKeys = require('../../modules/native-keys/src/index');
    NativeKeys.deleteKey.mockClear();
    const { wipeWallet } = require('@/services/wipe');
    await wipeWallet();
    expect(NativeKeys.deleteKey).toHaveBeenCalledWith('privasys-approval-x', 'approval');
    expect(NativeKeys.deleteKey).toHaveBeenCalledWith('privasys-receive-x', 'receive');
    expect(Object.keys(storage).filter((k) => k.startsWith('privasys.holder'))).toEqual([]);
});

describe('the credential store', () => {
    it('is wiped with the wallet: its files, its key and every holder key', async () => {
        mockWipeStore.mockClear();
        mockClearHolderKeys.mockClear();
        await wipeWallet();
        expect(mockWipeStore).toHaveBeenCalledTimes(1);
        expect(mockClearHolderKeys).toHaveBeenCalledTimes(1);
    });
});

describe('Sign-ins kept for Access', () => {
    it('are cleared with the wallet, so no banner from before outlives it', async () => {
        const { usePendingSignInsStore } = jest.requireMock('@/stores/pendingSignIns') as {
            usePendingSignInsStore: { getState: () => { clearAll: jest.Mock } };
        };
        usePendingSignInsStore.getState().clearAll.mockClear();
        await wipeWallet();
        expect(usePendingSignInsStore.getState().clearAll).toHaveBeenCalledTimes(1);
    });
});
