// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * "Clear All Data" — the single place that erases this device's wallet.
 *
 * The screen's own promise is the specification: it removes the profile,
 * credentials, trusted apps "and everything else stored on this device". That
 * had drifted into a hand-written list inside the Profile screen's Alert
 * handler, and the list was incomplete: live relay sessions, session traces,
 * consent history, dependency approvals, Drive share requests, the
 * first-connect flag, the recovery-phrase acknowledgement, the KYC records, the
 * Wallet Instance Attestation, the platform token and the notification-sealing
 * key all survived a wipe. A cleared wallet therefore came back believing its
 * recovery phrase was already saved and still holding passport-derived
 * credentials belonging to the previous identity (reported 2026-08-26).
 *
 * Every persisted store now exposes `clearAll()`, every service that owns a
 * SecureStore key exposes a clear, and this function calls all of them. The
 * test in `__tests__/wipe.test.ts` fails when a new persisted key appears
 * without a corresponding clear, so the list cannot silently rot again.
 *
 * Hardware keys go too, and this is the ONLY place that deletes them.
 *
 * They used to survive, on the reasoning that the next identity could re-use
 * them. Two things were wrong with that. A biometric-gated key dies when the
 * phone's fingerprint or face enrolment changes, and since nothing replaced it,
 * every identity created afterwards inherited a key that could not sign: on one
 * tester's iPhone that made the identity verifier permanently unreachable. And
 * the device key's public half travels in the WIA's `cnf.jwk`, which the IdP
 * sees at every enrolment, so two identities created on one phone shared an
 * identifier at exactly the layer designed to be subject-less (2026-08-27).
 *
 * Deleting them here, and only here, means a wipe yields a genuinely new
 * profile, and no failure anywhere else can decide on the user's behalf that
 * their signing key should be destroyed.
 *
 * What deliberately survives:
 *
 *   - The app-language override (see `useSettingsStore.clearAll`).
 *   - The push token, which is device-scoped and unaffected by a wipe. The
 *     device's id and secret do not survive (`clearDevicesLocalState`), nor
 *     the push-binding key derived from that secret.
 *   - The attribute value-set cache, which holds no personal data.
 */

import { clearAccountDeletionLocalState } from '@/services/account-deletion';
import { clearPasskeyRoot } from '@/services/website-passkeys';
import { deleteDeviceKey } from '@/services/did';
import { clearKycRecords } from '@/services/kyc';
import { clearRetiredArtefacts } from '@/services/retired-artefacts';
import { clearGrantsIndexLocalState } from '@/services/grants-index';
import { clearDeviceFlowsLocalState } from '@/services/device-flows';
import { clearDeviceSyncLocalState } from '@/services/device-sync';
import { clearDevicesLocalState } from '@/services/devices';
import { clearPushKeys } from '@/services/push-key';
import { clearHolderLocalState, loadHolderAliases } from '@/services/holder-store';
import { clearIdentitiesLocalState } from '@/services/identities';
import { clearProfileBackupLocalState } from '@/services/profile-backup';
import { clearKeptSetups } from '@/services/setup-keep';
import { clearPushBindLocalState } from '@/services/push-bind';
import { clearPushPruneLocalState } from '@/services/push-prune';
import { clearPlatformToken } from '@/services/platform-token';
import { RECOVERY_STATE_KEY } from '@/services/recovery-api';
import { forgetRetiredSealKey } from '@/services/notify-seal';
import { clearSovereignLocalState } from '@/services/sovereign';
import { clearWia } from '@/services/wia';
import { wipeStore } from '@/services/credential-store';
import { clearCredentialResetLocalState } from '@/services/credential-reset';
import { useAuthStore } from '@/stores/auth';
import { useConsentStore } from '@/stores/consent';
import { useCapabilitiesStore } from '@/stores/capabilities';
import { useDependencyApprovalsStore } from '@/stores/dependency-approvals';
import { useDriveNotificationsStore } from '@/stores/drive-notifications';
import { useProfileStore } from '@/stores/profile';
import { useServiceSessionsStore } from '@/stores/service-sessions';
import { useSessionsStore } from '@/stores/sessions';
import { useSettingsStore } from '@/stores/settings';
import { useTrustedAppsStore } from '@/stores/trusted-apps';
import { useVaultApprovalsStore } from '@/stores/vaultApprovals';
import { usePendingSignInsStore } from '@/stores/pendingSignIns';
import { useAppMessagesStore } from '@/stores/app-messages';
import { useCapabilityAsksStore } from '@/stores/capability-asks';
import { useGuardianRequestsStore } from '@/stores/guardian-requests';
import { useNotifyMutesStore } from '@/stores/notify-mutes';
import { clearLogs } from '@/utils/logs';
import * as SecureStore from '@/utils/storage';

import * as NativeKeys from '../../modules/native-keys/src/index';

/**
 * Erase every trace of the current identity from this device.
 *
 * Awaitable, and the caller MUST await it before offering to set a wallet up
 * again: the sovereign root and the stashed recovered seed are deleted
 * asynchronously, and a setup that raced the deletion could pick the previous
 * identity's pairwise seed back up and silently resurrect it.
 *
 * Individually best-effort. One failing SecureStore delete must not abandon the
 * wipe half-done, so failures are logged and the rest still runs.
 */
export async function wipeWallet(): Promise<void> {
    // Read before anything is cleared: each credential names the hardware key
    // it registered, and once the store is empty those aliases are unrecoverable
    // and their keys would sit in the keychain for ever.
    const authBefore = useAuthStore.getState();
    // The main account's passkey lives in its own slot, outside credentials[],
    // and its hardware key was left behind until this was added.
    const credentialKeyAliases = [
        ...new Set(
            [...authBefore.credentials.map((c) => c.keyAlias), authBefore.privasysId?.keyAlias ?? '']
                .filter(Boolean),
        ),
    ];
    // This phone's approval and receive keys, pinned in the holder record:
    // their aliases are kept beside the record, which the wipe clears too.
    const holderAliases = await loadHolderAliases().catch(() => null);

    // In-memory stores first: they are synchronous, so the UI drops to its
    // empty state immediately rather than after the storage round-trips.
    useAuthStore.getState().clearAll();
    useProfileStore.getState().clearProfile();
    useTrustedAppsStore.getState().clearAll();
    useSessionsStore.getState().clearAll();
    useServiceSessionsStore.getState().clearAll();
    useConsentStore.getState().clearAll();
    useDependencyApprovalsStore.getState().clearAll();
    // Advisory records of what this holder granted to which app. The
    // capabilities themselves live at the resource services and are revoked
    // there; a wipe must not leave the next identity on this device reading
    // the last one's list of who could reach their files.
    useCapabilitiesStore.getState().clearAll();
    useDriveNotificationsStore.getState().clearAll();
    useVaultApprovalsStore.getState().clearAll();
    usePendingSignInsStore.getState().clearAll();
    useCapabilityAsksStore.getState().clearAll();
    useAppMessagesStore.getState().clearAll();
    useGuardianRequestsStore.getState().clearAll();
    // Which apps were silenced is a preference about the last identity's
    // apps; the next one starts hearing from everything.
    useNotifyMutesStore.getState().clearAll();
    useSettingsStore.getState().clearAll();
    clearPushBindLocalState();
    // The log, kept on disk across restarts, can name the last identity's
    // details (an email in a disclosure, an app it signed in to).
    clearLogs();

    await Promise.all([
        settle('sovereign state', clearSovereignLocalState()),
        settle('grants index', clearGrantsIndexLocalState()),
        settle('identities', clearIdentitiesLocalState()),
        settle('devices', clearDevicesLocalState()),
        // This phone's push keys, the native module's kept copies included.
        settle('push keys', clearPushKeys()),
        // When this phone last dropped stale push registrations.
        settle('push prune', clearPushPruneLocalState()),
        // The holder record and this phone's place in it. Neither the phrase
        // nor its root is ever stored, so there is nothing more of them here.
        settle('holder record', clearHolderLocalState()),
        settle('device sync', clearDeviceSyncLocalState()),
        settle('device flows', clearDeviceFlowsLocalState()),
        settle('account deletion', clearAccountDeletionLocalState()),
        // The passkey provider's root for website passkeys backed up to the
        // holder's devices: without it this device can no longer derive them.
        settle('website passkey root', clearPasskeyRoot()),
        // The automatic copy of the profile goes too: the phone's own backup
        // must not carry the last identity's details to the next one.
        settle('profile backup', clearProfileBackupLocalState()),
        settle('KYC records', clearKycRecords()),
        // Which proofs and ID receipts the verifiers no longer accept.
        settle('retired artefacts', clearRetiredArtefacts()),
        settle('wallet instance attestation', clearWia()),
        // Verifier credentials: their files and the store key.
        settle('credential store', wipeStore()),
        settle('credential holder keys', clearCredentialResetLocalState()),
        settle('platform token', clearPlatformToken()),
        settle('recovery state', SecureStore.deleteItemAsync(RECOVERY_STATE_KEY)),
        settle('retired notification key', forgetRetiredSealKey()),
        // The details the holder typed for resource services (a mailbox
        // password), kept for re-supply. The next identity must not inherit
        // them.
        settle('kept setup details', clearKeptSetups()),
        // The device signing key: root of the device DID and of every holder
        // proof. First-run setup mints a fresh one, so the next identity starts
        // with a key this device has never used before.
        settle('device key', deleteDeviceKey()),
        ...credentialKeyAliases.map((alias) =>
            settle(`credential key ${alias}`, NativeKeys.deleteKey(alias)),
        ),
        ...(holderAliases
            ? [
                  settle('approval key', NativeKeys.deleteKey(holderAliases.approval, 'approval')),
                  settle('receive key', NativeKeys.deleteKey(holderAliases.receive, 'receive')),
              ]
            : []),
    ]);
}

async function settle(what: string, p: Promise<unknown>): Promise<void> {
    try {
        await p;
    } catch (e) {
        console.warn(`[wipe] could not clear ${what}:`, e instanceof Error ? e.message : e);
    }
}
