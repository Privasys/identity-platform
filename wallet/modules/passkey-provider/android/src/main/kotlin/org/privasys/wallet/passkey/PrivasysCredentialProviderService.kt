// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

package org.privasys.wallet.passkey

import android.os.Build
import android.os.CancellationSignal
import android.os.OutcomeReceiver
import androidx.annotation.RequiresApi
import androidx.credentials.exceptions.ClearCredentialException
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.CreateCredentialUnknownException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.exceptions.GetCredentialUnknownException
import androidx.credentials.provider.BeginCreateCredentialRequest
import androidx.credentials.provider.BeginCreateCredentialResponse
import androidx.credentials.provider.BeginGetCredentialRequest
import androidx.credentials.provider.BeginGetCredentialResponse
import androidx.credentials.provider.CreateEntry
import androidx.credentials.provider.CredentialEntry
import androidx.credentials.provider.CredentialProviderService
import androidx.credentials.provider.PublicKeyCredentialEntry
import androidx.credentials.provider.ProviderClearCredentialStateRequest
import org.json.JSONObject

/**
 * Privasys Wallet Credential Provider Service.
 *
 * Android 14+ asks it which passkeys the wallet offers when a website or app
 * calls `navigator.credentials.create()` or `get()`. It answers with entries
 * only; choosing one opens PasskeyActivity, which verifies the relying party
 * (over RA-TLS for a Privasys enclave), asks the holder, and makes or signs
 * with the passkey.
 */
@RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE) // API 34 (Android 14)
class PrivasysCredentialProviderService : CredentialProviderService() {

    // ─── Registration ──────────────────────────────────────────────────

    override fun onBeginCreateCredentialRequest(
        request: BeginCreateCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginCreateCredentialResponse, CreateCredentialException>
    ) {
        try {
            val createEntries = listOf(
                CreateEntry.Builder(
                    "Privasys Wallet",
                    android.app.PendingIntent.getActivity(
                        applicationContext, 0,
                        android.content.Intent(applicationContext, PasskeyActivity::class.java).apply {
                            putExtra(PasskeyActivity.EXTRA_ACTION, PasskeyActivity.ACTION_CREATE)
                        },
                        android.app.PendingIntent.FLAG_MUTABLE or android.app.PendingIntent.FLAG_UPDATE_CURRENT
                    )
                ).build()
            )

            callback.onResult(
                BeginCreateCredentialResponse.Builder()
                    .setCreateEntries(createEntries)
                    .build()
            )
        } catch (e: Exception) {
            callback.onError(
                CreateCredentialUnknownException(e.message)
            )
        }
    }

    // ─── Assertion ─────────────────────────────────────────────────────

    override fun onBeginGetCredentialRequest(
        request: BeginGetCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginGetCredentialResponse, GetCredentialException>
    ) {
        try {
            val records = PasskeyStore.list(applicationContext)

            if (records.isEmpty()) {
                callback.onError(
                    GetCredentialUnknownException("No stored credentials")
                )
                return
            }

            // Without the root a synced passkey cannot be derived, so offering
            // it would only lead to a failed sign-in.
            val hasRoot = PasskeyRootStore.exists(applicationContext)

            val entries = mutableListOf<CredentialEntry>()
            for (record in records) {
                try {
                    val rpId = record.rpId
                    if (record.kind == PasskeyRecord.KIND_SYNCED && !hasRoot) continue
                    val beginOption = request.beginGetCredentialOptions
                        .filterIsInstance<androidx.credentials.provider.BeginGetPublicKeyCredentialOption>()
                        .firstOrNull() ?: continue
                    // Only surface credentials for the RP actually being asked
                    // about — offering every stored passkey for every site both
                    // confuses the picker and leaks which RPs the user holds
                    // credentials for.
                    val requestedRpId = try {
                        JSONObject(beginOption.requestJson).optString("rpId", "")
                    } catch (_: Exception) {
                        ""
                    }
                    if (requestedRpId.isNotEmpty() && requestedRpId != rpId) continue
                    entries.add(
                        PublicKeyCredentialEntry.Builder(
                            applicationContext,
                            // The account name tells two passkeys for one site apart; a site may send none.
                            record.userName.ifEmpty { rpId },
                            android.app.PendingIntent.getActivity(
                                applicationContext, entries.size,
                                android.content.Intent(applicationContext, PasskeyActivity::class.java).apply {
                                    putExtra(PasskeyActivity.EXTRA_ACTION, PasskeyActivity.ACTION_GET)
                                    putExtra("rpId", rpId)
                                    putExtra("credentialId", record.credentialId)
                                },
                                android.app.PendingIntent.FLAG_MUTABLE or android.app.PendingIntent.FLAG_UPDATE_CURRENT
                            ),
                            beginOption
                        ).build()
                    )
                } catch (_: Exception) {
                    // Skip malformed entries
                }
            }

            callback.onResult(
                BeginGetCredentialResponse.Builder()
                    .setCredentialEntries(entries)
                    .build()
            )
        } catch (e: Exception) {
            callback.onError(
                GetCredentialUnknownException(e.message)
            )
        }
    }

    // ─── Clear State ───────────────────────────────────────────────────

    override fun onClearCredentialStateRequest(
        request: ProviderClearCredentialStateRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<Void?, ClearCredentialException>
    ) {
        // Any app calls clearCredentialState when its user signs out. It asks
        // the provider to forget session state (a remembered choice, say), not
        // to destroy credentials: deleting every passkey here would wipe the
        // holder's passkeys for all websites whenever any one app signed out.
        // We keep no such session state, so there is nothing to clear.
        // Passkeys are removed only through deleteWebsitePasskey or the
        // wallet's wipe.
        callback.onResult(null)
    }
}
