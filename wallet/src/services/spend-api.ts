// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Spend-consent API client — the IdP's `/spend/consents` endpoints.
 *
 * A spend consent is the holder's standing permission for ONE app to spend
 * their platform credits on their behalf (inference, priced tools), under a
 * monthly cap. The app is identified by its attested app id (OID 3.6, undashed
 * hex), the same identity the approval screen verified. The IdP backs each
 * consent with a session row, so withdrawing it lands on the revoked-session
 * feed every service already polls and takes effect within a minute.
 *
 * Auth: the short-lived wallet session token (`Bearer wallet:<token>`), the
 * same credential the sessions API uses.
 */

const IDP_BASE = process.env['EXPO_PUBLIC_IDP_URL'] || 'https://privasys.id';

/** 1 credit = £0.000001 (pricing-plan §4.1). */
export const CREDITS_PER_GBP = 1_000_000;

/** The monthly cap the card starts at when an app asks to spend: £5 in
 *  credits. Also the most it starts at: an app may ask for less, and only the
 *  holder raises it. */
export const DEFAULT_SPEND_CAP = 5 * CREDITS_PER_GBP;

/** Where the cap starts on the card, from what the app asked: its cap when
 *  lower than the default, the default otherwise, also when it names none (0
 *  or less). A request never starts the card above it, so a quick tap cannot
 *  consent to a cap nobody chose. */
export function startingSpendCap(ask?: { cap?: number }): number {
    const asked = ask?.cap;
    if (typeof asked !== 'number' || !Number.isFinite(asked)) return DEFAULT_SPEND_CAP;
    const cap = Math.floor(asked);
    return cap > 0 ? Math.min(cap, DEFAULT_SPEND_CAP) : DEFAULT_SPEND_CAP;
}

export interface SpendConsent {
    /** Undashed hex app id (OID 3.6), or an OIDC client id for non-enclave apps. */
    app_id: string;
    app_host?: string;
    app_name?: string;
    /** Credits per calendar month; 0 = no cap. */
    cap: number;
    /** The backing IdP session id (revocation handle). */
    sid: string;
    created_at: string;
    updated_at: string;
}

function walletAuth(walletSessionToken: string): HeadersInit {
    return { Authorization: `Bearer wallet:${walletSessionToken}` };
}

async function idpFetch<T>(path: string, init: RequestInit): Promise<T> {
    const res = await fetch(`${IDP_BASE}${path}`, {
        ...init,
        headers: { 'Content-Type': 'application/json', ...init.headers },
    });
    if (!res.ok) {
        const body = await res.json().catch(() => ({ error: res.statusText }));
        throw new Error(body.error || `Request failed: ${res.status}`);
    }
    if (res.status === 204) return undefined as T;
    return res.json() as Promise<T>;
}

/** Record (or renew) the holder's consent for `appId` to spend under `cap`
 *  credits per month (0 = no cap). Idempotent: a live consent keeps its
 *  session and only the cap moves. */
export async function grantSpendConsent(
    walletSessionToken: string,
    appId: string,
    cap: number,
    display?: { appHost?: string; appName?: string },
    /** The holder's binding of this consent to a ledger handle, signed with
     *  the identity's passkey (services/spend-binding.ts). The wallet always
     *  sends one; consents made on the web at privasys.id/account have none. */
    binding?: { ledgerHandle: string; walletSig: string },
): Promise<SpendConsent> {
    return idpFetch<SpendConsent>('/spend/consents', {
        method: 'POST',
        headers: walletAuth(walletSessionToken),
        body: JSON.stringify({
            app_id: appId,
            cap: Math.max(0, Math.floor(cap)),
            app_host: display?.appHost,
            app_name: display?.appName,
            ...(binding
                ? { ledger_handle: binding.ledgerHandle, wallet_sig: binding.walletSig }
                : {}),
        }),
    });
}

/** Withdraw the consent: the app can no longer spend for the holder. */
export async function revokeSpendConsent(walletSessionToken: string, appId: string): Promise<void> {
    await idpFetch<unknown>(`/spend/consents/${encodeURIComponent(appId)}`, {
        method: 'DELETE',
        headers: walletAuth(walletSessionToken),
    });
}

/** Render a cap for the consent row ("£5.00 / month", or "no cap"). */
export function formatCap(cap: number, noCapLabel: string): string {
    if (!cap) return noCapLabel;
    return `£${(cap / CREDITS_PER_GBP).toLocaleString('en-GB', {
        minimumFractionDigits: 2,
        maximumFractionDigits: 2,
    })}`;
}
