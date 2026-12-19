// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

/**
 * An approval a page asks for (AuthFrame.approve): an operation on a key of an
 * app its client stands for, such as letting an updated app open its data
 * key. The frame begins it at privasys.id with the session's own token and
 * names the page it serves; privasys.id holds it to that page and client
 * (vault_approval_page.go). The gate then shows the approval as for any other,
 * and the frame collects the approval token for the page.
 */

import type { OperationRequest } from './idp-approvals';
import { t } from '../i18n/full';

/** The most a page's request may weigh (its policy documents included). */
const MAX_REQUEST_BYTES = 64 * 1024;

/**
 * The begin request a page passes, as given (its control plane made it), but
 * never with a `page` of its own: the frame names the page itself.
 */
export function sanitiseApprovalRequest(raw: unknown): Record<string, unknown> | undefined {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return undefined;
    let text: string;
    try { text = JSON.stringify(raw); } catch { return undefined; }
    if (text.length > MAX_REQUEST_BYTES) return undefined;
    const req = JSON.parse(text) as Record<string, unknown>;
    delete req.page;
    if (typeof req.handle !== 'string' || !req.handle) return undefined;
    return req;
}

export interface PageApproval {
    vaultOp: string;
    operation: OperationRequest;
}

/** Begins the approval at the identity provider, for the page `origin`. */
export async function beginPageApproval(token: string, origin: string, request: Record<string, unknown>): Promise<PageApproval> {
    const base = globalThis.location.origin;
    const resp = await fetch(`${base}/fido2/vault-approval/begin`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ ...request, page: { origin } }),
        cache: 'no-store',
    });
    const data = await resp.json().catch(() => null) as { vault_op?: unknown; approval_deeplink?: unknown; error?: unknown } | null;
    if (!resp.ok) throw new Error(typeof data?.error === 'string' ? data.error : `the approval could not be asked for (${resp.status})`);
    const vaultOp = typeof data?.vault_op === 'string' ? data.vault_op : '';
    const walletLink = typeof data?.approval_deeplink === 'string' ? data.approval_deeplink : '';
    if (!vaultOp || !walletLink) throw new Error('the approval could not be asked for');
    const challenge = encodeURIComponent(vaultOp);
    return {
        vaultOp,
        operation: {
            walletLink,
            passkey: false,
            statusUrl: `${base}/fido2/vault-approval/status?challenge=${challenge}`,
            declineUrl: `${base}/fido2/vault-approval/decline?challenge=${challenge}`,
            messages: {
                approved: t('approvals.carry-on'),
                declined: t('approvals.nothing-changed'),
                expired: t('approvals.expired'),
            },
        },
    };
}

/** Collects the approval token once the operation was approved. */
export async function collectApprovalToken(token: string, vaultOp: string, timeoutMs = 30_000): Promise<string> {
    const url = `${globalThis.location.origin}/fido2/vault-approval/token?challenge=${encodeURIComponent(vaultOp)}`;
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
        const resp = await fetch(url, { headers: { Authorization: `Bearer ${token}` }, cache: 'no-store' });
        if (resp.status === 200) {
            const data = await resp.json().catch(() => null) as { access_token?: unknown } | null;
            if (typeof data?.access_token === 'string') return data.access_token;
            throw new Error('the approval gave no token');
        }
        if (resp.status !== 202) throw new Error(`the approval could not be collected (${resp.status})`);
        await new Promise((r) => setTimeout(r, 1_000));
    }
    throw new Error('the approval could not be collected in time');
}
