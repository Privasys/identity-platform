// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

jest.mock('@/services/notify-seal', () => ({ openSealedNotification: jest.fn() }));
jest.mock('@/services/platform-token', () => ({ callWithPlatformToken: jest.fn(), hasPlatformIdentity: () => false }));

import type { WaitingAppMessage } from '../stores/app-messages';
import { keepReadable } from '../stores/app-messages';

const form = (digest: string) => ({ digest }) as unknown as WaitingAppMessage['form'];
const pushed: WaitingAppMessage = { id: 'm1', type: 'app-form', createdAt: 1, form: form('d1') } as WaitingAppMessage;
const listedBlank: WaitingAppMessage = { id: 'm1', type: 'app-form', createdAt: 1, recordedDigest: 'd1', expiresAt: 99 } as WaitingAppMessage;

describe('a list refresh and a form opened from its push', () => {
    it('keeps the opened form when the listed copy cannot be opened', () => {
        const [m] = keepReadable([listedBlank], [pushed]);
        expect(m.form).toBe(pushed.form);
        expect(m.expiresAt).toBe(99);
    });

    it('does not keep it when privasys.id recorded another digest', () => {
        const [m] = keepReadable([{ ...listedBlank, recordedDigest: 'other' }], [pushed]);
        expect(m.form).toBeUndefined();
    });

    it('does not keep it without a recorded digest, or for another id or type', () => {
        expect(keepReadable([{ ...listedBlank, recordedDigest: undefined }], [pushed])[0].form).toBeUndefined();
        expect(keepReadable([{ ...listedBlank, id: 'm2' }], [pushed])[0].form).toBeUndefined();
        expect(keepReadable([listedBlank], [{ ...pushed, type: 'approval' }])[0].form).toBeUndefined();
    });

    it('takes a listed copy that opens', () => {
        const listed = { ...listedBlank, form: form('d1') };
        expect(keepReadable([listed], [pushed])[0]).toBe(listed);
    });

    it('drops what the list no longer has', () => {
        expect(keepReadable([], [pushed])).toEqual([]);
    });
});
