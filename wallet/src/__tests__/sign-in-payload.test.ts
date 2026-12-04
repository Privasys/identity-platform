// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

import { readSignInPayload } from '@/services/sign-in-payload';

const read = (p: unknown) => () => readSignInPayload(JSON.stringify(p));

describe('readSignInPayload', () => {
    it.each([
        ['a sign-in', { sessionId: 's1', rpId: 'privasys.id' }],
        ['an attribute step-up, which has an approval', { mode: 'attribute-step-up', approval: 'cap' }],
        ['a voucher-only request, which has a sid', { mode: 'voucher-only', sid: 'sid1' }],
    ])('reads %s', (_n, p) => {
        expect(read(p)()).toEqual(p);
    });

    it.each([[['']], [[]], [['s1']], [''], [' '], [null], [undefined], [7], [true], [{}]])('refuses the session id %j', (id) => {
        expect(read({ sessionId: id })).toThrow('no session');
        expect(read({ sessionId: id, sid: 'sid1' })).toThrow('no session');
        expect(read({ mode: 'voucher-only', sid: id, sessionId: 's1' })).toThrow('no session');
        expect(read({ mode: 'attribute-step-up', approval: id, sessionId: 's1' })).toThrow('no session');
    });

    it('refuses what is not an object', () => {
        for (const p of [null, 's1', 7, []]) expect(read(p)).toThrow('no session');
        expect(() => readSignInPayload('{')).toThrow();
    });
});
