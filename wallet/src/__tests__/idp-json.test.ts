// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

import { idpJson } from '@/services/idp-json';

const realFetch = global.fetch;
afterEach(() => {
    global.fetch = realFetch;
});

function serve(status: number, text: string) {
    const fetchMock = jest.fn(async () => new Response(text, { status }));
    global.fetch = fetchMock as unknown as typeof fetch;
    return fetchMock;
}

describe('idpJson', () => {
    it('calls privasys.id at the path with the init given', async () => {
        const f = serve(200, '{"ok":true}');
        const init = { method: 'POST', body: '{}' };
        const got = await idpJson<{ ok: boolean }>('/x/y', init);
        expect(got).toEqual({ status: 200, body: { ok: true } });
        expect(f).toHaveBeenCalledWith('https://privasys.id/x/y', init);
    });
    it('sends an empty init when none is given', async () => {
        const f = serve(200, '{}');
        await idpJson('/z');
        expect(f).toHaveBeenCalledWith('https://privasys.id/z', {});
    });
    it('returns any status with its body', async () => {
        serve(409, '{"error":"taken"}');
        expect(await idpJson('/a')).toEqual({ status: 409, body: { error: 'taken' } });
    });
    it('returns a null body when the response is not JSON', async () => {
        serve(502, 'Bad gateway');
        expect(await idpJson('/a')).toEqual({ status: 502, body: null });
    });
    it('lets a failed fetch throw as it was', async () => {
        const boom = new TypeError('Network request failed');
        global.fetch = jest.fn(async () => {
            throw boom;
        }) as unknown as typeof fetch;
        await expect(idpJson('/a')).rejects.toBe(boom);
    });
});
