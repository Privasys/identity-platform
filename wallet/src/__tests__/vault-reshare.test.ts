// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

jest.mock('@/utils/storage', () => {
    const mockStore: Record<string, string> = {};
    return {
        mockStore,
        getItemAsync: jest.fn(async (k: string) => mockStore[k] ?? null),
        setItemAsync: jest.fn(async (k: string, v: string) => {
            mockStore[k] = v;
        }),
        deleteItemAsync: jest.fn(async (k: string) => {
            delete mockStore[k];
        }),
    };
});

import {
    checkReshare,
    devVaultReleaseFor,
    reshareDigest,
    vaultReleaseFor,
    forgetPublishedReleases,
    forgetVaultReleases,
    REREAD_MS,
} from '@/services/vault-reshare';
import * as SecureStore from '@/utils/storage';

// The vault's own vector (enclave-os-vault reshare_context; the Go client and
// an independent script agree).
const VECTOR = 'e6077b2adf28720e9348c478cc1668cf47604c8b4ede5d3def858bc65d7b6ea6';
const fields = {
    handle: 'vaults/x/k',
    measurement: VECTOR,
    target_mrenclave: '09'.repeat(32),
    target_vaults: 'a:1,b:2,c:3',
    threshold: '2',
    helpers: '1,3',
    public_key: Buffer.alloc(32, 1).toString('base64url'),
};

describe('reshare digest', () => {
    it('matches the vault', () => {
        expect(
            reshareDigest({
                handle: 'vaults/x/k',
                groupKey: new Uint8Array(32).fill(1),
                helpers: [1, 3],
                threshold: 2,
                vaults: ['a:1', 'b:2', 'c:3'],
                mrenclave: new Uint8Array(32).fill(9),
            }),
        ).toBe(VECTOR);
    });

    it('accepts fields that recompute to the bound measurement', () => {
        expect(checkReshare(fields)).toEqual({
            mrenclave: '09'.repeat(32),
            vaults: ['a:1', 'b:2', 'c:3'],
            threshold: 2,
            helpers: [1, 3],
        });
    });

    it('refuses a target build, vault list, threshold or key the approval does not bind', () => {
        expect(checkReshare({ ...fields, target_mrenclave: '6b516eab16067c519627e6fe26b636da861ccf5722f20ea37ef6559b8925b435' })).toBeNull();
        expect(checkReshare({ ...fields, target_vaults: 'b:2,a:1,c:3' })).toBeNull();
        expect(checkReshare({ ...fields, threshold: '3' })).toBeNull();
        expect(checkReshare({ ...fields, helpers: '1,2' })).toBeNull();
        expect(checkReshare({ ...fields, public_key: Buffer.alloc(32, 2).toString('base64url') })).toBeNull();
        expect(checkReshare({ ...fields, handle: 'vaults/x/other' })).toBeNull();
    });

    it('refuses missing or malformed fields', () => {
        expect(checkReshare({ ...fields, target_mrenclave: undefined })).toBeNull();
        expect(checkReshare({ ...fields, public_key: 'AQ' })).toBeNull();
        expect(checkReshare({ ...fields, threshold: '0' })).toBeNull();
        expect(checkReshare({ ...fields, threshold: '4' })).toBeNull();
        expect(checkReshare({ ...fields, helpers: '1,x' })).toBeNull();
        expect(checkReshare({ ...fields, target_vaults: 'a:1,,c:3' })).toBeNull();
    });
});

describe('vault release lookup', () => {
    const fetchMock = jest.fn();
    beforeEach(async () => {
        forgetPublishedReleases();
        await forgetVaultReleases();
        fetchMock.mockReset();
        (global as any).fetch = fetchMock;
    });

    it('names a pinned release without asking GitHub', async () => {
        const r = await vaultReleaseFor('4F9F9B50814E650CE35A431F0C87E7823ACDCE7988E89E9152E132C8369B1C20');
        expect(r).toEqual({ version: 'v0.62.1', url: 'https://github.com/Privasys/enclave-vaults/releases/tag/vault-v0.62.1' });
        expect(fetchMock).not.toHaveBeenCalled();
    });

    it('reads newer releases from GitHub, skipping prereleases and other tags', async () => {
        const dl = (tag: string) => `https://github.com/Privasys/enclave-vaults/releases/download/${tag}/mrenclave.txt`;
        const asset = (tag: string) => [{ name: 'mrenclave.txt', browser_download_url: dl(tag) }];
        const bodies: Record<string, string> = {
            [dl('vault-v1.40.0')]: 'aa'.repeat(32) + '\n',
            [dl('vault-v1.41.0')]: 'bb'.repeat(32),
            [dl('dev-v0.40.0')]: 'cc'.repeat(32),
        };
        fetchMock.mockImplementation(async (url: string) => {
            if (url.startsWith('https://api.github.com/')) {
                return {
                    ok: true,
                    json: async () => [
                        { tag_name: 'vault-v1.41.0', prerelease: true, assets: asset('vault-v1.41.0') },
                        { tag_name: 'dev-v0.40.0', assets: asset('dev-v0.40.0') },
                        { tag_name: 'vault-v1.40.0', assets: asset('vault-v1.40.0') },
                    ],
                };
            }
            return { ok: true, text: async () => bodies[url] };
        });
        expect((await vaultReleaseFor('aa'.repeat(32)))?.version).toBe('v1.40.0');
        expect(await vaultReleaseFor('bb'.repeat(32))).toBeNull();
        expect(await vaultReleaseFor('cc'.repeat(32))).toBeNull();
    });

    const dlOf = (tag: string) => `https://github.com/Privasys/enclave-vaults/releases/download/${tag}/mrenclave.txt`;

    it('checks a hinted release first, in one lookup, and keeps the answer', async () => {
        fetchMock.mockImplementation(async (url: string) => {
            if (url === 'https://api.github.com/repos/Privasys/enclave-vaults/releases/tags/vault-v1.50.0') {
                return { ok: true, json: async () => ({ tag_name: 'vault-v1.50.0', assets: [{ name: 'mrenclave.txt', browser_download_url: dlOf('vault-v1.50.0') }] }) };
            }
            if (url === dlOf('vault-v1.50.0')) return { ok: true, text: async () => 'ee'.repeat(32) + '\n' };
            return { ok: false, status: 404 };
        });
        expect((await vaultReleaseFor('ee'.repeat(32), 'vault-v1.50.0'))?.version).toBe('v1.50.0');
        expect(fetchMock).toHaveBeenCalledTimes(2);
        // Known from then on, with no hint and no request.
        forgetPublishedReleases();
        fetchMock.mockClear();
        expect((await vaultReleaseFor('ee'.repeat(32)))?.version).toBe('v1.50.0');
        expect(fetchMock).not.toHaveBeenCalled();
    });

    it('never lets a hint make a build pass', async () => {
        const answer = (over: Record<string, unknown>, body = 'ee'.repeat(32)) =>
            fetchMock.mockImplementation(async (url: string) => {
                if (url.includes('/releases/tags/')) {
                    return { ok: true, json: async () => ({ tag_name: 'vault-v1.50.0', assets: [{ name: 'mrenclave.txt', browser_download_url: dlOf('vault-v1.50.0') }], ...over }) };
                }
                if (url === dlOf('vault-v1.50.0')) return { ok: true, text: async () => body };
                // The full list knows no such build either.
                if (url.includes('/releases?')) return { ok: true, json: async () => [] };
                return { ok: false, status: 404 };
            });
        const build = 'ee'.repeat(32);
        // The release is another build, a draft, a prerelease, or its file is elsewhere.
        answer({}, 'dd'.repeat(32));
        expect(await vaultReleaseFor(build, 'vault-v1.50.0')).toBeNull();
        for (const over of [{ draft: true }, { prerelease: true }, { tag_name: 'vault-v1.51.0' },
            { assets: [{ name: 'mrenclave.txt', browser_download_url: 'https://example.com/mrenclave.txt' }] }]) {
            forgetPublishedReleases();
            answer(over);
            expect(await vaultReleaseFor(build, 'vault-v1.50.0')).toBeNull();
        }
        // A hint that is not a release tag is not looked up at all.
        forgetPublishedReleases();
        fetchMock.mockReset();
        fetchMock.mockImplementation(async (url: string) => (url.includes('/releases?') ? { ok: true, json: async () => [] } : { ok: false, status: 404 }));
        expect(await vaultReleaseFor(build, '../../../evil')).toBeNull();
        expect(fetchMock.mock.calls.every((c) => !String(c[0]).includes('/tags/'))).toBe(true);
    });

    it('reads the list again for a build it lacks, once a minute at most', async () => {
        const asset = (tag: string) => [{ name: 'mrenclave.txt', browser_download_url: dlOf(tag) }];
        let list: Array<{ tag_name: string; assets: ReturnType<typeof asset> }> = [{ tag_name: 'vault-v1.49.0', assets: asset('vault-v1.49.0') }];
        const bodies: Record<string, string> = { [dlOf('vault-v1.49.0')]: 'aa'.repeat(32), [dlOf('vault-v1.50.0')]: 'bb'.repeat(32) };
        fetchMock.mockImplementation(async (url: string) =>
            url.includes('/releases?') ? { ok: true, json: async () => list } : { ok: true, text: async () => bodies[url] },
        );
        const listReads = () => fetchMock.mock.calls.filter((c) => String(c[0]).includes('/releases?')).length;
        let clock = 1_000_000;
        const now = jest.spyOn(Date, 'now').mockImplementation(() => clock);
        try {
            expect((await vaultReleaseFor('aa'.repeat(32)))?.version).toBe('v1.49.0');
            // v0.50.0 is published after the list was read.
            list = [{ tag_name: 'vault-v1.50.0', assets: asset('vault-v1.50.0') }, ...list];
            clock += 10_000;
            expect(await vaultReleaseFor('bb'.repeat(32))).toBeNull();
            expect(listReads()).toBe(1);
            clock += REREAD_MS;
            expect((await vaultReleaseFor('bb'.repeat(32)))?.version).toBe('v1.50.0');
            expect(listReads()).toBe(2);
            // A build no release names is not looked for again within the minute.
            expect(await vaultReleaseFor('cc'.repeat(32))).toBeNull();
            expect(listReads()).toBe(2);
        } finally {
            now.mockRestore();
        }
    });

    it('says it could not check when a release file cannot be read, never "unpublished"', async () => {
        const dl = (tag: string) => `https://github.com/Privasys/enclave-vaults/releases/download/${tag}/mrenclave.txt`;
        const asset = (tag: string) => [{ name: 'mrenclave.txt', browser_download_url: dl(tag) }];
        fetchMock.mockImplementation(async (url: string) => {
            if (url.startsWith('https://api.github.com/')) {
                return {
                    ok: true,
                    json: async () => [
                        { tag_name: 'vault-v1.71.0', assets: asset('vault-v1.71.0') },
                        { tag_name: 'vault-v1.70.0', assets: asset('vault-v1.70.0') },
                    ],
                };
            }
            // One file is throttled; the build asked for is the other release's.
            if (url === dl('vault-v1.71.0')) return { ok: false, status: 429 };
            return { ok: true, status: 200, text: async () => 'ee'.repeat(32) };
        });
        await expect(vaultReleaseFor('ff'.repeat(32))).rejects.toThrow();
    });

    it('takes a release whose file is gone (404) as stating no build', async () => {
        const dl = (tag: string) => `https://github.com/Privasys/enclave-vaults/releases/download/${tag}/mrenclave.txt`;
        const asset = (tag: string) => [{ name: 'mrenclave.txt', browser_download_url: dl(tag) }];
        fetchMock.mockImplementation(async (url: string) => {
            if (url.startsWith('https://api.github.com/')) {
                return {
                    ok: true,
                    json: async () => [
                        { tag_name: 'vault-v1.71.0', assets: asset('vault-v1.71.0') },
                        { tag_name: 'vault-v1.70.0', assets: asset('vault-v1.70.0') },
                    ],
                };
            }
            if (url === dl('vault-v1.71.0')) return { ok: false, status: 404 };
            return { ok: true, status: 200, text: async () => 'ee'.repeat(32) };
        });
        expect((await vaultReleaseFor('ee'.repeat(32)))?.version).toBe('v1.70.0');
    });

    it('names the releases pinned on 2026-12-13 without asking GitHub', async () => {
        expect((await vaultReleaseFor('88e23a77eca537e7e4aebabbe3467fe83035e6c712b281584e6b36604de13dde'))?.version).toBe('v0.62.0');
        expect((await vaultReleaseFor('4f9f9b50814e650ce35a431f0c87e7823acdce7988e89e9152e132c8369b1c20'))?.version).toBe('v0.62.1');
        expect(fetchMock).not.toHaveBeenCalled();
    });

    describe('every build before vault-v0.62.0 is retired from trust', () => {
        const OLD = '3bad881b7cf9623c63cb6126afc197fc36b7c75cea3707522d52461b09b9ffc2'; // vault-v0.57.0, pinned until 2026-12-13
        const dl = (tag: string, name = 'mrenclave.txt') => `https://github.com/Privasys/enclave-vaults/releases/download/${tag}/${name}`;
        const both = (tag: string) => [
            { name: 'mrenclave.txt', browser_download_url: dl(tag) },
            { name: 'mrenclave.dev.txt', browser_download_url: dl(tag, 'mrenclave.dev.txt') },
        ];
        const bodies: Record<string, string> = {
            [dl('vault-v0.61.0')]: 'a1'.repeat(32),
            [dl('vault-v0.61.0', 'mrenclave.dev.txt')]: 'd1'.repeat(32),
            [dl('vault-v0.62.2')]: 'a2'.repeat(32),
            [dl('vault-v0.62.2', 'mrenclave.dev.txt')]: 'd2'.repeat(32),
        };
        beforeEach(() => {
            fetchMock.mockImplementation(async (url: string) => {
                if (url.includes('/releases?')) {
                    return { ok: true, json: async () => [
                        { tag_name: 'vault-v0.62.2', assets: both('vault-v0.62.2') },
                        { tag_name: 'vault-v0.61.0', assets: both('vault-v0.61.0') },
                    ] };
                }
                if (url.includes('/releases/tags/vault-v0.61.0')) return { ok: true, json: async () => ({ tag_name: 'vault-v0.61.0', assets: both('vault-v0.61.0') }) };
                return bodies[url] ? { ok: true, text: async () => bodies[url] } : { ok: false, status: 404 };
            });
        });

        it('names no older release read from GitHub, production or dev, and reads no file of one', async () => {
            expect(await vaultReleaseFor('a1'.repeat(32))).toBeNull();
            expect(await devVaultReleaseFor('d1'.repeat(32))).toBeNull();
            expect(fetchMock.mock.calls.some((c) => String(c[0]).includes('/download/vault-v0.61.0/'))).toBe(false);
            expect((await vaultReleaseFor('a2'.repeat(32)))?.version).toBe('v0.62.2');
            expect((await devVaultReleaseFor('d2'.repeat(32)))?.version).toBe('v0.62.2');
        });

        it('no longer names a build pinned before', async () => {
            expect(await vaultReleaseFor(OLD)).toBeNull();
        });

        it('takes no hint to an older release', async () => {
            expect(await vaultReleaseFor('a1'.repeat(32), 'vault-v0.61.0')).toBeNull();
            expect(fetchMock.mock.calls.some((c) => String(c[0]).includes('/tags/'))).toBe(false);
        });

        it('drops an older release kept from an earlier launch', async () => {
            const store = jest.requireMock('@/utils/storage').mockStore as Record<string, string>;
            store['privasys.vault-releases'] = JSON.stringify({ [OLD]: 'vault-v0.57.0', ['a2'.repeat(32)]: 'vault-v0.62.2' });
            store['privasys.vault-dev-releases'] = JSON.stringify({ ['d1'.repeat(32)]: 'vault-v0.61.0' });
            forgetPublishedReleases();
            fetchMock.mockClear();
            expect((await vaultReleaseFor('a2'.repeat(32)))?.version).toBe('v0.62.2');
            expect(fetchMock).not.toHaveBeenCalled();
            expect(await vaultReleaseFor(OLD)).toBeNull();
            expect(await devVaultReleaseFor('d1'.repeat(32))).toBeNull();
        });
    });

    it('throws when GitHub cannot be reached for a build not pinned', async () => {
        fetchMock.mockResolvedValue({ ok: false, status: 403 });
        await expect(vaultReleaseFor('dd'.repeat(32))).rejects.toThrow();
    });
});

describe('dev build lookup', () => {
    const fetchMock = jest.fn();
    const base = 'https://github.com/Privasys/enclave-vaults/releases/download/';
    const prodDl = (tag: string) => `${base}${tag}/mrenclave.txt`;
    const devDl = (tag: string) => `${base}${tag}/mrenclave.dev.txt`;
    const assets = (tag: string) => [
        { name: 'mrenclave.txt', browser_download_url: prodDl(tag) },
        { name: 'mrenclave.dev.txt', browser_download_url: devDl(tag) },
    ];
    const PROD = 'a1'.repeat(32);
    const DEV = 'd1'.repeat(32);
    const PRE_DEV = 'd2'.repeat(32);
    const DRAFT_DEV = 'd3'.repeat(32);
    const bodies: Record<string, string> = {
        [prodDl('vault-v1.60.0')]: PROD,
        [devDl('vault-v1.60.0')]: DEV + '\n',
        [prodDl('vault-v1.61.0')]: 'a2'.repeat(32),
        [devDl('vault-v1.61.0')]: PRE_DEV,
        [devDl('vault-v1.62.0')]: DRAFT_DEV,
    };
    beforeEach(async () => {
        forgetPublishedReleases();
        await forgetVaultReleases();
        fetchMock.mockReset();
        fetchMock.mockImplementation(async (url: string) => {
            if (url.startsWith('https://api.github.com/')) {
                return {
                    ok: true,
                    json: async () => [
                        { tag_name: 'vault-v1.62.0', draft: true, assets: assets('vault-v1.62.0') },
                        { tag_name: 'vault-v1.61.0', prerelease: true, assets: assets('vault-v1.61.0') },
                        { tag_name: 'vault-v1.60.0', assets: assets('vault-v1.60.0') },
                    ],
                };
            }
            return bodies[url] ? { ok: true, text: async () => bodies[url] } : { ok: false, status: 404 };
        });
        (global as any).fetch = fetchMock;
    });

    it('names a dev build from mrenclave.dev.txt, as a dev build, a prerelease included', async () => {
        expect(await devVaultReleaseFor(DEV)).toEqual({
            version: 'v1.60.0',
            url: 'https://github.com/Privasys/enclave-vaults/releases/tag/vault-v1.60.0',
            dev: true,
        });
        expect((await devVaultReleaseFor(PRE_DEV))?.version).toBe('v1.61.0');
    });

    it('never names a draft', async () => {
        expect(await devVaultReleaseFor(DRAFT_DEV)).toBeNull();
    });

    it('keeps dev and production builds apart: neither answers for the other', async () => {
        expect(await vaultReleaseFor(DEV)).toBeNull();
        expect(await vaultReleaseFor(PRE_DEV)).toBeNull();
        expect(await devVaultReleaseFor(PROD)).toBeNull();
        expect((await vaultReleaseFor(PROD))?.dev).toBeUndefined();
        // A production build pinned in this wallet is no dev build either.
        expect(await devVaultReleaseFor('4f9f9b50814e650ce35a431f0c87e7823acdce7988e89e9152e132c8369b1c20')).toBeNull();
    });

    it('keeps confirmed dev builds under their own storage key', async () => {
        await devVaultReleaseFor(DEV);
        await vaultReleaseFor(PROD);
        const stored = (key: string) => {
            const call = [...(SecureStore.setItemAsync as jest.Mock).mock.calls].reverse().find((c) => c[0] === key);
            return call ? JSON.parse(call[1]) : {};
        };
        expect(stored('privasys.vault-dev-releases')).toEqual({ [DEV]: 'vault-v1.60.0', [PRE_DEV]: 'vault-v1.61.0' });
        expect(stored('privasys.vault-releases')[DEV]).toBeUndefined();
        expect(stored('privasys.vault-releases')[PROD]).toBe('vault-v1.60.0');
    });

    it('takes a dev file only from the release itself', async () => {
        fetchMock.mockImplementation(async (url: string) => {
            if (url.startsWith('https://api.github.com/')) {
                return {
                    ok: true,
                    json: async () => [
                        { tag_name: 'vault-v1.60.0', assets: [{ name: 'mrenclave.dev.txt', browser_download_url: devDl('vault-v1.59.0') }] },
                    ],
                };
            }
            return { ok: true, text: async () => DEV };
        });
        expect(await devVaultReleaseFor(DEV)).toBeNull();
    });
});
