// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

const first = (ua: string, names: [RegExp, string][]): string | undefined => names.find(([re]) => re.test(ua))?.[1];

/**
 * The browser and the system a User-Agent names, only when both are ones we
 * know. It is free text from whoever sent the request, so it is never shown.
 */
export function browserName(ua: string | undefined): { browser: string; os: string } | null {
    if (!ua) return null;
    const browser = first(ua, [
        [/\bEdg(A|iOS)?\//, 'Edge'],
        [/\bOPR\//, 'Opera'],
        [/\b(Firefox|FxiOS)\//, 'Firefox'],
        [/\b(Chrome|CriOS)\//, 'Chrome'],
        [/\bSafari\//, 'Safari'],
    ]);
    // iPhones also say "Mac OS X", and Android also says "Linux".
    const os = first(ua, [
        [/\b(iPhone|iPad)\b/, 'iOS'],
        [/\bAndroid\b/, 'Android'],
        [/\bWindows\b/, 'Windows'],
        [/\bCrOS\b/, 'ChromeOS'],
        [/\bMac OS X\b/, 'macOS'],
        [/\bLinux\b/, 'Linux'],
    ]);
    return browser && os ? { browser, os } : null;
}
