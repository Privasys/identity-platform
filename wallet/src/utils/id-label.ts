// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * An identifier as a card shows it: whole when short, else its first 8 and
 * last 8 characters. Sixteen characters of hex take about 2^64 tries to match
 * on purpose, where eight (the old cut) take about 2^32, which is within reach
 * for anyone who can choose or grind the value (an account id, a credential
 * id, a build digest). Never compared: cards compare the full value.
 */
export function idLabel(s: string, whole: number = 20): string {
    return s.length <= whole ? s : `${s.slice(0, 8)}…${s.slice(-8)}`;
}
