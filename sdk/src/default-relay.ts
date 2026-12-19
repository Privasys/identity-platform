// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

/** The relay a sign-in uses when the page names none. */
export const DEFAULT_RELAY_URL = 'wss://relay.privasys.org/relay';

/** The relay of a sign-in: the page's own, else the default. The gate and
 *  the frame that remembers a wallet must agree on it: a frame that saw none
 *  where the gate used the default signed in and remembered nothing. */
export function relayOf(config: { brokerUrl?: string }): string {
    return typeof config.brokerUrl === 'string' && config.brokerUrl ? config.brokerUrl : DEFAULT_RELAY_URL;
}
