// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * privasys-wallet://pair, the link a new device's QR code carries, when the
 * phone's Camera opens it rather than the wallet's own scanner. Checked the
 * same way the scanner checks it, then handed to the send screen; anything
 * else goes home.
 */

import { Redirect, useLocalSearchParams } from 'expo-router';

import { pairingFromParams, pairingParams } from '@/services/devices';

export default function PairLink() {
    const params = useLocalSearchParams<{ s?: string; k?: string; v?: string; a?: string; r?: string }>();
    const pair = pairingFromParams(params);
    if (!pair) return <Redirect href="/(tabs)" />;
    return <Redirect href={{ pathname: '/device-send', params: pairingParams(pair) }} />;
}
