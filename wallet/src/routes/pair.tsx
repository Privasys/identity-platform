// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * privasys-wallet://pair, the link a new device's QR code carries, when it
 * opens the wallet from outside (the phone's Camera, a link in a message or
 * on a web page). It never starts a send, whatever it carries: adding a
 * device takes the wallet's own scanner, inside "Add a device" in Devices
 * (services/add-device-intent). The send screen says so; it reads nothing
 * from this link.
 */

import { Redirect } from 'expo-router';

export default function PairLink() {
    return <Redirect href="/device-send" />;
}
