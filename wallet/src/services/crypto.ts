// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * The wallet's cryptography, in one place.
 *
 * Every hash, key agreement, signature and cipher the wallet uses in its own
 * code comes from here, and nowhere else imports a cryptography library. Today
 * each is the @noble implementation, unchanged. They move one by one to the
 * native module (modules/native-ratls, the Rust ra-tls-clients library on
 * aws-lc-rs), behind these same names, and XChaCha20-Poly1305 gives way to
 * AES-256-GCM through an intermediate version. The wallet uses one
 * cryptography library, aws-lc-rs.
 *
 * Keys held in the phone's secure hardware (passkeys, holder approval keys)
 * are not here: they never leave the hardware (modules/native-keys).
 */

export { sha256, sha512 } from '@noble/hashes/sha2.js';
export { hmac } from '@noble/hashes/hmac.js';
export { hkdf } from '@noble/hashes/hkdf.js';
export { ed25519, x25519 } from '@noble/curves/ed25519.js';
export { p256 } from '@noble/curves/nist.js';
export { mapHashToField } from '@noble/curves/abstract/modular.js';
export { xchacha20poly1305 } from '@noble/ciphers/chacha.js';
