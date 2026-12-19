// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

/**
 * Every English word of the SDK, for the frame on privasys.id: it draws the
 * gate and the approvals, checks packs against the whole catalogue, and sends
 * the page its words.
 */

import EN_GB_JSON from './en-GB.json';
import { setBase } from './index';

/** The whole English catalogue: the source every pack is checked against. */
export const EN_GB: Readonly<Record<string, string>> = Object.freeze({ ...EN_GB_JSON });
setBase(EN_GB);

export * from './index';
