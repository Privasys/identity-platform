// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * A capability's permissions as one phrase in a sentence: the first as its
 * label ("Read"), the others in their mid-sentence form ("create and change"),
 * joined by the language's own word. A label keeps its capital only where it
 * starts the phrase; each language says what its mid-sentence form is, so a
 * language that capitalises nouns keeps them.
 */

import type { TFunction } from 'i18next';

export function permissionLine(permissions: readonly string[], t: TFunction): string {
    return permissions
        .map((perm, i) => t(i === 0 ? `capability.permission.${perm}` : `capability.permissionInline.${perm}`))
        .join(t('capability.permissionJoin'));
}
