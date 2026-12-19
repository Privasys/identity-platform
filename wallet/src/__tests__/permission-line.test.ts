// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/** A capability's permissions in a sentence: the first as its label, the rest in their mid-sentence form. */

import type { TFunction } from 'i18next';

import { permissionLine } from '@/utils/permission-line';

const en: Record<string, string> = {
    'capability.permission.read': 'Read',
    'capability.permission.write': 'Create and change',
    'capability.permission.delete': 'Delete',
    'capability.permissionInline.read': 'read',
    'capability.permissionInline.write': 'create and change',
    'capability.permissionInline.delete': 'delete',
    'capability.permissionJoin': ' and ',
};
const t = ((k: string) => en[k] ?? k) as unknown as TFunction;

describe('permissionLine', () => {
    it('keeps the capital only where the phrase starts', () => {
        expect(permissionLine(['read', 'write', 'delete'], t)).toBe('Read and create and change and delete');
        expect(permissionLine(['write', 'read'], t)).toBe('Create and change and read');
        expect(permissionLine(['delete'], t)).toBe('Delete');
        expect(permissionLine([], t)).toBe('');
    });
});
