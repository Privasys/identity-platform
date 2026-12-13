// identifiesOf against the bundled referential and its stated rules
// ($identifiesComment). Runs under `node --test`.

import { test } from 'node:test';
import assert from 'node:assert/strict';

import { ATTRIBUTE_MAP, CANONICAL_ATTRIBUTES, identifiesOf, type CanonicalAttribute } from '../src/attributes';

test('the bundled keys read as the referential marks them', () => {
    assert.equal(identifiesOf('email'), 'alone');
    assert.equal(identifiesOf('document_number'), 'alone');
    assert.equal(identifiesOf('given_name_id'), 'alone');
    assert.equal(identifiesOf('birthdate'), 'combined');
    assert.equal(identifiesOf('place_of_birth'), 'combined');
    assert.equal(identifiesOf('age_over_18'), undefined);
    assert.equal(identifiesOf('nationality'), undefined);
    for (const a of CANONICAL_ATTRIBUTES) assert.equal(identifiesOf(a), identifiesOf(a.key), a.key);
});

test('a key this SDK does not know counts as alone', () => {
    assert.equal(identifiesOf('a_key_from_a_newer_referential'), 'alone');
    assert.equal(identifiesOf(undefined), 'alone');
    assert.equal(identifiesOf({ key: 'a_key_from_a_newer_referential', label: 'New', scope: 'profile' }), 'alone');
    assert.equal(identifiesOf({ key: 'a_key_from_a_newer_referential', label: 'New', scope: 'profile', identifies: 'combined' }), 'combined');
});

test('a value this SDK does not know counts as alone', () => {
    const a: CanonicalAttribute = { ...ATTRIBUTE_MAP.birthdate, identifies: 'linkable' };
    assert.equal(identifiesOf(a), 'alone');
    const b: CanonicalAttribute = { ...ATTRIBUTE_MAP.age_over_18, identifies: 'linkable' };
    assert.equal(identifiesOf(b), 'alone');
});

test('names of Object.prototype are not keys', () => {
    for (const k of ['toString', '__proto__', 'constructor', 'hasOwnProperty']) {
        assert.equal(identifiesOf(k), 'alone', k);
        assert.equal(identifiesOf({ key: k, label: k, scope: 'profile' }), 'alone', k);
    }
});

test('a fetched document never softens the bundled value', () => {
    assert.equal(identifiesOf({ ...ATTRIBUTE_MAP.email, identifies: 'combined' }), 'alone');
    assert.equal(identifiesOf({ ...ATTRIBUTE_MAP.birthdate, identifies: 'alone' }), 'alone');
    assert.equal(identifiesOf({ ...ATTRIBUTE_MAP.age_over_18, identifies: 'combined' }), 'combined');
});

test('a fetched document without the field keeps the bundled value', () => {
    const { identifies: _, ...older } = ATTRIBUTE_MAP.email;
    assert.equal(identifiesOf(older), 'alone');
    const { identifies: __, ...olderBirthdate } = ATTRIBUTE_MAP.birthdate;
    assert.equal(identifiesOf(olderBirthdate), 'combined');
});
