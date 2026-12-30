// The approval of an app goes to the phone through the relay, which knows no
// reach handle: the session keeps the phone's own token for it, beside the
// handle it signs in with.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { approvalTokenOf } from '../src/reach-handle';
import { keptApprovalToken } from '../src/frame-host/tokens';

const HANDLE = 'prh1.AAAAAAAAAAAAAAAAAAAAAA';
const PHONE = 'ExponentPushToken[new]';
const OLD = 'ExponentPushToken[old]';
const jwt = (sub?: string) => `x.${Buffer.from(JSON.stringify({ sub })).toString('base64url')}.x`;

test('an approval is pushed to the phone token, never to a handle', () => {
    assert.equal(approvalTokenOf({ approvalToken: PHONE, pushToken: HANDLE }), PHONE);
    assert.equal(approvalTokenOf({ pushToken: PHONE }), PHONE, 'a session of before, or an older wallet');
    assert.equal(approvalTokenOf({ pushToken: HANDLE }), undefined);
    assert.equal(approvalTokenOf({ approvalToken: HANDLE, pushToken: 'prb1.x' }), undefined);
    assert.equal(approvalTokenOf({}), undefined);
});

test('a sign-in keeps the phone token its wallet gave, over any earlier one', () => {
    const prior = { token: jwt('p'), approvalToken: OLD, pushToken: HANDLE };
    assert.deepEqual(keptApprovalToken({ approvalToken: PHONE, pushToken: HANDLE }, prior, jwt('p')), { approvalToken: PHONE });
    assert.deepEqual(keptApprovalToken({ pushToken: PHONE }, prior, jwt('p')), { approvalToken: PHONE });
});

test('a sign-in that brought none keeps the earlier one of the same person only', () => {
    const prior = { token: jwt('p'), approvalToken: OLD, pushToken: HANDLE };
    assert.deepEqual(keptApprovalToken({ pushToken: HANDLE }, prior, jwt('p')), { approvalToken: OLD });
    assert.deepEqual(keptApprovalToken(null, prior, jwt('p')), { approvalToken: OLD });
    assert.deepEqual(keptApprovalToken({ pushToken: HANDLE }, prior, jwt('q')), {}, 'never another person\'s phone');
    assert.deepEqual(keptApprovalToken(null, { ...prior, token: jwt() }, jwt()), {}, 'nor when nobody is named');
    assert.deepEqual(keptApprovalToken({ pushToken: HANDLE }, null, jwt('p')), {});
});
