// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * The holder record: the chain of signed statements that pins a holder's
 * phones for the vaults, its root derived from the recovery phrase, its
 * conflict rules, and the holder's approval of a vault operation. Pure: no
 * network, no native calls (a phone's approval key signs through a function
 * the caller passes).
 */

export { deviceId, holderId, textHash } from './ids';
export {
    holderRootFromDataRoot,
    HOLDER_ROOT_INFO,
    type HolderRootKey
} from './root';
export {
    type DeviceEntry,
    type HolderStatement,
    HolderRecordError,
    parseStatement,
    type SealedEntry,
    type SignedStatement,
    type Signer,
    signAsDevice,
    signAsRoot,
    STATEMENT_DOMAIN,
    STATEMENT_KINDS,
    type StatementKind,
    statementText,
    verifyDeviceSignature,
    verifyRootSignature
} from './statement';
export {
    applyStatement,
    type DeviceState,
    foldRecord,
    isEnrolled,
    mayMoveRoot,
    maySign,
    type RecordState,
    stateSummary
} from './record';
export {
    checkApprovalHead,
    FORK_WINDOW_SECS,
    MAX_DEVICE_STATEMENTS,
    MAX_PHONE_ADDITIONS,
    ROOT_SKEW_SECS,
    type TakeOptions,
    type HolderRecord,
    type PutOutcome,
    type PutResult,
    putStatements,
    type ReceivedStatement,
    type Refusal,
    type Resolution,
    resolveRecord,
    verifyHolderApproval
} from './conflicts';
export {
    type HolderApproval,
    holderApproval,
    holderApprovalText,
    type HolderBindingInput,
    type HolderProof,
    holderProof,
    signHolderApproval
} from './approval';
