// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Leave this screen once it is the one in front.
 *
 * A screen that goes back after a network call must not act on what the
 * holder is looking at by then: a link or a notification may have put another
 * request in front, and `router.back()` would close that one. Covered, the
 * screen leaves when the holder returns to it. Replaced (a screen keyed by its
 * request), it no longer exists and the call does nothing.
 */

import { useIsFocused } from '@react-navigation/native';
import { useCallback, useEffect, useRef, useState } from 'react';

export function useLeaveWhenShown(leave: () => void): () => void {
    const focused = useIsFocused();
    const [leaving, setLeaving] = useState(false);
    const latest = useRef(leave);
    useEffect(() => {
        latest.current = leave;
    });
    useEffect(() => {
        if (!leaving || !focused) return;
        setLeaving(false);
        latest.current();
    }, [leaving, focused]);
    return useCallback(() => setLeaving(true), []);
}
