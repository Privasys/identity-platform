// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package wia

import (
	"context"
	"log"
	"sort"
	"sync"
	"time"
)

// Shadow counts what strict mode would have decided for enrolments accepted in
// soft mode, so strict can be switched on knowing what it refuses. It keeps
// counts only, by platform, wallet version and reason code, and logs them as a
// summary: nothing in it can identify a person or a device.
type Shadow struct {
	mu     sync.Mutex
	counts map[shadowKey]int
}

type shadowKey struct {
	platform string
	version  string
	verdict  string
}

// NewShadow returns an empty counter.
func NewShadow() *Shadow { return &Shadow{counts: map[shadowKey]int{}} }

// Record counts one verdict.
func (s *Shadow) Record(platform, walletVersion, verdict string) {
	if s == nil {
		return
	}
	k := shadowKey{platform: safeLabel(platform, 8), version: safeLabel(walletVersion, 24), verdict: safeLabel(verdict, 40)}
	s.mu.Lock()
	s.counts[k]++
	s.mu.Unlock()
}

// Flush logs the counts since the last flush, one line each, and resets them.
func (s *Shadow) Flush() {
	s.mu.Lock()
	counts := s.counts
	s.counts = map[shadowKey]int{}
	s.mu.Unlock()
	keys := make([]shadowKey, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.platform != b.platform {
			return a.platform < b.platform
		}
		if a.version != b.version {
			return a.version < b.version
		}
		return a.verdict < b.verdict
	})
	for _, k := range keys {
		log.Printf("wia shadow: platform=%s wallet=%s strict=%s count=%d", k.platform, k.version, k.verdict, counts[k])
	}
}

// Run flushes every interval until ctx ends, then once more.
func (s *Shadow) Run(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			s.Flush()
			return
		case <-t.C:
			s.Flush()
		}
	}
}

// safeLabel keeps a label to [0-9A-Za-z.+-] and at most max characters, so a
// client-sent value cannot carry anything else into the log: "none" when empty,
// "other" when it does not fit.
func safeLabel(s string, max int) string {
	if s == "" {
		return "none"
	}
	if len(s) > max {
		return "other"
	}
	for _, c := range s {
		ok := c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '.' || c == '+' || c == '-'
		if !ok {
			return "other"
		}
	}
	return s
}
