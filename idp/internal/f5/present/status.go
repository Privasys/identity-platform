// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package present

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/Privasys/idp/internal/f5/jose"
	"github.com/Privasys/idp/internal/f5/statuslist"
)

// StatusTTL is how long a fetched list is used before it is fetched again.
const StatusTTL = time.Hour

// statusMaxValidity is the longest a list token may be valid (exp - iat):
// a host or CDN can replay an older unexpired list, so this bounds how
// late a revocation can show (F5 section 7).
const statusMaxValidity = 2 * time.Hour

const statusMaxBody = 64 << 10

// Statuses fetches and caches the verifier's status lists. The fetch is
// not the trust anchor: every list is checked against the pinned ES256 key.
type Statuses struct {
	cfg    *Config
	client *http.Client
	now    func() time.Time

	mu    sync.Mutex
	cache map[string]cachedList
}

type cachedList struct {
	token   string
	fetched time.Time
	exp     time.Time
}

// NewStatuses makes a status cache for cfg. client may be nil.
func NewStatuses(cfg *Config, client *http.Client) *Statuses {
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	// The list is fetched from the uri the credential names and nowhere
	// else: a redirect is refused, so the fetch stays under the prefix.
	c := *client
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	client = &c
	return &Statuses{cfg: cfg, client: client, now: time.Now, cache: map[string]cachedList{}}
}

// Valid reports whether entry idx of list uri is not revoked. Any failure
// to get or check the list is an error, never a pass.
func (s *Statuses) Valid(ctx context.Context, uri string, idx int64) (bool, error) {
	if !s.cfg.StatusURIAllowed(uri) {
		return false, errors.New("f5: the status list is not one of the pinned verifier's")
	}
	now := s.now()
	s.mu.Lock()
	c, ok := s.cache[uri]
	s.mu.Unlock()
	if !ok || now.Sub(c.fetched) >= StatusTTL || !now.Before(c.exp) {
		tok, err := s.fetch(ctx, uri)
		if err != nil {
			return false, err
		}
		exp, err := s.checkToken(tok, uri, now)
		if err != nil {
			return false, err
		}
		c = cachedList{token: tok, fetched: now, exp: exp}
		s.mu.Lock()
		s.cache[uri] = c
		s.mu.Unlock()
	}
	return statuslist.Check(c.token, s.cfg.ES256.Key, uri, idx, now, time.Minute)
}

// checkToken checks what statuslist.Check does not: the signing kid is the
// pinned ES256 kid, the list is not a dev list, and exp - iat is at most
// two hours. It returns the list's exp.
func (s *Statuses) checkToken(tok, uri string, now time.Time) (time.Time, error) {
	var p statuslist.Payload
	parsed, err := jose.VerifyWith(tok, s.cfg.ES256.Key, statuslist.Typ, &p)
	if err != nil {
		return time.Time{}, fmt.Errorf("f5 status: %w", err)
	}
	if parsed.Header.Kid != s.cfg.ES256.Kid {
		return time.Time{}, errors.New("f5 status: the list is not signed by the pinned ES256 kid")
	}
	if p.Dev {
		return time.Time{}, errors.New("f5 status: a dev status list")
	}
	if p.Exp <= p.Iat || time.Duration(p.Exp-p.Iat)*time.Second > statusMaxValidity {
		return time.Time{}, errors.New("f5 status: the list is valid for too long")
	}
	if _, err := statuslist.Check(tok, s.cfg.ES256.Key, uri, 0, now, time.Minute); err != nil {
		return time.Time{}, err
	}
	return time.Unix(p.Exp, 0), nil
}

func (s *Statuses) fetch(ctx context.Context, uri string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, uri, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", "application/statuslist+jwt")
	resp, err := s.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("f5 status: fetch: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("f5 status: fetch: HTTP %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, statusMaxBody+1))
	if err != nil || len(b) > statusMaxBody {
		return "", errors.New("f5 status: the list is unreadable or too large")
	}
	return string(b), nil
}
