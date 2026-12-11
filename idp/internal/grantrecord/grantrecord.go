// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

// Package grantrecord keeps every token a service account is given or refused,
// one JSON object a line, in a file beside the database, so that it outlives
// the container. The file is only appended to. When it reaches its size it is
// set aside as .1 (the one before as .2, and so on) and a new one begins; the
// oldest beyond the number kept is removed.
package grantrecord

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"sync"
	"time"
)

// Entry is one grant asked for.
type Entry struct {
	Time     time.Time `json:"time"`
	Outcome  string    `json:"outcome"` // issued, unknown_account, refused_key, unverified, refused_audience
	Account  string    `json:"account"`
	KeyID    string    `json:"key_id,omitempty"`
	Audience string    `json:"audience,omitempty"`
	Roles    []string  `json:"roles,omitempty"`
	Seconds  int       `json:"seconds,omitempty"` // how long the token lasts
	Address  string    `json:"address"`
}

// Record is the file of entries.
type Record struct {
	mu      sync.Mutex
	path    string
	f       *os.File
	size    int64
	maxSize int64
	keep    int
}

// Open opens the record at path for appending. A file reaching maxSize bytes is
// set aside, and keep files set aside are kept.
func Open(path string, maxSize int64, keep int) (*Record, error) {
	if maxSize <= 0 || keep < 1 {
		return nil, fmt.Errorf("grant record: a size and at least one file kept are needed")
	}
	rec := &Record{path: path, maxSize: maxSize, keep: keep}
	if err := rec.open(); err != nil {
		return nil, err
	}
	return rec, nil
}

func (rec *Record) open() error {
	f, err := os.OpenFile(rec.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	rec.f, rec.size = f, st.Size()
	return nil
}

// rotate sets the file aside and begins a new one. Called with mu held. If
// the file cannot be set aside, the record goes on appending to it.
func (rec *Record) rotate() error {
	rec.f.Close()
	rec.f = nil
	os.Remove(fmt.Sprintf("%s.%d", rec.path, rec.keep))
	for i := rec.keep - 1; i >= 1; i-- {
		os.Rename(fmt.Sprintf("%s.%d", rec.path, i), fmt.Sprintf("%s.%d", rec.path, i+1))
	}
	setAside := os.Rename(rec.path, rec.path+".1")
	if err := rec.open(); err != nil {
		return err
	}
	return setAside
}

// Write appends an entry. What cannot be written goes to the log instead.
func (rec *Record) Write(e Entry) {
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	line, err := json.Marshal(e)
	if err == nil {
		line = append(line, '\n')
		rec.mu.Lock()
		if rec.f != nil && rec.size > 0 && rec.size+int64(len(line)) > rec.maxSize {
			if rerr := rec.rotate(); rerr != nil {
				log.Printf("grant record: not set aside: %v", rerr)
			}
		}
		if rec.f == nil {
			err = rec.open()
		}
		if err == nil {
			var n int
			n, err = rec.f.Write(line)
			rec.size += int64(n)
		}
		rec.mu.Unlock()
	}
	if err != nil {
		log.Printf("GRANT RECORD NOT WRITTEN: %v: %s", err, line)
	}
}

// Close closes the file.
func (rec *Record) Close() error {
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if rec.f == nil {
		return nil
	}
	return rec.f.Close()
}
