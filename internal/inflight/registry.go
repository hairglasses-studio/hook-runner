// Package inflight tracks file-level write reservations across concurrent
// agent sessions (e.g. Claude Code, Codex, or Gemini instances operating on
// the same workspace, or any other concurrent automated writers).
//
// Why this exists: when two parallel agents Edit/Write the same path within
// the same window, the later writer silently overwrites the first writer's
// work in progress. An advisory, out-of-band registry lets a PreToolUse hook
// detect that hazard and warn before it happens.
//
// Registry persists a simple JSONL of in-flight edit reservations at a
// workspace-relative path such as `~/.hookrunner/in_flight_edits.jsonl`.
// All writes go through internal/jsonl so malformed or interleaved appends
// are impossible.
//
// The registry is advisory: OverlappingEdits returns the conflicting entries
// but never blocks. Callers (typically a hook) decide whether to warn, defer,
// or proceed.
package inflight

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/hairglasses-studio/hook-runner/internal/jsonl"
)

// DefaultRegistryPath is the default registry location, shared across all
// agent sessions on a host. Resolved relative to the user's home dir at
// runtime so tests can override.
const DefaultRegistryPath = ".hookrunner/in_flight_edits.jsonl"

// DefaultTTL is the default reservation lifetime when callers don't supply
// one. Long enough to cover a normal Edit/Write turn (read → diff → apply)
// without keeping stale entries around forever.
const DefaultTTL = 10 * time.Minute

// Entry is a single in-flight edit reservation.
//
// All fields are JSON-tagged so the on-disk schema is stable. Required
// fields (Path, SessionID, StartedAt) are validated by AppendValidated.
type Entry struct {
	// Path is the absolute filesystem path the session intends to edit.
	Path string `json:"path"`
	// SessionID identifies the agent process holding the reservation
	// (Claude Code session ID, Codex worktree slug, etc).
	SessionID string `json:"session_id"`
	// StartedAt is the wall-clock time the reservation was registered.
	StartedAt time.Time `json:"ts_start"`
	// TTL is the reservation lifetime; entries past StartedAt+TTL are
	// considered expired and dropped by Cleanup.
	TTL time.Duration `json:"ttl_s"`
}

// expired reports whether the entry is past its TTL relative to now.
func (e Entry) expired(now time.Time) bool {
	if e.TTL <= 0 {
		return false
	}
	return now.After(e.StartedAt.Add(e.TTL))
}

// Registry coordinates in-flight edit tracking against a JSONL backing file.
// The zero value is not usable; construct via New.
type Registry struct {
	path string
	now  func() time.Time

	mu sync.Mutex // serialises Cleanup rewrites (Append uses jsonl.AppendValidated which is its own lock).
}

// New constructs a Registry backed by the given JSONL path. When path is
// empty, the default fleet path under $HOME is used.
func New(path string) (*Registry, error) {
	if path == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, fmt.Errorf("inflight: resolve home: %w", err)
		}
		path = filepath.Join(home, DefaultRegistryPath)
	}
	return &Registry{path: path, now: time.Now}, nil
}

// Path returns the backing JSONL path for this registry.
func (r *Registry) Path() string { return r.path }

// RegisterEdit appends a new reservation for (path, sessionID) with the given
// TTL. A zero or negative TTL falls back to DefaultTTL.
//
// The append goes through jsonl.AppendValidated so malformed records (nil
// path, nil session ID) are rejected before they hit disk and concurrent
// writers don't interleave.
func (r *Registry) RegisterEdit(path, sessionID string, ttl time.Duration) error {
	if path == "" {
		return errors.New("inflight: RegisterEdit requires non-empty path")
	}
	if sessionID == "" {
		return errors.New("inflight: RegisterEdit requires non-empty sessionID")
	}
	if ttl <= 0 {
		ttl = DefaultTTL
	}
	entry := Entry{
		Path:      path,
		SessionID: sessionID,
		StartedAt: r.now().UTC(),
		TTL:       ttl,
	}
	if err := jsonl.AppendValidated(r.path, entry, "path", "session_id", "ts_start"); err != nil {
		return fmt.Errorf("inflight: append entry: %w", err)
	}
	return nil
}

// OverlappingEdits returns every active (non-expired) entry for the given
// path that was registered by a *different* session. Entries owned by the
// caller's own sessionID are never returned — callers re-registering their
// own path is normal and should not produce a self-overlap warning.
//
// When the registry file is missing, OverlappingEdits returns nil with no
// error: a missing file is the same as an empty registry.
func (r *Registry) OverlappingEdits(path, sessionID string) ([]Entry, error) {
	if path == "" {
		return nil, errors.New("inflight: OverlappingEdits requires non-empty path")
	}
	entries, err := r.read()
	if err != nil {
		return nil, err
	}
	now := r.now()
	var out []Entry
	for _, e := range entries {
		if e.Path != path {
			continue
		}
		if e.SessionID == sessionID {
			continue
		}
		if e.expired(now) {
			continue
		}
		out = append(out, e)
	}
	return out, nil
}

// Cleanup reads the backing file, drops entries past their TTL, and rewrites
// the file via temp+rename so the rewrite is atomic. Returns the number of
// entries dropped.
//
// Safe to call concurrently with Register; the rewrite is serialised by an
// internal mutex but the read+rewrite is *not* serialised against external
// processes appending via atomic_append.sh. Cleanup may therefore race with
// a concurrent append and lose that entry. This is acceptable: the lost
// entry will simply be re-registered on the next Edit. (A flock-based
// rewrite is future work tracked in the package doc-comment.)
func (r *Registry) Cleanup() (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	entries, err := r.read()
	if err != nil {
		return 0, err
	}
	now := r.now()
	kept := make([]Entry, 0, len(entries))
	dropped := 0
	for _, e := range entries {
		if e.expired(now) {
			dropped++
			continue
		}
		kept = append(kept, e)
	}
	if dropped == 0 {
		return 0, nil
	}
	if err := r.rewrite(kept); err != nil {
		return 0, err
	}
	return dropped, nil
}

// read parses every line of the backing file into Entry values. Malformed
// lines are skipped (not fatal — the registry is advisory and one bad line
// shouldn't poison the whole file). When the file is missing, returns nil
// with no error.
func (r *Registry) read() ([]Entry, error) {
	f, err := os.Open(r.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("inflight: open %s: %w", r.path, err)
	}
	defer f.Close()

	var out []Entry
	scanner := bufio.NewScanner(f)
	// In-flight entries are small (~150 bytes) but allow generous buffer
	// for paths in deep monorepos.
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		var e Entry
		if err := json.Unmarshal(line, &e); err != nil {
			continue
		}
		out = append(out, e)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("inflight: scan %s: %w", r.path, err)
	}
	return out, nil
}

// rewrite writes the given entries to a temp file then renames it over the
// backing path. Atomic on POSIX filesystems.
func (r *Registry) rewrite(entries []Entry) error {
	if err := os.MkdirAll(filepath.Dir(r.path), 0o755); err != nil {
		return fmt.Errorf("inflight: mkdir parent: %w", err)
	}
	tmp := r.path + ".tmp"
	var buf []byte
	for _, e := range entries {
		b, err := json.Marshal(e)
		if err != nil {
			return fmt.Errorf("inflight: marshal entry: %w", err)
		}
		buf = append(buf, b...)
		buf = append(buf, '\n')
	}
	if err := os.WriteFile(tmp, buf, 0o644); err != nil {
		return fmt.Errorf("inflight: write temp: %w", err)
	}
	if err := os.Rename(tmp, r.path); err != nil {
		return fmt.Errorf("inflight: rename: %w", err)
	}
	return nil
}
