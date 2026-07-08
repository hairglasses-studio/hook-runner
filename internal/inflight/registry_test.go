package inflight

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// freezeClock returns a now() func that returns a fixed time, mutated via
// the returned setter.
func freezeClock(t *testing.T, start time.Time) (func() time.Time, func(time.Time)) {
	t.Helper()
	cur := start
	return func() time.Time { return cur }, func(next time.Time) { cur = next }
}

func newTestRegistry(t *testing.T) (*Registry, string) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "in_flight_edits.jsonl")
	r, err := New(path)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return r, path
}

func TestNew_DefaultPathIncludesHome(t *testing.T) {
	t.Setenv("HOME", "/tmp/inflight-home-test")
	r, err := New("")
	if err != nil {
		t.Fatalf("New(\"\"): %v", err)
	}
	if !strings.HasPrefix(r.Path(), "/tmp/inflight-home-test/") {
		t.Errorf("default path %q should start with HOME", r.Path())
	}
	if !strings.HasSuffix(r.Path(), "in_flight_edits.jsonl") {
		t.Errorf("default path %q should end with in_flight_edits.jsonl", r.Path())
	}
}

func TestRegistry_RegisterAndCleanup(t *testing.T) {
	r, path := newTestRegistry(t)
	now, advance := freezeClock(t, time.Date(2026, 5, 10, 12, 0, 0, 0, time.UTC))
	r.now = now

	if err := r.RegisterEdit("/tmp/foo.go", "sess-A", time.Minute); err != nil {
		t.Fatalf("RegisterEdit: %v", err)
	}
	if err := r.RegisterEdit("/tmp/bar.go", "sess-B", time.Minute); err != nil {
		t.Fatalf("RegisterEdit: %v", err)
	}

	// File exists and contains two lines.
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if got := strings.Count(string(data), "\n"); got != 2 {
		t.Fatalf("expected 2 lines, got %d (data=%q)", got, data)
	}

	// Both still active before TTL.
	advance(time.Date(2026, 5, 10, 12, 0, 30, 0, time.UTC))
	dropped, err := r.Cleanup()
	if err != nil {
		t.Fatalf("Cleanup: %v", err)
	}
	if dropped != 0 {
		t.Errorf("expected 0 dropped before TTL, got %d", dropped)
	}

	// Advance past TTL — both should drop.
	advance(time.Date(2026, 5, 10, 12, 5, 0, 0, time.UTC))
	dropped, err = r.Cleanup()
	if err != nil {
		t.Fatalf("Cleanup: %v", err)
	}
	if dropped != 2 {
		t.Errorf("expected 2 dropped after TTL, got %d", dropped)
	}

	// File now empty (or contains only zero-length content).
	data, err = os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile post-cleanup: %v", err)
	}
	if strings.TrimSpace(string(data)) != "" {
		t.Errorf("expected empty file post-cleanup, got %q", data)
	}
}

func TestRegistry_OverlappingEdits(t *testing.T) {
	r, _ := newTestRegistry(t)
	now, _ := freezeClock(t, time.Date(2026, 5, 10, 12, 0, 0, 0, time.UTC))
	r.now = now

	// Two sessions claim the same file.
	mustRegister(t, r, "/tmp/shared.go", "sess-A", time.Minute)
	mustRegister(t, r, "/tmp/shared.go", "sess-B", time.Minute)
	mustRegister(t, r, "/tmp/other.go", "sess-C", time.Minute)

	// From sess-A's perspective: only sess-B should appear as overlap on shared.go.
	overlaps, err := r.OverlappingEdits("/tmp/shared.go", "sess-A")
	if err != nil {
		t.Fatalf("OverlappingEdits: %v", err)
	}
	if len(overlaps) != 1 {
		t.Fatalf("expected 1 overlap from sess-A POV, got %d (%+v)", len(overlaps), overlaps)
	}
	if overlaps[0].SessionID != "sess-B" {
		t.Errorf("expected overlap from sess-B, got %q", overlaps[0].SessionID)
	}

	// From sess-C's perspective: shared.go has two overlappers (A + B).
	overlaps, err = r.OverlappingEdits("/tmp/shared.go", "sess-C")
	if err != nil {
		t.Fatalf("OverlappingEdits: %v", err)
	}
	if len(overlaps) != 2 {
		t.Fatalf("expected 2 overlaps from sess-C POV, got %d", len(overlaps))
	}

	// other.go from sess-C's POV: no overlap (own session is filtered).
	overlaps, err = r.OverlappingEdits("/tmp/other.go", "sess-C")
	if err != nil {
		t.Fatalf("OverlappingEdits: %v", err)
	}
	if len(overlaps) != 0 {
		t.Errorf("expected 0 self-overlap, got %d", len(overlaps))
	}

	// Path mismatch returns nothing.
	overlaps, err = r.OverlappingEdits("/tmp/missing.go", "sess-A")
	if err != nil {
		t.Fatalf("OverlappingEdits: %v", err)
	}
	if len(overlaps) != 0 {
		t.Errorf("expected 0 for unrelated path, got %d", len(overlaps))
	}
}

func TestRegistry_TTLExpiry(t *testing.T) {
	r, _ := newTestRegistry(t)
	now, advance := freezeClock(t, time.Date(2026, 5, 10, 12, 0, 0, 0, time.UTC))
	r.now = now

	mustRegister(t, r, "/tmp/x.go", "sess-A", 30*time.Second)

	// Within TTL: present.
	advance(time.Date(2026, 5, 10, 12, 0, 10, 0, time.UTC))
	overlaps, err := r.OverlappingEdits("/tmp/x.go", "other")
	if err != nil {
		t.Fatalf("OverlappingEdits: %v", err)
	}
	if len(overlaps) != 1 {
		t.Fatalf("within TTL: expected 1 overlap, got %d", len(overlaps))
	}

	// Past TTL: filtered out by OverlappingEdits even before Cleanup runs.
	advance(time.Date(2026, 5, 10, 12, 1, 0, 0, time.UTC))
	overlaps, err = r.OverlappingEdits("/tmp/x.go", "other")
	if err != nil {
		t.Fatalf("OverlappingEdits: %v", err)
	}
	if len(overlaps) != 0 {
		t.Errorf("past TTL: expected 0 overlaps, got %d", len(overlaps))
	}
}

func TestRegistry_RegisterEdit_Validation(t *testing.T) {
	r, _ := newTestRegistry(t)

	if err := r.RegisterEdit("", "sess-A", time.Minute); err == nil {
		t.Error("expected error on empty path")
	}
	if err := r.RegisterEdit("/tmp/x.go", "", time.Minute); err == nil {
		t.Error("expected error on empty sessionID")
	}

	// Zero TTL falls back to default.
	if err := r.RegisterEdit("/tmp/x.go", "sess-A", 0); err != nil {
		t.Fatalf("zero TTL should be accepted via fallback: %v", err)
	}
}

func TestRegistry_OverlappingEdits_MissingFile(t *testing.T) {
	dir := t.TempDir()
	r, err := New(filepath.Join(dir, "does-not-exist.jsonl"))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	overlaps, err := r.OverlappingEdits("/tmp/x.go", "sess-A")
	if err != nil {
		t.Fatalf("missing file should not error: %v", err)
	}
	if len(overlaps) != 0 {
		t.Errorf("missing file: expected 0 overlaps, got %d", len(overlaps))
	}
}

func TestRegistry_Cleanup_MalformedLineSkipped(t *testing.T) {
	r, path := newTestRegistry(t)
	now, _ := freezeClock(t, time.Date(2026, 5, 10, 12, 0, 0, 0, time.UTC))
	r.now = now

	mustRegister(t, r, "/tmp/good.go", "sess-A", time.Minute)
	// Append a malformed line directly.
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if _, err := f.WriteString("garbage-not-json\n"); err != nil {
		t.Fatalf("write garbage: %v", err)
	}
	_ = f.Close()

	// OverlappingEdits should still find the good entry and skip the garbage.
	overlaps, err := r.OverlappingEdits("/tmp/good.go", "other")
	if err != nil {
		t.Fatalf("OverlappingEdits: %v", err)
	}
	if len(overlaps) != 1 {
		t.Errorf("expected 1 overlap (garbage line skipped), got %d", len(overlaps))
	}
}

func mustRegister(t *testing.T, r *Registry, path, session string, ttl time.Duration) {
	t.Helper()
	if err := r.RegisterEdit(path, session, ttl); err != nil {
		t.Fatalf("RegisterEdit(%q,%q): %v", path, session, err)
	}
}
