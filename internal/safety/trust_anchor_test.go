package safety

import "testing"

func TestIsTrustAnchorPath(t *testing.T) {
	t.Parallel()
	anchors := []string{
		"internal/safety/command_classifier.go",
		"internal/safety/trust_anchor.go",
		"Makefile",
		".github/workflows/ci.yml",
		"hooks.yaml",
		"trust-anchor-manifest.sha256", // the manifest protects itself
	}
	for _, p := range anchors {
		if !IsTrustAnchorPath(p) {
			t.Errorf("expected %q to be an anchor", p)
		}
	}
	nonAnchors := []string{
		"internal/session/loop.go",
		"cmd/serve.go",
		"README.md",
		"internal/safetyfoo/x.go", // prefix lookalike must NOT match
		"",
		".",
	}
	for _, p := range nonAnchors {
		if IsTrustAnchorPath(p) {
			t.Errorf("expected %q to NOT be an anchor", p)
		}
	}
}
