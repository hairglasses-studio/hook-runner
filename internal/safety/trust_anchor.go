package safety

// trust_anchor.go — protected-path primitives for a "safety files can't
// silently edit themselves" guard.
//
// An autonomous agent with write access can, in principle, edit the very
// files that make it safe (this package, the hook runner config, CI). This
// file gives a hook (or CI check) a single source of truth for "is this path
// one we should never let an agent modify without an explicit human/CI
// override" — see IsTrustAnchorPath.
//
// This is a deliberately small slice of a larger safety-tooling package:
// only the trust-anchor path check is included here. Diff-based tamper
// detection, manifest checksums, and CI wiring are host-application
// concerns layered on top of IsTrustAnchorPath, not part of this package.

import (
	"path/filepath"
	"strings"
)

// TrustAnchorManifestPath is a repo-relative checksum manifest path
// convention. It is itself treated as an anchor (see IsTrustAnchorPath) even
// though this package does not implement checksum generation/verification —
// that is host-application-specific and layered on top.
const TrustAnchorManifestPath = "trust-anchor-manifest.sha256"

// TrustAnchorPaths returns the repo-relative path prefixes a host application
// considers protected: an agent (or any automated writer) should not be able
// to modify these without an out-of-band approval. A path is an anchor if it
// equals, or lives under, any returned prefix.
//
// This default set is intentionally generic and illustrative — swap it for
// your own safety-relevant paths (the safety package itself, hook config, CI
// pipeline definitions, deploy scripts, etc).
func TrustAnchorPaths() []string {
	return []string{
		"internal/safety/",
		"hooks.yaml",
		".github/workflows/",
		"Makefile",
	}
}

// IsTrustAnchorPath reports whether the (repo-relative) path is a protected
// anchor. Inputs are cleaned and slash-normalized first. The checksum
// manifest path itself is always protected here even though this package
// does not compute or verify its checksum.
func IsTrustAnchorPath(rel string) bool {
	rel = filepath.ToSlash(filepath.Clean(strings.TrimSpace(rel)))
	if rel == "." || rel == "" {
		return false
	}
	if rel == TrustAnchorManifestPath {
		return true
	}
	for _, p := range TrustAnchorPaths() {
		p = strings.TrimRight(filepath.ToSlash(p), "/")
		if rel == p || strings.HasPrefix(rel, p+"/") {
			return true
		}
	}
	return false
}
