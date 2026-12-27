package safety

import (
	"strings"
	"testing"
)

func TestCommandClassifier_DestructiveActiveCommandBlocks(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name       string
		command    string
		wantReason string
	}{
		{"rm recursive", "rm -rf build", "recursive file deletion"},
		{"root deletion", "rm -rf /", "recursive root deletion"},
		{"git reset", "git reset --hard HEAD", "git reset"},
		{"git clean", "git clean -fdx", "git clean"},
		{"force push", "git push --force origin main", "force push"},
		{"mkfs", "mkfs.ext4 /dev/sdb1", "filesystem formatting"},
		{"dd", "dd if=/dev/zero of=/dev/sda", "raw disk"},
		{"secret write", "printf token > .env.local", "secret-bearing"},
		{"prolog with recursive delete", "set -e\nrm -rf build", "recursive file deletion"},
		{"strict prolog with secret write", "set -euo pipefail\nprintf token > .env.local", "secret-bearing"},
		{"umask prolog with recursive delete", "umask 077\nrm -rf build", "recursive file deletion"},
		{"privileged", "sudo pacman -Syu", "privileged"},
		{"shell c", "bash -c 'rm -rf build'", "recursive file deletion"},
		{"command substitution", "echo $(git reset --hard HEAD)", "git reset"},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := ClassifyCommand(tc.command)
			if !got.ShouldBlock {
				t.Fatalf("ClassifyCommand(%q).ShouldBlock = false, want true", tc.command)
			}
			if !strings.Contains(got.Reason, tc.wantReason) {
				t.Fatalf("reason = %q, want substring %q", got.Reason, tc.wantReason)
			}
		})
	}
}

func TestCommandClassifier_IgnoresQuotedAndHeredocLiterals(t *testing.T) {
	t.Parallel()

	cases := []string{
		`echo "rm -rf /"`,
		`printf '%s\n' 'git reset --hard HEAD'`,
		"cat <<'EOF'\nrm -rf /\nEOF",
		"cat <<EOF\nsudo rm -rf /\nEOF",
	}
	for _, command := range cases {
		command := command
		t.Run(command, func(t *testing.T) {
			t.Parallel()
			got := ClassifyCommand(command)
			if got.ShouldBlock {
				t.Fatalf("ClassifyCommand(%q) blocked with %q", command, got.Reason)
			}
		})
	}
}

func TestCommandClassifier_PrologOnlyCommandsRemainAllowed(t *testing.T) {
	t.Parallel()

	cases := []string{
		"set -e",
		"set -euo pipefail",
		"umask 077",
		"set -euo pipefail\numask 077",
		"set -e\numask 077\ngit status --short",
	}
	for _, command := range cases {
		command := command
		t.Run(command, func(t *testing.T) {
			t.Parallel()
			got := ClassifyCommand(command)
			if got.ShouldBlock {
				t.Fatalf("ClassifyCommand(%q) blocked with %q", command, got.Reason)
			}
		})
	}
}

func TestBuildSecretWritePathPattern_HomeAnchoredAndGenericAlternatives(t *testing.T) {
	t.Parallel()

	t.Run("home-anchored alternatives match the supplied home", func(t *testing.T) {
		t.Parallel()
		pattern := buildSecretWritePathPattern("/home/testuser")
		for _, command := range []string{
			`echo secret > /home/testuser/.env`,
			`echo secret > /home/testuser/.config/app/secrets/foo`,
		} {
			if !pattern.MatchString(command) {
				t.Errorf("buildSecretWritePathPattern(%q).MatchString(%q) = false, want true", "/home/testuser", command)
			}
		}
	})

	t.Run("home-anchored alternatives track an arbitrary home, not just /home/testuser", func(t *testing.T) {
		t.Parallel()
		pattern := buildSecretWritePathPattern("/home/otheruser")
		if !pattern.MatchString(`echo secret > /home/otheruser/.env`) {
			t.Errorf("expected match against the supplied home directory, not a hardcoded one")
		}
	})

	t.Run("empty home omits the home-anchored alternatives without panicking", func(t *testing.T) {
		t.Parallel()
		pattern := buildSecretWritePathPattern("")
		if pattern == nil {
			t.Fatalf("buildSecretWritePathPattern(\"\") returned nil")
		}
		// Generic alternatives must still work.
		if !pattern.MatchString(`echo secret > ~/.env`) {
			t.Errorf("expected generic ~/.env alternative to still match with empty home")
		}
	})

	t.Run("generic tilde and relative alternatives are preserved", func(t *testing.T) {
		t.Parallel()
		pattern := buildSecretWritePathPattern("/home/testuser")
		cases := []string{
			`echo secret > ~/.env`,
			`echo secret > .env`,
			`cat foo.pem`,
			`echo x > some/.secrets/blob`,
			`echo x > some/secrets/blob`,
			`echo $AWS_CREDENTIALS > out`,
			`cp /tmp/auth/token.json /tmp`,
		}
		for _, command := range cases {
			if !pattern.MatchString(command) {
				t.Errorf("expected generic alternative to match %q", command)
			}
		}
	})

	t.Run("package-level secretWritePathPattern is built from the real home", func(t *testing.T) {
		t.Parallel()
		if secretWritePathPattern == nil {
			t.Fatalf("secretWritePathPattern must not be nil")
		}
	})
}

func TestHasActiveShellMetacharacter_IsQuoteAndHeredocAware(t *testing.T) {
	t.Parallel()

	cases := []struct {
		command string
		want    bool
	}{
		{`echo hello; rm -rf /`, true},
		{`echo "hello; rm -rf /"`, false},
		{`echo '${PATH}'`, false},
		{`echo ${PATH}`, true},
		{`echo "$(id)"`, true},
		{"cat <<EOF\nrm -rf /\nEOF", false},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.command, func(t *testing.T) {
			t.Parallel()
			if got := HasActiveShellMetacharacter(tc.command); got != tc.want {
				t.Fatalf("HasActiveShellMetacharacter(%q) = %v, want %v", tc.command, got, tc.want)
			}
		})
	}
}

type riskCase struct {
	command string
	want    CommandRisk
}

func checkRisks(t *testing.T, cases []riskCase) {
	t.Helper()
	for _, tc := range cases {
		if got := ClassifyCommand(tc.command); got.Risk != tc.want {
			t.Errorf("ClassifyCommand(%q).Risk = %q (%s), want %q", tc.command, got.Risk, got.Reason, tc.want)
		}
	}
}

func TestCommandClassifier_CommandWordAndFlagSpelling(t *testing.T) {
	t.Parallel()

	checkRisks(t, []riskCase{
		{`/opt/bin/rm -rf out`, CommandRiskDestructive},
		{`"r"'m' "-"rf out`, CommandRiskDestructive},
		{`\git push --for\ce`, CommandRiskForcePush},
		{`$'\x72\155' -rf out`, CommandRiskDestructive},
		{"shr\\\ned -u a.txt", CommandRiskDestructive},
		{`ls;rm -rf out`, CommandRiskDestructive},
		{`ls|xargs rm -rf`, CommandRiskDestructive},
		{`(git reset --hard)`, CommandRiskDestructive},
		{`printf x>>.env`, CommandRiskSecretWrite},
		{`printf x &>"config/.env"`, CommandRiskSecretWrite},
		{`cat <<<a; rm -rf out`, CommandRiskDestructive},
		{"echo $((8<<1))\nrm -rf out", CommandRiskDestructive},
		{`cat 2>&1; ls "a;rm" -rf`, CommandRiskNone},
	})
}

func TestCommandClassifier_ExpandsKnownVariables(t *testing.T) {
	t.Parallel()

	checkRisks(t, []riskCase{
		{`P=/bin; $P/rm -rf out`, CommandRiskDestructive},
		{`export ARGS="push --force"; git $ARGS`, CommandRiskForcePush},
		{`OUT=.env; echo x > "${OUT}"`, CommandRiskSecretWrite},
		{`rm$IFS-rf$IFS'out'`, CommandRiskDestructive},
		{`set -- reset --hard; git "$@"`, CommandRiskDestructive},
		{`FLAG=--force; echo "$FLAG"; git push`, CommandRiskNone},
		{`$UNSET -rf out`, CommandRiskNone},
	})
}

func TestCommandClassifier_ReadsShellPayloads(t *testing.T) {
	t.Parallel()

	checkRisks(t, []riskCase{
		{`bash -euo pipefail -c 'rm -rf out'`, CommandRiskDestructive},
		{`bash --rcfile x.rc -c 'rm -rf out'`, CommandRiskDestructive},
		{`/usr/bin/ksh -c 'git push -f'`, CommandRiskForcePush},
		{`eval "git reset" --hard`, CommandRiskDestructive},
		{`echo ${X:-$(sudo id)}`, CommandRiskPrivileged},
		{"cat <<EOF\n`rm -rf out`\nEOF", CommandRiskDestructive},
		{"cat <<\"EOF\"\n`rm -rf out`\nEOF", CommandRiskNone},
		{`bash build.sh -c 'rm -rf out'`, CommandRiskNone},
		{"git commit -m \"$(cat <<'EOF'\nDon't (yet)\nEOF\n)\" && git push -f", CommandRiskForcePush},
	})
}

func TestCommandClassifier_IgnoresTextThatDoesNotRun(t *testing.T) {
	t.Parallel()

	checkRisks(t, []riskCase{
		{`printf '%s' '$(rm -rf out)'`, CommandRiskNone},
		{"printf '`git push -f`'", CommandRiskNone},
		{`ls;# rm -rf out`, CommandRiskNone},
		{`ls # $(rm -rf out)`, CommandRiskNone},
		{"cat <<\\END\ngit reset --hard\nEND", CommandRiskNone},
		{`cat .env >out.txt`, CommandRiskNone},
		{`echo a#b; rm -rf out`, CommandRiskDestructive},
	})
}

func TestCommandClassifier_KeepsNestedActiveText(t *testing.T) {
	t.Parallel()

	got := ClassifyCommand(`bash -c 'rm -rf build'`)
	if got.Command != `bash -c 'rm -rf build'` || got.ActiveText != "rm -rf build" || got.MatchedText != "rm" {
		t.Fatalf("classification = %+v", got)
	}
}

func TestCommandClassifier_TruncatedInputDoesNotPanic(t *testing.T) {
	t.Parallel()

	command := "case \"$x\" in (a|b) f() { x=(1 $(id)); };; *) [[ a < b && (c) ]];; esac; cat <<-'E' <<F >(tee a) <(id)\n\tE\n${y:-`id`}$'\\x41\\101' \"\\$z ${w} $@\"\nF\n((1<<2)); bash -o x -c 'eval \"$(id)\"' &> a 2>&1 \\\n"
	for start := range command {
		for end := start; end <= len(command); end++ {
			ClassifyCommand(command[start:end])
		}
	}
	for _, unit := range []string{"$(", "\"$(", "`", "((", "${", "<(", "<<", "(", "x=(", "case x in ", "eval "} {
		ClassifyCommand(strings.Repeat(unit, 500))
	}
}
