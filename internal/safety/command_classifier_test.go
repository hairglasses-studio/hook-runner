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

func TestCommandClassifier_MatchesOnlyTheCommandWord(t *testing.T) {
	t.Parallel()

	checkRisks(t, []riskCase{
		{`echo rm -rf out`, CommandRiskNone},
		{`X='a; rm -rf out'; ls $X`, CommandRiskNone},
		{`apt-cache show shred`, CommandRiskNone},
		{`command -v shred`, CommandRiskNone},
		{`command -V mkfs.ext4`, CommandRiskNone},
		{`git add tee .env > out.txt`, CommandRiskNone},
		{`case $1 in rm|shred) ls;; esac`, CommandRiskNone},
		{`case $1 in a) ls;; b) rm -rf out;; esac`, CommandRiskDestructive},
		{`case $1 in a) ls;; esac; shred a.txt`, CommandRiskDestructive},
		{`for x in shred; do shred $x; done`, CommandRiskDestructive},
		{`until git reset --hard; do sleep 1; done`, CommandRiskDestructive},
		{`function wipe { rm -rf out; }`, CommandRiskDestructive},
		{`wipe () { rm -rf out; }`, CommandRiskDestructive},
		{`[[ $a > .env ]] && ls`, CommandRiskNone},
		{`[[ -d out ]]&& rm -rf out`, CommandRiskDestructive},
		{`A=1 B=2 rm -rf out`, CommandRiskDestructive},
	})
}

func TestCommandClassifier_UnwrapsLaunchers(t *testing.T) {
	t.Parallel()

	checkRisks(t, []riskCase{
		{`env -u HOME A=1 /bin/rm -rf out`, CommandRiskDestructive},
		{`env -S 'rm -rf out'`, CommandRiskDestructive},
		{`nohup nice -n 5 timeout -k 5 60 rm -rf out`, CommandRiskDestructive},
		{`xargs -0 -I {} rm -rf {}`, CommandRiskDestructive},
		{`xargs -n1 grep shred`, CommandRiskNone},
		{`xargs -P 4 sh -c 'rm -rf "$1"'`, CommandRiskDestructive},
		{`time -p git push -f`, CommandRiskForcePush},
		{`find . -name x -exec grep rm {} \; -exec rm -rf {} +`, CommandRiskDestructive},
		{`find . -name shred -exec ls {} \;`, CommandRiskNone},
		{`flock -w 5 lock -c 'git clean -fd'`, CommandRiskDestructive},
		{`ssh -p 22 host 'rm -rf out'`, CommandRiskDestructive},
		{`ssh host uptime`, CommandRiskNone},
		{`docker run --rm -it -v /a:/b alpine rm -rf /b`, CommandRiskDestructive},
		{`docker compose exec web rm -rf out`, CommandRiskDestructive},
		{`docker build -t shred .`, CommandRiskNone},
		{`kubectl -n dev exec -it pod -- rm -rf out`, CommandRiskDestructive},
		{`exec -a x rm -rf out`, CommandRiskDestructive},
		{`uv run --python 3.12 rm -rf out`, CommandRiskDestructive},
		{`nsenter -t 1 -m rm -rf out`, CommandRiskDestructive},
		{`script -qc 'rm -rf out' log`, CommandRiskDestructive},
		{`echo x | sudo -u root tee .env`, CommandRiskSecretWrite},
		{`doas -u root rm -rf out`, CommandRiskPrivileged},
		{`sudo sh -c 'rm -rf out'`, CommandRiskPrivileged},
	})
	if got := ClassifyCommand(`doas id`).MatchedText; got != "doas" {
		t.Errorf("MatchedText = %q, want doas", got)
	}
}

func TestCommandClassifier_UnwrapsLessCommonLaunchers(t *testing.T) {
	t.Parallel()

	checkRisks(t, []riskCase{
		{`gosu app rm -rf out`, CommandRiskDestructive},
		{`su-exec app:app rm -rf out`, CommandRiskDestructive},
		{`gosu rm ls`, CommandRiskNone},
		{`sg docker -c 'rm -rf out'`, CommandRiskDestructive},
		{`sg docker 'rm -rf out'`, CommandRiskDestructive},
		{`tini -s -- rm -rf out`, CommandRiskDestructive},
		{`dumb-init -r 15:3 rm -rf out`, CommandRiskDestructive},
		{`firejail --net=none rm -rf out`, CommandRiskDestructive},
		{`proxychains4 -q -f my.conf git push -f`, CommandRiskForcePush},
		{`torsocks -P 9050 git push --force`, CommandRiskForcePush},
		{`ls | entr -c rm -rf out`, CommandRiskDestructive},
		{`ls | entr -s 'rm -rf out'`, CommandRiskDestructive},
		{`tmux new-session -d -s work 'rm -rf out'`, CommandRiskDestructive},
		{`tmux -L sock send-keys -t work 'rm -rf out' Enter`, CommandRiskDestructive},
		{`tmux kill-session -t shred`, CommandRiskNone},
		{`tmux new-session -d -s shred`, CommandRiskNone},
		{`tmux display-message 'rm -rf out'`, CommandRiskNone},
		{`screen -dmS work rm -rf out`, CommandRiskDestructive},
		{`screen -S shred -ls`, CommandRiskNone},
		{`adb -s emulator-5554 shell rm -rf /sdcard/x`, CommandRiskDestructive},
		{`adb push shred /sdcard/x`, CommandRiskNone},
		{`gcloud compute ssh vm --zone z --command='rm -rf out'`, CommandRiskDestructive},
		{`gcloud compute ssh vm --command 'rm -rf out'`, CommandRiskDestructive},
		{`gcloud compute instances list`, CommandRiskNone},
		{`mise exec node@22 -- rm -rf out`, CommandRiskDestructive},
		{`mise x -c 'rm -rf out'`, CommandRiskDestructive},
		{`mise install shred`, CommandRiskNone},
		{`nix develop .#dev -c rm -rf out`, CommandRiskDestructive},
		{`nix shell nixpkgs#git --command git reset --hard`, CommandRiskDestructive},
		{`nix develop .#shred`, CommandRiskNone},
		{`nix-shell -p git curl --run 'rm -rf out'`, CommandRiskDestructive},
		{`nix-shell -p shred`, CommandRiskNone},
		{`$'\162m' -rf out`, CommandRiskDestructive},
		{`$'\562m' -rf out`, CommandRiskDestructive},
	})
}

func TestCommandClassifier_ReadsTextPrintedIntoAShell(t *testing.T) {
	t.Parallel()

	checkRisks(t, []riskCase{
		{`echo rm -rf out | bash`, CommandRiskDestructive},
		{`printf '%s\n' 'git push -f' |& sh -x`, CommandRiskForcePush},
		{`echo rm -rf out | cat`, CommandRiskNone},
		{`echo rm -rf out | sh ./build.sh`, CommandRiskNone},
		{`echo rm -rf out || sh`, CommandRiskNone},
		{`echo rm -rf out | cat; sh`, CommandRiskNone},
	})
}

func TestCommandClassifier_OptionSpellings(t *testing.T) {
	t.Parallel()

	checkRisks(t, []riskCase{
		{`rm -vr out`, CommandRiskDestructive},
		{`rm out --recursive`, CommandRiskDestructive},
		{`rm -- -r`, CommandRiskNone},
		{`rm --one-file-system a.txt`, CommandRiskNone},
		{`git --git-dir x/.git --work-tree=x reset HEAD~1 --hard`, CommandRiskDestructive},
		{`git -c alias.x=reset log --hard`, CommandRiskNone},
		{`git commit -m reset --hard`, CommandRiskNone},
		{`git clean -d --force`, CommandRiskDestructive},
		{`git clean -d`, CommandRiskNone},
		{`git clean -nfd`, CommandRiskNone},
		{`git clean -e -n -f`, CommandRiskDestructive},
		{`git checkout main -- a.txt`, CommandRiskDestructive},
		{`git checkout -qf main`, CommandRiskDestructive},
		{`git checkout main --`, CommandRiskNone},
		{`git push -qf`, CommandRiskForcePush},
		{`git push -o -f origin main`, CommandRiskNone},
		{`git push origin a:b +c`, CommandRiskForcePush},
		{`git push --force --dry-run`, CommandRiskNone},
		{`git push --force-with-lease`, CommandRiskNone},
		{`chmod 666 a.txt`, CommandRiskDestructive},
		{`chmod -R 02777 out`, CommandRiskDestructive},
		{`chmod u=rw,o=rw a.txt`, CommandRiskDestructive},
		{`chmod a-w,u+w a.txt`, CommandRiskNone},
		{`chmod 0775 out`, CommandRiskNone},
		{`chmod --reference=777 out`, CommandRiskNone},
		{`dd if=/dev/sda bs=1M`, CommandRiskNone},
		{`dd if=a.img > /dev/sdb`, CommandRiskDestructive},
		{`dd if=a.img 2>/dev/null`, CommandRiskNone},
		{`gh api -XDELETE repos/a/b`, CommandRiskDestructive},
		{`gh api --method delete repos/a/b`, CommandRiskDestructive},
		{`gh -R a/b repo delete`, CommandRiskDestructive},
		{`gh api -f method=DELETE repos/a/b`, CommandRiskNone},
		{`pactl -s host unload-module 3`, CommandRiskDestructive},
	})
	if got := ClassifyCommand(`rm -r -- //`).Reason; got != "refusing recursive root deletion" {
		t.Errorf("reason = %q", got)
	}
}
