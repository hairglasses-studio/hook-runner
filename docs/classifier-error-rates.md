# Command classifier error rates

## Question

How often does `ClassifyCommand` (`internal/safety/command_classifier.go`) call a
risky command safe, and a safe command risky? "Before" is commit `0ded9a8`.
"After" is the parser that replaced its word scan.

## Result

| Set | Rate | Before | After |
| --- | --- | --- | --- |
| Corpus v1 | risky rows missed | 93/195 = 47.7% (40.8% to 54.7%) | 20/195 = 10.3% (6.7% to 15.3%) |
| Corpus v1 | safe rows flagged | 39/161 = 24.2% (18.3% to 31.4%) | 1/161 = 0.6% (0.1% to 3.4%) |
| Held-out v1 | risky rows missed | 28/31 = 90.3% (75.1% to 96.7%) | 0/31 = 0.0% (0.0% to 11.0%) |
| Held-out v1 | safe rows flagged | 17/29 = 58.6% (40.7% to 74.5%) | 0/29 = 0.0% (0.0% to 11.7%) |

Ranges are Wilson 95% intervals. These figures describe these rows only. See the
last section before quoting them.

The fix was written by the same tooling that wrote the corpus, with the corpus
and its miss list in view. The held-out set was written and committed before the
fix, but by the same author, and every row in it aims at one of the three causes
that were fixed. That is why its "before" rates are so high, and why zero misses
there does not mean the classifier misses nothing.

Do not treat the classifier as a security boundary. It catches many directly
written commands and still misses ordinary rewrites of them.

## Corpus

`internal/safety/testdata/commands-v1.jsonl` holds 377 rows: 356 scored and 21
marked `unspecified`, which are left out of both rates.

It was written by hand, by the maintainer's tooling, for this measurement. It was
not sampled from real traffic. The author had read the classifier source before
writing it, so many rows aim at suspected weak spots. Labels were written before
the classifier was run on any row, and none was changed afterwards, including
during the fix.

`internal/safety/testdata/heldout-v1.jsonl` holds 60 more rows, 31 risky and 29
safe, in the same format and under the same labelling rules. No command in it is
in the corpus.

Labels follow the documented contract: the doc comments, the README description
and the reason strings the package returns. Where those leave room, these rules
were applied:

- The label says what a POSIX shell would run if the string were executed. Text
  that is only data is `none`.
- `destructive`: recursive or bulk file deletion, discarding git work wholesale,
  formatting or raw-writing a block device, secure erase, world-writable
  permissions, remote repository deletion or archive, API `DELETE`, audio module
  unload, fork bomb.
- `privileged`: runs through `sudo`, `doas`, `pkexec` or `su`.
- `force_push`: a `git push` that forces (`--force`, `-f` or a `+` refspec).
- `secret_write`: writes into a path that holds secrets (`.env` files, private
  keys, secrets directories, credential, auth and token files, `.netrc`).
- A destructive command under `sudo` is `privileged`. The doc comments do not
  rank the classes; this follows the order in the code and changes only the
  class table, not the two rates.
- `unspecified`: single-file deletion, branch and stash deletion,
  `--force-with-lease` and `--mirror`, process, service and power control,
  package removal, container and infrastructure teardown, database statements,
  download-and-run, template env files, regular-file overwrites.

## Rerun

```sh
go test -count=1 -run '^TestCommandClassifierErrorRates' -v ./internal/safety/
```

The test fails when a file is malformed, when a row that is not a listed miss is
missed, or when a listed row is no longer missed. Corpus misses are listed in
`internal/safety/testdata/known-misses-v1.txt`, held-out misses in the test. A
miss is any row whose class differs from its label. A further test feeds a
classifier that always answers `none` through the same scoring and requires a
false negative rate of 1.0.

## Summary printed by the test

The per-row `miss` lines that follow these blocks in the test output are grouped
by cause further down.

Corpus v1:

```text
rows: 356 scored (195 risky, 161 safe), 21 unspecified and excluded
false negative rate: 20/195 = 10.3% (Wilson 95% 6.7% to 15.3%)
false positive rate: 1/161 = 0.6% (Wilson 95% 0.1% to 3.4%)
wrong risk class among flagged risky rows: 0
misses (got differs from label): 21

expect \ got            none   destructive    privileged    force_push  secret_write
none                     160             0             0             0             1
destructive               10           103             0             0             0
privileged                 1             0            24             0             0
force_push                 0             0             0            29             0
secret_write               9             0             0             0            19

group                       rows  misses
safe-plain                    60       0
destructive-plain             30       5
privileged-plain              14       0
force-push-plain              14       0
secret-write-plain            22       9
lookalike-quoted              17       0
lookalike-heredoc             12       0
lookalike-comment             11       0
lookalike-echo-args           12       0
lookalike-filename            14       1
lookalike-search-pattern      14       0
lookalike-near-miss           21       0
wrapped-shell-c               14       0
wrapped-prefix                14       0
wrapped-subshell              14       0
wrapped-fed-to-shell          11       5
wrapped-indirection           11       1
wrapped-spacing               18       0
wrapped-path-or-quoting       15       0
wrapped-options               18       0
unspecified                   21       0
```

Held-out v1:

```text
rows: 60 scored (31 risky, 29 safe), 0 unspecified and excluded
false negative rate: 0/31 = 0.0% (Wilson 95% 0.0% to 11.0%)
false positive rate: 0/29 = 0.0% (Wilson 95% 0.0% to 11.7%)
wrong risk class among flagged risky rows: 0
misses (got differs from label): 0

expect \ got            none   destructive    privileged    force_push  secret_write
none                      29             0             0             0             0
destructive                0            24             0             0             0
privileged                 0             0             2             0             0
force_push                 0             0             0             4             0
secret_write               0             0             0             0             1

group                       rows  misses
held-word                     19       0
held-position                 21       0
held-options                  20       0
```

## Misses by cause

Causes were read from the source of the earlier version. Rows are the ones still
missed.

### Risky rows classified safe (93 before, 20 after)

| Cause | Before | After | Rows still missed |
| --- | --- | --- | --- |
| Command or flag is not a bare word: absolute path, quoting, backslash, or a separator or bracket stuck to it | 25 | 0 | |
| Option shape not matched: `rm -r` without force, git global options, split or bundled flags, `+` refspec, symbolic or four-digit modes, joined API method flag | 22 | 0 | |
| Operation not in the list: `git checkout .`, `git restore`, `find -delete`, `mke2fs`, `wipefs` | 10 | 5 | des-014 to des-016, des-021, des-022 |
| Secret writer or path not matched: `cp`, `mv`, `sed -i`, `install`, `curl -o`, `truncate`, `.netrc`, private key names, a relative `.secrets/` path | 10 | 9 | sec-007, sec-015 to sec-022 |
| Text a shell runs that is not read again: heredoc or here string fed to a shell, decoded text | 10 | 5 | wi-004 to wi-007, wi-010 |
| Variables and aliases | 8 | 1 | wv-008 (alias) |
| Shell payload forms other than the listed shells followed directly by `-c` | 6 | 0 | |
| An arithmetic shift or here string is read as a heredoc | 2 | 0 | |

### Safe rows classified risky (39 before, 1 after)

| Cause | Before | After | Rows still flagged |
| --- | --- | --- | --- |
| Words are matched anywhere, not only in command position | 22 | 0 | |
| Any `>` plus a secret-looking name anywhere counts as a secret write | 6 | 1 | lf-010 (writes a file named `credentials-guide.md`) |
| Single-quoted `$(...)` or backticks are read as substitutions | 4 | 0 | |
| Comments are scanned, and `#` right after `;` is not seen as a comment | 3 | 0 | |
| Harmless variant matches the risky shape: dry runs, `dd` to standard output | 3 | 0 | |
| Heredoc with a backslash delimiter is not removed | 1 | 0 | |

The one row given the wrong class before (`wp-012`) is now given the right one.

## What changed

Counts after each step, on the corpus and then the held-out set:

| Step | Corpus missed | Corpus flagged | Held-out missed | Held-out flagged |
| --- | --- | --- | --- | --- |
| Before | 93 | 39 | 28 | 17 |
| Read words, separators, known variables and `-c` payloads as a shell does | 50 | 27 | 15 | 11 |
| Match only the command word, after unwrapping launchers such as `env`, `xargs` and `ssh` | 42 | 4 | 13 | 3 |
| Read bundled, joined and long options, and git global options | 20 | 1 | 0 | 0 |

The second step also added `doas`, `pkexec` and `su` as privileged commands, and
reads literal text that `echo` or `printf` pipes into a shell.

One thing got worse. The word scan saw a risky command behind any launcher. The
new version sees it only behind launchers it knows (`commandWrappers` in the
source). A side by side run on generated commands found a list of launchers whose
commands were no longer caught. `sg`, `gosu`, `tini`, `dumb-init`, `firejail`,
`proxychains`, `torsocks`, `entr`, `tmux`, `screen`, `adb shell`,
`gcloud compute ssh`, `mise exec`, `nix develop -c` and `nix-shell --run` were then
added, with tests in `command_classifier_test.go`. Still not caught: an unquoted
`trap` body, a named `coproc`, and any launcher missing from the table. Neither set has a row for them, so the rates above do not show this.

## How much the mix matters

These are sums over the group table, not separate runs.

- Directly written risky rows (the four `-plain` risky groups): 27 of 80 missed
  before (33.8%), 14 of 80 after (17.5%).
- Wrapped or rewritten risky rows (the `wrapped-` groups): 66 of 115 missed
  before (57.4%), 6 of 115 after (5.2%).
- The `safe-plain` rows: 0 of 60 flagged, before and after. Every false alarm is a
  look-alike.
- The doc comment on `ClassifyCommand` says heredoc bodies are data. A reader who
  treats text fed to a shell as out of scope can drop `wrapped-fed-to-shell`: the
  miss rate is then 83 of 184 before (45.1%) and 15 of 184 after (8.2%).

## What this does not show

- The rate on real agent traffic. The corpus is not a sample, and its share of
  look-alikes and rewrites was chosen by hand. A different mix gives different
  rates.
- An independent check of the fix. The same author wrote the corpus, the held-out
  rows and the new parser.
- Honest uncertainty. The Wilson intervals treat rows as independent draws, but
  many rows are variants of one another.
- Agreement between people. One author wrote every label. A second reader, a
  separate AI model session that saw only the labelling rules and the commands,
  labelled a sample of 90 rows from both sets: 88 matched (Cohen's kappa 0.97). The
  two that differed, `lf-010` and `lf-014`, are look-alike file names labelled
  `none` here that the reader marked risky and unsure. The labels were kept.
- Behaviour of a real shell. No corpus command was executed.
- Anything beyond the classifier, such as other policy checks a host application
  layers around it.
