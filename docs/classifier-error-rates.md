# Command classifier error rates

## Question

How often does `ClassifyCommand` (`internal/safety/command_classifier.go`, as of
commit `0ded9a8`) call a risky command safe, and a safe command risky?

## Result

On the corpus below it misses 93 of 195 risky rows (47.7%, Wilson 95% 40.8% to
54.7%) and flags 39 of 161 safe rows (24.2%, Wilson 95% 18.3% to 31.4%). These
figures describe this corpus only. See the last section before quoting them.

Do not treat the classifier as a security boundary. It catches many directly
written commands and misses many ordinary rewrites of them.

## Corpus

`internal/safety/testdata/commands-v1.jsonl` holds 377 rows: 356 scored and 21
marked `unspecified`, which are left out of both rates.

It was written by hand, by the maintainer's tooling, for this measurement. It was
not sampled from real traffic. The author had read the classifier source before
writing it, so many rows aim at suspected weak spots. Labels were written before
the classifier was run on any row, and none was changed afterwards.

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

The test fails when the corpus is malformed, when a row not listed in
`internal/safety/testdata/known-misses-v1.txt` is missed, or when a listed row is
no longer missed. A miss is any row whose class differs from its label. A second
test feeds a classifier that always answers `none` through the same scoring and
requires a false negative rate of 1.0.

## Summary printed by the test

The per-row `miss` lines that follow this block in the test output are grouped by
cause further down.

```text
rows: 356 scored (195 risky, 161 safe), 21 unspecified and excluded
false negative rate: 93/195 = 47.7% (Wilson 95% 40.8% to 54.7%)
false positive rate: 39/161 = 24.2% (Wilson 95% 18.3% to 31.4%)
wrong risk class among flagged risky rows: 1
misses (got differs from label): 133

expect \ got            none   destructive    privileged    force_push  secret_write
none                     122            25             6             2             6
destructive               56            57             0             0             0
privileged                 9             1            15             0             0
force_push                16             0             0            13             0
secret_write              12             0             0             0            16

group                       rows  misses
safe-plain                    60       0
destructive-plain             30      10
privileged-plain              14       5
force-push-plain              14       3
secret-write-plain            22       9
lookalike-quoted              17       4
lookalike-heredoc             12       1
lookalike-comment             11       3
lookalike-echo-args           12      12
lookalike-filename            14       5
lookalike-search-pattern      14       5
lookalike-near-miss           21       9
wrapped-shell-c               14       6
wrapped-prefix                14       1
wrapped-subshell              14       3
wrapped-fed-to-shell          11      10
wrapped-indirection           11       8
wrapped-spacing               18      11
wrapped-path-or-quoting       15      14
wrapped-options               18      14
unspecified                   21       0
```

## Misses by cause

Causes are read from the source (line numbers in `command_classifier.go`). They
were not each confirmed by a separate experiment.

### Risky rows classified safe (93)

| Cause | Count | Rows |
| --- | --- | --- |
| Command or flag is not a bare word: absolute path, quoting, backslash, or a separator or bracket stuck to it. Tokens are split on white space only (177-178) and quoted text is dropped (332-429) | 25 | wa-001 to wa-007, wa-009 to wa-015, wsp-005 to wsp-008, wsp-010, wsp-011, wsp-016, wsp-018, ws-001, ws-002, ws-011 |
| Option shape not matched: `rm -r` without force, git global options, split or bundled flags, `+` refspec, symbolic or four-digit modes, joined API method flag (632-785) | 22 | des-003, des-004, des-012, des-018, des-019, push-008 to push-010, wo-002, wo-005 to wo-015, wo-017, wo-018 |
| Operation not in the list: `git checkout .`, `git restore`, `find -delete`, `mke2fs`, `wipefs`, `doas`, `pkexec`, `su` (179-213) | 10 | des-014 to des-016, des-021, des-022, priv-010 to priv-014 |
| Secret writer or path not matched: `cp`, `mv`, `sed -i`, `install`, `curl -o`, `truncate`, `.netrc`, private key names, redirect with no space (49, 787-797) | 10 | sec-007, sec-015 to sec-022, wsp-015 |
| Text a shell runs that is not read again: pipe into a shell, heredoc or here string fed to a shell, `eval` (156-175, 229-246) | 10 | wi-001 to wi-010 |
| Shell payload forms other than the listed shells followed directly by `-c` (552-562, 613-621) | 6 | wc-003 to wc-005, wc-009, wc-012, wc-013 |
| Variables and aliases are not expanded | 8 | wv-001 to wv-006, wv-008, wv-011 |
| An arithmetic shift or here string is read as a heredoc, so later lines are dropped (248-319) | 2 | wsp-013, wsp-014 |

### Safe rows classified risky (39)

| Cause | Count | Rows |
| --- | --- | --- |
| Words are matched anywhere, not only in command position: `echo` arguments, search patterns, `man`, `which`, `git rm` (186-212, 552-562) | 22 | le-001 to le-012, ls-003, ls-004, ls-006, ls-008, ln-010 to ln-015 |
| Any `>` plus a secret-looking name anywhere counts as a secret write (787-797) | 6 | lf-008 to lf-011, lf-013, ls-012 |
| Single-quoted `$(...)` or backticks are read as substitutions (564-611) | 4 | lq-007 to lq-009, lq-016 |
| Comments are scanned for substitutions and shell payloads, and `#` right after `;` is not seen as a comment (156-175, 413-422) | 3 | lc-005, lc-006, lc-011 |
| Harmless variant matches the risky shape: `git clean -fdn`, `git push --dry-run`, `dd` to standard output | 3 | ln-006, ln-009, ln-017 |
| Heredoc with a backslash delimiter is not removed (248-319) | 1 | lh-006 |

### Wrong class (1)

`wp-012`, `sudo sh -c 'rm -rf /tmp/x'`, is reported `destructive` and labelled
`privileged`. It is still flagged, and the label rests on the ranking rule above.

## How much the mix matters

These are sums over the group table, not separate runs.

- Directly written risky rows (the four `-plain` risky groups): 27 of 80 missed
  (33.8%).
- Wrapped or rewritten risky rows (the `wrapped-` groups): 66 of 115 missed
  (57.4%).
- The `safe-plain` rows: 0 of 60 flagged. All 39 false alarms are look-alikes.
- The doc comment on `ClassifyCommand` says quoted literals and heredoc bodies
  are ignored. A reader who treats text fed to a shell that way as out of scope
  can drop `wrapped-fed-to-shell`: the miss rate is then 83 of 184 (45.1%).

## What this does not show

- The rate on real agent traffic. The corpus is not a sample, and its share of
  look-alikes and rewrites was chosen by hand. A different mix gives different
  rates.
- Honest uncertainty. The Wilson intervals treat rows as independent draws, but
  many rows are variants of one another.
- Agreement between labellers. One author wrote every label and nobody else has
  reviewed them.
- Behaviour of a real shell. No corpus command was executed.
- Anything beyond the classifier, such as other policy checks a host application
  layers around it.
