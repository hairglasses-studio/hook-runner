package safety

import (
	"os"
	"regexp"
	"strings"
)

// CommandRisk is the highest-risk active operation found in a shell command.
type CommandRisk string

const (
	CommandRiskNone        CommandRisk = "none"
	CommandRiskDestructive CommandRisk = "destructive"
	CommandRiskPrivileged  CommandRisk = "privileged"
	CommandRiskForcePush   CommandRisk = "force_push"
	CommandRiskSecretWrite CommandRisk = "secret_write"
)

// CommandClassification is a quote/heredoc-aware classification of a shell
// command. Command is preserved as supplied; ActiveText is the part considered
// executable after quoted literals and heredoc bodies are removed.
type CommandClassification struct {
	Command     string      `json:"command"`
	ActiveText  string      `json:"active_text,omitempty"`
	Risk        CommandRisk `json:"risk"`
	Reason      string      `json:"reason,omitempty"`
	MatchedText string      `json:"matched_text,omitempty"`
	ShouldBlock bool        `json:"should_block"`
}

var (
	forkBombPattern        = regexp.MustCompile(`:\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;?\s*:`)
	secretWritePathPattern = buildSecretWritePathPattern(userHomeDirOrEmpty())
)

// buildSecretWritePathPattern compiles the secret-write detection regex,
// anchoring the home-directory alternation to home (the current user's home
// directory). This keeps the generic ~/-relative and absolute-path
// alternatives unchanged while matching the actual runtime user's home
// instead of a hardcoded development-machine path. Exposed as a standalone
// builder so tests can exercise it with an explicit home value.
func buildSecretWritePathPattern(home string) *regexp.Regexp {
	var homeAlt string
	if home != "" {
		h := regexp.QuoteMeta(home)
		homeAlt = h + `/\.env($|[.\s"';])|` + h + `/\.config/app/secrets/|`
	}
	return regexp.MustCompile(`(?i)(^|[ \t"'=])(~?/?\.env($|[.\s"';])|` + homeAlt + `[^\s"']*/\.env([^\s"']*)?|[^\s"']*\.pem($|[\s"';])|[^\s"']*/\.secrets/[^\s"']*|[^\s"']*/secrets/[^\s"']*|[^\s"']*(credential|credentials)[^\s"']*|[^\s"']*/(auth|token)\.json($|[\s"';]))`)
}

// userHomeDirOrEmpty returns os.UserHomeDir(), or "" if it cannot be
// resolved (in which case the home-anchored regex alternatives are omitted
// rather than falling back to a hardcoded path).
func userHomeDirOrEmpty() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return home
}

// ClassifyCommand classifies active shell syntax while ignoring quoted
// literals and heredoc bodies. Shell interpreter `-c` payloads and command
// substitutions are recursively classified because those strings execute.
func ClassifyCommand(command string) CommandClassification {
	classified := classifyCommand(command, 0)
	if strings.TrimSpace(classified.ActiveText) == "" {
		classified.ActiveText = strings.TrimSpace(activeShellText(command))
	}
	return classified
}

// DestructiveBlockReason returns a blocking reason for commands that should
// not run without explicit operator approval.
func DestructiveBlockReason(command string) string {
	classified := ClassifyCommand(command)
	if !classified.ShouldBlock {
		return ""
	}
	return classified.Reason
}

// IsDestructiveCommand returns true when command contains an active
// irreversible or otherwise high-risk operation.
func IsDestructiveCommand(command string) bool {
	return ClassifyCommand(command).ShouldBlock
}

// HasActiveShellMetacharacter reports whether command contains an unquoted
// shell metacharacter/control expansion outside heredoc bodies.
func HasActiveShellMetacharacter(command string) bool {
	text := removeHeredocBodies(command)
	inSingle := false
	inDouble := false
	escaped := false
	for i := 0; i < len(text); i++ {
		ch := text[i]
		if escaped {
			escaped = false
			continue
		}
		if ch == '\\' {
			escaped = true
			continue
		}
		if inSingle {
			if ch == '\'' {
				inSingle = false
			}
			continue
		}
		if inDouble {
			switch ch {
			case '"':
				inDouble = false
			case '`':
				return true
			case '$':
				if i+1 < len(text) && text[i+1] == '(' {
					return true
				}
			}
			continue
		}
		switch ch {
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case ';', '|', '&', '`':
			return true
		case '$':
			if i+1 < len(text) && (text[i+1] == '(' || text[i+1] == '{') {
				return true
			}
		case '(', ')', '{', '}':
			return true
		}
	}
	return false
}

func classifyCommand(command string, depth int) CommandClassification {
	command = strings.TrimSpace(command)
	active := strings.TrimSpace(activeShellText(command))
	result := CommandClassification{
		Command:    command,
		ActiveText: active,
		Risk:       CommandRiskNone,
	}
	if command == "" || depth > 4 {
		return result
	}

	for _, nested := range nestedShellCommands(command) {
		nestedClassified := classifyCommand(nested, depth+1)
		if nestedClassified.ShouldBlock {
			nestedClassified.Command = command
			if result.ActiveText == "" {
				nestedClassified.ActiveText = active
			}
			return nestedClassified
		}
	}
	for _, sub := range commandSubstitutions(command) {
		subClassified := classifyCommand(sub, depth+1)
		if subClassified.ShouldBlock {
			subClassified.Command = command
			if result.ActiveText == "" {
				subClassified.ActiveText = active
			}
			return subClassified
		}
	}

	collapsed := collapseShellText(active)
	tokens := strings.Fields(collapsed)
	switch {
	case collapsed == "":
		return result
	case forkBombPattern.MatchString(collapsed):
		return blockResult(result, CommandRiskDestructive, "refusing shell fork bomb pattern", ":(){")
	case looksLikeSecretWriteActive(collapsed):
		return blockResult(result, CommandRiskSecretWrite, "refusing write to secret-bearing path", "secret-bearing path")
	case tokenPresent(tokens, "sudo"):
		return blockResult(result, CommandRiskPrivileged, "refusing privileged shell command", "sudo")
	case looksLikeRecursiveRM(tokens):
		if recursiveRMTargetsRoot(tokens) {
			return blockResult(result, CommandRiskDestructive, "refusing recursive root deletion", "rm")
		}
		return blockResult(result, CommandRiskDestructive, "refusing recursive file deletion", "rm")
	case looksLikeGitResetHard(tokens):
		return blockResult(result, CommandRiskDestructive, "refusing destructive git reset", "git reset --hard")
	case looksLikeGitClean(tokens):
		return blockResult(result, CommandRiskDestructive, "refusing destructive git clean", "git clean")
	case looksLikeGitCheckoutDashDash(tokens):
		return blockResult(result, CommandRiskDestructive, "refusing destructive git checkout", "git checkout --")
	case looksLikeGitForcePush(tokens):
		return blockResult(result, CommandRiskForcePush, "refusing force push", "git push --force")
	case looksLikeChmod777(tokens):
		return blockResult(result, CommandRiskDestructive, "refusing broad world-writable permissions", "chmod 777")
	case looksLikeFormatCommand(tokens):
		return blockResult(result, CommandRiskDestructive, "refusing filesystem formatting command", "mkfs")
	case looksLikeDDWrite(tokens):
		return blockResult(result, CommandRiskDestructive, "refusing raw disk write/copy command", "dd")
	case tokenPresent(tokens, "shred"):
		return blockResult(result, CommandRiskDestructive, "refusing secure deletion command", "shred")
	case looksLikePactlUnload(tokens):
		return blockResult(result, CommandRiskDestructive, "refusing destructive audio module unload", "pactl unload-module")
	case looksLikeGHDelete(tokens):
		return blockResult(result, CommandRiskDestructive, "refusing destructive GitHub delete/archive command", "gh")
	}
	return result
}

func blockResult(result CommandClassification, risk CommandRisk, reason, matched string) CommandClassification {
	result.Risk = risk
	result.Reason = reason
	result.MatchedText = matched
	result.ShouldBlock = true
	return result
}

func collapseShellText(text string) string {
	return strings.ToLower(strings.Join(strings.Fields(text), " "))
}

func removeHeredocBodies(command string) string {
	lines := strings.Split(command, "\n")
	var out []string
	var pending []string
	for i := 0; i < len(lines); i++ {
		line := lines[i]
		if len(pending) > 0 {
			trimmed := strings.TrimSpace(line)
			if trimmed == pending[0] {
				pending = pending[1:]
			}
			continue
		}
		out = append(out, line)
		pending = append(pending, heredocDelimiters(line)...)
	}
	return strings.Join(out, "\n")
}

func heredocDelimiters(line string) []string {
	var out []string
	inSingle := false
	inDouble := false
	escaped := false
	for i := 0; i+1 < len(line); i++ {
		ch := line[i]
		if escaped {
			escaped = false
			continue
		}
		if ch == '\\' {
			escaped = true
			continue
		}
		if inSingle {
			if ch == '\'' {
				inSingle = false
			}
			continue
		}
		if inDouble {
			if ch == '"' {
				inDouble = false
			}
			continue
		}
		switch ch {
		case '\'':
			inSingle = true
			continue
		case '"':
			inDouble = true
			continue
		}
		if ch != '<' || line[i+1] != '<' {
			continue
		}
		j := i + 2
		if j < len(line) && line[j] == '-' {
			j++
		}
		for j < len(line) && (line[j] == ' ' || line[j] == '\t') {
			j++
		}
		quote := byte(0)
		if j < len(line) && (line[j] == '\'' || line[j] == '"') {
			quote = line[j]
			j++
		}
		start := j
		for j < len(line) {
			if quote != 0 {
				if line[j] == quote {
					break
				}
			} else if !isHeredocDelimiterByte(line[j]) {
				break
			}
			j++
		}
		if start == j {
			continue
		}
		if quote != 0 && (j >= len(line) || line[j] != quote) {
			continue
		}
		out = append(out, line[start:j])
		i = j
	}
	return out
}

func isHeredocDelimiterByte(ch byte) bool {
	return (ch >= 'A' && ch <= 'Z') ||
		(ch >= 'a' && ch <= 'z') ||
		(ch >= '0' && ch <= '9') ||
		ch == '_'
}

func activeShellText(command string) string {
	return activeLineOutsideQuotes(removeHeredocBodies(command))
}

func activeLineOutsideQuotes(text string) string {
	var out strings.Builder
	inSingle := false
	inDouble := false
	escaped := false
	for i := 0; i < len(text); i++ {
		ch := text[i]
		if escaped {
			if !inSingle && !inDouble {
				out.WriteByte(ch)
			}
			escaped = false
			continue
		}
		if ch == '\\' {
			escaped = true
			if !inSingle && !inDouble {
				out.WriteByte(' ')
			}
			continue
		}
		if inSingle {
			if ch == '\'' {
				inSingle = false
			}
			continue
		}
		if inDouble {
			switch ch {
			case '"':
				inDouble = false
			case '$':
				if i+1 < len(text) && text[i+1] == '(' {
					content, end, ok := readParenContent(text, i+2)
					if ok {
						out.WriteByte(' ')
						out.WriteString(activeLineOutsideQuotes(content))
						out.WriteByte(' ')
						i = end
					}
				}
			case '`':
				content, end, ok := readBacktickContent(text, i+1)
				if ok {
					out.WriteByte(' ')
					out.WriteString(activeLineOutsideQuotes(content))
					out.WriteByte(' ')
					i = end
				}
			}
			continue
		}
		switch ch {
		case '\'':
			inSingle = true
			out.WriteByte(' ')
		case '"':
			inDouble = true
			out.WriteByte(' ')
		case '$':
			if i+1 < len(text) && text[i+1] == '(' {
				content, end, ok := readParenContent(text, i+2)
				if ok {
					out.WriteByte(' ')
					out.WriteString(activeLineOutsideQuotes(content))
					out.WriteByte(' ')
					i = end
					continue
				}
			}
			out.WriteByte(ch)
		case '`':
			content, end, ok := readBacktickContent(text, i+1)
			if ok {
				out.WriteByte(' ')
				out.WriteString(activeLineOutsideQuotes(content))
				out.WriteByte(' ')
				i = end
				continue
			}
			out.WriteByte(ch)
		case '#':
			if out.Len() == 0 || strings.HasSuffix(out.String(), " ") || strings.HasSuffix(out.String(), "\n") {
				for i < len(text) && text[i] != '\n' {
					i++
				}
				if i < len(text) {
					out.WriteByte('\n')
				}
				continue
			}
			out.WriteByte(ch)
		default:
			out.WriteByte(ch)
		}
	}
	return out.String()
}

func readParenContent(text string, start int) (string, int, bool) {
	depth := 1
	inSingle := false
	inDouble := false
	escaped := false
	for i := start; i < len(text); i++ {
		ch := text[i]
		if escaped {
			escaped = false
			continue
		}
		if ch == '\\' {
			escaped = true
			continue
		}
		if inSingle {
			if ch == '\'' {
				inSingle = false
			}
			continue
		}
		if inDouble {
			if ch == '"' {
				inDouble = false
			}
			continue
		}
		switch ch {
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return text[start:i], i, true
			}
		}
	}
	return "", len(text), false
}

func readBacktickContent(text string, start int) (string, int, bool) {
	escaped := false
	for i := start; i < len(text); i++ {
		ch := text[i]
		if escaped {
			escaped = false
			continue
		}
		if ch == '\\' {
			escaped = true
			continue
		}
		if ch == '`' {
			return text[start:i], i, true
		}
	}
	return "", len(text), false
}

func shellWords(command string) []string {
	text := removeHeredocBodies(command)
	var words []string
	var cur strings.Builder
	inSingle := false
	inDouble := false
	escaped := false
	flush := func() {
		if cur.Len() == 0 {
			return
		}
		words = append(words, cur.String())
		cur.Reset()
	}
	for i := 0; i < len(text); i++ {
		ch := text[i]
		if escaped {
			cur.WriteByte(ch)
			escaped = false
			continue
		}
		if ch == '\\' {
			escaped = true
			continue
		}
		if inSingle {
			if ch == '\'' {
				inSingle = false
			} else {
				cur.WriteByte(ch)
			}
			continue
		}
		if inDouble {
			if ch == '"' {
				inDouble = false
			} else {
				cur.WriteByte(ch)
			}
			continue
		}
		switch ch {
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case ' ', '\t', '\n', '\r':
			flush()
		case ';', '|', '&':
			flush()
		default:
			cur.WriteByte(ch)
		}
	}
	flush()
	return words
}

func nestedShellCommands(command string) []string {
	words := shellWords(command)
	var out []string
	for i := 0; i+2 < len(words); i++ {
		if !isShellInterpreter(words[i]) || words[i+1] != "-c" {
			continue
		}
		out = append(out, words[i+2])
	}
	return out
}

func commandSubstitutions(command string) []string {
	text := removeHeredocBodies(command)
	var out []string
	inSingle := false
	inDouble := false
	escaped := false
	for i := 0; i < len(text); i++ {
		ch := text[i]
		if escaped {
			escaped = false
			continue
		}
		if ch == '\\' {
			escaped = true
			continue
		}
		if inSingle {
			if ch == '\'' {
				inSingle = false
			}
			continue
		}
		if inDouble && ch == '"' {
			inDouble = false
			continue
		}
		if !inDouble && ch == '"' {
			inDouble = true
			continue
		}
		if ch == '$' && i+1 < len(text) && text[i+1] == '(' {
			content, end, ok := readParenContent(text, i+2)
			if ok {
				out = append(out, content)
				i = end
			}
			continue
		}
		if ch == '`' {
			content, end, ok := readBacktickContent(text, i+1)
			if ok {
				out = append(out, content)
				i = end
			}
		}
	}
	return out
}

func isShellInterpreter(word string) bool {
	word = strings.TrimSpace(strings.ToLower(word))
	switch word {
	case "sh", "bash", "zsh", "dash", "/bin/sh", "/bin/bash", "/usr/bin/bash", "/bin/zsh":
		return true
	default:
		return strings.HasSuffix(word, "/sh") || strings.HasSuffix(word, "/bash") || strings.HasSuffix(word, "/zsh")
	}
}

func tokenPresent(tokens []string, want string) bool {
	for _, token := range tokens {
		if token == want {
			return true
		}
	}
	return false
}

func looksLikeRecursiveRM(tokens []string) bool {
	for i, token := range tokens {
		if token != "rm" {
			continue
		}
		recursive := false
		force := false
		for _, arg := range tokens[i+1:] {
			if arg == "--" {
				continue
			}
			if !strings.HasPrefix(arg, "-") {
				continue
			}
			if arg == "--recursive" {
				recursive = true
			}
			if arg == "--force" {
				force = true
			}
			if strings.HasPrefix(arg, "-") && !strings.HasPrefix(arg, "--") {
				if strings.Contains(arg, "r") || strings.Contains(arg, "R") {
					recursive = true
				}
				if strings.Contains(arg, "f") {
					force = true
				}
			}
		}
		return recursive && force
	}
	return false
}

func recursiveRMTargetsRoot(tokens []string) bool {
	for i, token := range tokens {
		if token != "rm" {
			continue
		}
		for _, arg := range tokens[i+1:] {
			if strings.HasPrefix(arg, "-") {
				continue
			}
			cleaned := strings.TrimRight(arg, "/")
			if arg == "/" || cleaned == "" {
				return true
			}
		}
	}
	return false
}

func looksLikeGitResetHard(tokens []string) bool {
	for i := 0; i+2 < len(tokens); i++ {
		if tokens[i] == "git" && tokens[i+1] == "reset" && tokens[i+2] == "--hard" {
			return true
		}
	}
	return false
}

func looksLikeGitClean(tokens []string) bool {
	for i := 0; i+2 < len(tokens); i++ {
		if tokens[i] != "git" || tokens[i+1] != "clean" {
			continue
		}
		for _, arg := range tokens[i+2:] {
			if strings.HasPrefix(arg, "-") && strings.Contains(arg, "f") && (strings.Contains(arg, "d") || strings.Contains(arg, "x")) {
				return true
			}
		}
	}
	return false
}

func looksLikeGitCheckoutDashDash(tokens []string) bool {
	for i := 0; i+2 < len(tokens); i++ {
		if tokens[i] == "git" && tokens[i+1] == "checkout" && tokens[i+2] == "--" {
			return true
		}
	}
	return false
}

func looksLikeGitForcePush(tokens []string) bool {
	for i := 0; i+2 < len(tokens); i++ {
		if tokens[i] != "git" || tokens[i+1] != "push" {
			continue
		}
		for _, arg := range tokens[i+2:] {
			if arg == "-f" || arg == "--force" || strings.HasPrefix(arg, "--force=") {
				return true
			}
		}
	}
	return false
}

func looksLikeChmod777(tokens []string) bool {
	for i := 0; i+1 < len(tokens); i++ {
		if tokens[i] == "chmod" && tokens[i+1] == "777" {
			return true
		}
	}
	return false
}

func looksLikeFormatCommand(tokens []string) bool {
	for _, token := range tokens {
		if token == "mkfs" || strings.HasPrefix(token, "mkfs.") {
			return true
		}
	}
	return false
}

func looksLikeDDWrite(tokens []string) bool {
	for i, token := range tokens {
		if token != "dd" {
			continue
		}
		for _, arg := range tokens[i+1:] {
			if strings.HasPrefix(arg, "of=") || strings.HasPrefix(arg, "if=/dev/") {
				return true
			}
		}
	}
	return false
}

func looksLikePactlUnload(tokens []string) bool {
	for i := 0; i+1 < len(tokens); i++ {
		if tokens[i] == "pactl" && tokens[i+1] == "unload-module" {
			return true
		}
	}
	return false
}

func looksLikeGHDelete(tokens []string) bool {
	for i := 0; i+2 < len(tokens); i++ {
		if tokens[i] == "gh" && tokens[i+1] == "repo" && (tokens[i+2] == "delete" || tokens[i+2] == "archive") {
			return true
		}
		if tokens[i] == "gh" && tokens[i+1] == "api" {
			for j := i + 2; j+1 < len(tokens); j++ {
				if (tokens[j] == "-x" || tokens[j] == "--method") && strings.EqualFold(tokens[j+1], "delete") {
					return true
				}
			}
		}
	}
	return false
}

func looksLikeSecretWriteActive(collapsed string) bool {
	writers := []string{">", ">>", "tee ", "dd "}
	writer := false
	for _, marker := range writers {
		if strings.Contains(collapsed, marker) {
			writer = true
			break
		}
	}
	return writer && secretWritePathPattern.MatchString(collapsed)
}
