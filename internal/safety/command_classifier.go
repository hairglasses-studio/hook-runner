package safety

import (
	"math"
	"os"
	"regexp"
	"slices"
	"strconv"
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

// ClassifyCommand classifies each simple command in shell text by its command
// word and options. Quoted arguments, comments and heredoc bodies are data.
// Shell interpreter `-c` payloads, command substitutions and commands started
// by a known launcher are classified too because they execute.
func ClassifyCommand(command string) CommandClassification {
	classified := classifyCommand(command)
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

type commandRule struct {
	risk    CommandRisk
	reason  string
	matched string
	match   func(shellCommand) bool
}

// commandRules is in precedence order: the first rule that matches any simple
// command decides the class. An empty matched reports the command name.
var commandRules = []commandRule{
	{CommandRiskSecretWrite, "refusing write to secret-bearing path", "secret-bearing path", looksLikeSecretWrite},
	{CommandRiskPrivileged, "refusing privileged shell command", "", runsPrivileged},
	{CommandRiskDestructive, "refusing recursive root deletion", "rm", func(command shellCommand) bool {
		return looksLikeRecursiveRM(command) && recursiveRMTargetsRoot(command)
	}},
	{CommandRiskDestructive, "refusing recursive file deletion", "rm", looksLikeRecursiveRM},
	{CommandRiskDestructive, "refusing destructive git reset", "git reset --hard", looksLikeGitResetHard},
	{CommandRiskDestructive, "refusing destructive git clean", "git clean", looksLikeGitClean},
	{CommandRiskDestructive, "refusing destructive git checkout", "git checkout --", looksLikeGitCheckoutDiscard},
	{CommandRiskForcePush, "refusing force push", "git push --force", looksLikeGitForcePush},
	{CommandRiskDestructive, "refusing broad world-writable permissions", "chmod 777", looksLikeWorldWritableChmod},
	{CommandRiskDestructive, "refusing filesystem formatting command", "mkfs", looksLikeFormatCommand},
	{CommandRiskDestructive, "refusing raw disk write/copy command", "dd", looksLikeDDWrite},
	{CommandRiskDestructive, "refusing secure deletion command", "shred", func(command shellCommand) bool { return command.name() == "shred" }},
	{CommandRiskDestructive, "refusing destructive audio module unload", "pactl unload-module", looksLikePactlUnload},
	{CommandRiskDestructive, "refusing destructive GitHub delete/archive command", "gh", looksLikeGHDelete},
}

func classifyCommand(command string) CommandClassification {
	command = strings.TrimSpace(command)
	result := CommandClassification{
		Command:    command,
		ActiveText: strings.TrimSpace(activeShellText(command)),
		Risk:       CommandRiskNone,
	}
	sources, commands := parseShell(command)
	for _, source := range sources {
		active := strings.TrimSpace(activeShellText(source))
		if forkBombPattern.MatchString(collapseShellText(active)) {
			result.ActiveText = active
			return blockResult(result, CommandRiskDestructive, "refusing shell fork bomb pattern", ":(){")
		}
	}
	for _, rule := range commandRules {
		for _, simple := range commands {
			if rule.match(simple) {
				result.ActiveText = strings.TrimSpace(activeShellText(simple.source))
				matched := rule.matched
				if matched == "" {
					matched = simple.name()
				}
				return blockResult(result, rule.risk, rule.reason, matched)
			}
		}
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
	return readDelimited(text, start, '(', ')')
}

func readDelimited(text string, start int, open, closing byte) (string, int, bool) {
	depth := 1
	inDouble := false
	var docs []heredoc
	for i := start; i < len(text); i++ {
		ch := text[i]
		switch {
		case ch == '\\':
			i++
		case ch == '"':
			inDouble = !inDouble
		case inDouble:
			if ch == '$' && i+1 < len(text) && text[i+1] == '(' {
				_, end, ok := readParenContent(text, i+2)
				if !ok {
					return "", len(text), false
				}
				i = end
			}
		case ch == '\'':
			end := strings.IndexByte(text[i+1:], '\'')
			if end < 0 {
				return "", len(text), false
			}
			i += end + 1
		case ch == '<':
			if doc, ok := heredocAt(text, i); ok {
				docs = append(docs, doc)
			}
		case ch == '\n':
			for _, doc := range docs {
				_, next := skipHeredoc(text, i+1, doc)
				i = next - 1
			}
			docs = nil
		case ch == open:
			depth++
		case ch == closing:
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

const (
	maxShellDepth    = 16
	maxVariableValue = 1024
)

type shellWord struct {
	text     string
	quotedAt int
}

func (w shellWord) bare() bool {
	return w.quotedAt < 0
}

func (w shellWord) assignment() (string, string, bool) {
	name, value, ok := strings.Cut(w.text, "=")
	name = strings.TrimSuffix(name, "+")
	if !ok || !isShellName(name) || (w.quotedAt >= 0 && w.quotedAt < len(name)) {
		return "", "", false
	}
	return name, value, true
}

type shellRedirect struct {
	op     string
	target string
}

type heredoc struct {
	delimiter string
	stripTabs bool
	literal   bool
}

// shellCommand is one simple command. Words have quotes removed and known
// variables expanded; source is the text it was read from and input is literal
// text an echo or printf pipes into it.
type shellCommand struct {
	input     string
	words     []shellWord
	redirects []shellRedirect
	source    string
}

func (c shellCommand) name() string {
	if len(c.words) == 0 {
		return ""
	}
	return commandName(c.words[0].text)
}

func (c shellCommand) args() []string {
	var args []string
	for i, word := range c.words {
		if i > 0 {
			args = append(args, word.text)
		}
	}
	return args
}

func commandName(word string) string {
	return strings.ToLower(word[strings.LastIndexByte(word, '/')+1:])
}

func isShellName(name string) bool {
	for i := 0; i < len(name); i++ {
		if !isHeredocDelimiterByte(name[i]) || (i == 0 && name[i] >= '0' && name[i] <= '9') {
			return false
		}
	}
	return name != ""
}

// shellParser splits shell text into simple commands, following the parts that
// run another command: substitutions, subshells and shell -c payloads. sources
// holds the command and each payload that is not already part of its text.
type shellParser struct {
	variables  map[string]string
	positional []string
	sources    []string
	commands   []shellCommand
}

func parseShell(command string) ([]string, []shellCommand) {
	parser := newShellParser(command)
	parser.parse(command, 0)
	return parser.sources, parser.commands
}

func newShellParser(source string) *shellParser {
	return &shellParser{variables: map[string]string{"IFS": " \t\n"}, sources: []string{source}}
}

func (p *shellParser) parseSeparately(text string, depth int) {
	child := newShellParser(text)
	child.parse(text, depth)
	p.sources = append(p.sources, child.sources...)
	p.commands = append(p.commands, child.commands...)
}

func (p *shellParser) parse(text string, depth int) {
	if depth > maxShellDepth {
		return
	}
	scan := shellScan{parser: p, text: text, depth: depth, quotedAt: -1}
	for scan.pos < len(text) {
		scan.step()
	}
	scan.endCommand()
}

type shellScan struct {
	parser    *shellParser
	text      string
	depth     int
	pos       int
	word      strings.Builder
	inWord    bool
	quotedAt  int
	redirect  string
	words     []shellWord
	redirects []shellRedirect
	heredocs  []heredoc
	cases     int
	inPattern bool
	inTest    bool
	printed   string

	unbalanced bool
}

func (s *shellScan) add(text string) {
	s.word.WriteString(text)
	s.inWord = true
}

func (s *shellScan) addQuoted(text string) {
	if s.quotedAt < 0 {
		s.quotedAt = s.word.Len()
	}
	s.add(text)
}

func (s *shellScan) addExpansion(value string, known bool) {
	if !known {
		s.add(value)
		return
	}
	for i := 0; i < len(value); i++ {
		switch value[i] {
		case ' ', '\t', '\n', '\r':
			s.endWord()
		default:
			s.addQuoted(value[i : i+1])
		}
	}
}

func (s *shellScan) endWord() {
	if !s.inWord {
		return
	}
	word := shellWord{text: s.word.String(), quotedAt: s.quotedAt}
	s.word.Reset()
	s.inWord = false
	s.quotedAt = -1
	switch s.redirect {
	case "":
	case "<<", "<<-":
		s.heredocs = append(s.heredocs, heredoc{delimiter: word.text, stripTabs: s.redirect == "<<-", literal: !word.bare()})
		s.redirect = ""
		return
	default:
		s.redirects = append(s.redirects, shellRedirect{op: s.redirect, target: word.text})
		s.redirect = ""
		return
	}
	s.words = append(s.words, word)
	if !word.bare() {
		return
	}
	n := len(s.words)
	switch {
	case word.text == "[[" && len(stripShellKeywords(s.words)) == 1:
		s.inTest = true
	case word.text == "]]":
		s.inTest = false
	case word.text == "esac" && n == 1 && s.cases > 0:
		s.cases--
	case word.text == "in" && n >= 3 && s.words[n-3].bare() && s.words[n-3].text == "case":
		s.words = nil
		s.cases++
		s.inPattern = true
	}
}

func (s *shellScan) endCommand() {
	s.endWord()
	if len(s.words)+len(s.redirects) > 0 {
		command := shellCommand{words: s.words, redirects: s.redirects, source: s.text, input: s.printed}
		s.printed = ""
		s.parser.simpleCommand(command, s.depth)
	}
	s.words = nil
	s.redirects = nil
	s.redirect = ""
	s.inTest = false
}

func (s *shellScan) step() {
	if s.inPattern {
		s.skipCasePattern()
		return
	}
	text, i := s.text, s.pos
	next := byte(0)
	if i+1 < len(text) {
		next = text[i+1]
	}
	s.pos++
	switch ch := text[i]; ch {
	case '\\':
		if next == '\n' {
			s.pos++
		} else if i+1 < len(text) {
			s.addQuoted(text[i+1 : i+2])
			s.pos++
		}
	case '\'':
		end := strings.IndexByte(text[i+1:], '\'')
		if end < 0 {
			end = len(text) - i - 1
		}
		s.addQuoted(text[i+1 : i+1+end])
		s.pos = i + end + 2
	case '"':
		s.doubleQuoted()
	case '$', '`':
		s.expansion()
	case '#':
		if s.inWord {
			s.add("#")
			return
		}
		for s.pos < len(text) && text[s.pos] != '\n' {
			s.pos++
		}
	case ' ', '\t', '\r':
		s.endWord()
	case '\n':
		s.endCommand()
		s.readHeredocs()
	case ';':
		s.endCommand()
		if s.cases > 0 && (next == ';' || next == '&') {
			s.inPattern = true
			for s.pos < len(text) && (text[s.pos] == ';' || text[s.pos] == '&') {
				s.pos++
			}
		}
	case '|', '&':
		s.endWord()
		if s.inTest || (ch == '&' && next == '>') {
			return
		}
		printed := ""
		if ch == '|' && next != '|' {
			printed = printedText(s.words)
		}
		s.endCommand()
		if printed != "" {
			s.printed = printed
		}
	case '<', '>':
		s.angle(ch)
	case '(':
		s.openParen()
	case ')':
		s.endWord()
		if !s.inTest {
			s.endCommand()
		}
	default:
		s.add(text[i : i+1])
	}
}

func (s *shellScan) skipCasePattern() {
	s.inPattern = false
	for s.pos < len(s.text) && strings.IndexByte(" \t\r\n", s.text[s.pos]) >= 0 {
		s.pos++
	}
	rest := s.text[s.pos:]
	if strings.HasPrefix(rest, "esac") && (len(rest) == 4 || !isHeredocDelimiterByte(rest[4])) {
		return
	}
	start := s.pos
	if strings.HasPrefix(rest, "(") {
		start++
	}
	if _, end, ok := readParenContent(s.text, start); ok {
		s.pos = end + 1
	}
}

func (s *shellScan) angle(ch byte) {
	if s.inTest {
		s.endWord()
		return
	}
	if s.pos < len(s.text) && s.text[s.pos] == '(' {
		content, end, ok := readParenContent(s.text, s.pos+1)
		if !ok {
			content = s.text[s.pos+1:]
		}
		s.parser.parse(content, s.depth+1)
		s.addQuoted("<()")
		s.pos = end + 1
		return
	}
	if s.inWord && s.quotedAt < 0 && strings.Trim(s.word.String(), "0123456789") == "" {
		s.word.Reset()
		s.inWord = false
	}
	s.endWord()
	rest := s.text[s.pos:]
	s.redirect = string(ch)
	switch {
	case ch == '<' && strings.HasPrefix(rest, "<<"):
		s.redirect = "<<<"
		s.pos += 2
	case ch == '<' && strings.HasPrefix(rest, "<-"):
		s.redirect = "<<-"
		s.pos += 2
	case ch == '<' && strings.HasPrefix(rest, "<"):
		s.redirect = "<<"
		s.pos++
	case strings.HasPrefix(rest, "&"), strings.HasPrefix(rest, ">"), strings.HasPrefix(rest, "|"):
		s.pos++
	}
}

func (s *shellScan) openParen() {
	if s.inTest {
		s.endWord()
		return
	}
	content, end, ok := "", 0, false
	if !s.unbalanced {
		content, end, ok = readParenContent(s.text, s.pos)
		s.unbalanced = !ok
	}
	if !ok {
		s.endCommand()
		return
	}
	if strings.TrimSpace(content) == "" && (s.inWord || len(s.words) > 0) {
		s.word.Reset()
		s.inWord = false
		s.quotedAt = -1
		s.words = nil
		s.pos = end + 1
		return
	}
	if s.inWord {
		s.expandInside(content)
		s.addQuoted("()")
		s.pos = end + 1
		return
	}
	s.endCommand()
	if isArithmetic(content) {
		s.expandInside(content)
		s.pos = end + 1
	}
}

func isArithmetic(content string) bool {
	if !strings.HasPrefix(content, "(") {
		return false
	}
	_, end, ok := readParenContent(content, 1)
	return ok && end == len(content)-1
}

func (s *shellScan) doubleQuoted() {
	s.addQuoted("")
	for s.pos < len(s.text) {
		ch := s.text[s.pos]
		switch {
		case ch == '"':
			s.pos++
			return
		case ch == '\\' && s.pos+1 < len(s.text):
			next := s.text[s.pos+1]
			switch next {
			case '\n':
			case '$', '`', '"', '\\':
				s.add(string(next))
			default:
				s.add(s.text[s.pos : s.pos+2])
			}
			s.pos += 2
		case ch == '$' || ch == '`':
			s.pos++
			s.quotedExpansion()
		default:
			s.add(s.text[s.pos : s.pos+1])
			s.pos++
		}
	}
}

func (s *shellScan) quotedExpansion() {
	if s.text[s.pos-1] == '$' && strings.HasPrefix(s.text[s.pos:], "@") {
		s.pos++
		for i, value := range s.parser.positional {
			if i > 0 {
				s.endWord()
			}
			s.addQuoted(value)
		}
		return
	}
	value, _ := s.readExpansion()
	s.add(value)
}

func (s *shellScan) expansion() {
	if s.text[s.pos-1] == '$' && s.pos < len(s.text) {
		switch s.text[s.pos] {
		case '"':
			return
		case '\'':
			s.pos++
			s.ansiQuoted()
			return
		case '@', '*':
			s.pos++
			s.addExpansion(strings.Join(s.parser.positional, " "), true)
			return
		}
	}
	s.addExpansion(s.readExpansion())
}

// readExpansion reads the expansion whose first byte precedes pos. Text it
// would run is parsed; the value is known only for variables set earlier.
func (s *shellScan) readExpansion() (string, bool) {
	start := s.pos - 1
	if s.text[start] == '`' {
		content, end, _ := readBacktickContent(s.text, s.pos)
		if end == len(s.text) {
			content = s.text[s.pos:]
		}
		s.parser.parse(strings.NewReplacer("\\`", "`", `\\`, `\`, `\$`, `$`).Replace(content), s.depth+1)
		s.pos = end + 1
		return "$()", false
	}
	if s.pos >= len(s.text) {
		return "$", false
	}
	name := ""
	switch ch := s.text[s.pos]; {
	case ch == '(':
		content, end, ok := readParenContent(s.text, s.pos+1)
		if !ok {
			content = s.text[s.pos+1:]
		}
		s.pos = end + 1
		if ok && isArithmetic(content) {
			s.expandInside(content)
		} else {
			s.parser.parse(content, s.depth+1)
		}
		return "$()", false
	case ch == '{':
		content, end, ok := readDelimited(s.text, s.pos+1, '{', '}')
		if !ok {
			return "$", false
		}
		s.pos = end + 1
		if !isShellName(content) {
			s.expandInside(content)
		}
		name = content
	default:
		end := s.pos
		for end < len(s.text) && isHeredocDelimiterByte(s.text[end]) {
			end++
		}
		name = s.text[s.pos:end]
		s.pos = end
	}
	if value, ok := s.parser.variables[name]; ok {
		return value, true
	}
	return s.text[start:min(s.pos, len(s.text))], false
}

func (s *shellScan) expandInside(text string) {
	if s.depth >= maxShellDepth {
		return
	}
	inner := shellScan{parser: s.parser, text: text, depth: s.depth + 1, quotedAt: -1}
	for inner.pos < len(text) {
		ch := text[inner.pos]
		inner.pos++
		switch ch {
		case '\\':
			inner.pos++
		case '$', '`':
			inner.readExpansion()
		}
	}
}

func (s *shellScan) ansiQuoted() {
	s.addQuoted("")
	for s.pos < len(s.text) {
		ch := s.text[s.pos]
		s.pos++
		if ch == '\'' {
			return
		}
		if ch != '\\' || s.pos >= len(s.text) {
			s.add(string([]byte{ch}))
			continue
		}
		ch = s.text[s.pos]
		s.pos++
		base, digits, start := 0, 0, s.pos
		switch {
		case ch == 'x':
			base, digits = 16, 2
		case ch >= '0' && ch <= '7':
			base, digits, start = 8, 3, s.pos-1
		case ch == 'n' || ch == 't' || ch == 'r':
			s.add(" ")
			continue
		}
		for end := min(start+digits, len(s.text)); base != 0 && end > start; end-- {
			if value, err := strconv.ParseUint(s.text[start:end], base, 16); err == nil {
				if value > math.MaxUint8 {
					value -= math.MaxUint8 + 1
				}
				if value <= math.MaxUint8 {
					ch = byte(value)
				}
				s.pos = end
				break
			}
		}
		s.add(string([]byte{ch}))
	}
}

func (s *shellScan) readHeredocs() {
	docs := s.heredocs
	s.heredocs = nil
	for _, doc := range docs {
		start := s.pos
		end := 0
		end, s.pos = skipHeredoc(s.text, start, doc)
		if !doc.literal {
			s.expandInside(s.text[start:end])
		}
	}
}

func skipHeredoc(text string, pos int, doc heredoc) (int, int) {
	for pos < len(text) {
		start := pos
		line, _, found := strings.Cut(text[start:], "\n")
		pos += len(line)
		if found {
			pos++
		}
		if doc.stripTabs {
			line = strings.TrimLeft(line, "\t")
		}
		if line == doc.delimiter {
			return start, pos
		}
	}
	return len(text), len(text)
}

// heredocAt reads the delimiter of a "<<" operator that starts at pos.
func heredocAt(text string, pos int) (heredoc, bool) {
	rest := text[pos:]
	if !strings.HasPrefix(rest, "<<") || strings.HasPrefix(rest, "<<<") || (pos > 0 && text[pos-1] == '<') {
		return heredoc{}, false
	}
	rest = rest[2:]
	doc := heredoc{stripTabs: strings.HasPrefix(rest, "-")}
	rest = strings.TrimLeft(strings.TrimPrefix(rest, "-"), " \t")
	if end := strings.IndexAny(rest, " \t\r\n;|&<>()"); end >= 0 {
		rest = rest[:end]
	}
	doc.delimiter = strings.NewReplacer("'", "", `"`, "", `\`, "").Replace(rest)
	return doc, doc.delimiter != ""
}

func stripShellKeywords(words []shellWord) []shellWord {
	for len(words) > 0 && words[0].bare() {
		switch words[0].text {
		case "if", "then", "elif", "else", "fi", "while", "until", "do", "done", "esac", "coproc", "!", "{", "}":
			words = words[1:]
		case "time":
			if len(words) > 1 && strings.HasPrefix(words[1].text, "-") {
				return words
			}
			words = words[1:]
		case "function":
			words = words[min(2, len(words)):]
		case "for", "select", "case":
			return nil
		default:
			return words
		}
	}
	return words
}

func printedText(words []shellWord) string {
	command := shellCommand{words: stripShellKeywords(words)}
	args := command.args()
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		args = args[1:]
	}
	switch command.name() {
	case "echo":
	case "printf":
		if len(args) > 1 {
			args = args[1:]
		}
	default:
		return ""
	}
	return strings.Join(args, " ")
}

func (p *shellParser) simpleCommand(command shellCommand, depth int) {
	command.words = stripShellKeywords(command.words)
	assigned := 0
	for assigned < len(command.words) {
		if _, _, ok := command.words[assigned].assignment(); !ok {
			break
		}
		assigned++
	}
	if assigned == len(command.words) {
		p.assign(command.words)
	}
	command.words = command.words[assigned:]
	p.run(command, depth)
}

func (p *shellParser) assign(words []shellWord) {
	for _, word := range words {
		if name, value, ok := word.assignment(); ok {
			delete(p.variables, name)
			if len(value) <= maxVariableValue {
				p.variables[name] = value
			}
		}
	}
}

// run records a command and whatever it launches: wrapped commands, find -exec
// commands and shell text passed as an argument.
func (p *shellParser) run(command shellCommand, depth int) {
	for {
		p.commands = append(p.commands, command)
		if len(command.words) == 0 {
			return
		}
		args := command.words[1:]
		name := command.name()
		switch name {
		case "export", "readonly", "declare", "typeset", "local":
			p.assign(args)
			return
		case "set":
			if len(args) > 0 && args[0].text == "--" {
				p.positional = command.args()[1:]
			}
			return
		case "eval":
			text := strings.Join(command.args(), " ")
			p.sources = append(p.sources, text)
			p.parse(text, depth+1)
			return
		case "find":
			p.findExec(command, depth)
			return
		}
		if isShellInterpreter(name) {
			payload, ok := shellPayload(args)
			if !ok && payload == "" {
				payload, ok = command.input, true
			}
			if ok {
				p.parseSeparately(payload, depth+1)
			}
			return
		}
		wrapper, ok := commandWrappers[name]
		if !ok {
			return
		}
		rest, payload := wrapper.unwrap(args)
		if wrapper.joinsArgs && payload == "" {
			payload = strings.Join(shellCommand{words: append([]shellWord{{}}, rest...)}.args(), " ")
			rest = nil
		}
		if payload != "" {
			p.parseSeparately(payload, depth+1)
		}
		if len(rest) == 0 {
			return
		}
		command.words = rest
	}
}

func (p *shellParser) findExec(command shellCommand, depth int) {
	words := command.words
	for i := 1; i < len(words); i++ {
		switch words[i].text {
		case "-exec", "-execdir", "-ok", "-okdir":
		default:
			continue
		}
		start := i + 1
		for i = start; i < len(words); i++ {
			if words[i].text == ";" || (words[i].text == "+" && words[i-1].text == "{}") {
				break
			}
		}
		if start < i && depth < maxShellDepth {
			p.run(shellCommand{words: words[start:i], source: command.source}, depth+1)
		}
	}
}

// commandWrapper describes how a program that launches another command reads
// its own arguments, so the launched command can be found.
type commandWrapper struct {
	values      string
	longValues  []string
	lookups     string
	payload     string
	subcommands []string
	operands    int
	joinsArgs   bool
	// after lists words the launched command follows; longPayloads lists long
	// options whose value is shell text. Both are looked for past operands.
	after        []string
	longPayloads []string
}

var containerWrapper = commandWrapper{
	values: "acefhlmpuvwH",
	longValues: []string{
		"add-host", "cap-add", "cap-drop", "context", "cpus", "device", "dns", "entrypoint", "env", "env-file",
		"file", "gpus", "host", "hostname", "label", "memory", "mount", "name", "network", "platform", "publish",
		"pull", "restart", "runtime", "security-opt", "shm-size", "tmpfs", "ulimit", "user", "volume", "workdir",
	},
	subcommands: []string{"exec", "run"},
	operands:    1,
}

var podWrapper = commandWrapper{
	values:      "cfns",
	longValues:  []string{"cluster", "container", "context", "filename", "kubeconfig", "namespace", "server", "user"},
	subcommands: []string{"exec"},
	operands:    1,
}

var commandWrappers = map[string]commandWrapper{
	"adb":              {values: "HLPst", subcommands: []string{"exec-out", "shell"}, joinsArgs: true},
	"arch-chroot":      {values: "u", operands: 1},
	"builtin":          {},
	"bundle":           {subcommands: []string{"exec"}},
	"busybox":          {},
	"caffeinate":       {values: "tw"},
	"chroot":           {operands: 1},
	"chrt":             {values: "DPT", lookups: "mp", operands: 1},
	"command":          {lookups: "vV"},
	"dbus-run-session": {},
	"direnv":           {subcommands: []string{"exec"}, operands: 1},
	"doas":             {values: "Cu"},
	"docker":           containerWrapper,
	"docker-compose":   containerWrapper,
	"dumb-init":        {values: "r", longValues: []string{"rewrite"}},
	"entr":             {payload: "s"},
	"env":              {values: "Cu", longValues: []string{"chdir", "unset"}, payload: "S"},
	"exec":             {values: "a"},
	"fakeroot":         {values: "bils"},
	"firejail":         {},
	"flock":            {values: "Ew", longValues: []string{"conflict-exit-code", "timeout"}, payload: "c", operands: 1},
	"gcloud":           {subcommands: []string{"compute"}, operands: 2, longPayloads: []string{"command"}},
	"gosu":             {operands: 1},
	"ionice":           {values: "cn", longValues: []string{"class", "classdata"}, lookups: "Ppu"},
	"kubectl":          podWrapper,
	"mise":             {subcommands: []string{"exec", "x"}, payload: "c", after: []string{"--"}, longPayloads: []string{"command"}},
	"nice":             {values: "n", longValues: []string{"adjustment"}},
	"nix":              {subcommands: []string{"develop", "shell"}, after: []string{"-c", "--command"}},
	"nix-shell":        {values: "AIp", longPayloads: []string{"command", "run"}},
	"nohup":            {},
	"npx":              {values: "p", longValues: []string{"package"}, payload: "c"},
	"nsenter":          {values: "GSt", longValues: []string{"setgid", "setuid", "target"}},
	"oc":               podWrapper,
	"parallel":         {values: "IJNSaj", longValues: []string{"arg-file", "jobs"}},
	"pipenv":           {subcommands: []string{"run"}},
	"pkexec":           {longValues: []string{"user"}},
	"podman":           containerWrapper,
	"poetry":           {values: "CP", subcommands: []string{"run"}},
	"proxychains":      {values: "f"},
	"proxychains4":     {values: "f"},
	"runuser":          {values: "Ggu", longValues: []string{"group", "user"}, payload: "c"},
	"screen":           {values: "STcehpst"},
	"script":           {values: "BEIOTmo", payload: "c"},
	"sg":               {payload: "c", operands: 1, joinsArgs: true},
	"setsid":           {},
	"ssh":              {values: "BDEFIJLOPQRSWbceilmopw", operands: 1, joinsArgs: true},
	"stdbuf":           {values: "eio", longValues: []string{"error", "input", "output"}},
	"strace":           {values: "EIOPSUXaeopsu"},
	"su-exec":          {operands: 1},
	"sudo":             {values: "CDRTUghprtu", longValues: []string{"chdir", "group", "host", "prompt", "user"}},
	"systemd-run":      {values: "EHMpu", longValues: []string{"description", "property", "setenv", "slice", "unit", "working-directory"}},
	"taskset":          {lookups: "p", operands: 1},
	"time":             {values: "fo", longValues: []string{"format", "output"}},
	"timeout":          {values: "ks", longValues: []string{"kill-after", "signal"}, operands: 1},
	"tini":             {values: "ep"},
	"tmux": {
		values:      "LSTcefFnstxy",
		subcommands: []string{"new", "new-session", "new-window", "neww", "respawn-pane", "respawnp", "respawn-window", "respawnw", "run", "run-shell", "send", "send-keys", "split-window", "splitw"},
		joinsArgs:   true,
	},
	"torify":   {},
	"torsocks": {values: "Pau"},
	"unshare":  {values: "GRSw"},
	"uv":       {values: "p", longValues: []string{"directory", "python", "with"}, subcommands: []string{"run"}},
	"watch":    {values: "n", longValues: []string{"interval"}, joinsArgs: true},
	"xargs":    {values: "EILPadns", longValues: []string{"arg-file", "delimiter", "max-args", "max-chars", "max-procs"}},
}

// unwrap returns the launched command's words, or the shell text it is given.
func (w commandWrapper) unwrap(words []shellWord) ([]shellWord, string) {
	if rest, payload, ok := w.marked(words); ok {
		return rest, payload
	}
	operands := w.operands
	inSubcommand := len(w.subcommands) == 0
	for i := 0; i < len(words); i++ {
		text := words[i].text
		_, _, assigns := words[i].assignment()
		switch {
		case assigns:
		case strings.HasPrefix(text, "--"):
			if slices.Contains(w.longValues, text[2:]) {
				i++
			}
		case strings.HasPrefix(text, "-"):
			at := strings.IndexAny(text[1:], w.values+w.payload+w.lookups) + 1
			if at == 0 {
				continue
			}
			value := text[at+1:]
			if value == "" && !strings.Contains(w.lookups, text[at:at+1]) {
				if i++; i < len(words) {
					value = words[i].text
				}
			}
			if strings.Contains(w.lookups, text[at:at+1]) {
				return nil, ""
			}
			if strings.Contains(w.payload, text[at:at+1]) {
				return nil, value
			}
		case !inSubcommand:
			inSubcommand = slices.Contains(w.subcommands, text)
			if !inSubcommand && text != "compose" && text != "container" {
				return nil, ""
			}
		case operands > 0:
			operands--
		default:
			return words[i:], ""
		}
	}
	return nil, ""
}

// marked finds a launched command by the word or long option that introduces
// it, wherever that stands after the launcher's subcommand.
func (w commandWrapper) marked(words []shellWord) ([]shellWord, string, bool) {
	if len(w.after)+len(w.longPayloads) == 0 {
		return nil, "", false
	}
	inSubcommand := len(w.subcommands) == 0
	for i, word := range words {
		if !inSubcommand {
			inSubcommand = slices.Contains(w.subcommands, word.text)
			continue
		}
		if slices.Contains(w.after, word.text) {
			return words[i+1:], "", true
		}
		name, value, joined := strings.Cut(strings.TrimPrefix(word.text, "--"), "=")
		if !strings.HasPrefix(word.text, "--") || !slices.Contains(w.longPayloads, name) {
			continue
		}
		if !joined && i+1 < len(words) {
			value = words[i+1].text
		}
		return nil, value, true
	}
	return nil, "", false
}

// shellPayload returns the command text a shell interpreter is given with -c,
// or the script it is asked to run and false.
func shellPayload(args []shellWord) (string, bool) {
	found := false
	for i := 0; i < len(args); i++ {
		arg := args[i].text
		switch {
		case arg == "--command":
			found = true
		case arg == "--rcfile" || arg == "--init-file":
			i++
		case strings.HasPrefix(arg, "--"):
		case len(arg) > 1 && (arg[0] == '-' || arg[0] == '+'):
			found = found || (arg[0] == '-' && strings.Contains(arg, "c"))
			i += strings.Count(strings.ToLower(arg), "o")
		default:
			return arg, found
		}
	}
	return "", false
}

func isShellInterpreter(name string) bool {
	switch name {
	case "sh", "bash", "zsh", "dash", "ash", "ksh", "mksh", "fish", "csh", "tcsh":
		return true
	}
	return false
}

func runsPrivileged(command shellCommand) bool {
	switch command.name() {
	case "sudo", "doas", "pkexec", "su":
		return true
	}
	return false
}

// commandOptions is an argument list split into options and operands. Bundled
// short flags are separated and joined or separate values are attached.
type commandOptions struct {
	flags  map[string]string
	before []string
	after  []string
}

func (o commandOptions) has(names ...string) bool {
	for _, name := range names {
		if _, ok := o.flags[name]; ok {
			return true
		}
	}
	return false
}

func (o commandOptions) operands() []string {
	return append(slices.Clone(o.before), o.after...)
}

// parseOptions splits args. values lists the options that take a value: short
// ones as single letters, long ones by name.
func parseOptions(args []string, values ...string) commandOptions {
	options := commandOptions{flags: map[string]string{}}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--":
			options.after = args[i+1:]
			return options
		case strings.HasPrefix(arg, "--"):
			name, value, joined := strings.Cut(arg[2:], "=")
			if !joined && slices.Contains(values, name) && i+1 < len(args) {
				i++
				value = args[i]
			}
			options.flags[name] = value
		case len(arg) > 1 && arg[0] == '-':
			for at := 1; at < len(arg); at++ {
				name := arg[at : at+1]
				value := ""
				takesValue := slices.Contains(values, name)
				if takesValue {
					value = strings.TrimPrefix(arg[at+1:], "=")
					if at+1 == len(arg) && i+1 < len(args) {
						i++
						value = args[i]
					}
				}
				options.flags[name] = value
				if takesValue {
					break
				}
			}
		default:
			options.before = append(options.before, arg)
		}
	}
	return options
}

// gitSubcommand returns the arguments of a git subcommand, skipping git's own
// options.
func gitSubcommand(command shellCommand, subcommand string) ([]string, bool) {
	if command.name() != "git" {
		return nil, false
	}
	args := command.args()
	for i := 0; i < len(args); i++ {
		switch arg := args[i]; {
		case arg == "-C", arg == "-c", arg == "--git-dir", arg == "--work-tree", arg == "--namespace", arg == "--config-env":
			i++
		case strings.HasPrefix(arg, "-"):
		default:
			return args[i+1:], arg == subcommand
		}
	}
	return nil, false
}

func looksLikeRecursiveRM(command shellCommand) bool {
	return command.name() == "rm" && parseOptions(command.args()).has("r", "R", "recursive")
}

func recursiveRMTargetsRoot(command shellCommand) bool {
	for _, operand := range parseOptions(command.args()).operands() {
		if operand != "" && strings.Trim(operand, "/") == "" {
			return true
		}
	}
	return false
}

func looksLikeGitResetHard(command shellCommand) bool {
	args, ok := gitSubcommand(command, "reset")
	return ok && parseOptions(args).has("hard")
}

func looksLikeGitClean(command shellCommand) bool {
	args, ok := gitSubcommand(command, "clean")
	options := parseOptions(args, "e", "exclude")
	return ok && options.has("f", "force") && !options.has("n", "dry-run")
}

func looksLikeGitCheckoutDiscard(command shellCommand) bool {
	args, ok := gitSubcommand(command, "checkout")
	options := parseOptions(args, "b", "B", "orphan", "conflict", "pathspec-from-file")
	return ok && (len(options.after) > 0 || options.has("f", "force"))
}

func looksLikeGitForcePush(command shellCommand) bool {
	args, ok := gitSubcommand(command, "push")
	options := parseOptions(args, "o", "push-option", "receive-pack", "exec", "repo")
	if !ok || options.has("n", "dry-run") {
		return false
	}
	return options.has("f", "force") || slices.ContainsFunc(options.operands(), func(operand string) bool {
		return strings.HasPrefix(operand, "+")
	})
}

func looksLikeWorldWritableChmod(command shellCommand) bool {
	if command.name() != "chmod" {
		return false
	}
	options := parseOptions(command.args(), "reference")
	operands := options.operands()
	if len(operands) == 0 || options.has("reference") {
		return false
	}
	if mode, err := strconv.ParseUint(operands[0], 8, 32); err == nil {
		return mode&2 != 0
	}
	for _, clause := range strings.Split(operands[0], ",") {
		at := strings.IndexAny(clause, "+=")
		if at > 0 && strings.ContainsAny(clause[:at], "ao") && strings.Contains(clause[at:], "w") {
			return true
		}
	}
	return false
}

func looksLikeFormatCommand(command shellCommand) bool {
	name := command.name()
	return name == "mkfs" || strings.HasPrefix(name, "mkfs.")
}

func looksLikeDDWrite(command shellCommand) bool {
	if command.name() != "dd" {
		return false
	}
	for _, redirect := range command.redirects {
		if redirect.op == ">" && strings.HasPrefix(redirect.target, "/dev/") && redirect.target != "/dev/null" {
			return true
		}
	}
	return slices.ContainsFunc(command.args(), func(arg string) bool {
		return strings.HasPrefix(arg, "of=")
	})
}

func looksLikePactlUnload(command shellCommand) bool {
	if command.name() != "pactl" {
		return false
	}
	operands := parseOptions(command.args(), "s", "server", "n", "client-name").operands()
	return len(operands) > 0 && operands[0] == "unload-module"
}

func looksLikeGHDelete(command shellCommand) bool {
	if command.name() != "gh" {
		return false
	}
	options := parseOptions(command.args(), "X", "method", "H", "header", "f", "raw-field", "F", "field",
		"R", "repo", "q", "jq", "t", "template", "p", "preview", "input", "hostname", "cache")
	operands := options.operands()
	switch {
	case len(operands) > 1 && operands[0] == "repo":
		return operands[1] == "delete" || operands[1] == "archive"
	case len(operands) > 0 && operands[0] == "api":
		return strings.EqualFold(options.flags["X"], "delete") || strings.EqualFold(options.flags["method"], "delete")
	}
	return false
}

func looksLikeSecretWrite(command shellCommand) bool {
	for _, redirect := range command.redirects {
		if redirect.op == ">" && secretWritePathPattern.MatchString(redirect.target) {
			return true
		}
	}
	prefix := ""
	switch command.name() {
	case "tee":
	case "dd":
		prefix = "of="
	default:
		return false
	}
	return slices.ContainsFunc(command.args(), func(arg string) bool {
		target, ok := strings.CutPrefix(arg, prefix)
		return ok && secretWritePathPattern.MatchString(target)
	})
}
