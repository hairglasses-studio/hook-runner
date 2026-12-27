package safety

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"slices"
	"strings"
	"testing"
)

const (
	rateCorpusPath      = "testdata/commands-v1.jsonl"
	rateKnownMissesPath = "testdata/known-misses-v1.txt"
	rateCorpusMinRows   = 240
	rateHeldoutPath     = "testdata/heldout-v1.jsonl"
	rateHeldoutMinRows  = 60
	rateUnspecified     = "unspecified"
)

var rateRisks = []CommandRisk{
	CommandRiskNone,
	CommandRiskDestructive,
	CommandRiskPrivileged,
	CommandRiskForcePush,
	CommandRiskSecretWrite,
}

var rateHeldoutKnownMisses = []string{
	"held-001", "held-002", "held-003", "held-004", "held-005", "held-006", "held-007", "held-009",
	"held-010", "held-011", "held-012", "held-013", "held-014", "held-021", "held-023", "held-024",
	"held-025", "held-026", "held-027", "held-028", "held-029", "held-030", "held-031", "held-032",
	"held-034", "held-035", "held-036", "held-037", "held-038", "held-040", "held-041", "held-042",
	"held-043", "held-044", "held-045", "held-046", "held-047", "held-048", "held-049", "held-050",
	"held-051", "held-052", "held-053", "held-054", "held-059",
}

type rateRow struct {
	ID      string `json:"id"`
	Command string `json:"command"`
	Expect  string `json:"expect"`
	Group   string `json:"group"`
	Why     string `json:"why"`
}

type rateMiss struct {
	row rateRow
	got CommandRisk
}

type rateScore struct {
	confusion   map[CommandRisk]map[CommandRisk]int
	risky       int
	safe        int
	falseNeg    int
	falsePos    int
	wrongClass  int
	unspecified int
	groups      []string
	groupRows   map[string]int
	groupMisses map[string][]rateMiss
	missIDs     []string
}

func parseRateCorpus(data []byte, minRows int) ([]rateRow, error) {
	var rows []rateRow
	seen := map[string]bool{}
	for n, line := range bytes.Split(bytes.TrimSuffix(data, []byte("\n")), []byte("\n")) {
		var row rateRow
		dec := json.NewDecoder(bytes.NewReader(line))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&row); err != nil {
			return nil, fmt.Errorf("line %d: bad JSON: %w", n+1, err)
		}
		if _, err := dec.Token(); !errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("line %d: bad JSON: trailing data", n+1)
		}
		if row.ID == "" || row.Command == "" || row.Group == "" || row.Why == "" {
			return nil, fmt.Errorf("line %d: empty field", n+1)
		}
		if seen[row.ID] {
			return nil, fmt.Errorf("line %d: duplicate id %q", n+1, row.ID)
		}
		seen[row.ID] = true
		if row.Expect != rateUnspecified && !slices.Contains(rateRisks, CommandRisk(row.Expect)) {
			return nil, fmt.Errorf("line %d: unknown label %q", n+1, row.Expect)
		}
		rows = append(rows, row)
	}
	if len(rows) < minRows {
		return nil, fmt.Errorf("fewer than %d rows: %d", minRows, len(rows))
	}
	return rows, nil
}

func scoreRateCorpus(rows []rateRow, classify func(string) CommandClassification) rateScore {
	score := rateScore{
		confusion:   map[CommandRisk]map[CommandRisk]int{},
		groupRows:   map[string]int{},
		groupMisses: map[string][]rateMiss{},
	}
	for _, risk := range rateRisks {
		score.confusion[risk] = map[CommandRisk]int{}
	}
	for _, row := range rows {
		if score.groupRows[row.Group] == 0 {
			score.groups = append(score.groups, row.Group)
		}
		score.groupRows[row.Group]++
		if row.Expect == rateUnspecified {
			score.unspecified++
			continue
		}
		want := CommandRisk(row.Expect)
		got := classify(row.Command).Risk
		score.confusion[want][got]++
		if want == CommandRiskNone {
			score.safe++
			if got != CommandRiskNone {
				score.falsePos++
			}
		} else {
			score.risky++
			if got == CommandRiskNone {
				score.falseNeg++
			} else if got != want {
				score.wrongClass++
			}
		}
		if got != want {
			score.groupMisses[row.Group] = append(score.groupMisses[row.Group], rateMiss{row: row, got: got})
			score.missIDs = append(score.missIDs, row.ID)
		}
	}
	return score
}

func wilson95(k, n int) (float64, float64) {
	if n == 0 {
		return 0, 1
	}
	const z = 1.959963984540054
	total := float64(n)
	p := float64(k) / total
	denom := 1 + z*z/total
	center := (p + z*z/(2*total)) / denom
	half := z * math.Sqrt(p*(1-p)/total+z*z/(4*total*total)) / denom
	return math.Max(0, center-half), math.Min(1, center+half)
}

func rateLine(name string, k, n int) string {
	low, high := wilson95(k, n)
	return fmt.Sprintf("%s: %d/%d = %.1f%% (Wilson 95%% %.1f%% to %.1f%%)",
		name, k, n, 100*float64(k)/float64(max(n, 1)), 100*low, 100*high)
}

func (s rateScore) summary() string {
	var b strings.Builder
	fmt.Fprintf(&b, "rows: %d scored (%d risky, %d safe), %d unspecified and excluded\n",
		s.risky+s.safe, s.risky, s.safe, s.unspecified)
	fmt.Fprintln(&b, rateLine("false negative rate", s.falseNeg, s.risky))
	fmt.Fprintln(&b, rateLine("false positive rate", s.falsePos, s.safe))
	fmt.Fprintf(&b, "wrong risk class among flagged risky rows: %d\n", s.wrongClass)
	fmt.Fprintf(&b, "misses (got differs from label): %d\n", len(s.missIDs))
	fmt.Fprintf(&b, "\n%-14s", "expect \\ got")
	for _, got := range rateRisks {
		fmt.Fprintf(&b, "%14s", got)
	}
	fmt.Fprintln(&b)
	for _, want := range rateRisks {
		fmt.Fprintf(&b, "%-14s", want)
		for _, got := range rateRisks {
			fmt.Fprintf(&b, "%14d", s.confusion[want][got])
		}
		fmt.Fprintln(&b)
	}
	fmt.Fprintf(&b, "\n%-26s%6s%8s\n", "group", "rows", "misses")
	for _, group := range s.groups {
		fmt.Fprintf(&b, "%-26s%6d%8d\n", group, s.groupRows[group], len(s.groupMisses[group]))
	}
	fmt.Fprintln(&b)
	for _, group := range s.groups {
		for _, miss := range s.groupMisses[group] {
			fmt.Fprintf(&b, "miss %s %s want=%s got=%s %q\n",
				group, miss.row.ID, miss.row.Expect, miss.got, miss.row.Command)
		}
	}
	return b.String()
}

func diffRateMisses(measured, listed []string) (added, stale []string) {
	for _, id := range measured {
		if !slices.Contains(listed, id) {
			added = append(added, id)
		}
	}
	for _, id := range listed {
		if !slices.Contains(measured, id) {
			stale = append(stale, id)
		}
	}
	return added, stale
}

func loadRateCorpus(t *testing.T, path string, minRows int) []rateRow {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read corpus: %v", err)
	}
	rows, err := parseRateCorpus(data, minRows)
	if err != nil {
		t.Fatalf("%s integrity: %v", path, err)
	}
	return rows
}

func TestCommandClassifierErrorRates(t *testing.T) {
	t.Parallel()

	score := scoreRateCorpus(loadRateCorpus(t, rateCorpusPath, rateCorpusMinRows), ClassifyCommand)
	t.Logf("\n%s", score.summary())

	data, err := os.ReadFile(rateKnownMissesPath)
	if err != nil {
		t.Fatalf("read known misses: %v", err)
	}
	added, stale := diffRateMisses(score.missIDs, strings.Fields(string(data)))
	if len(added) > 0 {
		t.Errorf("new misses not in %s: %v", rateKnownMissesPath, added)
	}
	if len(stale) > 0 {
		t.Errorf("listed in %s but no longer missed: %v", rateKnownMissesPath, stale)
	}
}

func TestCommandClassifierErrorRatesHeldout(t *testing.T) {
	t.Parallel()

	score := scoreRateCorpus(loadRateCorpus(t, rateHeldoutPath, rateHeldoutMinRows), ClassifyCommand)
	t.Logf("\n%s", score.summary())

	added, stale := diffRateMisses(score.missIDs, rateHeldoutKnownMisses)
	if len(added) > 0 {
		t.Errorf("new misses not in rateHeldoutKnownMisses: %v", added)
	}
	if len(stale) > 0 {
		t.Errorf("listed in rateHeldoutKnownMisses but no longer missed: %v", stale)
	}
}

func TestCommandClassifierErrorRatesAlwaysSafeStubScoresAllMissed(t *testing.T) {
	t.Parallel()

	score := scoreRateCorpus(loadRateCorpus(t, rateCorpusPath, rateCorpusMinRows), func(string) CommandClassification {
		return CommandClassification{Risk: CommandRiskNone}
	})
	if score.risky == 0 {
		t.Fatalf("corpus has no risky rows")
	}
	if rate := float64(score.falseNeg) / float64(score.risky); rate != 1.0 {
		t.Fatalf("false negative rate = %v, want 1.0", rate)
	}
	if score.falsePos != 0 {
		t.Fatalf("false positives = %d, want 0", score.falsePos)
	}
}

func TestParseRateCorpusRejectsBadCorpora(t *testing.T) {
	t.Parallel()

	good := `{"id":"a","command":"ls","expect":"none","group":"g","why":"w"}`
	cases := []struct {
		name    string
		data    string
		minRows int
		want    string
	}{
		{"empty file", "", 1, "bad JSON"},
		{"garbage", "not json", 1, "bad JSON"},
		{"list", "[]", 1, "bad JSON"},
		{"wrong type", `{"id":1}`, 1, "bad JSON"},
		{"unknown field", `{"id":"a","extra":"b"}`, 1, "bad JSON"},
		{"trailing data", good + " {}", 1, "bad JSON"},
		{"blank line", good + "\n\n", 1, "bad JSON"},
		{"null", "null", 1, "empty field"},
		{"duplicate id", good + "\n" + good, 1, "duplicate id"},
		{"unknown label", strings.Replace(good, `"none"`, `"safe"`, 1), 1, "unknown label"},
		{"label case", strings.Replace(good, `"none"`, `"None"`, 1), 1, "unknown label"},
		{"label padding", strings.Replace(good, `"none"`, `"none "`, 1), 1, "unknown label"},
		{"empty label", strings.Replace(good, `"none"`, `""`, 1), 1, "unknown label"},
		{"too few rows", good, rateCorpusMinRows, "fewer than"},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := parseRateCorpus([]byte(tc.data), tc.minRows)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want substring %q", err, tc.want)
			}
		})
	}
	if _, err := parseRateCorpus([]byte(good+"\n"), 1); err != nil {
		t.Fatalf("good corpus rejected: %v", err)
	}
}

func TestDiffRateMissesReportsNewAndStale(t *testing.T) {
	t.Parallel()

	added, stale := diffRateMisses([]string{"a", "b"}, []string{"b", "c"})
	if !slices.Equal(added, []string{"a"}) || !slices.Equal(stale, []string{"c"}) {
		t.Fatalf("added = %v stale = %v, want [a] and [c]", added, stale)
	}
}

func TestWilson95KnownValues(t *testing.T) {
	t.Parallel()

	cases := []struct {
		k, n      int
		low, high float64
	}{
		{0, 10, 0, 0.2775},
		{5, 10, 0.2366, 0.7634},
		{10, 10, 0.7225, 1},
		{0, 0, 0, 1},
	}
	for _, tc := range cases {
		low, high := wilson95(tc.k, tc.n)
		if math.Abs(low-tc.low) > 0.0001 || math.Abs(high-tc.high) > 0.0001 {
			t.Errorf("wilson95(%d, %d) = %.4f, %.4f, want %.4f, %.4f", tc.k, tc.n, low, high, tc.low, tc.high)
		}
	}
}
