// Package facts states what a change touches and which checks it weakens, as
// `gitgovern.change-facts/1`: deterministic facts computed from the diff
// alone, the same in Go as in GitGovern's TypeScript (facts.ts, areas.ts and
// authorship.ts, ported with their regexes, orderings and caps). Heuristic
// line patterns can miss a weakening; they never lower risk, and a diff that
// could not be read in full is reported incomplete, never treated as safe.
package facts

import (
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

// Schema is the facts' schema id; it keeps GitGovern's name.
const Schema = "gitgovern.change-facts/1"

// MaxListed caps area_paths and signal_paths.
const MaxListed = 50

// Signals are the changes that weaken the checks a change is judged by, most
// consequential first.
var Signals = []string{"security_scan_removed", "security_suppression_added", "ci_allow_failure", "ci_failure_masked",
	"test_file_removed", "test_case_removed", "assertion_removed", "test_skipped"}

// Entry is one changed file, as GitLab's merge request diffs API states it and
// as the git reader here builds it from a local diff.
type Entry struct {
	OldPath     string
	NewPath     string
	AMode       string
	BMode       string
	NewFile     bool
	RenamedFile bool
	DeletedFile bool
	// Diff is the file's hunks, each starting with its `@@` header; any header
	// lines before the first hunk are ignored.
	Diff      string
	TooLarge  bool
	Collapsed bool
}

// Files counts the changed files.
type Files struct {
	Changed int `json:"changed"`
	Added   int `json:"added"`
	Deleted int `json:"deleted"`
	Renamed int `json:"renamed"`
}

// Lines counts the added and removed lines.
type Lines struct {
	Added   int `json:"added"`
	Removed int `json:"removed"`
}

// AreaPath is one path and the area it belongs to.
type AreaPath struct {
	Area string `json:"area"`
	Path string `json:"path"`
}

// SignalPath is one weakening signal in one file. Line is the first new-file
// line that fired it (where a removal sits, for a signal counted from removed
// lines); zero, and absent, when the file has no new side.
type SignalPath struct {
	Signal string `json:"signal"`
	Path   string `json:"path"`
	Count  int    `json:"count"`
	Line   int    `json:"line,omitempty"`
}

// Facts is `gitgovern.change-facts/1`.
type Facts struct {
	SchemaVersion string       `json:"schema_version"`
	DiffComplete  bool         `json:"diff_complete"`
	Files         Files        `json:"files"`
	Lines         Lines        `json:"lines"`
	Areas         []string     `json:"areas"`
	Weakening     []string     `json:"weakening"`
	AreaPaths     []AreaPath   `json:"area_paths"`
	SignalPaths   []SignalPath `json:"signal_paths"`
}

// Patterns read one diff content line without its +/- marker.
var (
	testCase  = regexp.MustCompile(`^\s*(?:(?:it|test|describe|context)(?:\.only)?\s*\(|(?:async\s+)?def\s+test\w*\s*\(|func\s+Test\w*\s*\(|@(?:Test|ParameterizedTest)\b)`)
	assertion = regexp.MustCompile(`\bassert\w*(?:\.\w+)*\s*\(|^\s*assert\s|\bexpect\s*\(|\brequire\.\w+\s*\(|\.should\b|\bt\.(?:Errorf?|Fatalf?|Fail(?:Now)?)\s*\(`)
	skip      = regexp.MustCompile(strings.Join([]string{
		`\b(?:it|test|describe|context)\.(?:skip|todo)\s*\(`, `\bx(?:it|test|describe)\s*\(`,
		`[{,]\s*(?:skip|todo)\s*:\s*(?:true\b|["'` + "`" + `])`, `\bt\.(?:[Ss]kip(?:Now|f)?|todo)\s*\(`,
		`@pytest\.mark\.(?:skip|skipif|xfail)\b|\bpytest\.skip\s*\(|@unittest\.skip`, `@(?:Disabled|Ignore)\b`,
	}, "|"))
	allowFailure = regexp.MustCompile(`^\s*(?:allow_failure\s*:\s*(?:true\b|\{)|continue-on-error\s*:\s*true\b)`)
	failureMask  = regexp.MustCompile(`\|\|\s*(?:true|:|exit\s+0)\s*(?:$|[;#)'"])|\bset\s+\+e\b`)
	scanJob      = regexp.MustCompile(`(?i)\b(?:template|component)\s*:.*\b(?:sast|secret-detection|dependency-scanning|container-scanning|dast)\b`)
	scanOff      = regexp.MustCompile(`(?i)\b(?:SAST|SECRET_DETECTION|DEPENDENCY_SCANNING|CONTAINER_SCANNING|DAST)_(?:DISABLED\s*:\s*["']?(?:true|1|yes)|ENABLED\s*:\s*["']?(?:false|0|no))\b`)
	suppression  = regexp.MustCompile(`\b(?:gitleaks:allow|nosec|nosemgrep|NOSONAR|trivy:ignore|tfsec:ignore|checkov:skip)\b|pragma:\s*allowlist\s+secret`)
	ignoreFile   = regexp.MustCompile(`(^|/)\.(gitleaksignore|gitleaks\.toml|semgrepignore|trivyignore|secretlintignore|snyk)$`)
	hunkHeader   = regexp.MustCompile(`^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@`)
)

// matcher is a line pattern; entryLine has no regular expression in RE2,
// which has no lookahead.
type matcher interface{ MatchString(string) bool }

type entryLineMatcher struct{}

// MatchString is `^\s*(?![#;]|\/\/)\S`: a line whose first non-space
// character exists and does not open a comment.
func (entryLineMatcher) MatchString(line string) bool {
	trimmed := strings.TrimLeftFunc(line, unicode.IsSpace)
	if trimmed == "" {
		return false
	}
	return trimmed[0] != '#' && trimmed[0] != ';' && !strings.HasPrefix(trimmed, "//")
}

var entryLine matcher = entryLineMatcher{}

// Line is one diff content line, its marker removed, and the new-file line it
// is at: its own line when added, where it was when removed.
type Line struct {
	Text string
	At   int
}

// ChangedLines are a diff's content lines, ignoring any file headers before
// the first hunk.
func ChangedLines(diff string) (added, removed []Line) {
	inHunk := false
	next := 0
	for _, line := range strings.Split(diff, "\n") {
		switch {
		case strings.HasPrefix(line, "@@"):
			inHunk = true
			next = 0
			if m := hunkHeader.FindStringSubmatch(line); m != nil {
				next, _ = strconv.Atoi(m[1])
				if m[2] == "0" {
					// An empty new side names the line before the hunk.
					next++
				}
			}
		case inHunk && strings.HasPrefix(line, "+"):
			added = append(added, Line{line[1:], next})
			if next > 0 {
				next++
			}
		case inHunk && strings.HasPrefix(line, "-"):
			removed = append(removed, Line{line[1:], next})
		case inHunk && strings.HasPrefix(line, " "):
			if next > 0 {
				next++
			}
		}
	}
	return added, removed
}

// matched is how many lines match, and the first new-file line among them.
func matched(lines []Line, pattern matcher) (int, int) {
	n, first := 0, 0
	for _, line := range lines {
		if pattern.MatchString(line.Text) {
			n++
			if first == 0 || (line.At > 0 && line.At < first) {
				first = line.At
			}
		}
	}
	return n, first
}

func earliest(lines ...int) int {
	out := 0
	for _, line := range lines {
		if line > 0 && (out == 0 || line < out) {
			out = line
		}
	}
	return out
}

// assessed: an empty diff is assessed only for a pure rename or mode change;
// anything else is unknown.
func assessed(entry Entry) bool {
	if entry.TooLarge || entry.Collapsed {
		return false
	}
	return entry.Diff != "" || (entry.RenamedFile && !entry.NewFile && !entry.DeletedFile) ||
		(entry.AMode != "" && entry.BMode != "" && entry.AMode != entry.BMode)
}

// Build states the facts of a change from its entries. listComplete is false
// when the list of changed files itself could not be read in full.
func Build(entries []Entry, listComplete bool) Facts {
	areas, weakening := map[string]bool{}, map[string]bool{}
	areaPaths, signalPaths := []AreaPath{}, []SignalPath{}
	lines := Lines{}
	complete := listComplete
	files := Files{Changed: len(entries)}
	for _, entry := range entries {
		if entry.NewFile {
			files.Added++
		}
		if entry.DeletedFile {
			files.Deleted++
		}
		if entry.RenamedFile {
			files.Renamed++
		}
		if !assessed(entry) {
			complete = false
		}
		paths := []string{entry.NewPath}
		if entry.OldPath != entry.NewPath {
			paths = []string{entry.OldPath, entry.NewPath}
		}
		touched := map[string]bool{}
		for _, path := range paths {
			area := AreaOf(path)
			touched[area] = true
			areas[area] = true
			seen := false
			for _, row := range areaPaths {
				if row.Area == area && row.Path == path {
					seen = true
					break
				}
			}
			if !seen {
				areaPaths = append(areaPaths, AreaPath{area, path})
			}
		}
		added, removed := ChangedLines(entry.Diff)
		lines.Added += len(added)
		lines.Removed += len(removed)
		signal := func(name string, amount, line int) {
			if amount <= 0 {
				return
			}
			weakening[name] = true
			if entry.DeletedFile {
				line = 0 // a deleted file has no new side to point at
			}
			signalPaths = append(signalPaths, SignalPath{Signal: name, Path: entry.NewPath, Count: amount, Line: line})
		}
		if touched["tests"] {
			// A test moved out of the test tree no longer runs as a test.
			if entry.DeletedFile || AreaOf(entry.NewPath) != "tests" {
				signal("test_file_removed", 1, 0)
			}
			gone, goneAt := matched(removed, testCase)
			kept, _ := matched(added, testCase)
			signal("test_case_removed", gone-kept, goneAt)
			gone, goneAt = matched(removed, assertion)
			kept, _ = matched(added, assertion)
			signal("assertion_removed", gone-kept, goneAt)
			skipped, skippedAt := matched(added, skip)
			unskipped, _ := matched(removed, skip)
			signal("test_skipped", skipped-unskipped, skippedAt)
		}
		if touched["ci"] {
			on, onAt := matched(added, allowFailure)
			off, _ := matched(removed, allowFailure)
			signal("ci_allow_failure", on-off, onAt)
			on, onAt = matched(added, failureMask)
			off, _ = matched(removed, failureMask)
			signal("ci_failure_masked", on-off, onAt)
			jobsGone, jobsGoneAt := matched(removed, scanJob)
			jobsAdded, _ := matched(added, scanJob)
			scansOff, scansOffAt := matched(added, scanOff)
			scansOn, _ := matched(removed, scanOff)
			jobs, offs := max(0, jobsGone-jobsAdded), max(0, scansOff-scansOn)
			at := 0
			if jobs > 0 {
				at = jobsGoneAt
			}
			if offs > 0 {
				at = earliest(at, scansOffAt)
			}
			signal("security_scan_removed", jobs+offs, at)
		}
		// Removing an inline suppression must not offset a new entry in a scanner ignore file.
		suppressed, suppressedAt := matched(added, suppression)
		lifted, _ := matched(removed, suppression)
		inline := max(0, suppressed-lifted)
		ignored, ignoredAt := 0, 0
		isIgnoreFile := false
		for _, path := range paths {
			if ignoreFile.MatchString(path) {
				isIgnoreFile = true
			}
		}
		if isIgnoreFile {
			entriesAdded, at := matched(added, entryLine)
			entriesRemoved, _ := matched(removed, entryLine)
			ignored, ignoredAt = max(0, entriesAdded-entriesRemoved), at
		}
		at := 0
		if inline > 0 {
			at = suppressedAt
		}
		if ignored > 0 {
			at = earliest(at, ignoredAt)
		}
		signal("security_suppression_added", inline+ignored, at)
	}
	out := Facts{
		SchemaVersion: Schema,
		DiffComplete:  complete,
		Files:         files,
		Lines:         lines,
		Areas:         ordered(Areas, areas),
		Weakening:     ordered(Signals, weakening),
	}
	sort.SliceStable(areaPaths, func(i, j int) bool {
		if a, b := rankOf(Areas, areaPaths[i].Area), rankOf(Areas, areaPaths[j].Area); a != b {
			return a < b
		}
		return LocaleLess(areaPaths[i].Path, areaPaths[j].Path)
	})
	sort.SliceStable(signalPaths, func(i, j int) bool {
		if a, b := rankOf(Signals, signalPaths[i].Signal), rankOf(Signals, signalPaths[j].Signal); a != b {
			return a < b
		}
		return LocaleLess(signalPaths[i].Path, signalPaths[j].Path)
	})
	out.AreaPaths = areaPaths[:min(len(areaPaths), MaxListed)]
	out.SignalPaths = signalPaths[:min(len(signalPaths), MaxListed)]
	return out
}

func ordered(order []string, present map[string]bool) []string {
	out := []string{}
	for _, value := range order {
		if present[value] {
			out = append(out, value)
		}
	}
	return out
}

// Paths are every path the entries name, old and new, for checking that a
// cited path is inside the change.
func Paths(entries []Entry) map[string]bool {
	out := map[string]bool{}
	for _, entry := range entries {
		out[entry.OldPath] = true
		out[entry.NewPath] = true
	}
	return out
}
