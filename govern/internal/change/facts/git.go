package facts

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// MaxDiffBytes caps the local diff read; a larger one is reported incomplete.
const MaxDiffBytes = 32 << 20

// Read is what the local checkout says about one change.
type Read struct {
	Facts      Facts
	Authorship Authorship
	// Paths are every path the change names, for checking a citation.
	Paths map[string]bool
	// Base and Head are the commits the diff is between; empty when the base
	// could not be resolved (a shallow clone without it).
	Base, Head string
}

// Source names the change to read from a checkout.
type Source struct {
	// Dir is the checkout.
	Dir string
	// Base is the branch or commit the change targets: a branch is tried as
	// `origin/<branch>` first, then as given.
	Base string
	// Head is the change's own commit; HEAD when empty.
	Head string
	// Branch is the change's source branch, for authorship.
	Branch        string
	Author        Author
	AgentAccounts []string
	Timeout       time.Duration
}

// git runs one read-only git command in the checkout.
type git struct {
	ctx context.Context
	dir string
}

var errTooLarge = errors.New("too large")

func (g git) run(limit int64, args ...string) ([]byte, error) {
	command := exec.CommandContext(g.ctx, "git", append([]string{
		"-c", "core.quotePath=false", "-c", "diff.noprefix=false", "-c", "diff.mnemonicPrefix=false",
		"-c", "diff.external=", "-c", "color.ui=false",
	}, args...)...)
	command.Dir = g.dir
	command.Env = append(command.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_NOSYSTEM=1", "LC_ALL=C")
	var stdout limitedBuffer
	stdout.limit = limit
	command.Stdout = &stdout
	command.Stderr = io.Discard
	err := command.Run()
	if stdout.over {
		return stdout.Bytes(), errTooLarge
	}
	return stdout.Bytes(), err
}

type limitedBuffer struct {
	bytes.Buffer
	limit int64
	over  bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if b.over {
		return len(p), nil
	}
	if int64(b.Len()+len(p)) > b.limit {
		b.over = true
		return len(p), nil
	}
	return b.Buffer.Write(p)
}

var commitID = regexp.MustCompile(`^[0-9a-f]{40}(?:[0-9a-f]{24})?$`)

func (g git) commit(ref string) string {
	if ref == "" || strings.HasPrefix(ref, "-") {
		return ""
	}
	out, err := g.run(1024, "rev-parse", "--verify", "--quiet", ref+"^{commit}")
	if err != nil {
		return ""
	}
	if id := strings.TrimSpace(string(out)); commitID.MatchString(id) {
		return id
	}
	return ""
}

// FromGit reads a change's facts and authorship from the local checkout: the
// diff and the commits between the merge base of Base and Head, and Head. A
// base the checkout does not hold (a shallow clone) gives facts with
// diff_complete false and an unknown authorship, never a guess.
func FromGit(ctx context.Context, source Source) Read {
	timeout := source.Timeout
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	g := git{ctx: ctx, dir: source.Dir}
	unknown := func() Read {
		return Read{Facts: Build(nil, false), Authorship: Attribute(source.Author, nil, false, source.Branch, source.AgentAccounts), Paths: map[string]bool{}}
	}
	head := g.commit(firstNonEmpty(source.Head, "HEAD"))
	base := ""
	if source.Base != "" && !strings.HasPrefix(source.Base, "origin/") && !commitID.MatchString(source.Base) {
		base = g.commit("refs/remotes/origin/" + strings.TrimPrefix(source.Base, "refs/heads/"))
	}
	if base == "" {
		base = g.commit(source.Base)
	}
	if head == "" || base == "" {
		return unknown()
	}
	mergeBase, err := g.run(1024, "merge-base", base, head)
	from := strings.TrimSpace(string(mergeBase))
	if err != nil || !commitID.MatchString(from) {
		return unknown()
	}
	read := Read{Base: from, Head: head}
	patch, err := g.run(MaxDiffBytes, "diff", "--no-color", "--no-ext-diff", "--no-textconv", "--find-renames", "--unified=0",
		"--src-prefix=a/", "--dst-prefix=b/", from, head)
	complete := true
	switch {
	case errors.Is(err, errTooLarge):
		// Every file is still named; none of them was read.
		complete = false
		names, nameErr := g.run(MaxDiffBytes, "diff", "--name-status", "-z", "--find-renames", from, head)
		if nameErr != nil {
			return unknown()
		}
		read.Facts = Build(namesOnly(names), false)
		read.Paths = Paths(namesOnly(names))
	case err != nil:
		return unknown()
	default:
		entries := ParsePatch(string(patch))
		read.Facts = Build(entries, complete)
		read.Paths = Paths(entries)
	}
	log, err := g.run(16<<20, "log", "--no-merges", "--format=%an%x1f%ae%x1f%B%x1e", "--max-count="+strconv.Itoa(MaxCommits+1), from+".."+head)
	var commits []Commit
	commitsComplete := err == nil
	if err == nil {
		commits = []Commit{}
		for _, record := range strings.Split(string(log), "\x1e") {
			record = strings.TrimLeft(record, "\n")
			if record == "" {
				continue
			}
			fields := strings.SplitN(record, "\x1f", 3)
			if len(fields) != 3 {
				continue
			}
			commits = append(commits, Commit{AuthorName: fields[0], AuthorEmail: fields[1], Message: fields[2]})
		}
		if len(commits) > MaxCommits {
			commits, commitsComplete = commits[:MaxCommits], false
		}
	}
	read.Authorship = Attribute(source.Author, commits, commitsComplete, source.Branch, source.AgentAccounts)
	return read
}

// namesOnly is the file list of `--name-status -z`, every entry unread.
func namesOnly(raw []byte) []Entry {
	fields := strings.Split(strings.TrimSuffix(string(raw), "\x00"), "\x00")
	var entries []Entry
	for i := 0; i < len(fields); i++ {
		status := fields[i]
		if status == "" || i+1 >= len(fields) {
			continue
		}
		entry := Entry{TooLarge: true}
		switch status[0] {
		case 'R', 'C':
			if i+2 >= len(fields) {
				return entries
			}
			entry.OldPath, entry.NewPath, entry.RenamedFile = fields[i+1], fields[i+2], status[0] == 'R'
			entry.NewFile = status[0] == 'C'
			i += 2
		default:
			entry.OldPath, entry.NewPath = fields[i+1], fields[i+1]
			entry.NewFile, entry.DeletedFile = status[0] == 'A', status[0] == 'D'
			i++
		}
		entries = append(entries, entry)
	}
	return entries
}

// ParsePatch reads `git diff` output into one entry per file: the paths, the
// modes, whether it was added, deleted or renamed, and its hunks.
func ParsePatch(patch string) []Entry {
	var entries []Entry
	var current *Entry
	var hunks []string
	inHunks := false
	flush := func() {
		if current == nil {
			return
		}
		current.Diff = strings.Join(hunks, "\n")
		if current.OldPath == "" {
			current.OldPath = current.NewPath
		}
		if current.NewPath == "" {
			current.NewPath = current.OldPath
		}
		entries = append(entries, *current)
		current, hunks, inHunks = nil, nil, false
	}
	for _, line := range strings.Split(patch, "\n") {
		if strings.HasPrefix(line, "diff --git ") {
			flush()
			current = &Entry{}
			current.OldPath, current.NewPath = headerPaths(strings.TrimPrefix(line, "diff --git "))
			continue
		}
		if current == nil {
			continue
		}
		if inHunks || strings.HasPrefix(line, "@@") {
			inHunks = true
			hunks = append(hunks, line)
			continue
		}
		switch {
		case strings.HasPrefix(line, "old mode "):
			current.AMode = strings.TrimPrefix(line, "old mode ")
		case strings.HasPrefix(line, "new mode "):
			current.BMode = strings.TrimPrefix(line, "new mode ")
		case strings.HasPrefix(line, "new file mode "):
			current.NewFile, current.AMode, current.BMode = true, "0", strings.TrimPrefix(line, "new file mode ")
		case strings.HasPrefix(line, "deleted file mode "):
			current.DeletedFile, current.AMode, current.BMode = true, strings.TrimPrefix(line, "deleted file mode "), "0"
		case strings.HasPrefix(line, "index "):
			if fields := strings.Fields(line); len(fields) == 3 && current.AMode == "" && current.BMode == "" {
				current.AMode, current.BMode = fields[2], fields[2]
			}
		case strings.HasPrefix(line, "rename from "):
			current.RenamedFile, current.OldPath = true, unquote(strings.TrimPrefix(line, "rename from "))
		case strings.HasPrefix(line, "rename to "):
			current.RenamedFile, current.NewPath = true, unquote(strings.TrimPrefix(line, "rename to "))
		case strings.HasPrefix(line, "--- "):
			if path := strings.TrimSuffix(strings.TrimPrefix(line, "--- "), "\t"); path != "/dev/null" {
				current.OldPath = strings.TrimPrefix(unquote(path), "a/")
			}
		case strings.HasPrefix(line, "+++ "):
			if path := strings.TrimSuffix(strings.TrimPrefix(line, "+++ "), "\t"); path != "/dev/null" {
				current.NewPath = strings.TrimPrefix(unquote(path), "b/")
			}
		case strings.HasPrefix(line, "Binary files ") && strings.HasSuffix(line, " differ"):
			// Read, and nothing in it a line pattern could judge.
			hunks = append(hunks, line)
		}
	}
	flush()
	return entries
}

// headerPaths reads `a/<path> b/<path>` from a diff header: exact when the two
// halves name the same path, which is every case but a rename, and a rename
// names its paths again in its own lines.
func headerPaths(rest string) (string, string) {
	if strings.HasPrefix(rest, `"`) {
		if old, after, ok := cutQuoted(rest); ok {
			newPath := strings.TrimSpace(after)
			if strings.HasPrefix(newPath, `"`) {
				newPath, _, _ = cutQuoted(newPath)
			}
			return strings.TrimPrefix(old, "a/"), strings.TrimPrefix(newPath, "b/")
		}
	}
	if len(rest)%2 == 1 {
		half := (len(rest) - 1) / 2
		left, right := rest[:half], rest[half+1:]
		if strings.HasPrefix(left, "a/") && strings.HasPrefix(right, "b/") && left[2:] == right[2:] {
			return left[2:], right[2:]
		}
	}
	if i := strings.Index(rest, " b/"); strings.HasPrefix(rest, "a/") && i > 0 {
		return rest[2:i], rest[i+3:]
	}
	return rest, rest
}

// cutQuoted reads one C-quoted string git wrote and returns it and the rest.
func cutQuoted(value string) (string, string, bool) {
	var out []byte
	for i := 1; i < len(value); i++ {
		c := value[i]
		switch {
		case c == '"':
			return string(out), value[i+1:], true
		case c == '\\' && i+1 < len(value):
			i++
			switch e := value[i]; e {
			case 'n':
				out = append(out, '\n')
			case 't':
				out = append(out, '\t')
			case 'r':
				out = append(out, '\r')
			case 'a':
				out = append(out, '\a')
			case 'b':
				out = append(out, '\b')
			case 'f':
				out = append(out, '\f')
			case 'v':
				out = append(out, '\v')
			case '0', '1', '2', '3':
				if i+2 < len(value) {
					if n, err := strconv.ParseUint(value[i:i+3], 8, 8); err == nil {
						out = append(out, byte(n))
						i += 2
						continue
					}
				}
				out = append(out, e)
			default:
				out = append(out, e)
			}
		default:
			out = append(out, c)
		}
	}
	return "", "", false
}

func unquote(value string) string {
	if strings.HasPrefix(value, `"`) {
		if text, _, ok := cutQuoted(value); ok {
			return text
		}
	}
	return value
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}
