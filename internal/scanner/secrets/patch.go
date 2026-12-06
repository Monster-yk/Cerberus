package secrets

import (
	"bufio"
	"context"
	"io"
	"regexp"
	"strconv"
	"strings"

	"github.com/Monster-yk/cerberus/internal/finding"
)

var hunkRe = regexp.MustCompile(`^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@`)

// ScanPatch scans only the added lines of unified diff output, as produced
// by `git diff`, `git diff --cached` or `git log -p base..head`. Scanning
// every commit's patch catches a secret that a later commit deleted, because
// it is still in history. Identical hits (same rule, file and secret) in
// several commits are reported once, at the first place they were added.
func (s *Scanner) ScanPatch(ctx context.Context, r io.Reader, cfg Config) (Result, error) {
	st := s.newState(cfg)
	ignore := ignoreMatcher("", cfg)
	ls := newLineScanner(s)

	var (
		res       Result
		file      string
		newLine   int
		inHunk    bool
		prevAdded string
		seen      = map[string]bool{}
	)
	br := bufio.NewReaderSize(r, 64<<10)
	for {
		if err := ctx.Err(); err != nil {
			return Result{}, err
		}
		raw, err := br.ReadString('\n')
		if raw == "" && err != nil {
			if err == io.EOF {
				break
			}
			return Result{}, err
		}
		line := strings.TrimRight(raw, "\r\n")
		res.Bytes += int64(len(raw))
		switch {
		case strings.HasPrefix(line, "diff --git "), strings.HasPrefix(line, "commit "):
			inHunk, file = false, ""
		case strings.HasPrefix(line, "+++ "):
			file = strings.TrimPrefix(strings.TrimPrefix(line, "+++ "), "b/")
			if file == "/dev/null" || ignore.MatchPath(file) {
				file = ""
			} else {
				res.FilesScanned++
			}
			inHunk = false
		case strings.HasPrefix(line, "@@"):
			if m := hunkRe.FindStringSubmatch(line); m != nil {
				newLine, _ = strconv.Atoi(m[1])
				inHunk = true
			}
		case inHunk && strings.HasPrefix(line, "+"):
			text := line[1:]
			if file != "" {
				ms := ls.scan([]byte(text))
				if len(ms) > 0 {
					if strings.Contains(text, SuppressMarker) || strings.Contains(prevAdded, SuppressMarker) {
						res.Suppressed += len(ms)
					} else {
						low := st.low.Match(file, false)
						for _, m := range ms {
							if st.disabled[m.rule.ID] {
								continue
							}
							key := m.rule.ID + "\x00" + file + "\x00" + Redact(m.secret)
							if seen[key] {
								continue
							}
							seen[key] = true
							res.Findings = append(res.Findings, s.toFinding(ctx, m, file, newLine, low))
						}
					}
				}
			}
			prevAdded = text
			newLine++
		case inHunk && strings.HasPrefix(line, " "):
			prevAdded = line[1:]
			newLine++
		}
		// Removed ("-") lines have no new-side line number and are skipped.
		if err == io.EOF {
			break
		}
	}
	finding.AssignFingerprints(res.Findings)
	return res, nil
}
