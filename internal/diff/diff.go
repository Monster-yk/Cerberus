// Package diff parses unified diff hunks to find which lines a change added.
//
// A hunk header looks like "@@ -a,b +c,d @@": the old file's lines a..a+b-1
// became the new file's lines c..c+d-1. Inside the hunk, lines starting with
// "+" exist only in the new file, "-" only in the old file, and " " in both.
package diff

import (
	"bufio"
	"fmt"
	"strconv"
	"strings"
)

// Lines is a set of 1-based line numbers in the new version of a file.
type Lines map[int]bool

// Changed maps file path -> lines added or modified in the new version.
type Changed map[string]Lines

// Contains reports whether line of file was added or changed.
func (c Changed) Contains(file string, line int) bool {
	return c[file][line]
}

// ContainsRange reports whether any line in [start, end] of file changed.
func (c Changed) ContainsRange(file string, start, end int) bool {
	if end < start {
		end = start
	}
	for l := start; l <= end; l++ {
		if c[file][l] {
			return true
		}
	}
	return false
}

// ParseHunkHeader returns the new-file start line and length from "@@ -a,b +c,d @@ ...".
func ParseHunkHeader(h string) (start, length int, err error) {
	if !strings.HasPrefix(h, "@@ ") {
		return 0, 0, fmt.Errorf("not a hunk header: %q", h)
	}
	end := strings.Index(h[3:], " @@")
	if end < 0 {
		return 0, 0, fmt.Errorf("unterminated hunk header: %q", h)
	}
	for _, part := range strings.Fields(h[3 : 3+end]) {
		if !strings.HasPrefix(part, "+") {
			continue
		}
		nums := strings.SplitN(part[1:], ",", 2)
		if start, err = strconv.Atoi(nums[0]); err != nil {
			return 0, 0, fmt.Errorf("bad start in %q", h)
		}
		length = 1 // "+c" without ",d" means one line
		if len(nums) == 2 {
			if length, err = strconv.Atoi(nums[1]); err != nil {
				return 0, 0, fmt.Errorf("bad length in %q", h)
			}
		}
		return start, length, nil
	}
	return 0, 0, fmt.Errorf("no new-file range in %q", h)
}

// AddedLines parses one file's patch (the hunks only, as GitHub's PR files
// API returns it) and returns the new-file lines that were added.
func AddedLines(patch string) (Lines, error) {
	out := Lines{}
	sc := bufio.NewScanner(strings.NewReader(patch))
	sc.Buffer(make([]byte, 64*1024), 10*1024*1024)
	line, inHunk := 0, false
	for sc.Scan() {
		text := sc.Text()
		if strings.HasPrefix(text, "@@ ") {
			start, _, err := ParseHunkHeader(text)
			if err != nil {
				return nil, err
			}
			line, inHunk = start, true
			continue
		}
		if !inHunk || text == `\ No newline at end of file` {
			continue
		}
		switch {
		case strings.HasPrefix(text, "+"):
			out[line] = true
			line++
		case strings.HasPrefix(text, "-"):
			// Removed from the old file; the new-file counter doesn't move.
		default:
			line++ // context line
		}
	}
	return out, sc.Err()
}
