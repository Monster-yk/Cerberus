// Package archive safely extracts untrusted .tar.gz archives (such as GitHub
// repository tarballs) into a directory.
//
// Attackers control the archive, so extraction defends against:
//   - zip-slip: entry names like "../../etc/passwd" or absolute paths;
//   - symlink escapes: links are never created, so later entries cannot be
//     written "through" them;
//   - decompression bombs: total bytes, per-file bytes and entry count are capped;
//   - special files: devices, FIFOs and hard links are skipped.
package archive

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// Limits caps what one extraction may produce.
type Limits struct {
	MaxTotalBytes int64 // sum of all regular file sizes
	MaxFileBytes  int64 // largest single file
	MaxFiles      int   // number of entries processed
}

// DefaultLimits suits repository source code.
var DefaultLimits = Limits{
	MaxTotalBytes: 1 << 30,  // 1 GiB
	MaxFileBytes:  50 << 20, // 50 MiB
	MaxFiles:      100_000,
}

// Errors returned for hostile archives.
var (
	ErrUnsafePath = errors.New("archive: entry escapes destination")
	ErrTooLarge   = errors.New("archive: size limit exceeded")
	ErrTooMany    = errors.New("archive: too many entries")
)

// Result summarises an extraction.
type Result struct {
	Files        int
	Bytes        int64
	SkippedLinks int
}

// ExtractTarGz extracts r into dest, which must exist. If stripRoot is true
// the first path component is removed (GitHub tarballs wrap everything in
// "owner-repo-sha/").
func ExtractTarGz(r io.Reader, dest string, lim Limits, stripRoot bool) (Result, error) {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return Result{}, fmt.Errorf("archive: gzip: %w", err)
	}
	defer func() { _ = gz.Close() }()

	destAbs, err := filepath.Abs(dest)
	if err != nil {
		return Result{}, err
	}

	var res Result
	entries := 0
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return res, nil
		}
		if err != nil {
			return res, fmt.Errorf("archive: read: %w", err)
		}
		entries++
		if lim.MaxFiles > 0 && entries > lim.MaxFiles {
			return res, ErrTooMany
		}

		name := hdr.Name
		if stripRoot {
			_, rest, ok := strings.Cut(strings.TrimPrefix(name, "./"), "/")
			if !ok || rest == "" {
				continue // the root directory itself
			}
			name = rest
		}
		target, err := safeJoin(destAbs, name)
		if err != nil {
			return res, err
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o755); err != nil {
				return res, err
			}
		case tar.TypeReg:
			if lim.MaxFileBytes > 0 && hdr.Size > lim.MaxFileBytes {
				return res, fmt.Errorf("%w: %s is %d bytes", ErrTooLarge, name, hdr.Size)
			}
			if lim.MaxTotalBytes > 0 && res.Bytes+hdr.Size > lim.MaxTotalBytes {
				return res, ErrTooLarge
			}
			n, err := writeFile(target, tr, hdr.Size)
			if err != nil {
				return res, err
			}
			res.Files++
			res.Bytes += n
		case tar.TypeSymlink, tar.TypeLink:
			// Never materialise links: a link to "/" or "../.." followed by a
			// regular entry through it is a classic escape.
			res.SkippedLinks++
		default:
			// Devices, FIFOs, pax global headers, etc.
		}
	}
}

// safeJoin resolves name under root and rejects anything that would land outside:
// absolute paths, drive letters, ".." components and NUL bytes.
func safeJoin(root, name string) (string, error) {
	n := strings.ReplaceAll(name, `\`, "/")
	if n == "" || strings.ContainsRune(n, 0) || strings.HasPrefix(n, "/") ||
		(len(n) > 1 && n[1] == ':') {
		return "", fmt.Errorf("%w: %q", ErrUnsafePath, name)
	}
	for _, part := range strings.Split(n, "/") {
		if part == ".." {
			return "", fmt.Errorf("%w: %q", ErrUnsafePath, name)
		}
	}
	target := filepath.Join(root, filepath.FromSlash(path.Clean(n)))
	rel, err := filepath.Rel(root, target)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("%w: %q", ErrUnsafePath, name)
	}
	return target, nil
}

// writeFile copies at most size bytes; a header that lies about its size can't
// smuggle extra data, and O_EXCL refuses to overwrite anything already there.
func writeFile(target string, r io.Reader, size int64) (int64, error) {
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return 0, err
	}
	f, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return 0, err
	}
	n, copyErr := io.Copy(f, io.LimitReader(r, size))
	closeErr := f.Close()
	if copyErr != nil {
		return n, copyErr
	}
	return n, closeErr
}
