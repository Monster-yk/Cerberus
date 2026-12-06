// Package sandbox runs untrusted analysis tools in locked-down Docker
// containers. Defence in depth: no network, read-only root filesystem,
// read-only source mount, all capabilities dropped, no privilege escalation,
// non-root user, memory/CPU/PID limits, a small noexec tmpfs, a hard
// timeout, and capped output.
package sandbox

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/docker/docker/api/types/container"
	"github.com/docker/docker/api/types/image"
	"github.com/docker/docker/api/types/mount"
	"github.com/docker/docker/client"
	"github.com/docker/docker/pkg/stdcopy"
)

// Errors reported by Run.
var (
	ErrTimeout        = errors.New("sandbox: timed out")
	ErrOutputTooLarge = errors.New("sandbox: output exceeds limit")
	ErrOOM            = errors.New("sandbox: memory limit exceeded")
)

// Spec describes one sandboxed run.
type Spec struct {
	Image     string
	Cmd       []string
	Env       []string
	SrcDir    string        // host dir mounted read-only at /src
	Memory    int64         // bytes; default 512 MiB
	CPUs      float64       // default 1
	Pids      int64         // default 128
	Timeout   time.Duration // default 5m
	MaxOutput int64         // stdout cap in bytes; default 16 MiB
	User      string        // default "65534:65534" (nobody)
	Runtime   string        // "" = default runc; "runsc" = gVisor if installed
}

// Result is what a finished container produced.
type Result struct {
	ExitCode int64
	Stdout   []byte
	Stderr   []byte // truncated to 64 KiB
}

// Runner talks to the Docker daemon.
type Runner struct {
	cli *client.Client
}

// New connects using DOCKER_HOST etc. from the environment.
func New() (*Runner, error) {
	cli, err := client.NewClientWithOpts(client.FromEnv, client.WithAPIVersionNegotiation())
	if err != nil {
		return nil, err
	}
	return &Runner{cli: cli}, nil
}

// Close releases the client.
func (r *Runner) Close() error { return r.cli.Close() }

// Ping checks the daemon is reachable.
func (r *Runner) Ping(ctx context.Context) error {
	_, err := r.cli.Ping(ctx)
	return err
}

// EnsureImage pulls img if it isn't present locally.
func (r *Runner) EnsureImage(ctx context.Context, img string) error {
	if _, err := r.cli.ImageInspect(ctx, img); err == nil {
		return nil
	}
	rc, err := r.cli.ImagePull(ctx, img, image.PullOptions{})
	if err != nil {
		return fmt.Errorf("pull %s: %w", img, err)
	}
	defer func() { _ = rc.Close() }()
	_, err = io.Copy(io.Discard, rc)
	return err
}

func (s *Spec) defaults() {
	if s.Memory <= 0 {
		s.Memory = 512 << 20
	}
	if s.CPUs <= 0 {
		s.CPUs = 1
	}
	if s.Pids <= 0 {
		s.Pids = 128
	}
	if s.Timeout <= 0 {
		s.Timeout = 5 * time.Minute
	}
	if s.MaxOutput <= 0 {
		s.MaxOutput = 16 << 20
	}
	if s.User == "" {
		s.User = "65534:65534"
	}
}

// HostConfig builds the hardened host configuration for spec. It is exported
// so the hardening can be unit-tested without a Docker daemon.
func HostConfig(s Spec) *container.HostConfig {
	s.defaults()
	pids := s.Pids
	hc := &container.HostConfig{
		NetworkMode:    "none",
		ReadonlyRootfs: true,
		CapDrop:        []string{"ALL"},
		SecurityOpt:    []string{"no-new-privileges:true"},
		Tmpfs:          map[string]string{"/tmp": "rw,noexec,nosuid,nodev,size=64m"},
		Runtime:        s.Runtime,
		AutoRemove:     false, // we remove explicitly after reading logs
		Resources: container.Resources{
			Memory:     s.Memory,
			MemorySwap: s.Memory, // equal to Memory: no swap
			NanoCPUs:   int64(s.CPUs * 1e9),
			PidsLimit:  &pids,
		},
	}
	if s.SrcDir != "" {
		hc.Mounts = []mount.Mount{{Type: mount.TypeBind, Source: s.SrcDir, Target: "/src", ReadOnly: true}}
	}
	return hc
}

// Run executes spec and always removes the container.
func (r *Runner) Run(ctx context.Context, s Spec) (Result, error) {
	s.defaults()
	ctx, cancel := context.WithTimeout(ctx, s.Timeout)
	defer cancel()

	created, err := r.cli.ContainerCreate(ctx, &container.Config{
		Image:           s.Image,
		Cmd:             s.Cmd,
		Env:             s.Env,
		User:            s.User,
		WorkingDir:      "/src",
		NetworkDisabled: true,
		Labels:          map[string]string{"cerberus.sandbox": "true"},
	}, HostConfig(s), nil, nil, "")
	if err != nil {
		return Result{}, fmt.Errorf("create container: %w", err)
	}
	id := created.ID
	defer func() {
		rmCtx, rmCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer rmCancel()
		_ = r.cli.ContainerRemove(rmCtx, id, container.RemoveOptions{Force: true, RemoveVolumes: true})
	}()

	if err := r.cli.ContainerStart(ctx, id, container.StartOptions{}); err != nil {
		return Result{}, fmt.Errorf("start container: %w", err)
	}

	waitC, errC := r.cli.ContainerWait(ctx, id, container.WaitConditionNotRunning)
	var exit int64
	select {
	case <-ctx.Done():
		killCtx, kc := context.WithTimeout(context.Background(), 10*time.Second)
		_ = r.cli.ContainerKill(killCtx, id, "KILL")
		kc()
		return Result{}, ErrTimeout
	case err := <-errC:
		if ctx.Err() != nil {
			return Result{}, ErrTimeout
		}
		return Result{}, fmt.Errorf("wait container: %w", err)
	case w := <-waitC:
		exit = w.StatusCode
	}

	res := Result{ExitCode: exit}
	if insp, err := r.cli.ContainerInspect(ctx, id); err == nil && insp.State != nil && insp.State.OOMKilled {
		return res, ErrOOM
	}

	logs, err := r.cli.ContainerLogs(ctx, id, container.LogsOptions{ShowStdout: true, ShowStderr: true})
	if err != nil {
		return res, fmt.Errorf("read logs: %w", err)
	}
	defer func() { _ = logs.Close() }()

	stdout := &capped{max: s.MaxOutput}
	stderr := &capped{max: 64 << 10, truncate: true}
	if _, err := stdcopy.StdCopy(stdout, stderr, logs); err != nil && !errors.Is(err, errCapped) {
		return res, fmt.Errorf("demux logs: %w", err)
	}
	if stdout.over {
		return res, ErrOutputTooLarge
	}
	res.Stdout, res.Stderr = stdout.Bytes(), stderr.Bytes()
	return res, nil
}

var errCapped = errors.New("capped")

// capped is a buffer that refuses (or silently truncates) beyond max bytes.
type capped struct {
	bytes.Buffer
	max      int64
	truncate bool
	over     bool
}

func (c *capped) Write(p []byte) (int, error) {
	room := c.max - int64(c.Len())
	if int64(len(p)) <= room {
		return c.Buffer.Write(p)
	}
	if room > 0 {
		_, _ = c.Buffer.Write(p[:room])
	}
	if c.truncate {
		return len(p), nil
	}
	c.over = true
	return 0, errCapped
}
