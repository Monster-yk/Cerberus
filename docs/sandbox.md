# Sandbox notes

`internal/sandbox` runs third-party analysis tools in Docker containers configured as follows:

| Setting | Value | Why |
|---|---|---|
| `NetworkMode` | `none` | No exfiltration, no downloading payloads |
| `ReadonlyRootfs` | `true` | Tool can't modify its own image |
| Source mount | `/src`, read-only bind | Tool can read the checkout but not change it |
| `/tmp` | tmpfs `noexec,nosuid,nodev,size=64m` | Scratch space that can't run binaries or grow without bound |
| `User` | `65534:65534` (nobody) | Never root inside the container |
| `CapDrop` | `ALL` | No raw sockets, no mounts, no ptrace |
| `SecurityOpt` | `no-new-privileges:true` | setuid binaries can't escalate |
| Memory / swap | 512 MiB / same (no swap) | OOM kill instead of thrashing the host |
| CPU | 1 CPU | Fair share |
| PIDs | 128 | Fork bombs fail fast |
| Timeout | 5 min (per spec) | Container is killed and removed |
| stdout | 16 MiB cap | Output bombs are rejected |

## Seccomp

Docker applies its **default seccomp profile** automatically unless a container opts out with `seccomp=unconfined`; we never do. It blocks around 50 dangerous syscalls (e.g. `mount`, `kexec_load`, `bpf`, `ptrace` on older kernels). A custom tighter profile can be added with `SecurityOpt: ["seccomp=/path/profile.json"]` once we know exactly which syscalls each tool needs.

## gVisor (optional, Linux)

Containers share the host kernel, so a kernel bug can become an escape. **gVisor** (`runsc`) puts a user-space kernel between the container and the host, which removes most of that attack surface at some CPU cost.

To use it: install `runsc`, register it in `/etc/docker/daemon.json` under `runtimes`, then set `Spec.Runtime = "runsc"`. Everything else stays the same.

## Verifying

`go test ./internal/sandbox -v` on a machine with Docker runs six escape-attempt tests: no network, read-only root and source, memory limit, PID limit, kill on timeout, output cap. Without Docker they are skipped.
