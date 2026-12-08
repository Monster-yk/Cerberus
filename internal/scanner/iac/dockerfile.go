package iac

import (
	"regexp"
	"strings"
)

var (
	dfRoot      = rule("iac.docker.root-user", "Container runs as root", "medium", "CWE-250", "Add a non-root USER (e.g. USER 10001) after installing packages.")
	dfLatest    = rule("iac.docker.latest-tag", "Base image not pinned", "low", "CWE-1104", "Pin the base image to a version tag or, better, a digest (image@sha256:...).")
	dfAddURL    = rule("iac.docker.add-url", "ADD downloads from a URL", "medium", "CWE-494", "Download with RUN curl and verify a checksum, or COPY a vetted file.")
	dfSecret    = rule("iac.docker.secret-in-env", "Secret in ENV or ARG", "high", "CWE-798", "Use build secrets (RUN --mount=type=secret) or runtime environment variables; ENV and ARG values are stored in the image.")
	dfHealth    = rule("iac.docker.no-healthcheck", "No HEALTHCHECK", "info", "CWE-754", "Add a HEALTHCHECK so orchestrators can detect a hung container.")
	dfCurlPipe  = rule("iac.docker.curl-pipe-shell", "Script piped from the network into a shell", "high", "CWE-494", "Download the script, verify its checksum, then run it.")
	dfSudo      = rule("iac.docker.sudo", "sudo in a Dockerfile", "low", "CWE-250", "RUN already runs as the current USER; switch USER instead of using sudo.")
	dfSSH       = rule("iac.docker.expose-ssh", "SSH port exposed", "medium", "CWE-284", "Don't run sshd in containers; use docker exec / kubectl exec.")
	secretNameR = regexp.MustCompile(`(?i)(password|passwd|secret|token|api_?key|access_?key|private_?key)`)
	curlPipeR   = regexp.MustCompile(`(?i)(curl|wget)\s[^|;&]*\|\s*(sudo\s+)?(ba|z)?sh\b`)
)

type instr struct {
	cmd  string
	args string
	line int
}

// parseDockerfile splits a Dockerfile into instructions, joining
// backslash continuations and dropping comments.
func parseDockerfile(b []byte) []instr {
	var out []instr
	var cur *instr
	for i, raw := range strings.Split(string(b), "\n") {
		l := strings.TrimRight(raw, "\r")
		t := strings.TrimSpace(l)
		if cur == nil && (t == "" || strings.HasPrefix(t, "#")) {
			continue
		}
		cont := strings.HasSuffix(t, "\\")
		t = strings.TrimSuffix(t, "\\")
		if cur == nil {
			cmd, args, _ := strings.Cut(t, " ")
			cur = &instr{cmd: strings.ToUpper(cmd), args: strings.TrimSpace(args), line: i + 1}
		} else if !strings.HasPrefix(t, "#") {
			cur.args += " " + strings.TrimSpace(t)
		}
		if !cont {
			out = append(out, *cur)
			cur = nil
		}
	}
	if cur != nil {
		out = append(out, *cur)
	}
	return out
}

func checkDockerfile(b []byte) []hit {
	ins := parseDockerfile(b)
	if len(ins) == 0 {
		return nil
	}
	var out []hit
	lastUser, lastUserLine, lastFrom, health := "", 0, 0, false
	stages := map[string]bool{}
	for _, x := range ins {
		switch x.cmd {
		case "FROM":
			fields := strings.Fields(x.args)
			img := ""
			for _, f := range fields {
				if !strings.HasPrefix(f, "--") {
					img = f
					break
				}
			}
			if len(fields) >= 3 && strings.EqualFold(fields[len(fields)-2], "as") {
				stages[strings.ToLower(fields[len(fields)-1])] = true
			}
			lastFrom, lastUser = x.line, ""
			if img != "" && img != "scratch" && !stages[strings.ToLower(img)] && !strings.Contains(img, "$") {
				name := img[strings.LastIndex(img, "/")+1:]
				if !strings.Contains(img, "@sha256:") && (!strings.Contains(name, ":") || strings.HasSuffix(name, ":latest")) {
					out = append(out, hit{dfLatest, x.line, "base image " + img + " is not pinned"})
				}
			}
		case "USER":
			lastUser, lastUserLine = strings.Fields(x.args + " ")[0], x.line
		case "ADD":
			if strings.Contains(x.args, "http://") || strings.Contains(x.args, "https://") {
				out = append(out, hit{dfAddURL, x.line, "ADD fetches a remote URL without verification"})
			}
		case "ENV", "ARG":
			for _, kv := range strings.Fields(x.args) {
				k, v, hasV := strings.Cut(kv, "=")
				if secretNameR.MatchString(k) && hasV && v != "" && !strings.HasPrefix(v, "$") {
					out = append(out, hit{dfSecret, x.line, x.cmd + " " + k + " has a literal value baked into the image"})
				}
			}
		case "HEALTHCHECK":
			health = !strings.EqualFold(strings.TrimSpace(x.args), "NONE")
		case "RUN":
			if curlPipeR.MatchString(x.args) {
				out = append(out, hit{dfCurlPipe, x.line, "RUN pipes a downloaded script into a shell"})
			}
			if regexp.MustCompile(`(^|[\s;&|])sudo\s`).MatchString(x.args) {
				out = append(out, hit{dfSudo, x.line, "RUN uses sudo"})
			}
		case "EXPOSE":
			for _, p := range strings.Fields(x.args) {
				if strings.Split(p, "/")[0] == "22" {
					out = append(out, hit{dfSSH, x.line, "EXPOSE 22"})
				}
			}
		}
	}
	if lastUser == "" || lastUser == "root" || lastUser == "0" || strings.HasPrefix(lastUser, "0:") || strings.HasPrefix(lastUser, "root:") {
		ln := lastFrom
		if lastUser != "" {
			ln = lastUserLine
		}
		out = append(out, hit{dfRoot, ln, "the final stage runs as root"})
	}
	if !health {
		out = append(out, hit{dfHealth, ins[0].line, "no HEALTHCHECK instruction"})
	}
	return out
}
