package iac

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"

	"gopkg.in/yaml.v3"
)

var (
	k8sPrivileged = rule("iac.k8s.privileged", "Privileged container", "critical", "CWE-250", "Remove privileged: true; add only the specific capabilities needed.")
	k8sHostNet    = rule("iac.k8s.host-network", "Pod uses the host network", "high", "CWE-284", "Remove hostNetwork: true.")
	k8sHostPID    = rule("iac.k8s.host-pid-ipc", "Pod shares host PID or IPC namespace", "high", "CWE-284", "Remove hostPID / hostIPC.")
	k8sRoot       = rule("iac.k8s.run-as-root", "Container may run as root", "medium", "CWE-250", "Set securityContext.runAsNonRoot: true and a non-zero runAsUser.")
	k8sEscalation = rule("iac.k8s.privilege-escalation", "Privilege escalation allowed", "medium", "CWE-269", "Set securityContext.allowPrivilegeEscalation: false.")
	k8sLimits     = rule("iac.k8s.no-resource-limits", "No CPU/memory limits", "low", "CWE-770", "Set resources.limits.cpu and resources.limits.memory.")
	k8sLatest     = rule("iac.k8s.latest-tag", "Image not pinned", "low", "CWE-1104", "Use a version tag or digest, never :latest.")
	k8sRWRoot     = rule("iac.k8s.writable-root-fs", "Writable root filesystem", "low", "CWE-732", "Set securityContext.readOnlyRootFilesystem: true and mount writable volumes where needed.")
	k8sCaps       = rule("iac.k8s.dangerous-capabilities", "Dangerous capabilities added", "high", "CWE-250", "Drop ALL capabilities and add back only what is needed (never SYS_ADMIN).")
	k8sHostPath   = rule("iac.k8s.host-path", "hostPath volume", "high", "CWE-284", "Use a PersistentVolumeClaim, emptyDir or configMap instead of mounting the host filesystem.")
)

// Manifest is one decoded Kubernetes document.
type Manifest struct {
	Kind, Name string
	Line       int
	Doc        *yaml.Node
	Data       map[string]any
}

// Manifests decodes every YAML document that looks like a Kubernetes object.
func Manifests(b []byte) []Manifest {
	var out []Manifest
	dec := yaml.NewDecoder(bytes.NewReader(b))
	for i := 0; i < 200; i++ {
		var n yaml.Node
		if err := dec.Decode(&n); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			break // malformed YAML: keep what decoded so far
		}
		if len(n.Content) == 0 || n.Content[0].Kind != yaml.MappingNode {
			continue
		}
		doc := n.Content[0]
		var data map[string]any
		if err := doc.Decode(&data); err != nil {
			continue
		}
		kind, _ := data["kind"].(string)
		if kind == "" {
			continue
		}
		name := ""
		if md, ok := data["metadata"].(map[string]any); ok {
			name, _ = md["name"].(string)
		}
		out = append(out, Manifest{Kind: kind, Name: name, Line: doc.Line, Doc: doc, Data: data})
	}
	return out
}

func child(n *yaml.Node, key string) *yaml.Node {
	if n == nil || n.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return n.Content[i+1]
		}
	}
	return nil
}

func walkPath(n *yaml.Node, keys ...string) *yaml.Node {
	for _, k := range keys {
		n = child(n, k)
	}
	return n
}

// podSpec finds the pod spec node for workload kinds.
func podSpec(m Manifest) *yaml.Node {
	switch m.Kind {
	case "Pod":
		return child(m.Doc, "spec")
	case "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "ReplicationController":
		return walkPath(m.Doc, "spec", "template", "spec")
	case "CronJob":
		return walkPath(m.Doc, "spec", "jobTemplate", "spec", "template", "spec")
	}
	return nil
}

func isTrue(n *yaml.Node) bool  { return n != nil && n.Value == "true" }
func isFalse(n *yaml.Node) bool { return n != nil && n.Value == "false" }

func checkKubernetes(b []byte) []hit {
	var out []hit
	for _, m := range Manifests(b) {
		out = append(out, checkRego(m)...)
		spec := podSpec(m)
		if spec == nil {
			continue
		}
		obj := fmt.Sprintf("%s/%s", m.Kind, m.Name)
		for _, k := range []string{"hostNetwork"} {
			if n := child(spec, k); isTrue(n) {
				out = append(out, hit{k8sHostNet, n.Line, obj + " sets hostNetwork: true"})
			}
		}
		for _, k := range []string{"hostPID", "hostIPC"} {
			if n := child(spec, k); isTrue(n) {
				out = append(out, hit{k8sHostPID, n.Line, obj + " sets " + k + ": true"})
			}
		}
		if vols := child(spec, "volumes"); vols != nil {
			for _, v := range vols.Content {
				if hp := child(v, "hostPath"); hp != nil {
					out = append(out, hit{k8sHostPath, hp.Line, obj + " mounts a hostPath volume"})
				}
			}
		}
		podSC := child(spec, "securityContext")
		for _, list := range []string{"containers", "initContainers"} {
			cs := child(spec, list)
			if cs == nil {
				continue
			}
			for _, c := range cs.Content {
				out = append(out, checkContainer(obj, c, podSC)...)
			}
		}
	}
	return out
}

func checkContainer(obj string, c, podSC *yaml.Node) []hit {
	var out []hit
	name := ""
	if n := child(c, "name"); n != nil {
		name = n.Value
	}
	where := fmt.Sprintf("%s container %q", obj, name)
	sc := child(c, "securityContext")
	if n := child(sc, "privileged"); isTrue(n) {
		out = append(out, hit{k8sPrivileged, n.Line, where + " is privileged"})
	}
	nonRoot := isTrue(child(sc, "runAsNonRoot")) || (child(sc, "runAsNonRoot") == nil && isTrue(child(podSC, "runAsNonRoot")))
	user := child(sc, "runAsUser")
	if user == nil {
		user = child(podSC, "runAsUser")
	}
	if (!nonRoot && (user == nil || user.Value == "0")) || (user != nil && user.Value == "0") {
		out = append(out, hit{k8sRoot, c.Line, where + " does not enforce a non-root user"})
	}
	if !isFalse(child(sc, "allowPrivilegeEscalation")) {
		out = append(out, hit{k8sEscalation, c.Line, where + " does not set allowPrivilegeEscalation: false"})
	}
	if !isTrue(child(sc, "readOnlyRootFilesystem")) {
		out = append(out, hit{k8sRWRoot, c.Line, where + " has a writable root filesystem"})
	}
	if add := walkPath(sc, "capabilities", "add"); add != nil {
		for _, a := range add.Content {
			v := strings.ToUpper(strings.TrimPrefix(a.Value, "CAP_"))
			if v == "SYS_ADMIN" || v == "ALL" || v == "NET_ADMIN" || v == "SYS_PTRACE" || v == "SYS_MODULE" {
				out = append(out, hit{k8sCaps, a.Line, where + " adds capability " + v})
			}
		}
	}
	lim := walkPath(c, "resources", "limits")
	if child(lim, "cpu") == nil || child(lim, "memory") == nil {
		out = append(out, hit{k8sLimits, c.Line, where + " has no CPU or memory limit"})
	}
	if img := child(c, "image"); img != nil {
		v := img.Value
		last := v[strings.LastIndex(v, "/")+1:]
		if !strings.Contains(v, "@sha256:") && (!strings.Contains(last, ":") || strings.HasSuffix(last, ":latest")) {
			out = append(out, hit{k8sLatest, img.Line, where + " uses image " + v})
		}
	}
	return out
}
