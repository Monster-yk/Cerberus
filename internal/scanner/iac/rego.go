package iac

import (
	"context"
	"embed"
	"encoding/json"
	"sync"
	"time"

	"github.com/open-policy-agent/opa/v1/rego"
)

//go:embed policies/*.rego
var policyFS embed.FS

func init() {
	rule("iac.k8s.default-namespace", "Workload in the default namespace", "low", "CWE-653", "Set metadata.namespace to a dedicated namespace.")
	rule("iac.k8s.automount-sa-token", "Service account token auto-mounted", "low", "CWE-522", "Set automountServiceAccountToken: false unless the pod calls the Kubernetes API.")
	rule("iac.k8s.no-probes", "No liveness or readiness probe", "info", "CWE-754", "Add livenessProbe and readinessProbe.")
	rule("iac.k8s.secret-env-literal", "Secret as a literal env value", "high", "CWE-798", "Use valueFrom.secretKeyRef instead of a literal value.")
	rule("iac.k8s.cluster-admin-binding", "Binding to cluster-admin", "high", "CWE-269", "Bind a narrowly scoped Role instead of cluster-admin.")
	rule("iac.k8s.wildcard-rbac", "RBAC role grants * on *", "high", "CWE-269", "List the verbs and resources the role needs.")
	rule("iac.k8s.loadbalancer-open", "LoadBalancer open to the internet", "medium", "CWE-284", "Set spec.loadBalancerSourceRanges, or use an Ingress with auth.")
}

var (
	regoOnce  sync.Once
	regoQuery rego.PreparedEvalQuery
	regoErr   error
)

func prepared() (rego.PreparedEvalQuery, error) {
	regoOnce.Do(func() {
		src, err := policyFS.ReadFile("policies/k8s.rego")
		if err != nil {
			regoErr = err
			return
		}
		regoQuery, regoErr = rego.New(
			rego.Query("data.cerberus.iac.deny"),
			rego.Module("k8s.rego", string(src)),
		).PrepareForEval(context.Background())
	})
	return regoQuery, regoErr
}

// checkRego evaluates the Rego rules against one manifest.
func checkRego(m Manifest) []hit {
	q, err := prepared()
	if err != nil {
		return nil
	}
	// Round-trip through JSON so YAML maps become map[string]any with
	// JSON-compatible values.
	raw, err := json.Marshal(m.Data)
	if err != nil {
		return nil
	}
	var input any
	if json.Unmarshal(raw, &input) != nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	rs, err := q.Eval(ctx, rego.EvalInput(input))
	if err != nil || len(rs) == 0 || len(rs[0].Expressions) == 0 {
		return nil
	}
	set, _ := rs[0].Expressions[0].Value.([]any)
	var out []hit
	for _, v := range set {
		obj, _ := v.(map[string]any)
		id, _ := obj["id"].(string)
		msg, _ := obj["msg"].(string)
		if _, ok := Rules[id]; ok {
			out = append(out, hit{id, m.Line, msg})
		}
	}
	return out
}
