# Rego IaC rules. Each rule yields {"id", "msg", "path"} for one manifest
# (input is the decoded document). Add rules here; ids must be listed in
# regoRules in rego.go so they carry a title and severity.
package cerberus.iac

import rego.v1

containers contains c if {
	some c in input.spec.template.spec.containers
}

containers contains c if {
	input.kind == "Pod"
	some c in input.spec.containers
}

containers contains c if {
	some c in input.spec.jobTemplate.spec.template.spec.containers
}

deny contains {"id": "iac.k8s.default-namespace", "msg": sprintf("%s/%s has no namespace (lands in default)", [input.kind, input.metadata.name])} if {
	input.kind in {"Deployment", "StatefulSet", "DaemonSet", "Service", "Pod", "CronJob", "Job"}
	not input.metadata.namespace
}

deny contains {"id": "iac.k8s.default-namespace", "msg": sprintf("%s/%s is in the default namespace", [input.kind, input.metadata.name])} if {
	input.metadata.namespace == "default"
}

deny contains {"id": "iac.k8s.automount-sa-token", "msg": sprintf("%s/%s mounts the service account token", [input.kind, input.metadata.name])} if {
	input.kind in {"Deployment", "StatefulSet", "DaemonSet"}
	not input.spec.template.spec.automountServiceAccountToken == false
}

deny contains {"id": "iac.k8s.no-probes", "msg": sprintf("container %q has no liveness or readiness probe", [c.name])} if {
	not input.kind in {"Job", "CronJob"} # run-to-completion: probes do not apply
	some c in containers
	not c.livenessProbe
	not c.readinessProbe
}

deny contains {"id": "iac.k8s.secret-env-literal", "msg": sprintf("container %q sets %s as a literal env value", [c.name, e.name])} if {
	some c in containers
	some e in c.env
	regex.match(`(?i)(password|secret|token|api_?key)`, e.name)
	is_string(e.value)
	e.value != ""
}

deny contains {"id": "iac.k8s.cluster-admin-binding", "msg": sprintf("%s/%s grants cluster-admin", [input.kind, input.metadata.name])} if {
	input.kind in {"ClusterRoleBinding", "RoleBinding"}
	input.roleRef.name == "cluster-admin"
}

deny contains {"id": "iac.k8s.wildcard-rbac", "msg": sprintf("%s/%s grants * verbs on * resources", [input.kind, input.metadata.name])} if {
	input.kind in {"ClusterRole", "Role"}
	some r in input.rules
	"*" in r.verbs
	"*" in r.resources
}

deny contains {"id": "iac.k8s.loadbalancer-open", "msg": sprintf("Service/%s is a LoadBalancer without loadBalancerSourceRanges", [input.metadata.name])} if {
	input.kind == "Service"
	input.spec.type == "LoadBalancer"
	not input.spec.loadBalancerSourceRanges
}
