package iac

import (
	"context"
	"os"
	"testing"

	"github.com/Monster-yk/cerberus/internal/scanner"
)

func ids(t *testing.T, file string) map[string]int {
	t.Helper()
	b, err := os.ReadFile("testdata/" + file)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int{}
	for _, f := range ScanFile(file, b) {
		got[f.RuleID]++
		if f.StartLine < 1 || f.Title == "" || f.Severity == "" {
			t.Errorf("bad finding %+v", f)
		}
	}
	return got
}

func expect(t *testing.T, got map[string]int, want map[string]int) {
	t.Helper()
	for id, n := range want {
		if got[id] != n {
			t.Errorf("%s: got %d, want %d (all: %v)", id, got[id], n, got)
		}
	}
}

func TestTerraform(t *testing.T) {
	got := ids(t, "main.tf")
	expect(t, got, map[string]int{
		"iac.tf.s3-public-acl": 1, "iac.tf.s3-public-access-block": 1,
		"iac.tf.sg-open-ssh": 1, "iac.tf.sg-open-all": 1, "iac.tf.sg-open-rdp": 1,
		"iac.tf.ebs-unencrypted": 1, // the second is suppressed
		"iac.tf.rds-unencrypted": 0, "iac.tf.rds-public": 1,
		"iac.tf.ec2-imdsv1": 1, "iac.tf.iam-wildcard": 1,
		"iac.tf.gcs-public": 1, "iac.tf.azure-storage-tls": 1,
	})
}

func TestDockerfile(t *testing.T) {
	got := ids(t, "Dockerfile")
	expect(t, got, map[string]int{
		"iac.docker.root-user": 1, "iac.docker.latest-tag": 1, // golang:1.27 is pinned
		"iac.docker.add-url": 1, "iac.docker.secret-in-env": 1, // ARG without value is fine
		"iac.docker.no-healthcheck": 1, "iac.docker.curl-pipe-shell": 1,
		"iac.docker.sudo": 1, "iac.docker.expose-ssh": 1,
	})
	ok := []byte("FROM alpine:3.20@sha256:abc\nUSER 10001\nHEALTHCHECK CMD true\n")
	if f := ScanFile("Dockerfile", ok); len(f) != 0 {
		t.Errorf("clean Dockerfile flagged: %+v", f)
	}
}

func TestKubernetes(t *testing.T) {
	got := ids(t, "deploy.yaml")
	expect(t, got, map[string]int{
		"iac.k8s.privileged": 1, "iac.k8s.host-network": 1, "iac.k8s.host-path": 1,
		"iac.k8s.dangerous-capabilities": 1, "iac.k8s.latest-tag": 1,
		"iac.k8s.run-as-root": 1, "iac.k8s.privilege-escalation": 1,
		"iac.k8s.writable-root-fs": 1, "iac.k8s.no-resource-limits": 1,
		// Rego rules
		"iac.k8s.default-namespace": 1, "iac.k8s.automount-sa-token": 1,
		"iac.k8s.no-probes": 1, "iac.k8s.secret-env-literal": 1,
		"iac.k8s.cluster-admin-binding": 1,
	})
}

func TestKind(t *testing.T) {
	cases := map[string]string{"a/b.tf": "terraform", "Dockerfile": "dockerfile", "x/Dockerfile.prod": "dockerfile", "api.Dockerfile": "dockerfile", "README.md": "", "internal/dockerfile.go": "", "Containerfile": "dockerfile"}
	for f, want := range cases {
		if got := Kind(f, nil); got != want {
			t.Errorf("Kind(%q)=%q want %q", f, got, want)
		}
	}
	if Kind("c.yaml", []byte("name: x")) != "" || Kind("c.yaml", []byte("apiVersion: v1\nkind: Pod")) != "kubernetes" {
		t.Error("yaml detection")
	}
}

func TestScanDir(t *testing.T) {
	fs, err := Scanner{}.Scan(context.Background(), scanner.Input{Dir: "testdata"}) // the root itself may be named testdata
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]bool{}
	for _, f := range fs {
		files[f.File] = true
		if f.Fingerprint == "" {
			t.Fatal("no fingerprint")
		}
	}
	for _, want := range []string{"main.tf", "Dockerfile", "deploy.yaml"} {
		if !files[want] {
			t.Errorf("no findings for %s: %v", want, files)
		}
	}
}

func TestRulesCatalogue(t *testing.T) {
	if len(Rules) < 35 {
		t.Errorf("only %d rules", len(Rules))
	}
}
