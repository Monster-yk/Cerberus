package iac

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
)

var (
	tfS3PublicACL   = rule("iac.tf.s3-public-acl", "S3 bucket readable by everyone", "high", "CWE-732", "Use acl = \"private\" and grant access with bucket policies to specific principals.")
	tfS3PublicBlock = rule("iac.tf.s3-public-access-block", "S3 public access block disabled", "high", "CWE-732", "Set block_public_acls, block_public_policy, ignore_public_acls and restrict_public_buckets to true.")
	tfOpenSSH       = rule("iac.tf.sg-open-ssh", "SSH open to the internet", "high", "CWE-284", "Restrict port 22 to a bastion or VPN CIDR, or use SSM Session Manager.")
	tfOpenRDP       = rule("iac.tf.sg-open-rdp", "RDP open to the internet", "high", "CWE-284", "Restrict port 3389 to a VPN CIDR.")
	tfOpenAll       = rule("iac.tf.sg-open-all", "All ports open to the internet", "critical", "CWE-284", "Allow only the ports the service needs, from the sources that need them.")
	tfEBSPlain      = rule("iac.tf.ebs-unencrypted", "EBS volume not encrypted", "medium", "CWE-311", "Set encrypted = true (and a kms_key_id).")
	tfRDSPlain      = rule("iac.tf.rds-unencrypted", "RDS storage not encrypted", "medium", "CWE-311", "Set storage_encrypted = true.")
	tfRDSPublic     = rule("iac.tf.rds-public", "Database publicly accessible", "high", "CWE-284", "Set publicly_accessible = false and reach the database from inside the VPC.")
	tfIMDSv1        = rule("iac.tf.ec2-imdsv1", "EC2 instance allows IMDSv1", "medium", "CWE-918", "Set metadata_options { http_tokens = \"required\" } so SSRF can't read instance credentials.")
	tfIAMStar       = rule("iac.tf.iam-wildcard", "IAM policy allows * on *", "high", "CWE-269", "Grant only the actions and resources the role needs.")
	tfGCSPublic     = rule("iac.tf.gcs-public", "Cloud Storage bucket public", "high", "CWE-732", "Remove allUsers / allAuthenticatedUsers members.")
	tfAzureTLS      = rule("iac.tf.azure-storage-tls", "Storage account allows old TLS", "medium", "CWE-326", "Set min_tls_version = \"TLS1_2\".")
)

type tfBlock struct {
	typ, name string
	body      *hclsyntax.Body
	line      int
}

func checkTerraform(rel string, b []byte) []hit {
	f, diags := hclsyntax.ParseConfig(b, rel, hcl.InitialPos)
	if diags.HasErrors() || f == nil {
		return nil
	}
	body, ok := f.Body.(*hclsyntax.Body)
	if !ok {
		return nil
	}
	var out []hit
	for _, blk := range body.Blocks {
		if blk.Type != "resource" || len(blk.Labels) < 2 {
			continue
		}
		r := tfBlock{typ: blk.Labels[0], name: blk.Labels[1], body: blk.Body, line: blk.DefRange().Start.Line}
		out = append(out, checkResource(r)...)
	}
	return out
}

// attr evaluates a literal attribute; ok is false if missing or not literal.
func attr(b *hclsyntax.Body, name string) (cty.Value, int, bool) {
	a, ok := b.Attributes[name]
	if !ok {
		return cty.NilVal, 0, false
	}
	v, diags := a.Expr.Value(nil)
	if diags.HasErrors() || !v.IsKnown() || v.IsNull() {
		return cty.NilVal, a.SrcRange.Start.Line, false
	}
	return v, a.SrcRange.Start.Line, true
}

func attrString(b *hclsyntax.Body, name string) (string, int, bool) {
	v, ln, ok := attr(b, name)
	if !ok || v.Type() != cty.String {
		return "", ln, false
	}
	return v.AsString(), ln, true
}

func attrBool(b *hclsyntax.Body, name string) (val bool, line int, set bool) {
	v, ln, ok := attr(b, name)
	if !ok || v.Type() != cty.Bool {
		return false, ln, false
	}
	return v.True(), ln, true
}

func attrNumber(b *hclsyntax.Body, name string) (int, bool) {
	v, _, ok := attr(b, name)
	if !ok || v.Type() != cty.Number {
		return 0, false
	}
	f, _ := v.AsBigFloat().Int64()
	return int(f), true
}

func attrStrings(b *hclsyntax.Body, name string) ([]string, int) {
	v, ln, ok := attr(b, name)
	if t := v.Type(); !ok || (!t.IsListType() && !t.IsTupleType() && !t.IsSetType()) {
		return nil, ln
	}
	var out []string
	for it := v.ElementIterator(); it.Next(); {
		_, e := it.Element()
		if e.IsKnown() && !e.IsNull() && e.Type() == cty.String {
			out = append(out, e.AsString())
		}
	}
	return out, ln
}

func blocks(b *hclsyntax.Body, typ string) []*hclsyntax.Block {
	var out []*hclsyntax.Block
	for _, x := range b.Blocks {
		if x.Type == typ {
			out = append(out, x)
		}
	}
	return out
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

func openToWorld(cidrs []string) bool { return contains(cidrs, "0.0.0.0/0") || contains(cidrs, "::/0") }

// ingress checks one ingress rule (block or aws_security_group_rule body).
func ingress(b *hclsyntax.Body, line int, label string) []hit {
	cidrs, _ := attrStrings(b, "cidr_blocks")
	v6, _ := attrStrings(b, "ipv6_cidr_blocks")
	if !openToWorld(append(cidrs, v6...)) {
		return nil
	}
	proto, _, _ := attrString(b, "protocol")
	from, okF := attrNumber(b, "from_port")
	to, okT := attrNumber(b, "to_port")
	switch {
	case proto == "-1" || proto == "all" || (okF && okT && from <= 0 && to >= 65535):
		return []hit{{tfOpenAll, line, label + " allows every port from 0.0.0.0/0"}}
	case okF && okT && from <= 22 && to >= 22:
		return []hit{{tfOpenSSH, line, label + " allows port 22 from 0.0.0.0/0"}}
	case okF && okT && from <= 3389 && to >= 3389:
		return []hit{{tfOpenRDP, line, label + " allows port 3389 from 0.0.0.0/0"}}
	}
	return nil
}

var iamStarRE = regexp.MustCompile(`"Action"\s*:\s*(\[\s*)?"\*"`)
var iamResStarRE = regexp.MustCompile(`"Resource"\s*:\s*(\[\s*)?"\*"`)

func checkResource(r tfBlock) []hit {
	label := fmt.Sprintf("%s.%s", r.typ, r.name)
	var out []hit
	b := r.body
	switch r.typ {
	case "aws_s3_bucket", "aws_s3_bucket_acl":
		if acl, ln, ok := attrString(b, "acl"); ok && (acl == "public-read" || acl == "public-read-write") {
			out = append(out, hit{tfS3PublicACL, ln, fmt.Sprintf("%s has acl %q", label, acl)})
		}
	case "aws_s3_bucket_public_access_block":
		for _, k := range []string{"block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"} {
			if v, ln, set := attrBool(b, k); set && !v {
				out = append(out, hit{tfS3PublicBlock, ln, fmt.Sprintf("%s sets %s = false", label, k)})
				break
			}
		}
	case "aws_security_group":
		for _, in := range blocks(b, "ingress") {
			out = append(out, ingress(in.Body, in.DefRange().Start.Line, label)...)
		}
	case "aws_security_group_rule":
		if t, _, _ := attrString(b, "type"); t == "ingress" {
			out = append(out, ingress(b, r.line, label)...)
		}
	case "aws_ebs_volume":
		if v, ln, set := attrBool(b, "encrypted"); !set || !v {
			out = append(out, hit{tfEBSPlain, max(ln, r.line), label + " is not encrypted"})
		}
	case "aws_db_instance", "aws_rds_cluster":
		if v, ln, set := attrBool(b, "storage_encrypted"); !set || !v {
			out = append(out, hit{tfRDSPlain, max(ln, r.line), label + " does not encrypt storage"})
		}
		if v, ln, set := attrBool(b, "publicly_accessible"); set && v {
			out = append(out, hit{tfRDSPublic, ln, label + " is publicly accessible"})
		}
	case "aws_instance", "aws_launch_template":
		mo := blocks(b, "metadata_options")
		tokens := ""
		if len(mo) > 0 {
			tokens, _, _ = attrString(mo[0].Body, "http_tokens")
		}
		if tokens != "required" {
			out = append(out, hit{tfIMDSv1, r.line, label + " does not require IMDSv2 tokens"})
		}
	case "aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy", "aws_iam_group_policy":
		if p, ln, ok := attrString(b, "policy"); ok && iamStarRE.MatchString(p) && iamResStarRE.MatchString(p) {
			out = append(out, hit{tfIAMStar, ln, label + " grants Action \"*\" on Resource \"*\""})
		}
	case "google_storage_bucket_iam_member", "google_storage_bucket_iam_binding":
		members, ln := attrStrings(b, "members")
		if m, l2, ok := attrString(b, "member"); ok {
			members, ln = append(members, m), l2
		}
		for _, m := range members {
			if m == "allUsers" || m == "allAuthenticatedUsers" {
				out = append(out, hit{tfGCSPublic, ln, fmt.Sprintf("%s grants access to %s", label, m)})
				break
			}
		}
	case "azurerm_storage_account":
		if v, ln, ok := attrString(b, "min_tls_version"); ok && strings.HasPrefix(v, "TLS1_") && v < "TLS1_2" {
			out = append(out, hit{tfAzureTLS, ln, fmt.Sprintf("%s allows %s", label, v)})
		}
	}
	return out
}
