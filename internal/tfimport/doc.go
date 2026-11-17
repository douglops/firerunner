// Package tfimport reads Terraform HCL and builds firerunner/v1 rulesets.
//
// It uses hashicorp/hcl/v2 only. It does not run Terraform and it does not
// call the Cloudflare API. A value that cannot be reduced to a literal is
// left as written and recorded with marker "unknown".
package tfimport
