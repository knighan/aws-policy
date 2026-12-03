# M3 demo pipeline: terraform plan -> conftest -> deny

## What it proves
A deliberately non-compliant stack (`sample-stack/main.tf`) is run through the
`policy/` Rego library (package `terraform.security`). The gate fails with
three distinct rule families firing: region clearlist, mandatory tags, RDS encryption.

## What was ACTUALLY executed vs only designed
| Part | Status |
|---|---|
| `opa eval` of `policy/` against `sample-stack/plan.json` (OPA 1.6.0) | **Executed**, output in `evidence/run.log` |
| `terraform init/plan/show -json` | **NOT executed**: terraform is not installed on this machine |
| `conftest test` | **NOT executed**: conftest is not installed |
| `.github/workflows/policy-gate.yml` | **Designed only**, never run on GitHub; versions pinned (terraform 1.9.8, aws provider 5.80.0, OPA 1.6.0, conftest 0.56.0) |

`sample-stack/plan.json` is a **hand-built** stand-in in plain `terraform show -json`
shape (not wrapped). It was written to mirror what terraform would emit; a real plan
may differ in fields the policy ignores. Risk: conftest loads all `.rego` in `policy/`
including the `_test.rego` file; unverified whether that is harmless.

## Run
    ./pipeline/run-local.sh     # real terraform plan + conftest when installed, else opa eval on plan.json; exit 1 on denies

## Violations (exact messages from the real opa run)
1. region_clearlist: `resource aws_db_instance.demo inherits disallowed provider region "ap-southeast-1" from provider "aws"`
2. mandatory_tags (x4): `resource aws_db_instance.demo (aws_db_instance) is missing mandatory tag "CostCenter"` / `"DataClassification"` / `"Environment"` / `"Owner"`
3. rds_encryption: `RDS instance aws_db_instance.demo must have storage_encrypted = true`

## Finding in policy/ (not modified, out of scope)
`tags.rego` calls `object.keys(tags)` where `tags = object.get(t.after,"tags",{})`. A real plan
for a resource with no `tags` argument emits `"tags": null`; `object.get` then returns null (key
present), `object.keys(null)` is undefined, so the missing-tags deny silently does NOT fire
(verified with this plan and `"tags": null`: only 2 denies). The sample therefore sets `tags = { Name = ... }`.
Fix: treat null as `{}` (e.g. `tags := object.get(t.after,"tags",null) ; is_null -> {}`).
