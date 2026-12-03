# ClearLister Rego policy library (M2)

Terraform-plan guardrails for a regulated AWS landing zone. Input is
`terraform show -json tfplan` (`resource_changes[]`), package
`terraform.security`, rule `deny` (set of messages). Clearlists live in
`data/*.json` and are the single source of truth: rules never hard-code a list.

**OPA version:** 1.6.0 (Rego v1 syntax: `deny contains msg if { ... }`).
Binary installed at `~/.kiro/crew/bin/opa` (`brew install opa` is blocked by the
Homebrew sandbox here; direct download from openpolicyagent.org works).

## Policies (10, 14 deny rules)

| # | File | Checks | Data file |
|---|------|--------|-----------|
| 1 | `regions.rego` (region_clearlist) | `region` on created/updated resources must be allowed; also checks provider region inherited by resources without one (any `aws*` provider config, only when the region is a constant; variable regions are skipped, SCP is the floor) | `allowed_regions.json` |
| 2 | `service_clearlist.rego` | created resource types must be on the clearlist | `allowed_resource_types.json` |
| 3 | `tags.rego` (mandatory_tags) | mandatory tag keys present (key membership, so null != absent), `DataClassification` value allowed | `mandatory_tags.json`, `taggable_resource_types.json`, `allowed_data_classifications.json` |
| 4 | `s3_public.rego` | no public ACL, `block_public_acls` not false, every new bucket has a public-access-block resource | |
| 5 | `s3_encryption.rego` | every new bucket has an SSE config using `aws:kms` | |
| 6 | `rds.rego` (rds_encryption) | `storage_encrypted` true and `publicly_accessible` false | |
| 7 | `ec2.rego` | `instance_type` on the clearlist | `allowed_instance_types.json` |
| 8 | `ebs.rego` | `encrypted = true` | |
| 9 | `iam.rego` | inline role policy: no wildcard Allow action (`*`, `svc:*`), no `Resource: *` on non-read actions | |
| 10 | `kms.rego` | `enable_key_rotation = true` on new CMKs | |

`util.rego` holds the shared `created` / `touched` helpers.

## Unknown values (`known after apply`)

`change.after` is `null` for deletes and attributes computed at apply time are
absent. `util.rego` skips null `after`. Security-critical checks fail closed
(absent `storage_encrypted`, `encrypted`, `enable_key_rotation` are denied).
Clearlist checks on absent values (region, instance type) are skipped, not
guessed. `kms_key_id` in plan `after` is a plain string, never `{constant_value}`.
Fixture: `test/fixtures/unknown_plan.json`.

## Run

```sh
cd policy
opa test ./*.rego data/*.json test/fixtures/*.json      # add -v for per-test output
```

List the files explicitly: `opa test .` namespaces JSON by directory
(`data.data.*`, `data.test.fixtures.*`), so the rules would not see the
clearlists at `data.*`. Each fixture is wrapped under its own root key
(`data.good_plan`, `data.bad_plan`, `data.unknown_plan`) so they do not
collide ("merge error"). For conftest, unwrap one with
`jq .bad_plan test/fixtures/bad_plan.json > plan.json`, then
`conftest test plan.json -p . --data data --namespace terraform.security` (untested).

Fixtures: `good_plan.json` (zero denies), `bad_plan.json` (every rule fires),
`unknown_plan.json` (unknown-value paths).

## Known limits

- `created` treats only `["create"]` as new; replacements (`delete,create`) are not matched.
- Bucket/SSE/public-access-block pairing is by the `bucket` attribute; a bucket name that is unknown at plan time falls back to the resource address and will not pair.
- IAM check parses inline `aws_iam_role_policy` JSON only (not data-source documents or managed policy attachments).
