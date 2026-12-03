# aws-policy

A toolkit for clearlisting (allow-listing) and locking down AWS services in a highly regulated environment (HIPAA, PCI DSS 4.0, NIST 800-53 Rev.5). It combines a tested Rego/OPA policy library for Terraform plans, an SCP/RCP pack for AWS Organizations, a demo CI gate, and the documentation that ties each control to its enforcement and evidence.

> **Status: designed and tested offline. Nothing here has been deployed to a real AWS organization.** See [What is not proven yet](#what-is-not-proven-yet).

## How the layers fit

| Layer | When it acts | What enforces it here |
|---|---|---|
| Pipeline gate | Before deploy, on every Terraform plan | Rego policies in [`policy/`](policy/) |
| Organization floor | At every AWS API call | SCPs, RCP and permission boundary in [`scp/`](scp/) |
| Detection | After deploy, on drift | AWS Config, Security Hub, GuardDuty (designed in [`docs/`](docs/), not deployed) |

Rego catches non-compliant infrastructure before it exists. It cannot stop a direct API call, which is why the SCP/RCP layer exists. Neither sees console changes or drift, which is why detection is needed.

## Project structure

```
.
├── policy/                         Rego policy library (OPA 1.x)
│   ├── *.rego                      10 policies, 17 deny rules (see table below)
│   ├── util.rego                   Shared helpers for terraform plan JSON
│   ├── terraform_security_test.rego  20 unit tests
│   ├── data/                       Clearlists: the single source of truth
│   │   ├── allowed_regions.json
│   │   ├── allowed_resource_types.json
│   │   ├── allowed_instance_types.json
│   │   ├── mandatory_tags.json
│   │   ├── taggable_resource_types.json
│   │   └── allowed_data_classifications.json
│   └── test/fixtures/              good, bad and known-after-apply plans
├── scp/                            AWS Organizations policy pack
│   ├── ou-service-clearlist.scp.json       Allow-list SCP for workload OUs
│   ├── region-deny.scp.json                Deny outside approved regions
│   ├── guardrail-protection.scp.json       Protect CloudTrail, Config, GuardDuty, Security Hub
│   ├── org-confused-deputy.rcp.json        Org-wide resource control policy
│   ├── permission-boundary.template.json   Boundary for developer-created roles
│   ├── validate.py                 Offline structural and size validator
│   └── evidence/validate.log
├── pipeline/                       Demo policy gate
│   ├── sample-stack/               Deliberately non-compliant Terraform stack + plan
│   ├── run-local.sh                Runs the gate locally
│   └── evidence/run.log
├── .github/workflows/policy-gate.yml   CI gate (plan -> show -json -> conftest)
├── docs/
│   ├── lockdown-baseline-matrix.md Per-service lockdown for 12 services
│   └── compliance-mapping.md       20 controls mapped to artifacts and evidence
└── research/
    ├── aws-rego-clearlisting-report.md   Background research (~60 sources)
    ├── plan-review.md              Independent review of the build plan
    └── identifier-audit.md         Audit of AWS identifiers against current docs
```

### Rego policies

| File | Enforces | Deny rules |
|---|---|---|
| `regions.rego` | Resources and inherited provider region must be approved | 2 |
| `tags.rego` | Mandatory tags present (including `tags = null`); valid `DataClassification` | 2 |
| `service_clearlist.rego` | Only approved resource types | 1 |
| `s3_public.rego` | No public ACL; public access block required | 3 |
| `s3_encryption.rego` | SSE-KMS required | 2 |
| `rds.rego` | Storage encrypted; not publicly accessible | 2 |
| `ec2.rego` | Approved instance types only | 1 |
| `ebs.rego` | Volumes encrypted | 1 |
| `iam.rego` | No wildcard actions; no `Resource = *` | 2 |
| `kms.rego` | Key rotation enabled | 1 |

## Quick start

Requires [OPA](https://www.openpolicyagent.org/docs/latest/#running-opa) 1.x (tested with 1.6.0) and Python 3.

```sh
# Rego unit tests (list the files explicitly so data/ and fixtures/ load at the data root;
# plain `opa test .` namespaces them by directory and the rules see no clearlists)
cd policy && opa test ./*.rego data/*.json test/fixtures/*.json

# SCP/RCP offline validation
cd scp && python3 validate.py

# Demo gate (uses conftest + terraform when installed, otherwise opa eval on the stand-in plan)
cd pipeline && ./run-local.sh
```

To add a service to the clearlist, follow the exception workflow in [`docs/compliance-mapping.md`](docs/compliance-mapping.md#4-exception-workflow-how-a-service-joins-the-clearlist). Change `policy/data/` only; `scp/validate.py` fails if the SCP pack drifts from it.

## Milestone progress

Last verified 2026-12-02.

| # | Milestone | Target | Status | Evidence |
|---|---|---|---|---|
| M1 | Lockdown baseline matrix | 12 services | ✅ Met | 12 of 12 services. 29 wrong AWS identifiers found and fixed by audit; 9 left unverifiable ([`research/identifier-audit.md`](research/identifier-audit.md)) |
| M2 | Tested Rego policy library | 10 policies, tests green | ✅ Met | 10 policies, 20/20 tests pass, `opa check --strict` clean |
| M3 | Working demo pipeline | 3 violations caught | 🟡 Partly met | Region, tag and RDS-encryption denies all fire in a real `opa eval` run ([`pipeline/evidence/run.log`](pipeline/evidence/run.log)). Terraform, conftest and the GitHub workflow have never run. |
| M4 | SCP/RCP clearlist pack | 5 policy docs | ✅ Met (offline) | 5 of 5 pass `validate.py`, 0 errors. Not tested in a real organization. |
| M5 | Compliance mapping table | 20 controls | ✅ Met | 20 controls: HIPAA 6, PCI DSS 7, NIST 7 (AC, AU, CM, SC, SI). 7 tested in the policy library, 10 offline-validated, 3 designed only. |
| M6 | Live sandbox proof | One SCP-denied call in CloudTrail | ⏸ Not started | Needs a throwaway AWS organization |

## What is not proven yet

- **Live organization:** no SCP, RCP or permission boundary has been attached to a real AWS organization (M6).
- **CI gate:** `.github/workflows/policy-gate.yml` has never run. Terraform and conftest were not available where it was built, and `sample-stack/plan.json` is hand-written in the real `terraform show -json` shape.
- **Placeholders:** `111122223333` (audit account holding the break-glass role) and `o-exampleorgid` in `scp/` must be replaced before attaching.
- **Conformance packs:** which Config rules belong to the HIPAA, PCI and NIST packs was not verified.
- **SCP semantics:** how two Allow SCPs attached at the same level combine is unverified (see [`scp/README.md`](scp/README.md)).
- **Runtime drift and the management account:** SCPs never apply to the management account, and Rego never sees console changes. Both rely on detective controls and process.
