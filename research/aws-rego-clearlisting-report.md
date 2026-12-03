# Rego for AWS Landing-Zone Policy Management & Service Clearlisting for a Highly Regulated Business

Research report prepared for ClearLister · 2026-12-02
Scope: Part 1 — OPA/Rego in an AWS landing zone. Part 2 — Clearlisting ("allow-listing") and locking down AWS services to HIPAA/PCI/FedRAMP grade.

---

## Table of contents

1. [Part 1 — Rego for AWS landing zone policy management](#part-1)
   - [1.1 What OPA and Rego are](#11)
   - [1.2 Where Rego fits in an AWS landing zone](#12)
   - [1.3 The real-world toolchain](#13)
   - [1.4 Concrete policy patterns with Rego snippets](#14)
   - [1.5 What Rego cannot enforce, and the layered model](#15)
2. [Part 2 — Clearlisting and locking down AWS services](#part-2)
   - [2.1 Strategy: deny-all with explicit allows](#21)
   - [2.2 Region lockdown](#22)
   - [2.3 Control Tower as the landing-zone chassis](#23)
   - [2.4 IAM hardening](#24)
   - [2.5 Detective controls](#25)
   - [2.6 Per-service lockdown matrix](#26)
   - [2.7 Compliance mapping (HIPAA / PCI / FedRAMP / NIST 800-53)](#27)
3. [Recommended next steps](#next-steps)
4. [Sources](#sources)

---

<a name="part-1"></a>
# Part 1 — Rego for AWS landing zone policy management

<a name="11"></a>
## 1.1 What OPA and Rego are

The **Open Policy Agent (OPA)** is a general-purpose, open-source policy engine (CNCF graduated project). **Rego** (pronounced "ray-go") is its declarative policy language. Instead of writing if/else code, you declare *what must be true* of a piece of structured input (JSON/YAML); OPA evaluates that input against the policy and returns allow/deny or richer data. OPA is deliberately decoupled from AWS: it is a library/daemon/CLI that evaluates JSON, so it can sit at almost any decision point — a CI pipeline, a Kubernetes admission webhook, an API gateway, or a Lambda function you wire into your own control plane.

Key properties that matter for landing-zone work:

- **Input-agnostic**: any JSON document can be the "input" — a Terraform plan, a CloudTrail event, a payload from an application.
- **Data-joins**: policies can be written against external `data` documents (e.g. your list of approved regions, approved instance types, approved AWS services), which is exactly how a clearlist is expressed: the list is data, the policy is one rule, and updating the list does not touch policy logic.
- **Testable**: Rego policies are unit-testable with `opa test`, so your guardrails themselves get CI.
- **Not a cloud control plane**: OPA has no native hook into the AWS authorization path (unlike SCPs, which AWS evaluates on every API call in Organizations-managed accounts). Someone must *invoke* OPA with the right input at the right moment.

Docs: [Open Policy Agent documentation](https://www.openpolicyagent.org/docs/latest/), [Rego policy language reference](https://www.openpolicyagent.org/docs/latest/policy-language/).

<a name="12"></a>
## 1.2 Where Rego fits in an AWS landing zone — and where it sits beside SCPs, Control Tower guardrails, and IAM

An AWS landing zone (whether built on AWS Control Tower or a homegrown multi-account setup) has several distinct enforcement layers. Rego/OPA is *not* one of the AWS-native layers; it is an **advisory/pre-deployment** layer that you bolt onto your delivery pipeline and, optionally, into Lambda-based custom automation.

| Layer | What it is | When it evaluates | Who writes it |
|---|---|---|---|
| **SCPs (Service Control Policies)** | AWS Organizations policies that cap maximum permissions for principals *inside* member accounts. They apply even to account admins, but never to the management account. | Every AWS API call, server-side, by AWS | Platform/security team (JSON) |
| **RCPs (Resource Control Policies)** | Newer Organizations policies that cap maximum permissions *on resources* org-wide — e.g. deny any non-org principal from assuming a role, regardless of the role's own trust policy. They close the "confused deputy" gap SCPs cannot. | Every AWS API call, server-side, by AWS | Platform/security team (JSON) |
| **Control Tower guardrails** | Curated SCP-based preventive controls (e.g. disallow root access keys, disallow leaving the org, restrict regions) plus Config-based detective controls, deployed and tracked by Control Tower. | Deploy time + Config polling | Control Tower (you enable them) |
| **Declarative Policies / CloudFormation StackSets** | Central, org-wide declarative configuration for things like EBS default encryption and GuardDuty enablement. | Deploy/apply time | Platform team |
| **IAM (identity policies, permission boundaries, session policies)** | The account-level authorization layer. Permission boundaries cap what roles/users can *ever* be granted, complementing SCPs. | Every API call, server-side, by AWS | Account owners within the caps |
| **OPA/Rego (the layer this report is about)** | Policy-as-code evaluated against *artifacts* (Terraform plans, CloudFormation templates, CDK synth output) or *events* (Config rule triggers), before deployment or after drift. | CI/CD time (conftest in the pipeline) or event-driven (Lambda) | Anyone — app teams can read the same rules |

The essential distinction: **SCPs/RCPs/IAM are enforced by AWS at request time and cannot be bypassed by skipping a pipeline; Rego is enforced by *your pipeline* and can be bypassed by anyone with direct API access.** That is a feature decision, not a flaw — Rego gives you rich, expressive, testable checks (tags, naming, cost limits, semantic checks over whole plans) that IAM/SCP conditions cannot express, at the cost of being a pipeline control rather than an API control.

For a regulated business the conclusion is already decided: **use both.** Rego catches policy violations at the cheapest point (the pull request), SCPs/RCPs/Control Tower guarantee the floor if something gets through.

References: [SCPs](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_scps.html), [RCPs](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_rcps.html) and the [RCP announcement](https://aws.amazon.com/blogs/aws/introducing-resource-control-policies-rcps-a-new-authorization-policy/), [Control Tower controls](https://docs.aws.amazon.com/controltower/latest/userguide/controls.html) and [Control Tower preventive/detective control guidance](https://docs.aws.amazon.com/prescriptive-guidance/latest/designing-control-tower-landing-zone/controls.html), [Using AWS Organizations for security (SRA guidance)](https://docs.aws.amazon.com/prescriptive-guidance/latest/security-reference-architecture/organizations-security.html).

<a name="13"></a>
## 1.3 The real-world toolchain

### 1.3.1 OPA + Terraform plan validation (the core pattern)

The dominant production pattern is:

```
terraform plan -out=tfplan
terraform show -json tfplan > plan.json
conftest test plan.json -p policy/
```

`conftest` (also `opa eval` directly, or `conftest verify` for policy unit tests) parses the plan JSON — `planned_values`, `configuration`, `resource_changes` — and evaluates your Rego rules. Because the *plan* (post-expression of modules, expressions and state diff) is the input, you are checking what will actually be created, not just source text. Docs: [OPA Terraform docs](https://www.openpolicyagent.org/docs/latest/terraform/), [Conftest](https://github.com/open-policy-agent/conftest) (conftest.dev). Practical walkthroughs: [Conftest with Terraform for policy testing](https://oneuptime.com/blog/post/2026-02-23-how-to-use-conftest-with-terraform-for-policy-testing/view), [Safe Terraform auto-apply with conftest](https://www.bejarano.io/terraform-autoapply/).

Where to gate:
- **PR time** — fail the pull request on policy violations (`conftest test` exit code).
- **Plan/apply time** — re-run against the *fresh* plan; the PR-time plan can drift from what CI later applies.
- **Auto-apply setups** — conftest is the only thing standing between an auto-applied plan and production, so run it on the apply-time plan, not a cached artifact.

The same OPA instance/policy bundle can also validate CDK (synth template JSON) and CloudFormation — AWS published a [CDK + OPA policy-as-code pattern](https://aws.amazon.com/blogs/opensource/realize-policy-as-code-with-aws-cloud-development-kit-through-open-policy-agent/).

### 1.3.2 "Gatekeeper-like" patterns on AWS

Gatekeeper is OPA as a Kubernetes admission controller ([Gatekeeper](https://open-policy-agent.github.io/gatekeeper-website/)); it intercepts object creation at the API server. AWS has **no admission webhook for the AWS API itself** — you cannot insert OPA between a caller and `s3:CreateBucket`. The equivalents people actually build:

- **CI admission**: the pipeline is the "API server" for infrastructure; conftest is the admission check. This is the pattern for IaC-managed estates, which a regulated business should be (IaC-only, no console mutations in prod).
- **Event-driven admission**: EventBridge rule → Lambda running an embedded OPA (`opa-python`, or shell out to `opa eval` via a layer) over the CloudTrail event / Config change item. This gives you *reactive* enforcement (auto-remediate or open a ticket) rather than preventive.
- **AWS Config custom rules with OPA**: a Config custom rule backed by a Lambda that evaluates the configuration JSON of changed resources against Rego. Your Rego library becomes the *single source of policy truth* both in CI (plan-time) and at runtime (Config-time). See [AWS's cloud governance/compliance policy-as-code post](https://aws.amazon.com/blogs/opensource/cloud-governance-and-compliance-on-aws-with-policy-as-code/) for this hybrid Custodian/OPA thinking.
- **Authorization within your own apps**: OPA as a Policy Decision Point (sidecar or Lambda) for your service-to-service authorization. AWS prescriptive guidance covers [implementing a PDP with OPA](https://docs.aws.amazon.com/prescriptive-guidance/latest/saas-multitenant-api-access-authorization/opa.html) — relevant when the regulated business builds APIs that need tenant-scoped authorization.

### 1.3.3 Tool-by-tool comparison

| Tool | What it actually is | Enforcement point | When to choose it |
|---|---|---|---|
| **OPA/Rego + conftest** | General policy engine + test runner | CI/CD (and anywhere you wire it) | Your own custom rules: clearlists, tag schemas, naming, org-specific invariants. Nothing off-the-shelf expresses "instance types must be in `data.allowed_instance_types`" as cleanly. |
| **Checkov** ([checkov.io](https://www.checkov.io/)) | Static IaC scanner, 1000+ built-in checks, graph-aware, custom checks in Python/YAML (and it can run Rego-style custom policies) | CI/CD, plan JSON too | Fast baseline coverage of known misconfigs (open SGs, unencrypted volumes, public buckets) with zero policy authorship. |
| **tfsec / Trivy IaC** ([trivy.dev](https://trivy.dev/)) | Static Terraform scanner (tfsec is now folded into Trivy) | CI/CD | Same role as Checkov; pick one. |
| **Terraform Sentinel** | HCL-DSL policy language, HashiCorp product | Terraform Cloud/Enterprise runs | Only relevant if you are on TFE/TFC; vendor lock-in of the policy language. |
| **Cloud Custodian** ([cloudcustodian.io](https://cloudcustodian.io/)) | YAML policy engine that *acts* on AWS: mode-driven (Config rule, EventBridge, periodic Lambda), can filter *and remediate* (tag, delete, notify) | Runtime (event and periodic) | Detective + auto-remediation at runtime. Custodian is to the *live* account what conftest is to the *plan*. |
| **AWS Config conformance packs** | Managed bundles of Config rules per compliance regime | Runtime, continuous | The compliance-mapping layer (HIPAA/PCI/FedRAMP packs are maintained by AWS). |
| **AWS-native IaC checks** | IAM Access Analyzer policy validation, CloudFormation Hooks, Control Tower proactive controls | Deploy time | Increasingly overlaps with the above; CloudFormation Hooks are the closest AWS-native "admission" analogue. |

A fair way to summarize: **Checkov/Trivy answer "is this misconfigured by known best practice?"; Rego/OPA answers "does this violate *our* rules?"; Cloud Custodian and Config answer "what is true in the account right now, and can I fix it?"** Comparisons that reach the same conclusion: [policy-as-code tool comparison](https://www.qovery.com/blog/policy-as-code-tools-control-what-gets-deployed-cloud-accounts), [Terraform policy-as-code guide](https://scalr.com/learning-center/enforcing-policy-as-code-in-terraform-a-comprehensive-guide), [Checkov/IaC scanner guide](https://nhimg.org/checkov-and-iac-scanners-guide).

<a name="14"></a>
## 1.4 Concrete policy patterns (Rego snippets)

All snippets assume conftest over `terraform show -json plan.json`. The clearlists live in `data` documents (`policy/data/regions.json`, etc.) so security can update them without touching logic.

### 1.4.1 Region restriction (allowed-regions clearlist)

```rego
# policy/regions.rego
package terraform.security

import future.keywords.in

allowed_regions := data.allowed_regions  # e.g. ["us-east-1","us-west-2","eu-west-1"]

# every resource being created must land in an allowed region
deny[msg] {
  some r
  rc := input.resource_changes[r]
  rc.change.actions[_] in ["create", "update"]
  region := rc.change.after.region
  region                      # attribute exists
  not region in allowed_regions
  msg := sprintf("resource %s (%s) is in disallowed region %s", [r, rc.type, region])
}

# resources without a region attribute inherit the provider region; check that too
deny[msg] {
  some r
  rc := input.resource_changes[r]
  rc.change.actions[_] in ["create", "update"]
  not rc.change.after.region
  provider_region := input.configuration.provider_config["aws"].expressions.region.constant_value
  not provider_region in allowed_regions
  msg := sprintf("resource %s inherits disallowed provider region %s", [r, provider_region])
}
```

### 1.4.2 Mandatory tags

```rego
# policy/tags.rego
package terraform.security

mandatory_tags := {"Environment", "Owner", "DataClassification", "CostCenter"}

deny[msg] {
  some r
  rc := input.resource_changes[r]
  rc.change.actions[_] in ["create", "update"]
  tags := object.get(rc.change.after, "tags", {})
  some tag
  tag in mandatory_tags
  not tags[tag]
  msg := sprintf("%s (%s) missing mandatory tag %s", [r, rc.type, tag])
}

deny[msg] {
  some r
  rc := input.resource_changes[r]
  rc.change.actions[_] in ["create", "update"]
  dc := rc.change.after.tags.DataClassification
  not dc in data.allowed_data_classifications   # e.g. {"public","internal","confidential","pii"}
  msg := sprintf("%s has invalid DataClassification %q", [r, dc])
}
```

(For tags_ignore_changes and tag updates on `update` actions you may also want to require `tags_all` merge checks; keep the rule simple and add cases as you meet them.)

### 1.4.3 Encryption by default

```rego
# policy/encryption.rego
package terraform.security

# every RDS instance must have storage encryption and a customer-managed KMS key
deny[msg] {
  some r
  rc := input.resource_changes[r]
  rc.type == "aws_db_instance"
  rc.change.actions[_] in ["create"]
  not rc.change.after.storage_encrypted
  msg := sprintf("RDS %s must have storage_encrypted = true", [r])
}

deny[msg] {
  some r
  rc := input.resource_changes[r]
  rc.type == "aws_db_instance"
  rc.change.actions[_] in ["create"]
  kms := rc.change.after.kms_key_id
  not startswith(object.get(kms, "constant_value", ""), "arn:aws:kms:")
  msg := sprintf("RDS %s must use a CMK (kms_key_id), not the default aws/rds key", [r])
}

# EBS volumes must be encrypted (or rely on account-level default encryption — see 2.6)
deny[msg] {
  some r
  rc := input.resource_changes[r]
  rc.type == "aws_ebs_volume"
  rc.change.actions[_] in ["create"]
  not rc.change.after.encrypted
  msg := sprintf("EBS volume %s must set encrypted = true", [r])
}

# S3 buckets: SSE-KMS with a CMK, no SSE-S3 for regulated data
deny[msg] {
  some r
  rc := input.resource_changes[r]
  rc.type == "aws_s3_bucket_server_side_encryption_configuration"
  algorithm := rc.change.after.rule[_].apply_server_side_encryption_by_default.sse_algorithm
  algorithm == "AES256"
  msg := sprintf("bucket SSE config %s uses AES256 (SSE-S3); require aws:kms", [r])
}
```

### 1.4.4 Blocking public S3 access

```rego
# policy/s3_public.rego
package terraform.security

# no bucket may disable account/Bucket-level public-access block
deny[msg] {
  some r
  rc := input.resource_changes[r]
  rc.type == "aws_s3_bucket_public_access_block"
  rc.change.actions[_] in ["create", "update"]
  rc.change.after.block_public_acls == false
  msg := sprintf("bucket %s disables block_public_acls", [r])
}

# every *new* bucket must come with a public_access_block resource
new_buckets[addr] {
  rc := input.resource_changes[addr]
  rc.type == "aws_s3_bucket"
  rc.change.actions[_] == "create"
}

deny[msg] {
  some b
  new_buckets[b]
  bucket_name := input.resource_changes[b].change.after.bucket
  count([x | some x, rc2 in input.resource_changes;
         rc2.type == "aws_s3_bucket_public_access_block";
         rc2.change.after.bucket == bucket_name]) == 0
  msg := sprintf("bucket %s created without aws_s3_bucket_public_access_block", [bucket_name])
}
```

### 1.4.5 Allowed instance types

```rego
# policy/ec2.rego
package terraform.security

allowed_instance_types := data.allowed_instance_types
# e.g. ["t3.micro","t3.small","m5.large","m5.xlarge","r6i.2xlarge"]

deny[msg] {
  some r
  rc := input.resource_changes[r]
  rc.type == "aws_instance"
  rc.change.actions[_] in ["create"]
  it := rc.change.after.instance_type
  not it in allowed_instance_types
  msg := sprintf("EC2 %s uses instance type %s which is not on the clearlist", [r, it])
}

# nothing outside the approved VPCs
deny[msg] {
  some r
  rc := input.resource_changes[r]
  rc.type == "aws_instance"
  rc.change.actions[_] in ["create"]
  subnet := rc.change.after.subnet_id
  not subnet in data.approved_subnet_ids
  msg := sprintf("EC2 %s launched outside approved subnets", [r])
}
```

### 1.4.6 Service allow-list enforcement at IaC time

This is the "clearlist the plan" rule — the single most valuable Rego policy for a regulated estate. It enforces "only these resource types may be created," which is how you keep Bedrock, SageMaker, or whatever tomorrow's data-residency headache is out of accounts that shouldn't have it:

```rego
# policy/service_clearlist.rego
package terraform.security

# map resource type prefix -> allowed types, per environment tier
allowed_types := data.allowed_resource_types["production"]

deny[msg] {
  some r
  rc := input.resource_changes[r]
  rc.change.actions[_] in ["create"]
  not rc.type in allowed_types
  msg := sprintf(
    "resource type %s (%s) is not on the production clearlist; request an exception via the platform team",
    [rc.type, r],
  )
}
```

with `policy/data/allowed_resource_types.json` holding, per tier, an explicit allow-list like:

```json
{
  "production": {
    "types": [
      "aws_s3_bucket", "aws_s3_bucket_public_access_block", "aws_s3_bucket_server_side_encryption_configuration",
      "aws_iam_role", "aws_iam_role_policy", "aws_kms_key", "aws_kms_alias",
      "aws_db_instance", "aws_db_subnet_group",
      "aws_instance", "aws_ebs_volume", "aws_security_group", "aws_vpc", "aws_subnet",
      "aws_lambda_function", "aws_ecr_repository", "aws_cloudwatch_log_group",
      "aws_secretsmanager_secret", "aws_route53_record"
    ]
  }
}
```

(Concretely: two keysets, `types` per tier; keep the file boring — the enforcement point is the pipeline gate.)

### 1.4.7 Testing the policies themselves

`conftest verify` / `opa test` with a `plan_test.json` fixture per rule keeps the guardrails from regressing — treat `policy/` as production code with its own CI.

<a name="15"></a>
## 1.5 Where Rego CANNOT enforce — and the layered model

Rego cannot see or stop a runtime AWS API call. Concretely:

- A developer with console/API access can create a resource that violates every Rego rule; nothing in the AWS authorization path runs Rego.
- Even in an IaC-only culture, the *management account* is exempt from SCPs, and humans with break-glass roles can act outside the pipeline.
- Terraform `plan` is only as honest as the state and provider version that produced it; apply-time drift, external console edits, and resource-level changes (an S3 ACL edited via the console) never pass through the gate.
- `aws:RequestedRegion` and similar semantic guarantees (e.g. "S3 cross-region replication destination") cannot be fully validated from a plan alone; AWS documents that region conditions constrain the *called endpoint*, not every downstream effect ([region condition caveats](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html), [data-residency SCP discussion](https://oneuptime.com/blog/post/2026-09-18-enforce-aws-data-residency-scp-region-iac/view)).

**Recommended layered model** (this is the heart of Part 1's answer):

```
Layer 0  Culture/process:  IaC-only changes in prod; no console mutations; break-glass with alerts.
Layer 1  Author time:      IDE feedback (tflint/conftest in pre-commit), templates that are correct by default.
Layer 2  Pipeline:          conftest/OPA + Checkov on PR and on the apply-time plan.   <-- Rego lives here
Layer 3  API-time floor:    SCPs (deny-by-default service clearlist), RCPs (confused-deputy),
                            permission boundaries, Control Tower preventive controls.   <-- AWS-enforced
Layer 4  Runtime detective: Config conformance packs, Security Hub, GuardDuty, CloudTrail (org trail).
Layer 5  Response:          GuardDuty findings -> SEV pipeline; Custodian/SSM auto-remediation for classes
                            of drift (public ACLs, unencrypted snapshots) with a ticket trail.
```

Rule of thumb: **Rego decides what may be *proposed*; SCPs/RCPs decide what may be *done*; Config/Security Hub/GuardDuty observe what *was* done.** For HIPAA/PCI/FedRAMP you need all three, because auditors want both preventive evidence (SCPs, pipeline gates) and detective evidence (Config, CloudTrail).

---

<a name="part-2"></a>
# Part 2 — Clearlisting and locking down AWS services for a highly regulated business

Assumed posture: healthcare/finance-grade (HIPAA BAA in place, PCI DSS 4.0 scope on payment paths, FedRAMP/NIST 800-53 controls where public-sector adjacency exists). Multi-account AWS Organizations, Control Tower landing zone, IaC-only.

<a name="21"></a>
## 2.1 Service clearlisting strategy: deny-all with explicit allows

Two workable SCP designs:

1. **Allow-list SCP** (full allow-listing): an SCP attached at the OU that lists the *only* services principals may use. Everything not listed is implicitly denied. This is the true "clearlist" posture and the right one for workload OUs in a regulated business. Maintenance cost: every new approved service is a deliberate, reviewed change — which is exactly the control an auditor wants to see.
2. **Deny-list SCP**: allow everything, explicitly deny the dangerous/unapproved. Weaker; acceptable only for sandbox OUs.

Practical template for the workload OUs (deny-everything-unless-on-service-clearlist), the pattern AWS itself demonstrates in its [SCP guidance blog](https://aws.amazon.com/blogs/security/how-to-use-service-control-policies-to-set-permission-guardrails-across-accounts-in-your-organization/) and the [SCP examples](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_scps_examples.html):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AllowOnlyClearedServices",
      "Effect": "Allow",
      "Action": [
        "s3:*", "kms:*", "ec2:*", "rds:*", "iam:*",
        "lambda:*", "ecr:*", "cloudfront:*", "logs:*",
        "secretsmanager:*", "cloudwatch:*", "sns:*", "sqs:*",
        "ssm:*", "sts:AssumeRole", "tag:GetResources"
      ],
      "Resource": "*"
    }
  ]
}
```

Notes on the design:
- SCPs are *maximum permission* filters, not grants: an Allow statement only matters in combination with IAM allows. The clearlist is effectively "cap the universe to these services."
- With the [full IAM language now supported in SCPs](https://aws.amazon.com/blogs/security/unlock-new-possibilities-aws-organizations-service-control-policy-now-supports-full-iam-language/) (wildcards in mid-string, `NotResource`, etc.), the old pain of writing these is much reduced.
- Attach the union of clearlist SCPs at the OU level; never rely on the `FullAWSAccess` managed policy staying attached. In fact, **detach the AWS-managed `FullAWSAccess` policy** from workload OUs so the allow-list actually binds.
- Protect the guardrails themselves with a separate, higher-priority deny SCP (deny `organizations:LeaveOrganization`, deny modifying the Log Archive/audit accounts, deny disabling CloudTrail/Config/GuardDuty/Security Hub — these overlap with [Control Tower's preventive controls](https://docs.aws.amazon.com/controltower/latest/userguide/controls.html)):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ProtectAuditAndGuardrailServices",
      "Effect": "Deny",
      "NotAction": [
        "cloudtrail:Describe*",
        "config:Describe*",
        "guardduty:List*",
        "securityhub:Describe*"
      ],
      "Resource": "*",
      "Condition": {
        "StringNotEquals": {
          "aws:PrincipalTag/role": "break-glass-auditor"
        }
      }
    },
    {
      "Sid": "DenyLeavingOrg",
      "Effect": "Deny",
      "Action": "organizations:LeaveOrganization",
      "Resource": "*"
    }
  ]
}
```

- Add an **RCP** to close confused-deputy holes: deny any principal outside the org from assuming your roles, and restrict S3/KMS resource access to org principals. See the [RCP implementation blog](https://aws.amazon.com/blogs/security/effectively-implementing-resource-controls-policies-in-a-multi-account-environment/) for the canonical snippets.

For HIPAA specifically, the clearlist should align with the [HIPAA-eligible services reference](https://aws.amazon.com/compliance/hipaa-eligible-services-reference/) and the BAA: services not covered by the BAA must not touch PHI.

<a name="22"></a>
## 2.2 Region lockdown

Two independent mechanisms, use both:

**A. SCP with `aws:RequestedRegion`** (the documented pattern — [AWS GDPR whitepaper section](https://docs.aws.amazon.com/whitepapers/latest/navigating-gdpr-compliance/defining-boundaries-for-regional-services-access.html)):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "DenyAllOutsideApprovedRegions",
      "Effect": "Deny",
      "NotAction": [
        "cloudfront:*", "iam:*", "route53:*", "budgets:*",
        "waf:*", "support:*", "organizations:*",
        "cur:*", "account:*", "aws-portal:*"
      ],
      "Resource": "*",
      "Condition": {
        "StringNotEquals": {
          "aws:RequestedRegion": ["us-east-1", "us-west-2", "eu-west-1"]
        }
      }
    }
  ]
}
```

The `NotAction` carve-outs are for *global* services whose API home region is us-east-1 or global (CloudFront, IAM, Route 53, WAF, Support, Organizations, CUR) — without them, global-service calls get denied by the region condition. Caveat: `aws:RequestedRegion` governs the region *of the API call*; it does not constrain every downstream data flow (e.g. S3 cross-region replication targets, or a bucket's replication configuration) — pair it with IaC policy (the 1.4.1 Rego rule) and detective checks.

**B. Control Tower region deny guardrail**: the managed preventive control that denies all operations in unapproved Regions (see [Control Tower controls reference](https://docs.aws.amazon.com/controltower/latest/userguide/controls.html) and the [Local Zones data-residency pattern](https://aws.amazon.com/blogs/compute/best-practices-for-managing-data-residency-in-aws-local-zones-using-landing-zone-controls/) for how to reason about region lists including opt-in regions).

<a name="23"></a>
## 2.3 Control Tower as the landing-zone chassis

For a regulated business, building the landing zone by hand is a mistake; Control Tower gives you:

- Account Factory with a vending machine (networking, logging, security baselines pre-wired).
- An organization CloudTrail and a centralized Config recorder into an **Audit/Log Archive account** — the audit evidence store.
- A library of preventive (SCP) and detective (Config) guardrails you enable per OU, each mapped to a control objective. The [Control Tower control reference](https://docs.aws.amazon.com/controltower/latest/userguide/controls.html) is the authoritative list.
- Drift detection on the landing zone itself.

What to enable at minimum (all are preventive or strongly recommended for HIPAA/PCI/FedRAMP): disallow public write to S3 (there is also an RCP variant), disallow root access keys / root MFA requirements, restrict root actions, deny unencrypted EBS/RDS, require MFA, region deny, deny leaving the org, disallow CloudTrail stop, disallow Config rule deletion, EBS encryption by default (also enforceable via [declarative policies](https://aws.amazon.com/blogs/mt/enforcing-enterprise-wide-preventive-controls-with-aws-organizations/)).

<a name="24"></a>
## 2.4 IAM hardening

- **Permission boundaries** ([docs](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html)): every role your developers can create carries a boundary that caps the maximum permissions, so even a mis-granted `AdministratorAccess` inline policy does nothing beyond the boundary. For a regulated business, make the boundary *the* place the service clearlist and deny-wildcard rules live at the IAM layer.
- **Least privilege, no wildcard actions**: deny `*` actions and `Resource: *` in CI-enforced policy checks (IAM Access Analyzer policy validation + a Rego rule over `aws_iam_role_policy` documents). Review with IAM Access Analyzer's unused-permissions analysis.
- **Federate, don't create users**: Identity Center (SSO) for all human access; no long-lived IAM users; access keys only for the rare non-federatable service, with automatic rotation.
- **Session controls**: maximum session duration capped (e.g. 1h), MFA-on-assume (`aws:MultiFactorAuthPresent` on trust policies / Identity Center session policies), source-IP/`aws:PrincipalOrgID` conditions on all sensitive roles, `sts:ExternalId` or `aws:SourceArn`/`aws:SourceAccount` conditions on every cross-service trust policy (plus an RCP for the org-wide version).
- **Break-glass roles**: two-person integrity, CloudTrail alerting on use, credential escrow.
- **Root**: MFA + hardware key, no access keys, no daily use; SCPs restrict root anyway.

<a name="25"></a>
## 2.5 Detective controls

- **AWS Config everywhere** (all regions, org aggregator) with conformance packs per regime: [HIPAA](https://docs.aws.amazon.com/config/latest/developerguide/operational-best-practices-for-hipaa.html), [PCI DSS v4](https://docs.aws.amazon.com/config/latest/developerguide/managed-cpack-pci-dss-v4.html), [FedRAMP](https://docs.aws.amazon.com/config/latest/developerguide/managed-cpack-fedramp-moderate.html) and [FedRAMP Rev. 5 High](https://docs.aws.amazon.com/config/latest/developerguide/managed-cpack-fedramp-r5-high.html), NIST. Conformance packs are deployable org-wide from one template ([conformance packs docs](https://docs.aws.amazon.com/config/latest/developerguide/conformance-packs.html)).
- **Security Hub** with the relevant standards enabled: AWS Foundational Security Best Practices, CIS, PCI DSS, HIPAA, NIST SP 800-53 — control results flow to a central Security Hub administrator account. ([Security Hub standards](https://docs.aws.amazon.com/securityhub/latest/userguide/securityhub-standards.html))
- **GuardDuty** org-wide (S3, EKS, RDS, Lambda, ECR protections on), findings to the Security account.
- **CloudTrail org trail** to the Log Archive account, all regions, management + data events (S3 data events and Lambda invoke for PHI paths), log file validation on, delivered to a KMS-encrypted bucket with Block Public Access and a lifecycle/lock policy (ideally S3 Object Lock in compliance mode for tamper-evidence).
- **IAM Access Analyzer** (org-wide, with the S3 public-access and unused-access analyses).
- **Macie** if PHI/PII detection in S3 is in scope (HIPAA).
- Wire all findings into the SEV pipeline with severity SLAs; in a FedRAMP context, Time-to-Detect for each finding class is a control (SI-4).

<a name="26"></a>
## 2.6 Per-service lockdown (top services)

**S3** — Block Public Access at *account* level for every account (and per bucket); SSE-KMS with CMKs (bucket key on); versioning + Object Lock (compliance mode) for audit-log buckets; no SSE-S3 for regulated data; VPC endpoints (gateway) for private access; TLS-only bucket policy (`aws:SecureTransport` deny); replication only to approved-region buckets.

**EC2** — Account/region-level default EBS encryption with a CMK ([EBS encryption](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/EBSEncryption.html), also enforceable via declarative policy); IMDSv2 required (`aws:Ec2InstanceMetadataStrict`/launch checks and a Config rule); no 0.0.0.0/0 ingress (Control Tower detective control); no public IPs on subnets (network design, not instance-level); snapshots encrypted + not shared publicly; approved AMIs only; instance-type clearlist (Rego 1.4.5 + an SCP Condition on `ec2:RunInstances` via `ec2:InstanceType` is not a condition key — enforce via Rego and Config).

**RDS** — `storage_encrypted = true` with CMK, `copy_tags_to_snapshot`, deletion protection in prod, `performance_insights_enabled`, backup retention ≥ regulated minimum (HIPAA-aligned 35d common practice), no public access (`publicly_accessible = false`, enforced by Config managed rule `rds-instance-public-access-check`), IAM DB auth where supported, automated snapshots copied cross-region *within the approved region list only*.

**IAM** — as 2.4. Nothing in a workload account may edit roles named `aws-*`/`AH-*` (guardrail roles); password policy + no IAM users; permission boundaries mandatory; Access Analyzer on.

**Lambda** — resource policies restricted to the owning account/org (`aws:PrincipalOrgID`); no `lambda:InvokeFunction` from public; env vars encrypted with CMK via `KMSKeyArn`; DLQ + reserved concurrency set for prod; tracing with X-Ray/active; VPC attachment where it touches data stores; code signing enabled for regulated workloads.

**KMS** — customer-managed keys with key policies that: restrict key admins to the security account, scope `kms:Decrypt` ViaService to named services, require `kms:ViaService` + source VPC endpoint conditions for data-plane keys, enable rotation automatically (annual), and CloudTrail data-event logging on KMS `Decrypt`/`DecryptViaService` for PHI access evidence. Deny `kms:ScheduleKeyDeletion` outside the security account via SCP.

**ECR** — repositories private, immutable tags on (`imageTagMutability: IMMUTABLE`), scan-on-push + recursive scanning (Inspector), registry policy denies cross-account pulls outside org, lifecycle policy with the caveat that regulated images may need retention for evidence.

**CloudFront** — Origin Access Control for S3 origins (never public origin buckets); TLS 1.2+ only viewers, security policies TLS1.2_2021; WAF attached (managed rule groups + rate limiting); geographic restrictions where export-control/residency requires (e.g. deny non-approved countries); origin access over TLS only; logging to the central bucket; also note CloudFront is a *global* service — carve it out of region-deny SCPs (see 2.2).

<a name="27"></a>
## 2.7 Compliance mapping

Map by *control objective*, using AWS-maintained mappings as the primary evidence:

| Regime | AWS-native mapping resource | What to cite in your compliance matrix |
|---|---|---|
| **HIPAA** | [HIPAA-eligible services reference](https://aws.amazon.com/compliance/hipaa-eligible-services-reference/), [HIPAA on AWS solution](https://aws.amazon.com/solutions/implementations/compliance-hipaa/), Config pack [Operational Best Practices for HIPAA](https://docs.aws.amazon.com/config/latest/developerguide/operational-best-practices-for-hipaa.html), Security Hub HIPAA standard | BAA coverage per service (drives the clearlist); §164.312 access controls → SCPs/IAM boundaries; audit controls → CloudTrail/Config; integrity → Object Lock, KMS; transmission security → TLS-only policies. |
| **PCI DSS 4.0** | [PCI DSS v4 conformance pack](https://docs.aws.amazon.com/config/latest/developerguide/managed-cpack-pci-dss-v4.html), Security Hub PCI standard, [AWS PCI compliance](https://aws.amazon.com/compliance/pci/) | CDE account isolation (separate OU + dedicated SCP clearlist minimizing in-scope services); Req 2/3 (secure config, stored cardholder data) → encryption rules; Req 8 → Identity Center + MFA; Req 10 (logging) → org CloudTrail with file validation; Req 1 → SG/Network Firewall rules + Rego plan checks. |
| **FedRAMP** | [FedRAMP conformance packs](https://docs.aws.amazon.com/config/latest/developerguide/managed-cpack-fedramp-r5-high.html), [AWS FedRAMP program](https://aws.amazon.com/compliance/fedramp/), GovCloud for High | Region/egress controls; CM/AC/AU families map to SCP+IAM+CloudTower+CloudTrail; continuous monitoring (CA-7) → Security Hub/Config aggregation; RCP confused-deputy closures for AC-3. |
| **NIST 800-53 (Rev. 5)** | NIST-focused Config packs + Security Hub NIST standard; the same conformance-pack mechanism | AC-2/3/6 (least privilege: boundaries, clearlist), AC-4 (region/egress), AU-2/6/9 (CloudTrail, immutability via Object Lock), SC-8 (TLS-only), SC-12 (KMS CMKs), SC-13 (crypto), SI-4 (GuardDuty), CM-2/3/6 (IaC + drift detection). |

The pipeline gate itself maps nicely to **CM-3/CM-5 (change control and access restrictions)** for every regime: a conftest gate with an audit trail is textbook configuration-change-control evidence.

---

<a name="next-steps"></a>
# Recommended next steps

1. **Pick the enforcement stack now, in this order**: Control Tower landing zone (or SRA) with the audit-account baseline → OU structure (Security / Infrastructure / Workloads-Prod / Workloads-NonProd / Sandbox) → region-deny + service-clearlist SCPs + RCP confused-deputy closure → detach `FullAWSAccess` from workload OUs.
2. **Stand up the Rego gate**: `terraform plan` → `terraform show -json` → conftest in CI, with `policy/data/` clearlists (regions, services, instance types, data classifications, tags) as the single data source. Start with the four rules that catch the most: region clearlist, service clearlist, mandatory tags, encryption defaults. Add `conftest verify` policy tests in the same PR.
3. **Run Checkov (or Trivy) in parallel** for the known-bad baseline so the Rego library only has to hold *organization-specific* rules.
4. **Deploy the detective baseline org-wide**: Config aggregator + HIPAA/PCI/FedRAMP conformance packs, Security Hub central account with standards enabled, GuardDuty org-wide with all protections, org CloudTrail to a KMS-encrypted, Object-Lock'd Log Archive bucket.
5. **Encode per-service lockdown as code** (2.6) in the account-vending templates so correctness is inherited, not re-derived; only exceptions flow through the Rego gate.
6. **Build the exception workflow**: a ticket type that (a) proposes the clearlist change as a PR to `policy/data/`, (b) records risk/compliance sign-off, (c) maps to the compliance matrix — this is your evidence trail for every allow-list entry.
7. **Break-glass and audit**: two-person break-glass roles with CloudTrail alerting; quarterly review of the SCPs, RCPs, and clearlists against BAA scope and conformance-pack findings.
8. **Measure**: percent of changes passing the gate first try, mean time-to-detect on Config findings, count of SCP-denied calls (CloudTrail `AccessDenied` by SCP) — trending these tells you whether the clearlist is calibrated or just friction.

---

<a name="sources"></a>
## Sources

**AWS official**
- Service control policies — https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_scps.html
- SCP syntax and examples — https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_scps_examples.html
- SCP full-IAM-language support — https://aws.amazon.com/blogs/security/unlock-new-possibilities-aws-organizations-service-control-policy-now-supports-full-iam-language/
- SCP guardrails blog — https://aws.amazon.com/jp/blogs/security/how-to-use-service-control-policies-to-set-permission-guardrails-across-accounts-in-your-organization/
- Resource control policies (docs) — https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_rcps.html
- RCP announcement — https://aws.amazon.com/blogs/aws/introducing-resource-control-policies-rcps-a-new-authorization-policy/
- RCP multi-account implementation — https://aws.amazon.com/blogs/security/effectively-implementing-resource-controls-policies-in-a-multi-account-environment/
- Control Tower controls — https://docs.aws.amazon.com/controltower/latest/userguide/controls.html
- Control Tower controls (prescriptive guidance) — https://docs.aws.amazon.com/prescriptive-guidance/latest/designing-control-tower-landing-zone/controls.html
- Organizations + SRA security guidance — https://docs.aws.amazon.com/prescriptive-guidance/latest/security-reference-architecture/organizations-security.html
- Enterprise-wide preventive controls (declarative policies) — https://aws.amazon.com/blogs/mt/enforcing-enterprise-wide-preventive-controls-with-aws-organizations/
- Region restriction with aws:RequestedRegion (GDPR whitepaper) — https://docs.aws.amazon.com/whitepapers/latest/navigating-gdpr-compliance/defining-boundaries-for-regional-services-access.html
- Global condition keys — https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html
- Permission boundaries — https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html
- Local Zones data residency pattern — https://aws.amazon.com/blogs/compute/best-practices-for-managing-data-residency-in-aws-local-zones-using-landing-zone-controls/
- OPA as PDP (prescriptive guidance) — https://docs.aws.amazon.com/prescriptive-guidance/latest/saas-multitenant-api-access-authorization/opa.html
- CDK + OPA policy as code — https://aws.amazon.com/blogs/opensource/realize-policy-as-code-with-aws-cloud-development-kit-through-open-policy-agent/
- Cloud governance with policy as code (Custodian/OPA) — https://aws.amazon.com/blogs/opensource/cloud-governance-and-compliance-on-aws-with-policy-as-code/
- Conformance packs — https://docs.aws.amazon.com/config/latest/developerguide/conformance-packs.html
- PCI DSS v4 conformance pack — https://docs.aws.amazon.com/config/latest/developerguide/managed-cpack-pci-dss-v4.html
- FedRAMP Rev.5 High conformance pack — https://docs.aws.amazon.com/config/latest/developerguide/managed-cpack-fedramp-r5-high.html
- Security Hub standards — https://docs.aws.amazon.com/securityhub/latest/userguide/securityhub-standards.html
- HIPAA-eligible services reference — https://aws.amazon.com/compliance/hipaa-eligible-services-reference/
- HIPAA on AWS solution — https://aws.amazon.com/solutions/implementations/compliance-hipaa/
- AWS PCI — https://aws.amazon.com/compliance/pci/ · AWS FedRAMP — https://aws.amazon.com/compliance/fedramp/
- EBS encryption — https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/EBSEncryption.html
- S3 Block Public Access — https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html
- CloudFront private content / OAC — https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/private-content-restricting-access-to-s3.html

**OPA / policy tooling**
- OPA docs — https://www.openpolicyagent.org/docs/latest/
- OPA Terraform page — https://www.openpolicyagent.org/docs/latest/terraform/
- Conftest — https://github.com/open-policy-agent/conftest
- Gatekeeper — https://open-policy-agent.github.io/gatekeeper-website/
- Cloud Custodian — https://cloudcustodian.io/
- Checkov — https://www.checkov.io/ · Trivy — https://trivy.dev/

**Practitioner articles**
- Conftest + Terraform — https://oneuptime.com/blog/post/2026-02-23-how-to-use-conftest-with-terraform-for-policy-testing/view
- Safe Terraform auto-apply with conftest — https://www.bejarano.io/terraform-autoapply/
- Data residency SCP/region/region caveats — https://oneuptime.com/blog/post/2026-09-18-enforce-aws-data-residency-scp-region-iac/view
- Policy-as-code tool comparison — https://www.qovery.com/blog/policy-as-code-tools-control-what-gets-deployed-cloud-accounts
- Terraform policy-as-code guide — https://scalr.com/learning-center/enforcing-policy-as-code-in-terraform-a-comprehensive-guide
- Checkov/IaC scanners guide — https://nhimg.org/checkov-and-iac-scanners-guide
- SCPs, RCPs and audit logging — https://kerneltalks.com/cloud-services/aws-landing-zone-part-2-scps-rcps-and-the-logging-that-holds-up-under-audit/

*Content across cited sources was synthesized and rephrased for this report; snippet-level material is attributed by link.*

---

# Appendix — Candidate milestones for ClearLister's goal

**Baseline (today, 2026-12-02): greenfield.** The workspace contains this one research report and nothing else — no policy repository, no SCP/RCP pack, no pipeline, no AWS sandbox. Every milestone below starts from zero. A real AWS sandbox organization (needed for M5/M6) does not exist yet and will require credentials/permissions from the user.

Six candidate milestones, each checkable as a number or a plain yes/no:

| # | Milestone | Target | Check | Why it proves expertise |
|---|---|---|---|---|
| **M1** | **Lockdown baseline matrix** — one documented per-service lockdown entry (clearlist settings + enforcement mechanism + detective control + compliance citation) for the services that matter to a regulated estate | 12 services covered (S3, EC2, RDS, IAM, Lambda, KMS, ECR, CloudFront, DynamoDB, Secrets Manager, VPC/Network, CloudTrail) | Number (rows with all four columns filled) | Explaining, for each service, *which layer* (SCP/RCP, IaC, runtime) enforces *which* setting is exactly the judgement the goal asks for; research alone does not show it. |
| **M2** | **Tested Rego policy library** — a git repo (`policy/` with Rego rules, `policy/data/` clearlists, `opa test`/`conftest verify` unit tests, README) | 10 policies, each with at least one passing and one failing fixture; `opa test ./…` green | Number (10) + yes/no (test suite green) | Writing rules is easy; a tested library with fixtures shows the policy *works*, not just reads well. It is also the artifact a real platform team would inherit. |
| **M3** | **Working demo pipeline** — a CI workflow (GitHub Actions or equivalent) that runs `terraform plan → terraform show -json → conftest test` on a deliberately non-compliant sample stack | Yes (pipeline exists) + 3 demonstrated violations caught (region, tag, unencrypted RDS) | Yes/no + number (3 distinct deny rules triggered in one run log) | End-to-end enforcement, not snippet knowledge: proof the full toolchain (plan JSON shape, conftest exit codes, gate wiring) actually works. |
| **M4** | **SCP/RCP clearlist pack** — drafted JSON for the layered model: OU service clearlist, region-deny with global carve-outs, guardrail-protection deny, org RCP confused-deputy closure, permission boundary template | 5 policy documents, each linted (e.g. `aws organizations`-compatible JSON schema or equivalent linter) and mapped to the compliance matrix | Number (5) | The AWS-enforced half of the model. Drafting and getting these syntactically right — including the subtle NotAction global carve-outs — is where most teams fail. |
| **M5** | **Compliance mapping table** — control families mapped: control → enforcement artifact (from M1–M4) → AWS evidence source (conformance pack/Config rule/Hub standard) | 20 mapped controls across HIPAA §164.312, PCI DSS 4, NIST 800-53 Rev.5 (AC/AU/CM/SC/SI families) | Number (20) | Turns technical artifacts into the language an auditor speaks; the bridge from "it works" to "it complies." |
| **M6** | **Live sandbox proof** — a real (throwaway) AWS organization: Control Tower landing zone or minimal org + SCP pack applied, one deliberate out-of-policy API call denied by SCP, conformance pack reporting, CloudTrail capturing the denial | Yes (denied-call evidence: CloudTrail event with `AccessDenied` due to SCP, screenshot/log) | Yes/no | The only milestone that proves the *AWS-enforced* layer, not just its paper design. Blocked on AWS credentials/permission from the user. |

Suggested order: M1 → M2 → M3 (all doable greenfield, no AWS access needed) → M4 → M5 → M6. M1 grows naturally out of section 2.6 of this report; M2 out of section 1.4; M4 out of sections 2.1–2.2; M5 out of section 2.7.
