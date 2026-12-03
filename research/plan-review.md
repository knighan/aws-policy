# Plan review — M1–M5 (M6 deferred)

Reviewer: independent (wrote none of the work). Date: 2026-12-02.
Scope: flaws, cross-milestone conflicts, non-CI-lane gaps, errors in the source report the plan leans on.

## (a) Flaws and wrong premises

1. **M4's acceptance is circular with M5.** M4 requires each SCP/RCP doc "mapped to the compliance matrix," but the compliance matrix *is* M5's deliverable, and M5 depends on M4. Either drop the mapping clause from M4's acceptance (matrix columns can be back-filled), or sequence the mapping as an M5-only task. As written, no worker can finish M4's bar.
2. **"5 milestones" is actually 6 (M1–M6).** M6 deferred is fine, but state it; the count mismatch will bite any evaluator counting rows.
3. **M3 will fail at `terraform plan` without AWS credentials.** The AWS provider refuses to plan with no valid credential source unless the demo provider block sets `skip_credentials_validation`, `skip_requesting_account_id`, and `skip_metadata_api_check` (plus a fake `region`). The plan and report's toolchain section never mention this. The M3 sample stack must hard-code these flags or the CI lane dies on step one.
4. **The report's Rego snippets are v0 syntax and break under OPA ≥1.0.** `deny[msg] { ... }` must become `deny contains msg if { ... }` (or the package needs `import rego.v1`). The plan says "opa test green" but inherits snippets that won't parse on current OPA/conftest. Pin the OPA version in M2's README, and budget a rewrite pass, not a copy pass.
5. **M1's 12-service list exceeds the report's coverage.** Section 2.6 covers 8 services (S3, EC2, RDS, IAM, Lambda, KMS, ECR, CloudFront). DynamoDB, Secrets Manager, VPC/network, and CloudTrail have zero report content. M1 is not "grows naturally out of 2.6" for those four — they need fresh research or the rows will be filler.
6. **M2's "10 policies" and M3's "3 distinct denies" are coupled but not linked.** Nothing in the plan guarantees M2's rule set includes the three rules M3's sample stack is designed to trip (region, mandatory tag, unencrypted RDS). Name the three rules in both milestones so the M3 worker doesn't discover M2 shipped a different ten.
7. **Plan-JSON `after` values that are computed-at-apply break rules silently.** `aws_instance.subnet_id` and `kms_key_id` references are frequently `(known after apply)`; the plan JSON `after` omits them, so rules like 1.4.5's approved-subnet check simply never fire — a false *pass*, the worst failure mode for a gate. M2 needs explicit handling (walk `configuration` expressions for references, or scope rules to values knowable at plan time) and a test fixture that proves the unknown-value path.

## (b) Cross-milestone conflicts and handoffs

1. **Three artifacts encode the same service clearlist with no named owner.** M1's matrix (clearlist-settings column), M2's `policy/data/allowed_resource_types.json`, and M4's OU service-clearlist SCP all list approved services. Without one declared source of truth (recommend: M2's data file, with M1/M4 citing it), the three will drift and M5's "control → artifact" mapping will map to whichever version the worker saw.
2. **M2 fixtures vs M3's sample stack: double authoring.** Both milestones produce a non-compliant Terraform/plan-JSON corpus. M3 should consume M2's fixtures (or an M3-owned stack *imported into* M2's test suite), not write a parallel one; otherwise rule and stack drift apart and the "3 violations caught" becomes an integration debugging session.
3. **M2's `policy/data/` and M3's pipeline branch both write repo CI config.** Give M3 sole ownership of `.github/workflows/` (or equivalent) and M2 sole ownership of `policy/` and `policy/test/`.
4. **M5 pulls IDs from M1 rows and M4 docs.** Require M1 and M4 to emit stable identifiers (service name / SCP `Sid`) from day one, or M5 invents a third naming scheme and the mapping table can't be traced.

## (c) Gaps a real platform team hits that no CI lane catches

1. **Nothing validates the AWS-enforced layer at all.** M3 proves the pipeline half; M4's SCPs are paper. With M6 deferred, the plan produces zero evidence that the SCP pack applies, parses, or denies anything. Minimum mitigation inside the current milestones: validate every SCP/RCP JSON against the documented Organizations policy schema offline, and write deny/allow unit expectations ("given this simulated API call, this SCP denies it") as a table in M4's README — explicit untested-in-AWS marker.
2. **The exception workflow has no milestone.** The report's own next-steps #6 (clearlist change as a PR to `policy/data/`, with risk/compliance sign-off) is the evidence trail auditors actually ask for; it's absent from M1–M5. Even one page in M5's deliverable ("how a service gets added to the clearlist") closes it.
3. **The management account is exempt from SCPs and the plan is silent on it.** One row in M1 or one paragraph in M4 should state what covers the management account (nothing org-level does; it's process + break-glass).
4. **Runtime drift is out of scope but the plan never says so.** Console edits, apply-time drift, out-of-pipeline changes — Rego never sees them. The M1 matrix's "detective control" column implies runtime coverage exists; with no AWS account, it doesn't. Mark the column as *designed* controls, not deployed ones.
5. **Break-glass carve-out in the report's guardrail SCP is tag-based** (`aws:PrincipalTag/role != break-glass-auditor`). Any principal able to tag IAM principals can self-award the bypass. Prefer an explicit principal-ARN list from the dedicated audit account. If M4 copies the report snippet, it inherits the hole.
6. **Version pinning.** No milestone pins terraform / provider major / OPA / conftest versions. The plan-JSON shape changes across provider majors (e.g. S3 bucket SSE attributes were restructured in provider v5); M2's fixtures rot silently.

## (d) Errors in the report the plan relies on

1. **`ec2:InstanceType` is a valid condition key** for `ec2:RunInstances`; the report asserts it is not and pushes the check entirely to Rego/Config. The SCP can do more than the report claims. (Still fine to also enforce in Rego.)
2. **RCP service coverage is limited** (at launch: a handful of resource types — S3, KMS, SQS, Secrets Manager, IAM roles/`sts:AssumeRole`-adjacent — not org-wide "every resource"). The report's framing of an "org-wide RCP confused-deputy closure" overstates what an RCP can close; M4's doc must list which services its RCP actually binds.
3. **"Detach `FullAWSAccess` so the allow-list actually binds" is wrong reasoning.** SCPs intersect; with `FullAWSAccess` attached the allow-list still binds. Detaching is hygiene (prevents *removing your SCP* from restoring full access), not a precondition for enforcement. M4 should state the correct reason.
4. **The region-deny `NotAction` carve-out list is incomplete/dated**: missing at least `ce:*`, `health:*`, `route53domains:*`, `shield:*`; and `aws-portal:*` is a retired prefix (billing actions moved to `billing-console`/`account`). M4's region-deny needs a refreshed global-service list, verified against current docs.
5. **1.4.3's KMS rule is broken as written**: `object.get(kms, "constant_value", "")` — in plan-JSON `after`, `kms_key_id` is a plain string, not a `{constant_value}` object, so the rule denies *every* RDS including compliant ones, and never fires when `kms_key_id` is absent (undefined). Rewrite, and test the absent case.
6. **1.4.2's missing-tag check `not tags[tag]`** conflates "key absent" with "value falsy"; `not tags[tag]` also denies a legitimately empty-string value (arguably correct) but misses key-present-value-null. Use `not object.keys(tags)[tag]`-style membership.
7. **"opa-python"** as a Lambda embedding isn't a real distribution (OPA ships as a binary/WASM; Python wraps the client). Minor, but the plan shouldn't cite it as the event-driven runtime.
8. **1.4.1's provider-region fallback** reads `input.configuration.provider_config["aws"]...constant_value` — the key is the provider's *local name*, not necessarily `"aws"`, and region may be a variable, not a constant. Handles only the happy path.

## Verdict

The skeleton is sound: layered model, right milestones, right order, greenfield-realistic. But do not dispatch M3 or M4 before fixing: the M4↔M5 circular acceptance (a-1), the credentials premise in M3 (a-3), the OPA 1.x syntax premise in M2 (a-4), and the unnamed clearlist source-of-truth owner (b-1). (d)'s snippet errors must be fixed *in M2's rules*, not copied from the report. With those four amendments the plan is dispatchable; without them, M3 and M4 finish to bars that can't be met as written.
