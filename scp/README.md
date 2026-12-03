# SCP / RCP Clearlist Pack (M4)

**Status: drafted and offline-linted only. NOT yet tested in a real AWS organization.** Placeholders to replace before attaching: `111122223333` (audit account holding the `OrgBreakGlass` role) and `o-exampleorgid` (your org ID).

| File | Type | Attach at | Sids |
|---|---|---|---|
| `ou-service-clearlist.scp.json` | SCP (allow-list) | Workload OU | `AllowClearlistedServices` |
| `region-deny.scp.json` | SCP (deny) | Org root (or each workload OU) | `DenyOutsideApprovedRegions` |
| `guardrail-protection.scp.json` | SCP (deny) | Org root | `DenyDisableCloudTrail`, `DenyDisableConfig`, `DenyDisableGuardDuty`, `DenyDisableSecurityHub`, `DenyLeaveOrganization`, `DenyAlterOrgPolicies`, `DenyBreakGlassRoleTampering` |
| `org-confused-deputy.rcp.json` | RCP (deny) | Org root (test on one account first) | `EnforceConfusedDeputyProtection`, `EnforceOrgIdentities`, `EnforceTLS` |
| `permission-boundary.template.json` | IAM managed policy (boundary), name `DeveloperBoundary` | Account vending / pipeline, as the boundary on developer-created roles | `AllowDeveloperActions`, `DenyIamPrivilegeEscalation`, `DenyRoleChangesWithoutBoundary`, `DenyRemovingBoundary`, `DenyBoundaryPolicyTampering` |

## Single source of truth
The region list in `region-deny` and the boundary equals `policy/data/allowed_regions.json`. The clearlist namespaces cover everything derived from `policy/data/allowed_resource_types.json` (Terraform type prefix mapped to IAM namespace: `aws_db_*` to `rds`, `aws_vpc`/`subnet`/`security_group`/`instance`/`ebs_volume` to `ec2`, `aws_cloudwatch_log_group` to `logs`, `aws_route53_record` to `route53`, etc.) plus the matrix services not represented there (`cloudfront`, `dynamodb`, `cloudtrail`; see `docs/lockdown-baseline-matrix.md`). `validate.py` fails if either list drifts. The extras `sts` and `tag` are plumbing (role assumption, tagging APIs). CloudWatch metrics/alarms, SNS/SQS and SSM are deliberately NOT cleared; add them through the same reviewed-change process if needed.

## 1. Clearlist reasoning (FullAWSAccess)
SCPs are filters, not grants. For an action to be allowed there must be an explicit Allow at **every level** from the root through each OU to the account, and any Deny anywhere wins ([evaluation doc](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_scps_evaluation.html), scenarios 2, 5 and 7). Levels intersect, so the allow-list binds even though the root still carries `FullAWSAccess`. Keep `FullAWSAccess` on the root.

Why also detach `FullAWSAccess` from the workload OU itself: it is hygiene and fail-closed behaviour, not a precondition for enforcement across levels. If someone detaches the clearlist from an OU that still has `FullAWSAccess`, the OU silently reverts to full access. With `FullAWSAccess` removed from that OU, removing the clearlist leaves the OU with no Allow, so everything is denied. **Caveat:** AWS's text does not spell out how two Allow SCPs attached at the *same* level combine. I believe it is a union, which would make a same-level `FullAWSAccess` cancel the allow-list, so detaching it from the OU also avoids relying on either reading. Unverified in a live org.

## 2. Region deny: global-service carve-outs
Base list: the AWS Control Tower region-deny SCP, [primary-region-deny-policy](https://docs.aws.amazon.com/controltower/latest/controlreference/primary-region-deny-policy.html) (fetched 2026-12-02). Changes versus the research report's dated list: added `ce`, `health`, `route53domains`, `shield`, `billing`, `account`, `payments`, `invoicing`, `consolidatedbilling`, `billingconductor`, `notifications`, `pricing`, `savingsplans`, `tax`, `trustedadvisor`, `sso`, `fms`, `globalaccelerator`, `waf`/`waf-regional`/`wafv2`, `ecr-public`, `networkmanager`, `directconnect`, `config`, `access-analyzer`, `acm`, the Route 53 recovery namespaces, and a few read-only `ec2`/`s3` global calls. `aws-portal:*` is dropped: it is retired and billing moved to `billing`/`account`/`payments`/`invoicing` (AWS's own sample still lists it, harmlessly).

Deliberate differences from AWS's list: `kms:*` is NOT carved out (KMS is regional; a carve-out would allow key use in any region). I also omitted legacy or non-regulated consoles (`a4b`, `chime`, `chatbot`, `devicefarm`, `lightsail`, `quicksight`, `datapipeline`, `iq`, `importexport`, `license-manager`, `activate`, `aws-marketplace*`, `mobileanalytics`, `consoleapp`, `vendor-insights`, and the S3 multi-region-access-point and Storage Lens actions). Add any back if the business uses them. `sts:*` and `config:*` are carved out as in AWS's list; review both (STS global-endpoint compatibility, Config aggregators). I did not copy the `AWSControlTowerExecution` principal exemption; add it if you deploy under Control Tower. The list drifts as AWS adds global services, so re-diff against the doc quarterly. `aws:RequestedRegion` does not constrain downstream data flow (for example replication targets), so pair it with the Rego region rules.

## 3. RCP service coverage
Source: [RCP docs, "List of AWS services that support RCPs"](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_rcps.html), fetched 2026-12-02. The list is long and growing (89 prefixes at fetch time, including s3, sqs, sns, kms, secretsmanager, sts, ecr, dynamodb, logs, cloudfront, events, backup, cognito-idp, opensearch, ebs, elasticfilesystem, wafv2, xray). It does **not** include `iam` (apart from `sts`), `lambda`, `rds` or `ec2` (only `ebs` and `autoscaling`). This RCP binds **only five services: `s3`, `sqs`, `kms`, `secretsmanager`, `sts`**, all verified on the list. RCPs do not apply to the management account's resources, to service-linked-role calls, to AWS managed KMS keys, or to `kms:RetireGrant`. They grant nothing. Custom RCPs here use `Principal: "*"`, `Resource: "*"` and Deny.

- `EnforceConfusedDeputyProtection` denies an AWS service principal acting on behalf of an account (`aws:SourceAccount` present) when `aws:SourceOrgID` is not your org.
- `EnforceOrgIdentities` denies principals outside the org unless the caller is an AWS service or acting via one. **It also denies anonymous/public access** (for example public S3 website buckets) and any third-party/SaaS account role assuming into yours. Add an `aws:PrincipalAccount` exception list before enabling if you have vendors.
- `EnforceTLS` denies non-TLS calls.

The pattern follows AWS's data perimeter RCP examples; I did not diff it line by line (the examples page did not render for my fetch).

## 4. Guardrail break-glass design
Exemption is by explicit `aws:PrincipalArn` (for assumed roles this is the role ARN, not the session), never `aws:PrincipalTag`: a principal that can tag itself can award itself the exemption. Two entries: the audit-account role, and `arn:aws:iam::*:role/OrgBreakGlass` (the role name deployed into each member account, for example by StackSet). Limits:

- A cross-account role session in a member account carries the member account's role ARN, so the audit-account ARN only covers calls made in the account that hosts it. The per-account role covers member accounts.
- The wildcard account means an account admin could create a role with that name. `DenyBreakGlassRoleTampering` blocks changing or deleting an *existing* one except by the audit-account role, but it cannot stop an admin from creating one first. Pre-create the role in every account at vending time and alert on `iam:CreateRole` for that name.
- `DenyLeaveOrganization` has no exemption by design. `DenyAlterOrgPolicies` only has effect in member accounts (for example a delegated administrator for Organizations policies).

## 5. Permission boundary notes
No Allow action contains `*`; actions are enumerated. A boundary grants nothing alone; it intersects with identity policies. `DenyRoleChangesWithoutBoundary` forces any new or changed role boundary to be `DeveloperBoundary` (`iam:PermissionsBoundary` condition). `DenyRemovingBoundary` and `DenyBoundaryPolicyTampering` protect the boundary. Because no `iam` actions are allowed, developer-created roles cannot do IAM at all; the denies are defence in depth. The Allow region condition uses `StringEqualsIfExists` so global-service calls without a region key still pass; the region SCP handles the rest.

## 6. Offline validation
```
cd scp && python3 validate.py | tee evidence/validate.log      # python 3.14.1, stdlib only
```
Per-file checks: valid JSON; `Version` = `2012-10-17`; non-empty `Statement`; unique alphanumeric `Sid`; `Effect` Allow/Deny; exactly one of `Action`/`NotAction`; `Resource` present; **no `Principal` in SCPs**; SCP Allow has no `NotAction`/`Condition`; RCP requires `Principal: "*"`, `Resource: "*"`, Deny only; boundary has no wildcard Allow action; action-string shape; size with whitespace outside quotes stripped (SCP and RCP 5,120; IAM managed policy 6,144; [limits](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_reference_limits.html)). Cross-checks the region and namespace lists against `policy/data/`. Real output is in `evidence/validate.log`: all 5 PASS, largest SCP 2,683 of 5,120 characters, plus a negative self-test showing a bad document is rejected. **This is a structural lint only.** It does not check condition-key validity, action names against the service catalogue, or evaluation behaviour. Run IAM Access Analyzer `validate-policy` before attaching.

## 7. Deny/allow expectation table
**NOT yet tested in a real AWS organization or with the IAM policy simulator.** Hand-derived expectations for a member account in the workload OU with all documents attached; the caller has an IAM allow unless noted.

| Simulated call | Result | Deciding document / Sid | Why |
|---|---|---|---|
| `ec2:RunInstances` in `eu-west-1` | Allowed | clearlist `AllowClearlistedServices` | `ec2` cleared, region approved. Instance type is the Rego rules' job. |
| `ec2:RunInstances` in `eu-central-1` | **Denied** | region-deny `DenyOutsideApprovedRegions` | Not carved out; region not approved. |
| `iam:CreateRole` in `eu-central-1` | Not denied by region SCP | region-deny carve-out `iam:*` | Global service; the boundary still applies. |
| `kms:Encrypt` in `eu-central-1` | **Denied** | region-deny | `kms` deliberately not carved out. |
| `cloudtrail:StopLogging` by a developer role | **Denied** | guardrail `DenyDisableCloudTrail` | Not a break-glass ARN. |
| `cloudtrail:StopLogging` by `role/OrgBreakGlass` | Not denied by the guardrail | exemption in `DenyDisableCloudTrail` | ARN match; CloudTrail still records the call. |
| `organizations:LeaveOrganization` from a member account | **Denied** | guardrail `DenyLeaveOrganization` | No exemption. |
| `organizations:DetachPolicy` by a delegated admin | **Denied** | guardrail `DenyAlterOrgPolicies` | Only the audit-account break-glass role is exempt. |
| `sqs:SendMessage` | **Denied** | clearlist (implicit deny) | `sqs` not on the allow-list. |
| `s3:GetObject` by a principal in another org | **Denied** | RCP `EnforceOrgIdentities` | `aws:PrincipalOrgID` mismatch, not a service principal. |
| `s3:GetObject` by `cloudtrail.amazonaws.com`, `aws:SourceOrgID` = your org | Allowed by the RCP | RCP: no deny statement matches | Service principal, org-sourced. |
| `s3:GetObject` by a service principal with a foreign `aws:SourceAccount`/org | **Denied** | RCP `EnforceConfusedDeputyProtection` | Confused deputy. |
| `s3:GetObject` over plain HTTP | **Denied** | RCP `EnforceTLS` | `aws:SecureTransport` false. |
| `lambda:InvokeFunction` by an external-org principal | Not controlled by the RCP | none in this pack | `lambda` is not RCP-supported; rely on the resource policy and IAM. |
| `iam:CreateUser` by a developer-created role | **Denied** | boundary `DenyIamPrivilegeEscalation` | Explicit deny, and not in the Allow list. |
| `iam:DeleteRolePermissionsBoundary` by such a role | **Denied** | boundary `DenyRemovingBoundary` | Explicit deny. |
| any call by management-account principals | SCPs and RCPs not evaluated | see section 8 | They do not apply there. |

## 8. Management account
SCPs never restrict the management account's users or roles, and RCPs never apply to its resources, so nothing in this pack protects it. Cover it with process, break-glass and detective controls:

- Keep it workload-free (Organizations, billing and Identity Center administration only), with no IAM users or access keys, root under hardware MFA with the credentials in a sealed procedure.
- Reach it through a few named Identity Center roles with short sessions and approval, plus two-person break-glass use and periodic drills.
- Log it: an organization CloudTrail delivering to the Log Archive account (log-file validation, Object Lock), with EventBridge alerts to the security account on any management-account sign-in, root use, `AttachPolicy`/`DetachPolicy`/`LeaveOrganization` and `StopLogging` events. Enable Config, GuardDuty and Security Hub there with the security account as delegated administrator.
- Delegate administration (Organizations policies, GuardDuty, Security Hub, Config) to member accounts so routine work happens where SCPs apply. Review access quarterly.

## Not verified
Real-org behaviour of every document; same-level Allow-SCP combination semantics; condition-key support per action (for example `aws:SourceOrgID` on every cited RCP action); exact match with AWS's canonical RCP example; the full text of the SCP examples page.
