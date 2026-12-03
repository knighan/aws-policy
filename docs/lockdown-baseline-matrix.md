# Lockdown Baseline Matrix — 12 Key AWS Services

**Project:** ClearLister · **Version:** 1.0 (draft) · **Date:** 2026-12-02
**Scope:** Clearlist (allow-list) settings, enforcement layer, detective control, and compliance citation for the 12 services a HIPAA/PCI DSS 4.0/NIST 800-53 Rev.5 regulated multi-account AWS estate cannot ship without.

**How to read this matrix.** Each row names, for one service: what is permitted by default and what is denied (the *clearlist settings*), which mechanism enforces each setting (the *enforcement layer* — SCP/RCP, IaC-time Rego, IAM permission boundary, account-level setting, or Control Tower guardrail, with the exact policy or setting named where applicable), which managed rule/conformance pack/finding detects drift (the *detective control — designed, not deployed*: this estate has no live AWS account yet, so every identifier below is the control as specified, to be deployed when the sandbox lands), and the HIPAA §164.312 / PCI DSS 4.0 / NIST 800-53 Rev.5 control(s) the row satisfies. This matrix extends §2.6 of [the ClearLister research report](../research/aws-rego-clearlisting-report.md) — it deepens it per setting rather than restating it, and maps every setting to a named enforcement and detection artifact.

**Service namespaces.** Each heading carries the stable AWS service namespace (e.g. `dynamodb`, `secretsmanager`, `ec2`) that later SCP-authoring and compliance-mapping workers should use when referencing the service in IAM/SCP Action prefixes and Config rule namespaces. VPC/Network resources live under the `ec2` namespace (the `ec2:*` API family), noted in its heading.

**Clearlist data lives elsewhere.** The approved-service list and allowed-region list are **not** reproduced in this document. They are maintained as data documents in `policy/data/` by the separate Rego library worker (M2). The *clearlist settings* column below describes the policy **intent** — which settings are permitted/denied and at which layer — and defers the actual membership of every allow-list (services, regions, instance types, engine versions, AMI IDs, subnet IDs) to `policy/data/`.

**Conventions.** "CMK" = customer-managed KMS key. "OU" = Organizations organizational unit. Rego rules reference the library built in M2 (package `terraform.security`, data clearlists in `policy/data/`). Config managed-rule identifiers are the AWS-published rule names as deployed by the HIPAA/PCI/NIST conformance packs. All detective controls in this document are **designed, not deployed**.

---

## 1. S3 (`s3`)

### Clearlist settings
- **Account-level S3 Block Public Access (all four switches: `BlockPublicAcls`, `IgnorePublicAcls`, `BlockPublicPolicy`, `RestrictPublicBuckets`) = ON**, applied to every account via the account-vending template and to every bucket via `aws_s3_bucket_public_access_block`. What is denied: any ACL grant to `AllUsers`/`AuthenticatedUsers`, any bucket policy with public principals, any call to `PutBucketAcl`/`PutBucketPolicy` that would make the bucket public. The only permitted access patterns are: IAM principals in-org, VPC-gateway-endpoint-resolved private access, and explicitly approved cross-account within the org (`aws:PrincipalOrgID` condition).
- **SSE-KMS with a CMK only** — `aws_s3_bucket_server_side_encryption_configuration` with `aws:kms` and a named CMK; SSE-S3 (`AES256`) and unencrypted buckets are denied for any bucket holding regulated data. S3 bucket keys ON to reduce KMS cost. TLS-only transport: bucket policy `Deny` with `aws:SecureTransport = false`.
- **Versioning ON + Object Lock (compliance mode) for audit-log buckets**; versioning ON for all others. Lifecycle/retention policies may not delete regulated objects before the compliance minimum. Replication permitted only to buckets in approved regions.
- **Service actions on the clearlist:** `s3:CreateBucket` only in approved regions (Rego region rule), `s3:PutBucket*` via pipeline only, `s3:DeleteBucket` requires an approved destruction ticket. All other S3 actions unrestricted at SCP level (data-plane) but gated by IAM least privilege.

### Enforcement layer
- **Account setting + IaC-time Rego:** Block Public Access is an account-level setting (`aws_s3_account_settings` / Organizations declarative), and the Rego rules `s3_public.rego` (from research §1.4.4) and the encryption rule (§1.4.3) deny any plan that creates a bucket without `aws_s3_bucket_public_access_block` or with `AES256`/no SSE. Exact Terraform resource names are checked at PR time by conftest.
- **SCP:** the OU service-clearlist SCP (research §2.1) lists `s3:*` among allowed services; the region-deny SCP confines `s3:CreateBucket` to `aws:RequestedRegion` ∈ approved. A deny SCP blocks `s3:PutBucketAcl` and any `s3:*` when `aws:SecureTransport` is false.
- **RCP:** the org RCP restricts S3 resource access to org principals — no external account can be granted read/write even by an over-permissive bucket policy (research §2.1 RCP).
- **Control Tower guardrails:** *Disallow public write to S3* (see the S3 entries in the Control Tower controls reference; confirm the current control ID there before deploying).

### Detective control (designed, not deployed)
- Config managed rules: `s3-account-level-public-access-blocks-periodic` (periodic, account BPA), `s3-bucket-public-read-prohibited`, `s3-bucket-public-write-prohibited`, `s3-bucket-server-side-encryption-enabled`, `s3-bucket-ssl-requests-only` (in the [HIPAA](https://docs.aws.amazon.com/config/latest/developerguide/operational-best-practices-for-hipaa.html) and [PCI DSS v4](https://docs.aws.amazon.com/config/latest/developerguide/managed-cpack-pci-dss-v4.html) conformance packs); `s3-bucket-versioning-enabled`, `s3-bucket-default-lock-enabled` (Object Lock), `s3-bucket-logging-enabled`, `s3-bucket-replication-enabled`.
- Security Hub: S3 controls in AWS Foundational Security Best Practices (e.g. `[S3.1] S3 Block Public Access setting should be enabled`, `[S3.2] S3 buckets should prohibit public read access`, `[S3.17] S3 general purpose buckets should be encrypted at rest with AWS KMS keys`), plus GuardDuty S3 Protection findings on anomalous access (e.g. `Discovery:S3/AnomalousBehavior`, `UnauthorizedAccess:S3/TorIPCaller`, `Exfiltration:S3/AnomalousBehavior`).
- Macie for PHI discovery in buckets (HIPAA).

### Compliance citation
- **HIPAA §164.312(a)(1) Access Control** and **(e)(1) Transmission Security** (TLS-only, no public access); **(c)(1) Integrity** (versioning, Object Lock); **(b) Audit Controls** (S3 data events via CloudTrail, access logging).
- **PCI DSS 4.0:** Req 1 (network segmentation — no public exposure of CDE buckets), Req 3 (stored cardholder data encrypted), Req 9.1 / 10 (log integrity — Object Lock), Req 4 (TLS 1.2+ in transit).
- **NIST 800-53 Rev.5:** AC-3 (enforcement), AC-4 (information flow — BPA/org-only), AU-9 (log protection — Object Lock), SC-8 (transmission), SC-13 (crypto at rest), SC-28.

---

## 2. EC2 (`ec2`)

### Clearlist settings
- **EBS default encryption ON at account/region level with a CMK** (also enforceable org-wide via Organizations declarative policy). What is denied: creation of any unencrypted volume or snapshot, and any snapshot shared publicly or cross-account outside org.
- **Instance-type clearlist:** only approved types (e.g. `m5.*`, `r6i.*`, `t3.*` on the data document) may be launched. The `ec2:InstanceType` is not an IAM condition key, so this is enforced by the pipeline Rego rule (research §1.4.5) and by the AMI/vending templates, not by SCP.
- **IMDSv2 required on every launch** (`HttpTokens: required`, `HttpPutResponseHopLimit: 1`); IMDSv1 is denied. Enforced in launch templates and by a deny SCP: `ec2:RunInstances` where `ec2:MetadataHttpTokens != required`.
- **Approved AMIs only** (clearlist of AMI IDs from the platform account); approved subnets only (`data.approved_subnet_ids`); no `0.0.0.0/0` ingress on any security group; no public IPs on subnets/enis in the prod VPC (design-level: `map_public_ip_on_launch = false` + Rego check).
- **No EC2 key pairs in workloads** (SSM Session Manager for host access); no direct SSH/FTP ingress from anywhere (SG rules must reference SGs, prefixes, or approved CIDRs).

### Enforcement layer
- **Account setting + declarative policy:** EBS default encryption is an account-level setting, deployable org-wide via [declarative policies](https://aws.amazon.com/blogs/mt/enforcing-enterprise-wide-preventive-controls-with-aws-organizations/).
- **IaC-time Rego:** instance-type clearlist, approved subnets, IMDSv2, encrypted EBS volumes, SG rule ingress check — each a rule in the library with fixtures.
- **SCP:** deny `ec2:RunInstances` when metadata options are not `required`; deny `ec2:ModifySnapshotAttribute` where `ec2:Add/group` is `all`; deny `ec2:*` outside approved regions. Control Tower preventive control for EBS default encryption.
- **Control Tower guardrails:** *Enable EBS volume encryption by default*, *Disallow EC2 public IP assignment on launch / disallow public write* (detective variant), *Disallow 0.0.0.0/0 inbound rules* (detective).

### Detective control (designed, not deployed)
- Config managed rules: `ec2-ebs-encryption-by-default`, `encrypted-volumes`, `ec2-imdsv2-check`, `ec2-instance-detailed-monitoring-enabled`, `ec2-instances-in-vpc`, `restricted-ssh` (ingress 0.0.0.0/0:22), `vpc-sg-open-only-to-authorized-ports`. Security Hub: `[EC2.1] EBS snapshots not publicly restorable`, `[EC2.6] VPC flow logging enabled`, `[EC2.8] IMDSv2`, plus GuardDuty findings: `Recon:EC2/PortProbeUnprotectedPort`, `Recon:EC2/Portscan`, `UnauthorizedAccess:EC2/MetadataDNSRebind`, `Trojan:EC2/*` (GuardDuty EC2 runtime coverage via its agent).
- VPC Flow Logs → central logging (detects unexpected egress).

### Compliance citation
- **HIPAA §164.312(a)(1)** (access control — no public IPs/SSH), **(d) Integrity** (encrypted volumes), **(e)(1) Transmission** (SG/VPC flow controls).
- **PCI DSS 4.0:** Req 1.3/1.4 (network controls, no direct public access to CDE), Req 2.2 (secure configuration — IMDSv2, hardened AMIs), Req 3 (encrypted storage).
- **NIST 800-53 Rev.5:** CM-6 (configuration settings), CM-7 (least functionality — port/protocol allowlist), SC-13/28 (encryption), SI-4 (GuardDuty/flow-log monitoring), AC-4.

---

## 3. RDS (`rds`)

### Clearlist settings
- `storage_encrypted = true` with a **named CMK** (default `aws/rds` service key denied for regulated databases), `copy_tags_to_snapshot = true`, `deletion_protection = true` in prod, `publicly_accessible = false` always, `performance_insights_enabled = true` (KMS-encrypted), automated backups retention ≥ 35 days (HIPAA-aligned practice), backup window and maintenance windows defined. `multi_az` required for production DBs.
- **Engine/versions clearlist:** only approved major+minor engine versions may be provisioned (e.g. Postgres 16.x current patch set) — kept as data in `policy/data/allowed_rds_engines.json`; upgrades flow through the pipeline only.
- **Access clearlist:** IAM DB authentication (not master-password), only app-role principals, and only over VPC endpoints / private subnets. Master credentials go to Secrets Manager, never in code. No public subnet placement. Snapshots may not be shared or made public outside org; cross-region snapshot copies only within approved regions.
- **Denied:** `rds:DeleteDBInstance` outside the pipeline (deletion-protection), `rds:ModifyDBSnapshotAttribute` public share, engine versions off the clearlist, unencrypted storage, publicly accessible instances.

### Enforcement layer
- **IaC-time Rego:** `rds.rego` denies plans with `storage_encrypted != true`, missing `kms_key_id` CMK, `publicly_accessible = true`, `deletion_protection = false` (prod), or engines off the clearlist (research §1.4.3 pattern).
- **SCP:** deny `rds:CreateDBInstance` unless in approved regions; deny `rds:ModifyDBInstance` that sets `PubliclyAccessible` (SCPs cannot see this attribute — enforced instead by the **Control Tower preventive control** *Deny RDS instances that are publicly accessible* and by Rego); the service clearlist SCP lists `rds:*` among allowed services.
- **Control Tower guardrails:** *Disallow public RDS instances* (preventive), *Disallow unencrypted RDS storage* (preventive), *Enable encryption at rest for RDS* — named controls in the Control Tower controls reference.
- **Account level:** IAM DB auth enabled by parameter (`aws_iam_authentication` on the instance, master password rotated to Secrets Manager on creation).

### Detective control (designed, not deployed)
- Config managed rules: `rds-instance-public-access-check`, `rds-storage-encrypted`, `rds-instance-deletion-protection-enabled`, `db-instance-backup-enabled`, `rds-instance-iam-authentication-enabled`, `rds-multi-az-support`, `rds-enhanced-monitoring-enabled` (several of these live in the [HIPAA conformance pack](https://docs.aws.amazon.com/config/latest/developerguide/operational-best-practices-for-hipaa.html)). Security Hub: `[RDS.1] RDS snapshots should be private`, `[RDS.2] RDS DB instances should prohibit public access`, `[RDS.11] RDS instances should have automatic backups enabled`, `[RDS.10] IAM authentication should be configured for RDS instances`, plus GuardDuty RDS Protection findings (e.g. `CredentialAccess:RDS/AnomalousBehavior.SuccessfulLogin`, `Exfiltration:RDS/AnomalousBehavior`).

### Compliance citation
- **HIPAA §164.312(a)(1) Access Control** (private-only, IAM auth), **(c)(1) Integrity** (multi-AZ, backup), **(d)** (encryption of PHI at rest via CMK), **(e)(1) Transmission** (VPC-only connectivity).
- **PCI DSS 4.0:** Req 3 (stored cardholder data encrypted), Req 8 (IAM auth), Req 10 (Performance Insights/audit logging), Req 12.5.3 (deletion protection as data-retention evidence).
- **NIST 800-53 Rev.5:** AC-3/6, AU-9, SC-13, SC-28, CP-9 (backup), CP-10 (multi-AZ).

---

## 4. IAM (`iam`)

### Clearlist settings
- **Permission boundary on every human- and machine-creatable role** — the boundary contains the service clearlist (only cleared services' actions, no `*` on both action and resource in one statement, no `iam:*` mutations on guardrail roles). The boundary is the IAM-layer cap: a mis-issued `AdministratorAccess` inline policy still cannot exceed it.
- **No IAM users** — human access via Identity Center federation only; access keys only for the rare non-federatable service, auto-rotated. Long-lived key creation denied by SCP (deny `iam:CreateAccessKey` except for an enumerated principal-ARN allow-list of break-glass roles: `aws:PrincipalArn` `StringEquals` against a maintained, reviewed ARN list — never a `PrincipalTag` condition, since a principal that can set its own tags could self-award the carve-out).
- **Trust-policy clearlist:** role trust may only name org principals or approved SAML/OIDC providers, with `aws:PrincipalOrgID` (and `sts:ExternalId` or `aws:SourceAccount`/`aws:SourceArn` for service roles) conditions. No `Principal: "*"` trust, no `aws:PrincipalArn` wildcards without org condition.
- **Session/policy caps:** max session 1h, MFA-on-assume for human roles (`aws:MultiFactorAuthPresent`), deny `sts:AssumeRole` from outside the corporate CIDR for admin roles. Guardrail roles (`aws-*`, `AWSServiceRole*`, Control Tower/AH-* roles) are read-only to workload admins — `iam:UpdateRole`, `iam:DeleteRole`, `iam:AttachRolePolicy` on those paths denied by SCP.
- **Denied:** `iam:CreateUser` (workload OUs), `iam:PutRolePolicy` outside pipeline, boundary removal (`iam:DeleteRolePermissionsBoundary`), root credential use.

### Enforcement layer
- **IAM permission boundary (exact policy):** `PB-ClearList-Workload` (vending-template-managed) — the named policy document whose statement caps actions to the cleared services.
- **SCP:** guardrail-protection deny (research §2.1: deny `organizations:LeaveOrganization`, deny Log Archive/audit-account mutation, deny CloudTrail/Config/GuardDuty/SecurityHub disablement) + deny IAM-user/key creation + `Deny` on `iam:*` for `aws-reserved/sso-account-*` role paths in workload OUs.
- **IaC-time Rego:** `iam.rego` denies any `aws_iam_role`/`aws_iam_role_policy` with wildcard action+resource, a trust policy without `aws:PrincipalOrgID`/source conditions, or a role created without a `permissions_boundary` reference.
- **Account setting:** account password policy (min length 14+, symbol/number/upper/lower, expiry) + account-level `PasswordPolicyV2` where used.

### Detective control (designed, not deployed)
- Config managed rules: `root-account-mfa-enabled`, `iam-root-access-key-check` (a Control Tower mandatory-control mapping was claimed in an earlier draft and could not be verified, so it is omitted), `iam-user-no-policies-check`, `iam-user-mfa-enabled`, `iam-policy-no-statements-with-admin-access`, `access-keys-rotated`, `iam-password-policy` (all in the HIPAA/PCI/NIST conformance packs). **IAM Access Analyzer** org-wide: external/unowned-access findings (e.g. external access to IAM roles, S3/Glue cross-account). Security Hub: `[IAM.1] IAM policies should not allow full "*:*" privileges`, `[IAM.9] root MFA`, `[IAM.22] unused credentials`, `[IAM.17] password expiry`.
- GuardDuty: `CredentialAccess:IAMUser/AnomalousBehavior`, `PrivilegeEscalation:IAMUser/AnomalousBehavior`, `Policy:IAMUser/RootCredentialUsage`.

### Compliance citation
- **HIPAA §164.312(a)(1)** (unique user ID + access control — no shared IAM users), **(a)(2)(iii) Automatic Logoff** (1h sessions), **(b) Audit Controls**, **(c)** (integrity of policy config).
- **PCI DSS 4.0:** Req 7 (least privilege, per-user), Req 8 (MFA, ID via federation, no shared accounts), Req 2.2 (baseline hardening — boundary).
- **NIST 800-53 Rev.5:** AC-2 (account management), AC-2(3) (disable inactive), AC-6 (least privilege — boundary, no `*`), AC-6(10), IA-2/IA-5 (authenticator management), AC-3.

---

## 5. Lambda (`lambda`)

### Clearlist settings
- **Permitted by default:** functions that run in a VPC (private subnets, at least two AZs), use a supported runtime, encrypt environment variables with a CMK (`KMSKeyArn`), enable active X-Ray tracing, carry a dead-letter/on-failure destination and a reserved-concurrency cap for production, and deploy only code that passes a code-signing config (`CodeSigningConfigArn` with `UntrustedArtifactOnDeployment = Enforce`, signing profile from AWS Signer).
- **Denied:** public resource policies (`Principal: "*"` without `aws:PrincipalOrgID`/`AWS:SourceAccount`), Function URLs with `AuthType = NONE`, functions outside a VPC when they touch data stores, deprecated runtimes, unsigned code, and cross-account invoke grants to principals outside the org. S3/SNS invoke permissions must carry `AWS:SourceAccount` (and `AWS:SourceArn`).
- **Condition keys used:** `lambda:VpcIds`, `lambda:SubnetIds`, `lambda:SecurityGroupIds` (require VPC config on `CreateFunction`/`UpdateFunctionConfiguration`), `lambda:FunctionUrlAuthType` (deny `NONE`), `lambda:CodeSigningConfigArn` (require a config), `aws:PrincipalOrgID` in resource policies. Note: `aws:SourceFunctionArn` is a request-context key identifying the calling function; it does not enforce code signing and is not used for that here.

### Enforcement layer
- **SCP (`lambda`):** deny `lambda:CreateFunction` and `lambda:UpdateFunctionConfiguration` when `lambda:VpcIds` is absent (`Null` condition `true`); deny `lambda:CreateFunctionUrlConfig`/`UpdateFunctionUrlConfig` when `lambda:FunctionUrlAuthType = NONE`; deny `lambda:CreateFunction` without `lambda:CodeSigningConfigArn`. Break-glass exceptions use an `aws:PrincipalArn` allow-list, not tags.
- **RCP:** not relied on for Lambda; org-only invocation is enforced in the function resource policy via `aws:PrincipalOrgID` and checked by Rego and Config.
- **IaC-time Rego:** `lambda.rego` denies `aws_lambda_function` without `vpc_config`, `kms_key_arn`, `code_signing_config_arn`, `tracing_config.mode = "Active"`, `dead_letter_config`, or with a runtime outside `data.allowed_lambda_runtimes`; denies `aws_lambda_permission` with `principal = "*"` and no `source_account`/`source_arn`; denies `aws_lambda_function_url` with `authorization_type = "NONE"`.
- **IAM permission boundary:** `PB-ClearList-Workload` omits `lambda:AddPermission` for non-org principals.

### Detective control (designed, not deployed)
- Config managed rules: `lambda-function-public-access-prohibited`, `lambda-inside-vpc`, `lambda-function-settings-check` (runtime list), `lambda-vpc-multi-az-check`, `lambda-function-xray-enabled`, `lambda-dlq-check`, `lambda-concurrency-check`.
- Security Hub: `[Lambda.1]` public access (Critical), `[Lambda.2]` supported runtimes, `[Lambda.3]` in a VPC, `[Lambda.5]` VPC functions in multiple AZs, `[Lambda.7]` X-Ray active tracing.
- GuardDuty Lambda Protection (network activity monitoring) finding types: `Backdoor:Lambda/C&CActivity.B`, `CryptoCurrency:Lambda/BitcoinTool.B`, `Trojan:Lambda/BlackholeTraffic`, `UnauthorizedAccess:Lambda/MaliciousIPCaller.Custom`.
- Sources: [Security Hub Lambda controls](https://docs.aws.amazon.com/securityhub/latest/userguide/lambda-controls.html), [Lambda condition keys](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awslambda.html), [Lambda code signing](https://docs.aws.amazon.com/lambda/latest/dg/configuration-codesigning.html), [GuardDuty Lambda findings](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-types-lambda.html).

### Compliance citation
- **HIPAA §164.312(a)(1)** (access control, no public invoke), **(c)(1)** (integrity via code signing), **(e)(1)** (transmission security, VPC-private paths).
- **PCI DSS 4.0.1:** 1.3.x/1.4.x (network access control), 6.3.2 (inventory/integrity of custom software, code signing), 7.2.1 (least privilege), 12.3.4 (supported software versions).
- **NIST 800-53 Rev.5:** AC-3, AC-4, SC-7, SC-7(3), CM-5, CM-14 (signed components), SI-2, SI-7 (code integrity), CP-10.

---

## 6. KMS (`kms`)

### Clearlist settings
- **Permitted:** customer managed, symmetric keys in approved regions, with automatic rotation on (default period 365 days; the rotation period is configurable from 90 to 2560 days and on-demand rotation is available), an explicit key policy, and aliases following the naming standard.
- **Key policy clearlist:** key administrators (`kms:Create*`, `Describe*`, `Enable*`, `List*`, `Put*`, `Update*`, `Revoke*`, `Disable*`, `Schedule*`, `Cancel*`) limited to the security-account admin role; key users (`kms:Encrypt`, `Decrypt`, `ReEncrypt*`, `GenerateDataKey*`, `DescribeKey`) limited to named workload roles, scoped with `kms:ViaService` (e.g. `s3.<region>.amazonaws.com`, `dynamodb.<region>.amazonaws.com`, `secretsmanager.<region>.amazonaws.com`) and `kms:CallerAccount`; `kms:GrantIsForAWSResource = true` on `CreateGrant` for service-integrated grants; `kms:EncryptionContext:*` keys for PHI-bearing data.
- **Denied:** wildcard key policies (`Principal: "*"` without org/account conditions), external-account principals outside the org, `kms:Decrypt`/`kms:ReEncryptFrom` on `Resource: "*"` in customer policies, asymmetric/imported key material (`kms:KeyOrigin = EXTERNAL`) unless approved, and `kms:ScheduleKeyDeletion` / `kms:DisableKey` / `kms:DeleteImportedKeyMaterial` outside the security-account role (waiting period 30 days, never shortened below the default).

### Enforcement layer
- **SCP (`kms`):** deny `kms:ScheduleKeyDeletion`, `kms:DisableKey`, `kms:DisableKeyRotation`, `kms:PutKeyPolicy` unless `aws:PrincipalArn` matches the enumerated security-account admin role ARNs (principal-ARN allow-list, not tags). Region-deny SCP confines `kms:CreateKey`.
- **RCP:** deny `kms:*` data-plane actions (`Encrypt`, `Decrypt`, `GenerateDataKey*`, `ReEncrypt*`) to principals where `aws:PrincipalOrgID` is not the org and `aws:PrincipalIsAWSService` is false. KMS is among the services RCPs support; confirm the current supported-services list before rollout ([RCP docs](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_rcps.html)).
- **IaC-time Rego:** `kms.rego` denies `aws_kms_key` with `enable_key_rotation != true`, `deletion_window_in_days < 30`, a key policy containing `Principal: "*"` without conditions, or `customer_master_key_spec` outside the symmetric default; denies IAM policies granting `kms:Decrypt` on `*`.
- **IAM permission boundary:** `PB-ClearList-Workload` excludes all KMS key-administration actions.

### Detective control (designed, not deployed)
- Config managed rules: `cmk-backing-key-rotation-enabled`, `kms-cmk-not-scheduled-for-deletion`, `kms-key-policy-no-public-access`, `iam-customer-policy-blocked-kms-actions`, `iam-inline-policy-blocked-kms-actions`.
- Security Hub: `[KMS.1]` customer policies without broad decrypt, `[KMS.2]` inline policies without broad decrypt, `[KMS.3]` keys not scheduled for deletion (Critical), `[KMS.4]` rotation enabled, `[KMS.5]` keys not publicly accessible (Critical).
- CloudTrail records KMS cryptographic operations (`Decrypt`, `Encrypt`, `GenerateDataKey`) and key administration as management events; alarm on `ScheduleKeyDeletion`, `DisableKey`, `PutKeyPolicy` via CloudWatch metric filters. IAM Access Analyzer flags external access to keys. GuardDuty surfaces anomalous KMS use through its IAM anomaly findings (e.g. `Stealth:IAMUser/CloudTrailLoggingDisabled` is separate; KMS misuse appears as `Impact`/`Discovery` IAM findings).
- Sources: [Security Hub KMS controls](https://docs.aws.amazon.com/securityhub/latest/userguide/kms-controls.html), [KMS condition keys](https://docs.aws.amazon.com/kms/latest/developerguide/policy-conditions.html), [KMS key rotation](https://docs.aws.amazon.com/kms/latest/developerguide/rotate-keys.html), [KMS and CloudTrail](https://docs.aws.amazon.com/kms/latest/developerguide/logging-using-cloudtrail.html).

### Compliance citation
- **HIPAA §164.312(a)(2)(iv)** (encryption and decryption), **(b)** (audit of key use), **(c)(1)** (integrity).
- **PCI DSS 4.0.1:** 3.6.1/3.6.1.x (protect keys used for stored account data), 3.7.1–3.7.4 (key management lifecycle, rotation per cryptoperiod), 3.7.4 specifically cited by `[KMS.4]`.
- **NIST 800-53 Rev.5:** SC-12 and SC-12(2) (key establishment and management), SC-13 (cryptographic protection), SC-28/SC-28(1) (protection at rest), AC-6(3), AU-2 (key-use logging).

---

## 7. ECR (`ecr`)

### Clearlist settings
- **Permitted:** private repositories only, `imageTagMutability = IMMUTABLE`, scan on push (basic) or continuous enhanced scanning through Amazon Inspector, encryption with a customer managed KMS key (`encryptionConfiguration.encryptionType = KMS`, set at creation and not changeable afterwards), at least one lifecycle policy, and a repository policy limited to org principals (`aws:PrincipalOrgID`).
- **Denied:** Amazon ECR Public (`ecr-public:*`) in regulated accounts, mutable tags, repositories encrypted with default AES-256 for regulated workloads, repository policies with `Principal: "*"`, cross-account pull from outside the org, pull-through cache rules to unapproved upstream registries, and images deployed without a clean scan result. Lifecycle rules must retain images referenced by production deployments and any image retained as audit evidence; expiry rules apply to untagged and non-production images only.
- **Network:** interface endpoints `com.amazonaws.<region>.ecr.api` and `ecr.dkr`, plus the S3 gateway endpoint (image layers are served from S3), so pulls stay private.

### Enforcement layer
- **SCP (`ecr`, `ecr-public`):** deny `ecr-public:*`; deny `ecr:CreateRepository` outside approved regions; deny `ecr:PutImageTagMutability` and `ecr:DeleteRepository` except for the pipeline role ARNs; deny `ecr:CreatePullThroughCacheRule` except the platform account.
- **RCP:** restrict ECR repository access to org principals (confirm ECR is in the RCP supported-services list for your Organizations release before relying on it; the repository policy is the fallback).
- **IaC-time Rego:** `ecr.rego` denies `aws_ecr_repository` with `image_tag_mutability != "IMMUTABLE"`, `image_scanning_configuration.scan_on_push != true`, `encryption_configuration.encryption_type != "KMS"` or a missing `kms_key`; requires an `aws_ecr_lifecycle_policy` sibling; denies `aws_ecr_repository_policy` containing `"Principal": "*"`; denies `aws_ecrpublic_repository`.
- **Registry-level setting:** enhanced scanning (`aws_ecr_registry_scanning_configuration`, `scan_type = ENHANCED`) at registry level.

### Detective control (designed, not deployed)
- Config managed rules: `ecr-private-image-scanning-enabled`, `ecr-private-tag-immutability-enabled`, `ecr-private-lifecycle-policy-configured`, `ecr-repository-cmk-encryption-enabled` (parameter `kmsKeyArns`).
- Security Hub: `[ECR.1]` image scanning configured (High), `[ECR.2]` tag immutability, `[ECR.3]` lifecycle policy, `[ECR.5]` repositories encrypted with customer managed keys.
- Amazon Inspector (ECR scanning) findings for package and OS vulnerabilities feed Security Hub; GuardDuty has no ECR-specific image finding, but its runtime monitoring covers containers pulled from ECR once running.
- Sources: [Security Hub ECR controls](https://docs.aws.amazon.com/securityhub/latest/userguide/ecr-controls.html), [ECR tag mutability](https://docs.aws.amazon.com/AmazonECR/latest/userguide/image-tag-mutability.html), [ECR encryption at rest](https://docs.aws.amazon.com/AmazonECR/latest/userguide/encryption-at-rest.html), [ECR image scanning](https://docs.aws.amazon.com/AmazonECR/latest/userguide/image-scanning.html).

### Compliance citation
- **HIPAA §164.312(c)(1)** (integrity of images), **(a)(1)** (access control), **(a)(2)(iv)** (encryption).
- **PCI DSS 4.0.1:** 6.2.3/6.2.4 (code and vulnerability review, cited by `[ECR.1]`), 6.3.3 (patching known vulnerabilities), 2.2 (hardened configuration), 3.5 (protect stored data).
- **NIST 800-53 Rev.5:** RA-5 (vulnerability scanning), CM-2, CM-8(1) (baseline and inventory, tag immutability), SC-12(2), SC-13, SC-28, SC-28(1) (CMK encryption), SI-7(6), AU-9.

---

## 8. CloudFront (`cloudfront`)

### Clearlist settings
- **Permitted:** distributions with S3 origins reached only through **Origin Access Control (OAC)**, not the legacy Origin Access Identity (OAI; OAC supports SSE-KMS buckets, SigV4 and POST in all regions, which OAI does not), viewer protocol policy `redirect-to-https` or `https-only`, custom origins with `OriginProtocolPolicy = https-only`, a custom ACM certificate (in `us-east-1`) served by SNI, a minimum viewer TLS security policy of `TLSv1.2_2021` or newer, an AWS WAF web ACL (managed rule groups plus rate-based rule), standard logging or real-time logs to the central log bucket, and geo restriction (allow-list of countries) where residency or export controls require it.
- **Denied:** `allow-all` viewer protocol policy, `http-only` origin policy, `SSLv3` in `OriginSslProtocols`, the default `*.cloudfront.net` certificate in production, public S3 website-endpoint origins, origins pointing at non-existent buckets (subdomain-takeover risk), distributions without WAF, and OAI for new distributions. Field-level encryption (`FieldLevelEncryptionId`) is required for any form field carrying cardholder data.
- **Global-service note:** CloudFront is global; carve `cloudfront:*` out of the region-deny SCP via `NotAction` (see report §2.2). The list of approved regions is held in `policy/data/`.

### Enforcement layer
- **SCP (`cloudfront`):** limit `cloudfront:CreateDistribution`/`UpdateDistribution`/`CreateOriginAccessControl` to the edge/network account roles (`aws:PrincipalArn` allow-list); deny `cloudfront:CreateCloudFrontOriginAccessIdentity`.
- **RCP / bucket policy:** S3 origin bucket policy grants `s3:GetObject` only to `cloudfront.amazonaws.com` with `AWS:SourceArn` equal to the distribution ARN, so no other distribution or direct access works.
- **IaC-time Rego:** `cloudfront.rego` denies `aws_cloudfront_distribution` with `default_cache_behavior.viewer_protocol_policy = "allow-all"`, `viewer_certificate.cloudfront_default_certificate = true`, `viewer_certificate.minimum_protocol_version` below `TLSv1.2_2021`, empty `web_acl_id`, missing `logging_config`, custom `origin_protocol_policy` other than `https-only`, S3 origin without `origin_access_control_id`; denies `aws_cloudfront_origin_access_identity`.
- **AWS WAF:** the web ACL is the runtime layer (managed rule groups, rate limiting); association is validated by Rego and Config.

### Detective control (designed, not deployed)
- Config managed rules: `cloudfront-viewer-policy-https`, `cloudfront-traffic-to-origin-encrypted`, `cloudfront-no-deprecated-ssl-protocols`, `cloudfront-associated-with-waf`, `cloudfront-accesslogs-enabled`, `cloudfront-s3-origin-access-control-enabled`, `cloudfront-s3-origin-non-existent-bucket`, `cloudfront-default-root-object-configured`, `cloudfront-sni-enabled`, `cloudfront-custom-ssl-certificate`.
- Security Hub: `[CloudFront.1]` default root object (High), `[CloudFront.3]` encryption in transit, `[CloudFront.5]` logging, `[CloudFront.6]` WAF enabled, `[CloudFront.7]` custom certificate, `[CloudFront.8]` SNI, `[CloudFront.9]` encrypted traffic to custom origins, `[CloudFront.10]` no deprecated SSL protocols, `[CloudFront.12]` no non-existent S3 origins (High), `[CloudFront.13]` origin access control.
- WAF logs and CloudFront logs go to the log archive; GuardDuty does not evaluate CloudFront directly.
- Sources: [Security Hub CloudFront controls](https://docs.aws.amazon.com/securityhub/latest/userguide/cloudfront-controls.html), [Restricting access to an S3 origin](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/private-content-restricting-access-to-s3.html), [Supported viewer protocols and ciphers](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/secure-connections-supported-viewer-protocols-ciphers.html).

### Compliance citation
- **HIPAA §164.312(e)(1)/(e)(2)(i)** (transmission security, integrity during transmission), **(a)(1)** (access control, OAC), **(b)** (access logs).
- **PCI DSS 4.0.1:** 4.2.1 (strong cryptography in transit, cited by `[CloudFront.3/9/10]`), 6.4.2 (automated web-attack protection, WAF, cited by `[CloudFront.6]`), 2.2.6 (secure system parameters), 10.4.2 (log review, cited by `[CloudFront.5]`), 3.5 (field-level encryption of PAN).
- **NIST 800-53 Rev.5:** SC-8, SC-8(1), SC-13, SC-23, SC-7(4), AC-4, AC-4(21), AU-2, AU-12, CM-2.

---

## 9. DynamoDB (`dynamodb`)

### Clearlist settings
- **CMK encryption at rest required** — DynamoDB tables default to an AWS-owned key; a regulated estate must set `SSESpecification.SSEEnabled=true`, `SSEType=KMS`, and a named `KMSMasterKeyArn`. Because there is no IAM condition key that reads a table's SSE type at API-call time, the control point is a **KMS key policy**: the CMK's policy restricts `kms:GenerateDataKey`/`kms:Decrypt` to `kms:ViaService = dynamodb.<region>.amazonaws.com` for the owning account only — no other key is usable to encrypt a table in that account (source: [DynamoDB encryption at rest](https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/EncryptionAtRest.html)).
- **Point-in-time recovery (PITR) = ON**: `UpdateContinuousBackups` with `PointInTimeRecoveryEnabled=true`; default is off. Required for regulated workloads. CloudFormation attribute: `PointInTimeRecoverySpecification.PointInTimeRecoveryEnabled: true`.
- **Deletion protection = ON in production**: `DeletionProtectionEnabled=true` on the table; default off. Deny `dynamodb:DeleteTable` via SCP and deny `dynamodb:UpdateTable` that would set `DeletionProtectionEnabled=false`, except for principals on an enumerated `aws:PrincipalArn` allow-list (break-glass roles only; ARN-based, not tag-based).
- **VPC endpoint access only**: DynamoDB exposes a **gateway endpoint** (`com.amazonaws.<region>.dynamodb`) and an **interface endpoint** (PrivateLink). Gateway endpoint is free and route-table-based; it cannot be reached through Transit Gateway or cross-region peering — use the interface endpoint for those paths. Enforce by attaching an endpoint policy that restricts `dynamodb:*` to the account/org, and use `aws:SourceVpce` in IAM policies to prevent off-endpoint access. Gateway endpoints for S3 and DynamoDB are the only two gateway-type VPC endpoints; all others are interface (source: [gateway endpoints](https://docs.aws.amazon.com/vpc/latest/privatelink/gateway-endpoints.html)).
- **Table resource policies** (GA Nov 2024, `PutResourcePolicy`): restrict cross-account access with `aws:PrincipalOrgID` condition. DynamoDB has no "public" toggle — access is IAM+resource-policy only; there is nothing to block equivalent to S3's BPA.
- **IAM condition keys for item/attribute access**: `dynamodb:LeadingKeys` (partition key), `dynamodb:Attributes`, `dynamodb:Select` — use in IAM policies to scope app-role access to specific tables/items without wildcard `dynamodb:*`.
- **What is denied by default**: PITR, deletion protection, CMK (AWS-owned key is the default); all API access requires an explicit IAM grant.

### Enforcement layer
- **IaC-time Rego:** deny any `aws_dynamodb_table` without `server_side_encryption { enabled = true, kms_key_arn = var.cmk_arn }`, missing `point_in_time_recovery { enabled = true }`, and `deletion_protection_enabled = false`; fixture-tested in the M2 policy library.
- **SCP / KMS key policy:** deny `dynamodb:DeleteTable` org-wide except the pipeline role; KMS key policy enforces CMK usage via `kms:ViaService`. No IAM condition key exists to enforce CMK at the `dynamodb:CreateTable` call, so the KMS channel is the enforcement point.
- **Control Tower:** no specific DynamoDB preventive guardrail; use the Config auto-remediation pattern (SSM document to re-enable PITR/deletion-protection on noncompliant tables).

### Detective control (designed, not deployed)
- Config managed rules (verified against [AWS managed rules list](https://docs.aws.amazon.com/config/latest/developerguide/managed-rules-by-aws-config.html)): `dynamodb-table-encrypted-kms` (parameter `kmsKeyArns` — only this rule enforces *which* key, not just any KMS key), `dynamodb-table-encryption-enabled`, `dynamodb-pitr-enabled`, `dynamodb-table-deletion-protection-enabled`, `dynamodb-autoscaling-enabled`, `dynamodb-resources-protected-by-backup-plan`.
- Security Hub (FSBP, verified at [Security Hub DynamoDB controls](https://docs.aws.amazon.com/securityhub/latest/userguide/dynamodb-controls.html)): `[DynamoDB.1]` auto-scaling, `[DynamoDB.2]` PITR (→ NIST CP-9, CP-10), `[DynamoDB.4]` backup plan, `[DynamoDB.6]` deletion protection (→ NIST CM-2, CA-9(1)), `[DynamoDB.3]`/`[DynamoDB.7]` DAX at-rest/in-transit encryption.
- GuardDuty: no DynamoDB-specific finding type; API anomalies surface as `CredentialAccess:IAMUser/AnomalousBehavior` from CloudTrail data events (requires data-event logging on the table ARN to be enabled in the org trail).

### Compliance citation
- **HIPAA §164.312(a)(2)(iv)** (encryption mechanism), **(a)(1)** (access control — IAM+resource policy), **(c)(1)** (integrity — PITR, deletion protection), **(e)(2)(ii)** (encryption in transit — HTTPS + KMS).
- **PCI DSS 4.0.1:** 3.5/3.6 (cryptographic protection and key management for stored cardholder data), 3.7.8/3.7.9 (key-use limitations), 12.10.4 (incident-response logs preserved — PITR/backup).
- **NIST 800-53 Rev.5:** SC-13, SC-28, SC-28(1) (encryption at rest), CP-9, CP-10 (PITR/backup/recovery), CM-2 (deletion protection as baseline enforcement), AC-3, AC-4 (access and information-flow enforcement via IAM and resource policy).

---

## 10. Secrets Manager (`secretsmanager`)

### Clearlist settings
- **Automatic rotation required**: rotation defaults OFF; must be explicitly enabled per secret (`RotationEnabled=true`, `RotationRules.ScheduleExpression`, `RotationLambdaARN`). PCI DSS 8.6.3 requires a periodic rotation schedule ≤ 365 days (90-day window is Security Hub's default parameter). The `RotateImmediately` flag should be true on creation so the first rotation fires before the secret is used.
- **Customer-managed KMS key**: the default encryption uses `aws/secretsmanager` (AWS-managed key), which cannot be scoped by key policy. A CMK is required for regulated secrets — set `KmsKeyId` at creation (`aws_secretsmanager_secret.kms_key_id`). The CMK's key policy must restrict `kms:GenerateDataKey`/`kms:Decrypt` to `aws:PrincipalOrgID` + `kms:ViaService = secretsmanager.<region>.amazonaws.com`.
- **Resource-based policy (org-only access)**: attach a `PutResourcePolicy` with an explicit `Deny` on `secretsmanager:GetSecretValue`/`BatchGetSecretValue` where `aws:PrincipalOrgID ≠ o-xxxxxxxx` (and a `aws:PrincipalIsAWSService: true` carve-out for service-to-service calls). Cross-account access denied unless the account is in the org. The resource policy is in addition to, not a replacement for, IAM identity policies.
- **VPC endpoint (interface)**: `com.amazonaws.<region>.secretsmanager` (PrivateLink, ENI-based, paid). Enforce endpoint-only by scoping the endpoint policy to allowed actions (`secretsmanager:GetSecretValue`, `DescribeSecret`, `CreateSecret`, `PutSecretValue`) and adding `aws:SourceVpce` condition to the KMS key policy. There is no gateway endpoint for Secrets Manager.
- **Denied by default**: rotation, CMK, resource policy, VPC endpoint restriction; `secretsmanager:GetSecretValue` requires both IAM permission and KMS decrypt (two separate authZ checks).

### Enforcement layer
- **IaC-time Rego:** deny `aws_secretsmanager_secret` without `kms_key_id` referencing a CMK; deny `aws_secretsmanager_secret_rotation` absent or with `rotation_rules.automatically_after_days > 90`. Rego rule `secretsmanager.rego` checks the resource and rotation sibling resource in the same plan.
- **Config rule `secretsmanager-using-cmk`** (source: [AWS docs](https://docs.aws.amazon.com/config/latest/developerguide/secretsmanager-using-cmk.html)) is the detection-side enforcer; use with Config auto-remediation to close the loop.
- **SCP:** `secretsmanager:KmsKeyId` is a documented Secrets Manager condition key ([Service Authorization Reference](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awssecretsmanager.html)), so an SCP or IAM deny on `secretsmanager:CreateSecret` can require a CMK. Correction: an earlier draft said this was not expressible. Untested in a live org; the IaC layer (Rego) and Config still enforce it before and after deployment.
- **KMS key policy:** the actual runtime enforcement point for CMK — no call that bypasses the key can decrypt the secret.

### Detective control (designed, not deployed)
- Config managed rules (verified at [Secrets Manager Config rules](https://docs.aws.amazon.com/secretsmanager/latest/userguide/configuring-awsconfig-rules.html)): `secretsmanager-rotation-enabled-check` (parameter `maximumAllowedRotationFrequency`), `secretsmanager-scheduled-rotation-success-check`, `secretsmanager-secret-periodic-rotation` (parameter `maxDaysSinceRotation`, default 90), `secretsmanager-secret-unused` (parameter `unusedForDays`, default 90), `secretsmanager-using-cmk`.
- Security Hub (verified at [Security Hub Secrets Manager controls](https://docs.aws.amazon.com/securityhub/latest/userguide/secretsmanager-controls.html)): `[SecretsManager.1]` rotation enabled (→ PCI 8.6.3, NIST AC-2(1)), `[SecretsManager.2]` rotation success, `[SecretsManager.3]` unused secrets (→ NIST AC-2(3), AC-3(15)), `[SecretsManager.4]` rotation within N days, `[SecretsManager.5]` tagging.
- GuardDuty: `CredentialAccess:IAMUser/AnomalousBehavior` fires on `GetSecretValue`/`BatchGetSecretValue` bursts anomalous to the principal's baseline (see [IAM finding types](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-types-iam.html)).

### Compliance citation
- **HIPAA §164.312(a)(1)** (access control — resource policy + CMK two-factor authZ), **(d)** (person or entity authentication — secrets as authentication tokens), **(e)(2)(ii)** (encryption in transit and at rest via CMK).
- **PCI DSS 4.0.1:** 8.6.3 (rotation schedule for non-interactive accounts), 8.3.9 (credential lifecycle management), 3.5/3.6 (key management for stored cryptographic material).
- **NIST 800-53 Rev.5:** AC-2(1), AC-3(15), IA-5(1) (CMK as credential encryption, automatic rotation — as published per control on the Security Hub SecretsManager page), SC-13, SC-28 (CMK at rest).

---

## 11. VPC / Network (`ec2` namespace)

### Clearlist settings
- **Flow Logs mandatory on every VPC** — not enabled by default; must be explicitly created with `ALL` traffic, destination S3 (with a bucket policy restricting `PutObject` to `delivery.logs.amazonaws.com` as `aws:SourceArn`) or CloudWatch Logs, aggregation interval 60 seconds. Flow logs are retained as long as the account's compliance minimum. What is denied: `ec2:DeleteFlowLogs` outside the network account (SCP); no VPC may be provisioned without a corresponding flow-log resource (Rego check).
- **Security groups: allowlist-only ingress rules** — no `0.0.0.0/0` or `::/0` for any port, and no rules covering high-risk ports (22, 3389, 1521, 3306, 5432) from any IP. Rules reference named security groups, managed prefix lists, or explicitly approved CIDRs. The default security group must have all rules removed (or the default SG may never be assigned to any resource — enforced by Config rule and IaC policy). SCP cannot inspect CIDR values; enforcement is IaC Rego + Config auto-remediation.
- **NACLs: replace the default NACL** — the default NACL allows all traffic in/out; replace with explicit allow rules for required traffic and an implicit deny-all. The default NACL may not remain attached to any production subnet.
- **VPC endpoints required for all AWS service traffic** — no traffic to AWS service APIs may traverse the public internet from regulated workload subnets. Gateway endpoints (S3: `com.amazonaws.<region>.s3`, DynamoDB: `com.amazonaws.<region>.dynamodb`) are free and route-table-based; interface endpoints (PrivateLink, ENI-based, billable per endpoint and GB) cover all other services (Secrets Manager, KMS, ECR, CloudWatch Logs, SSM, STS, etc.). Endpoint policy restricts each endpoint to the owning account/org. Gateway endpoints are the only two gateway-type VPC endpoints in AWS; all others are interface type.
- **Transit Gateway controls**: `AutoAcceptSharedAttachments` = `disable` on every TGW; `ec2:AcceptTransitGatewayVpcAttachment` and `ec2:AssociateTransitGatewayRouteTable` are denied outside the network account (SCP). No VPC peering between unrelated OUs without network-account approval.
- **No public IP assignment by default**: `MapPublicIpOnLaunch = false` on all production subnets; launch-template attribute `AssociatePublicIpAddress = false`. EC2 ENI source/destination check must stay enabled except for explicitly approved NAT/appliance instances.

### Enforcement layer
- **IaC-time Rego:** `network.rego` denies plans that create a VPC without a `aws_flow_log` sibling, any SG with `0.0.0.0/0` or `::/0` ingress, any subnet with `map_public_ip_on_launch = true`, or any launch template with `associate_public_ip_address = true`. Endpoint presence for each required service is validated against `data.required_vpc_endpoints`.
- **SCP:** deny `ec2:DeleteFlowLogs`; deny `ec2:AuthorizeSecurityGroupIngress` is not inspectable by SCP (no condition key for CIDR values), so this falls to the pipeline and Config remediation; deny `ec2:AcceptTransitGatewayVpcAttachment` outside the network account.
- **Control Tower guardrails:** *Enable VPC flow logging in CloudWatch Logs* (detective Control Tower guardrail), *Disallow 0.0.0.0/0 inbound to SGs for administrative ports* (detective), *Disallow creation of default VPC*, plus the region-deny SCP that covers network resource creation outside approved regions.

### Detective control (designed, not deployed)
- Config managed rules (verified at [AWS managed rules list](https://docs.aws.amazon.com/config/latest/developerguide/managed-rules-by-aws-config.html)): `vpc-flow-logs-enabled`, `restricted-ssh` (SG: 0.0.0.0/0 on port 22), `restricted-common-ports`, `vpc-sg-open-only-to-authorized-ports`, `nacl-no-unrestricted-ssh-rdp`, `ec2-transit-gateway-auto-vpc-attach-disabled`, `ec2-launch-template-public-ip-disabled`, `ec2-enis-source-destination-check-enabled`.
- Security Hub (verified at [Security Hub EC2 controls](https://docs.aws.amazon.com/securityhub/latest/userguide/ec2-controls.html)): `[EC2.18]` SGs open only to authorized ports (→ NIST AC-4, SC-7, SC-7(5)), `[EC2.19]` high-risk open ports, `[EC2.21]` NACL open to 0.0.0.0/0 on 22/3389 (→ PCI DSS v4.0.1 1.3.1), `[EC2.23]` TGW auto-accept disabled, `[EC2.25]` public IPs in launch templates (→ PCI 1.4.4), `[EC2.180]` source/destination check. No FSBP control for VPC flow logs — use the Config rule `vpc-flow-logs-enabled` and the Control Tower detective guardrail.
- GuardDuty (EC2 network findings, verified at [GuardDuty EC2 findings](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-types-ec2.html)): `UnauthorizedAccess:EC2/SSHBruteForce`, `UnauthorizedAccess:EC2/RDPBruteForce`, `UnauthorizedAccess:EC2/TorClient`, `UnauthorizedAccess:EC2/TorRelay`, `Recon:EC2/PortProbeUnprotectedPort`, `Behavior:EC2/NetworkPortUnusual`.

### Compliance citation
- **HIPAA §164.312(a)(1)** (access control via SG/NACL allowlists), **(e)(1)/(2)** (transmission security — no public internet paths, TLS-only service endpoints).
- **PCI DSS 4.0.1:** 1.3.1 (NACLs restrict inbound to only required traffic — EC2.21), 1.4.4 (no public IPs on CDE systems — EC2.25), 1.2 (network documentation — flow logs), 10.x (flow-log retention for audit evidence).
- **NIST 800-53 Rev.5:** SC-7 (boundary protection), SC-7(3) (access points), SC-7(4) (external networks), SC-7(5) (deny by default), SC-7(11) (restrict inbound traffic), AC-4 (information flow), AC-4(21) (physical/logical separation), CM-2 (baseline config — NACL/SG rules), CA-9(1) (internal connections).

---

## 12. CloudTrail (`cloudtrail`)

### Clearlist settings
- **Organization trail (single trail per org, managed-account owned)** — created only from the management or delegated-administrator account; applies to all existing and future accounts in all regions. What is denied: `cloudtrail:DeleteTrail`, `cloudtrail:StopLogging`, `cloudtrail:UpdateTrail` by any principal outside the log-archive/audit account (SCP deny with an `aws:PrincipalArn` `StringEquals` allow-list of the log-archive admin role ARNs — not a tag condition, which a sufficiently privileged principal could self-award). An org trail cannot be deleted or stopped from member accounts regardless of their IAM permissions (source: [Creating an org trail](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/creating-trail-organization.html)).
- **Data events explicitly added** — management events (read + write) are on by default; **data events (S3 object, Lambda invocation, DynamoDB item-level) are OFF by default** and must be explicitly configured with `DataResources` ARNs (or `Resources: [{Type: "AWS::S3::Object", Values: ["arn:aws:s3:::"]}]` for all S3). For a regulated estate at minimum: S3 data events on the CloudTrail log bucket (tamper evidence), plus Lambda/DynamoDB data events on PHI-touching paths. Data events cost $0.10/100k.
- **Log file validation = ON**: `EnableLogFileValidation = true` — CloudTrail creates a digest file every hour signed with SHA-256; the digest can be validated offline to prove no log tampering. This is a PCI 10.3.2 and NIST SI-7 requirement.
- **KMS encryption of log files**: `KmsKeyId` must be set on the trail; default is SSE-S3 (not KMS). The CMK's key policy must allow `cloudtrail.amazonaws.com` as a service principal with `aws:SourceArn` = trail ARN and `aws:SourceAccount` = management-account ID.
- **S3 delivery bucket**: all four Block Public Access settings ON; bucket policy denies any `s3:PutObject` where `s3:x-amz-server-side-encryption` is not `aws:kms`; Deny non-CloudTrail service principals via `aws:SourceArn`; Object Lock in **Compliance mode** with a retention period matching the compliance minimum (HIPAA: 6 years, PCI: 1 year minimum / 3-year common practice). Lifecycle/transition rules must not expire logs before the retention minimum.
- **CloudWatch Logs integration**: `CloudWatchLogsLogGroupArn` + delivery role; enables metric filters and alarms on `StopLogging`, root-account use, security-group changes, IAM changes, etc. Required for real-time alerting on audit-log tampering.
- **What is denied by default**: encryption, log file validation, data events, CloudWatch integration — all must be explicitly set.

### Enforcement layer
- **SCP (guardrail protection):** deny `cloudtrail:DeleteTrail`, `cloudtrail:StopLogging`, `cloudtrail:UpdateTrail` (also covers disabling validation or removing KMS) with an `aws:PrincipalArn` `StringNotEquals` condition scoped to the enumerated log-archive admin role ARNs — principal-ARN, not PrincipalTag, to prevent self-award. This is one of the first SCPs applied in the Control Tower landing zone. Deny `s3:DeleteBucket` on the log bucket (bucket-name condition + account restriction).
- **IaC-time Rego:** `cloudtrail.rego` denies any `aws_cloudtrail` resource with `enable_log_file_validation != true`, missing `kms_key_id`, missing `cloud_watch_logs_group_arn`, or `is_multi_region_trail != true`; also denies removing the log bucket's `aws_s3_bucket_object_lock_configuration`.
- **Control Tower guardrails:** *Disallow the deletion of CloudTrail logs* (preventive SCP), *Disallow changes to log archive retention settings* — these are the named preventive controls in the Control Tower controls reference that protect the audit trail.
- **Account setting:** an org trail is the account-level setting; it overrides any per-account trail configurations (member accounts cannot modify it).

### Detective control (designed, not deployed)
- Config managed rules (verified at [AWS managed rules list](https://docs.aws.amazon.com/config/latest/developerguide/managed-rules-by-aws-config.html)): `multi-region-cloudtrail-enabled`, `cloudtrail-enabled`, `cloud-trail-encryption-enabled`, `cloud-trail-log-file-validation-enabled`, `cloud-trail-cloud-watch-logs-enabled`, `event-data-store-cmk-encryption-enabled` (CloudTrail Lake, parameter `kmsKeyArns`).
- Security Hub (verified at [Security Hub CloudTrail controls](https://docs.aws.amazon.com/securityhub/latest/userguide/cloudtrail-controls.html)): `[CloudTrail.1]` multi-Region management events (→ NIST AU-2, AU-12, CA-7; Severity High), `[CloudTrail.2]` SSE-KMS at rest (→ NIST AU-9, SC-13, SC-28; PCI 10.3.2), `[CloudTrail.3]` at least one trail (→ PCI 10.2.1), `[CloudTrail.4]` log file validation (→ NIST AU-9, SI-7(1)/(3)/(7); PCI 10.3.2), `[CloudTrail.5]` CloudWatch Logs integration (→ NIST AU-6, SI-4(5); PCI 10.5.3), `[CloudTrail.6]` S3 bucket not public (→ **Critical**, PCI 1.4.4), `[CloudTrail.7]` S3 access logging, `[CloudTrail.10]` Lake EDS CMK encryption.
- GuardDuty: `Stealth:IAMUser/CloudTrailLoggingDisabled` fires when any principal disables or deletes a trail (source: [IAM finding types](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-types-iam.html)).

### Compliance citation
- **HIPAA §164.312(b) Audit Controls** (the primary clause — CloudTrail is the core audit-log mechanism), **(c)(1)/(2) Integrity** (log file validation, Object Lock tamper evidence), **(e)(1)** (transmission security — KMS-encrypted delivery).
- **PCI DSS 4.0.1:** 10.2.1 (log all individual user access), 10.3.1–10.3.2 (retention ≥ 12 months, protection from modification — Object Lock), 10.5.2 (daily log review — CloudWatch alarms/Security Hub), 10.5.3 (protect audit logs from destruction — Object Lock Compliance mode + SCP).
- **NIST 800-53 Rev.5:** AU-2 (event logging), AU-3 (content of audit records), AU-6 (audit record review — CloudWatch alarms), AU-9 (protection of audit info — Object Lock, KMS), AU-12 (audit record generation org-wide), SI-7(1)/(3)/(7) (log integrity verification — validation digest), CA-7 (continuous monitoring).

## Compliance citation quick-reference

| Regime | Row-level citations used above |
|---|---|
| HIPAA §164.312 | (a)(1) Access Control, (a)(2)(iii) Automatic Logoff, (b) Audit Controls, (c)(1) Integrity, (d) Encryption, (e)(1) Transmission Security |
| PCI DSS 4.0 | Req 1 (network), Req 2 (secure config), Req 3 (stored data), Req 4 (transit), Req 7 (least privilege), Req 8 (identity/MFA), Req 10 (logging), Req 12 (policy/retention) |
| NIST 800-53 Rev.5 | AC-2/3/4/6, AU-2/6/9, CM-2/3/6/7, CP-9/10, SC-8/12/13/28, SI-4 |

**Sources.** Per-row citations inline. Primary: [Control Tower controls reference](https://docs.aws.amazon.com/controltower/latest/userguide/controls.html), [Config HIPAA conformance pack](https://docs.aws.amazon.com/config/latest/developerguide/operational-best-practices-for-hipaa.html), [Config PCI DSS v4 pack](https://docs.aws.amazon.com/config/latest/developerguide/managed-cpack-pci-dss-v4.html), [Security Hub standards](https://docs.aws.amazon.com/securityhub/latest/userguide/securityhub-standards.html), [S3 Block Public Access](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html), [EBS encryption](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/EBSEncryption.html), [Permission boundaries](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html), [Global condition keys](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html), [SCPs](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_scps.html), [RCPs](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_rcps.html).
