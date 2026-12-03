# Compliance Mapping Table (M5)

**Project:** ClearLister · **Date:** 2026-12-02 · **Nothing is deployed to AWS.** No status below says "Deployed" because no artifact has run in a real account or organization.

## How to read this

Each control maps to one enforcement artifact in this repo and one AWS evidence source that would prove it **once deployed**.

**Status** (the weakest artifact named in the row decides it):

| Status | Meaning |
|---|---|
| Designed | Described in `docs/lockdown-baseline-matrix.md` only. No executable artifact yet. |
| Offline-validated | JSON policy passes the structural lint `scp/validate.py` (`scp/evidence/validate.log`). Not tested in an AWS org or the IAM policy simulator. |
| Tested-in-policy-library | Rego rule with a unit test; `opa test ./*.rego data/*.json test/fixtures/*.json` in `policy/` passed 20/20 on 2026-12-02 (OPA 1.6.0). |

**Artifact naming.** Rego `deny` rules in `policy/` are anonymous set rules (`deny contains msg if {...}`), all in package `terraform.security`. They are identified here as `file + the message the rule emits`, plus the test that exercises it. SCP/RCP/boundary artifacts are `file#Sid`. Matrix rows are `docs/lockdown-baseline-matrix.md` section number and namespace.

## 1. Control table

| ID | Control | What it requires | Enforcement artifact | Evidence source in AWS | Status |
|---|---|---|---|---|---|
| C01 | HIPAA 45 CFR 164.312(a)(2)(iv) (encryption and decryption of ePHI at rest; addressable) | ePHI at rest in RDS is encrypted | `policy/rds.rego`, rule emitting "RDS instance %s must have storage_encrypted = true"; test `test_rds_denies_unencrypted_storage` | Config managed rule `RDS_STORAGE_ENCRYPTED`; Security Hub `RDS.3` | Tested-in-policy-library |
| C02 | HIPAA 45 CFR 164.312(a)(2)(iv) | ePHI on EBS volumes is encrypted | `policy/ebs.rego`, rule emitting "EBS volume %s must set encrypted = true"; test `test_ebs_denies_unencrypted_volume` | Config `ENCRYPTED_VOLUMES`; Security Hub `EC2.3` (attached volumes) and `EC2.7` (account default encryption) | Tested-in-policy-library |
| C03 | HIPAA 45 CFR 164.312(a)(1) (access control) | Only authorized persons and software get access; no self-granted privilege | `scp/permission-boundary.template.json#DenyIamPrivilegeEscalation` (also `#DenyRemovingBoundary`, `#DenyBoundaryPolicyTampering`) | Config `IAM_POLICY_NO_STATEMENTS_WITH_ADMIN_ACCESS`; Security Hub `IAM.1`; CloudTrail events `PutRolePermissionsBoundary`, `DeleteRolePermissionsBoundary` | Offline-validated |
| C04 | HIPAA 45 CFR 164.312(b) (audit controls) | Record and examine activity in systems with ePHI | `scp/guardrail-protection.scp.json#DenyDisableCloudTrail` | Config `CLOUD_TRAIL_ENABLED`; Security Hub `CloudTrail.1`; CloudTrail events `StopLogging`, `DeleteTrail`, `UpdateTrail` | Offline-validated |
| C05 | HIPAA 45 CFR 164.312(c)(1) (integrity) | Protect ePHI (here: the audit trail) from improper alteration | `docs/lockdown-baseline-matrix.md` section 12 (`cloudtrail`): log file validation, KMS-encrypted trail. No executable artifact yet. | Config `CLOUD_TRAIL_LOG_FILE_VALIDATION_ENABLED`; Security Hub `CloudTrail.4` | Designed |
| C06 | HIPAA 45 CFR 164.312(e)(1) (transmission security) | Guard ePHI against unauthorized access in transit | `scp/org-confused-deputy.rcp.json#EnforceTLS` (covers `s3`, `sqs`, `kms`, `secretsmanager`, `sts`) | Config `S3_BUCKET_SSL_REQUESTS_ONLY`; Security Hub `S3.5` | Offline-validated |
| C07 | PCI DSS v4.0 req 3.5.1 (PAN rendered unreadable wherever stored) | Stored account data is encrypted with strong cryptography | `policy/s3_encryption.rego`, rule emitting "bucket %s uses SSE algorithm %q; require aws:kms ..." and the missing-config rule; test `test_s3_denies_missing_sse_kms` | Config `S3_BUCKET_SERVER_SIDE_ENCRYPTION_ENABLED` (checks any SSE; does not require KMS); Security Hub `S3.17` (requires KMS) | Tested-in-policy-library |
| C08 | PCI DSS v4.0 req 3.7.4 (key changes at end of cryptoperiod) | Keys are rotated per a defined cryptoperiod | `policy/kms.rego`, rule emitting "KMS key %s must set enable_key_rotation = true"; test `test_kms_denies_rotation_disabled` | Config `CMK_BACKING_KEY_ROTATION_ENABLED`; Security Hub `KMS.4` | Tested-in-policy-library |
| C09 | PCI DSS v4.0 req 1.3.1 (inbound traffic to the CDE is restricted) | No direct public exposure of CDE data stores | `policy/rds.rego`, rule emitting "RDS instance %s must have publicly_accessible = false"; test `test_rds_denies_publicly_accessible` | Config `RDS_INSTANCE_PUBLIC_ACCESS_CHECK`; Security Hub `RDS.2` | Tested-in-policy-library |
| C10 | PCI DSS v4.0 req 7.2.2 (access assigned by job function and least privilege) | No wildcard or Resource `*` grants in role policies | `policy/iam.rego`, rules emitting "contains wildcard action" and "has Resource=* with broad Allow action"; tests `test_iam_denies_wildcard_action`, `test_iam_denies_resource_star` | Config `IAM_POLICY_NO_STATEMENTS_WITH_ADMIN_ACCESS`; Security Hub `IAM.1` | Tested-in-policy-library |
| C11 | PCI DSS v4.0 req 10.2.1 (audit logs enabled and active for all system components) | Audit logging cannot be turned off | `scp/guardrail-protection.scp.json#DenyDisableCloudTrail` and `#DenyDisableConfig` | Config `CLOUD_TRAIL_ENABLED`; Security Hub `CloudTrail.1`, `Config.1`; CloudTrail events `StopLogging`, `StopConfigurationRecorder` | Offline-validated |
| C12 | PCI DSS v4.0 req 8.4.2 (MFA for all access into the CDE) | Human access requires MFA | `docs/lockdown-baseline-matrix.md` section 4 (`iam`): MFA-on-assume for human roles. No executable artifact yet. | Config `IAM_USER_MFA_ENABLED`, `ROOT_ACCOUNT_MFA_ENABLED`; Security Hub `IAM.9`; CloudTrail `ConsoleLogin` (`additionalEventData.MFAUsed`) | Designed |
| C13 | PCI DSS v4.0 req 4.2.1 (strong cryptography for PAN over open, public networks) | Viewers connect over HTTPS only | `docs/lockdown-baseline-matrix.md` section 8 (`cloudfront`): viewer protocol policy. No executable artifact yet. | Config `CLOUDFRONT_VIEWER_POLICY_HTTPS`; Security Hub `CloudFront.3` | Designed |
| C14 | NIST SP 800-53 Rev.5 AC-4 (information flow enforcement) | Data and workloads stay in approved regions | `scp/region-deny.scp.json#DenyOutsideApprovedRegions`; `policy/regions.rego` rules emitting "is in disallowed region" and "inherits disallowed provider region"; test `test_region_clearlist_denies_disallowed_region` | CloudTrail events with `errorCode` AccessDenied and an SCP explicit-deny message; no managed Config rule exists for the SCP itself | Offline-validated |
| C15 | NIST SP 800-53 Rev.5 CM-7 (least functionality) | Only approved services and resource types exist | `scp/ou-service-clearlist.scp.json#AllowClearlistedServices`; `policy/service_clearlist.rego`, rule emitting "is not on the service clearlist"; test `test_service_clearlist_denies_unapproved_type` | CloudTrail AccessDenied events (SCP); Config aggregator resource inventory (list of resource types in use) | Offline-validated |
| C16 | NIST SP 800-53 Rev.5 CM-5 (access restrictions for change) | Only the break-glass role can change org policy | `scp/guardrail-protection.scp.json#DenyAlterOrgPolicies` (plus `#DenyBreakGlassRoleTampering`) | CloudTrail events `AttachPolicy`, `DetachPolicy`, `UpdatePolicy`, `DeletePolicy` (Organizations) | Offline-validated |
| C17 | NIST SP 800-53 Rev.5 CM-8 (system component inventory) | Every resource carries owner, cost center, environment, data classification | `policy/tags.rego`, rules emitting "is missing mandatory tag" and "has invalid DataClassification"; tests `test_mandatory_tags_denies_missing_tags`, `test_mandatory_tags_denies_invalid_data_classification`, `test_null_tags_still_denied` | Config `REQUIRED_TAGS` (parameters set to `policy/data/mandatory_tags.json`) | Tested-in-policy-library |
| C18 | NIST SP 800-53 Rev.5 SC-7 (boundary protection) | No public S3 exposure; no principals outside the org | `policy/s3_public.rego`, rules emitting "uses public ACL", "disables block_public_acls", "is created without an aws_s3_bucket_public_access_block"; test `test_s3_denies_public_acl`; `scp/org-confused-deputy.rcp.json#EnforceOrgIdentities` | Config `S3_BUCKET_LEVEL_PUBLIC_ACCESS_PROHIBITED`; Security Hub `S3.1` | Offline-validated |
| C19 | NIST SP 800-53 Rev.5 SI-4 (system monitoring) | Threat detection stays on in every account | `scp/guardrail-protection.scp.json#DenyDisableGuardDuty` (and `#DenyDisableSecurityHub`) | Config `GUARDDUTY_ENABLED_CENTRALIZED`; Security Hub `GuardDuty.1`; CloudTrail events `DeleteDetector`, `StopMonitoringMembers` | Offline-validated |
| C20 | NIST SP 800-53 Rev.5 AU-9 (protection of audit information) | Audit trail cannot be disabled or deleted by workload principals | `scp/guardrail-protection.scp.json#DenyDisableCloudTrail` (trail encryption and validation settings are Designed only, matrix section 12) | Config `CLOUD_TRAIL_ENCRYPTION_ENABLED`; Security Hub `CloudTrail.2`; CloudTrail events `StopLogging`, `DeleteTrail` | Offline-validated |

## 2. Coverage

| Framework | Controls | IDs |
|---|---|---|
| HIPAA 164.312 | 6 | C01-C06 |
| PCI DSS v4.0 | 7 | C07-C13 |
| NIST 800-53 Rev.5 | 7 | C14-C20 |

NIST families: AC (C14), AU (C20), CM (C15, C16, C17), SC (C18), SI (C19). All five are represented.

Status counts across C01-C20: Tested-in-policy-library 7 (C01, C02, C07, C08, C09, C10, C17), Offline-validated 10 (C03, C04, C06, C11, C14, C15, C16, C18, C19, C20), Designed 3 (C05, C12, C13).

## 3. Gaps (not covered by this repo)

| Gap | Why |
|---|---|
| Runtime drift (changes made outside Terraform) | The Rego gate only sees `terraform show -json` plans. Detection needs deployed Config rules and a conformance pack. Not deployed. |
| Management account | SCPs and RCPs do not apply to the management account, so none of C03-C06, C11, C14-C16, C18, C19 constrain it. Mitigation is to keep workloads out of it and monitor it by CloudTrail alerting. Needs a live org. |
| Service-linked roles and AWS-managed KMS keys | Outside SCP and RCP reach by design. |
| Services without RCP support (`rds`, `ec2`, `iam`, `lambda`) | Resource-side perimeter (C18 `EnforceOrgIdentities`) covers only `s3`, `sqs`, `kms`, `secretsmanager`, `sts`. RDS and EC2 exposure rely on the Rego gate and detective rules. |
| Variable provider regions in Terraform | `policy/regions.rego` skips a region it cannot resolve; the SCP is the only floor (C14). |
| Rows C05, C12, C13 | Matrix design only. Needs Rego or SCP artifacts (CloudTrail validation flag, MFA condition, CloudFront viewer policy, SC-28 encryption checks for `dynamodb` (matrix section 9)). |
| Explicit coverage of PCI 2.2, 6.5, 10.3, 11.5 and HIPAA 164.308/164.310 | Out of scope for this M5; add rows as artifacts appear. |
| Evidence is unverified end to end | No Config rule, Security Hub control or conformance pack has been run. Identifiers were checked against AWS docs only. |
| Conformance-pack membership | AWS pack pages did not render rule lists to the fetch tool. Whether each rule above belongs to the HIPAA, PCI v4 and NIST Rev.5 packs is unverified. Deploy a pack and diff, or read the pack YAML templates. |
| Not run in a policy simulator | SCP and RCP behaviour is hand-derived (`scp/README.md` section 7). |
| Pipeline gate | `terraform` and `conftest` have not been executed; `.github/workflows/policy-gate.yml` is designed only (`pipeline/README.md`). The gate would also be NIST CM-3 evidence once run. |

## 4. Exception workflow: how a service joins the clearlist

**Single source of truth:** `policy/data/allowed_resource_types.json`. Never edit the SCP namespace list or the Rego rule first.

1. **Request.** Open a ticket stating service, Terraform resource types, accounts/OUs, data classification, and business owner.
2. **Evidence package** (attached to the PR):
   - Risk assessment (threats, data classes handled, compensating controls).
   - For HIPAA workloads: confirmation the service is on the [HIPAA eligible services reference](https://aws.amazon.com/compliance/hipaa-eligible-services-reference/) and covered by the executed AWS BAA; vendor review for any third-party component. For PCI: confirmation in the [AWS PCI DSS compliance page](https://aws.amazon.com/compliance/pci/) service scope.
   - Data-flow review (where data enters, rests, leaves; regions; encryption in transit and at rest; which KMS key).
   - Proposed lockdown entry: a new matrix row with clearlist settings, enforcement layer, detective control and compliance citation.
3. **PR** changes `policy/data/allowed_resource_types.json` (and, where relevant, `allowed_instance_types.json`). Required reviewers: **security** and **compliance** (recommended: CODEOWNERS on `policy/data/` and `scp/`). Neither author nor requester may approve.
4. **Keep the layers in sync in the same PR:**
   - Add a matrix row to `docs/lockdown-baseline-matrix.md` with its stable namespace ID.
   - Add the IAM namespace to the `AllowClearlistedServices` clearlist in `scp/ou-service-clearlist.scp.json`. Terraform-type-to-namespace mapping is in `scp/README.md`.
   - Add any service-specific Rego rule and a test in `policy/terraform_security_test.rego`.
   - Add or update a row in this table.
   - Run `python3 scp/validate.py`. It **fails on drift** between `allowed_resource_types.json`, `allowed_regions.json` and the SCP and boundary documents. Run `opa test ./*.rego data/*.json test/fixtures/*.json` in `policy/`. Both must pass in CI.
5. **Roll out** to a non-production OU first, then promote. SCP changes are attached by the audit/break-glass path only (C16).
6. **Expiry and re-review.** Each exception records an owner and review date. Re-review every 12 months and on any change in data class, BAA scope or AWS service terms; quarterly re-diff the region carve-outs and the RCP supported-service list (per `scp/README.md`). Unreviewed entries past their date are removed by PR. Time-boxed exceptions (pilots) carry a 90-day expiry.

## 5. Sources (checked 2026-12-02)

AWS Config managed rule pages (Identifier line verified on each):
- https://docs.aws.amazon.com/config/latest/developerguide/rds-storage-encrypted.html
- https://docs.aws.amazon.com/config/latest/developerguide/encrypted-volumes.html
- https://docs.aws.amazon.com/config/latest/developerguide/iam-policy-no-statements-with-admin-access.html
- https://docs.aws.amazon.com/config/latest/developerguide/cloudtrail-enabled.html (identifier `CLOUD_TRAIL_ENABLED`)
- https://docs.aws.amazon.com/config/latest/developerguide/cloud-trail-log-file-validation-enabled.html
- https://docs.aws.amazon.com/config/latest/developerguide/cloud-trail-encryption-enabled.html
- https://docs.aws.amazon.com/config/latest/developerguide/s3-bucket-ssl-requests-only.html
- https://docs.aws.amazon.com/config/latest/developerguide/s3-bucket-server-side-encryption-enabled.html
- https://docs.aws.amazon.com/config/latest/developerguide/cmk-backing-key-rotation-enabled.html
- https://docs.aws.amazon.com/config/latest/developerguide/rds-instance-public-access-check.html
- https://docs.aws.amazon.com/config/latest/developerguide/iam-user-mfa-enabled.html
- https://docs.aws.amazon.com/config/latest/developerguide/root-account-mfa-enabled.html
- https://docs.aws.amazon.com/config/latest/developerguide/cloudfront-viewer-policy-https.html
- https://docs.aws.amazon.com/config/latest/developerguide/required-tags.html
- https://docs.aws.amazon.com/config/latest/developerguide/s3-bucket-level-public-access-prohibited.html
- https://docs.aws.amazon.com/config/latest/developerguide/guardduty-enabled-centralized.html

Security Hub control IDs and titles (verified):
- https://docs.aws.amazon.com/securityhub/latest/userguide/s3-controls.html (S3.1, S3.5, S3.17)
- https://docs.aws.amazon.com/securityhub/latest/userguide/rds-controls.html (RDS.2, RDS.3)
- https://docs.aws.amazon.com/securityhub/latest/userguide/ec2-controls.html (EC2.3, EC2.7)
- https://docs.aws.amazon.com/securityhub/latest/userguide/kms-controls.html (KMS.4)
- https://docs.aws.amazon.com/securityhub/latest/userguide/iam-controls.html (IAM.1, IAM.9)
- https://docs.aws.amazon.com/securityhub/latest/userguide/cloudtrail-controls.html (CloudTrail.1, .2, .4)
- https://docs.aws.amazon.com/securityhub/latest/userguide/guardduty-controls.html (GuardDuty.1)
- https://docs.aws.amazon.com/securityhub/latest/userguide/config-controls.html (Config.1)
- https://docs.aws.amazon.com/securityhub/latest/userguide/cloudfront-controls.html (CloudFront.3)

Conformance packs (names and pages; membership of individual rules not verified):
- HIPAA: https://docs.aws.amazon.com/config/latest/developerguide/operational-best-practices-for-hipaa.html
- PCI DSS v4: https://docs.aws.amazon.com/config/latest/developerguide/managed-cpack-pci-dss-v4.html
- NIST 800-53 Rev.5: https://docs.aws.amazon.com/config/latest/developerguide/operational-best-practices-for-nist-800-53-rev-5.html

Framework text (citations from my knowledge of the published standards, not re-fetched this session):
- HIPAA Security Rule 45 CFR 164.312: https://www.ecfr.gov/current/title-45/part-164/section-164.312
- PCI DSS v4.0: https://www.pcisecuritystandards.org/document_library/
- NIST SP 800-53 Rev.5: https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final

Repo evidence: `policy/` (opa test 20/20), `scp/evidence/validate.log`, `pipeline/evidence/run.log`.
