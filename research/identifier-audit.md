# AWS identifier audit: lockdown-baseline-matrix.md

Audited 2026-12-02 against docs.aws.amazon.com (Config managed rules list, Security Hub controls pages, GuardDuty finding types, Service Authorization Reference, Control Tower controls reference, Access Analyzer). Scope: Detective-control and Enforcement-layer lines of all 12 rows (plus one Clearlist-settings line carrying a wrong action name). Original backed up outside the repo before editing.

## WRONG (fixed in matrix)

| Row | Identifier as written | Verdict | Correct identifier | Doc URL | Note |
|---|---|---|---|---|---|
| 1 S3 | Config `s3-account-level-public-access-block` | WRONG | `s3-account-level-public-access-blocks-periodic` | https://docs.aws.amazon.com/config/latest/developerguide/managed-rules-by-aws-config.html | Also `s3-account-level-public-access-blocks` (change-triggered). |
| 1 S3 | SecHub `[S3.4]` server-side encryption | WRONG | `[S3.17]` S3 general purpose buckets should be encrypted at rest with AWS KMS keys | https://docs.aws.amazon.com/securityhub/latest/userguide/s3-controls.html | S3.4 is not in the current S3 controls page. |
| 1 S3 | GD `Discovery/S3/BucketEnumeration` | WRONG | `Discovery:S3/AnomalousBehavior` | https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-types-s3.html | Closest S3 discovery finding; no BucketEnumeration type exists. |
| 1 S3 | GD `CredentialAccess/S3/TorClient` | WRONG | `UnauthorizedAccess:S3/TorIPCaller` | https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-types-s3.html | No S3 TorClient finding; Tor-origin S3 finding is TorIPCaller. |
| 1 S3 | GD `Exfiltration:S3/Object` | WRONG | `Exfiltration:S3/AnomalousBehavior` | https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-types-s3.html | Also `Exfiltration:S3/MaliciousIPCaller`. |
| 2 EC2 | Config `ec2-ebs-encrypted-volume` | WRONG | `encrypted-volumes` | https://docs.aws.amazon.com/config/latest/developerguide/managed-rules-by-aws-config.html | ec2-ebs-encrypted-volume not in managed rules list. |
| 2 EC2 | GD `Discovery/EC2/Portscan` | WRONG | `Recon:EC2/Portscan` | https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-types-ec2.html |  |
| 2 EC2 | GD `UnauthorizedAccess/EC2/MetadataCname` | WRONG | `UnauthorizedAccess:EC2/MetadataDNSRebind` | https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-types-ec2.html | No MetadataCname finding; DNS-rebind is the metadata finding. |
| 2 EC2 | Condition key `ec2:Share` | WRONG | `ec2:Add/group` | https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonec2.html | ec2:Share absent from EC2 condition keys; ec2:Add/group is the key for ModifySnapshotAttribute group add. |
| 3 RDS | Config `rds-instance-backup-enabled` | WRONG | `db-instance-backup-enabled` | https://docs.aws.amazon.com/config/latest/developerguide/managed-rules-by-aws-config.html |  |
| 3 RDS | Config `rds-instance-iam-auth-enabled` | WRONG | `rds-instance-iam-authentication-enabled` | https://docs.aws.amazon.com/config/latest/developerguide/managed-rules-by-aws-config.html |  |
| 3 RDS | SecHub `[RDS.4]` Instance backup enabled | WRONG | `[RDS.11]` RDS instances should have automatic backups enabled | https://docs.aws.amazon.com/securityhub/latest/userguide/rds-controls.html | RDS.4 = snapshot encryption at rest. |
| 3 RDS | SecHub `[RDS.8]` use IAM authentication | WRONG | `[RDS.10]` IAM authentication should be configured for RDS instances | https://docs.aws.amazon.com/securityhub/latest/userguide/rds-controls.html | RDS.8 = deletion protection. |
| 3 RDS | GD `CredentialAccess/RDS/AnomalousAPIAccess` | WRONG | `CredentialAccess:RDS/AnomalousBehavior.SuccessfulLogin` | https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-types-rds-protection.html (page is a JS shell; verified via the active-findings list https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-types-active.html) | Family: CredentialAccess:RDS/AnomalousBehavior.{FailedLogin,SuccessfulBruteForce,SuccessfulLogin}. |
| 3 RDS | GD `Persistence/RDS/AnomalousCreateDBUser` | WRONG | `Exfiltration:RDS/AnomalousBehavior` (substitute) | https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-types-active.html | No Persistence:RDS category exists and no create-DB-user finding; substituted a real RDS finding. Reviewer may prefer dropping the example. |
| 4 IAM | Config `iam-root-user-mfa-enabled` | WRONG | `root-account-mfa-enabled` (ROOT_ACCOUNT_MFA_ENABLED) | https://docs.aws.amazon.com/config/latest/developerguide/managed-rules-by-aws-config.html |  |
| 4 IAM | Config `iam-root-user-no-access-keys` | WRONG | `iam-root-access-key-check` | https://docs.aws.amazon.com/config/latest/developerguide/managed-rules-by-aws-config.html |  |
| 4 IAM | Config `iam-policy-blocked-public-check` | WRONG | (removed; no such rule, no equivalent) | https://docs.aws.amazon.com/config/latest/developerguide/managed-rules-by-aws-config.html | Nearest are `iam-policy-no-statements-with-full-access`, `iam-external-access-analyzer-enabled`; not a drop-in, so the example was removed. |
| 4 IAM | Access Analyzer `AWS.IAMRole.ExternalAccess` | WRONG | prose: external access findings for IAM roles | https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-findings.html | Access Analyzer findings are not named by a `AWS.*` type string; docs describe external/internal/unused access findings per resource type. |
| 4 IAM | SecHub `[IAM.3]` root MFA | WRONG | `[IAM.9]` MFA should be enabled for the root user | https://docs.aws.amazon.com/securityhub/latest/userguide/iam-controls.html | IAM.3 = access keys rotated every 90 days. |
| 4 IAM | SecHub `[IAM.6]` unused credentials | WRONG | `[IAM.22]` IAM user credentials unused for 45 days should be removed | https://docs.aws.amazon.com/securityhub/latest/userguide/iam-controls.html | IAM.6 = hardware MFA for root. |
| 4 IAM | SecHub `[IAM.7]` password rotation | WRONG | `[IAM.17]` password policy expires passwords within 90 days or less | https://docs.aws.amazon.com/securityhub/latest/userguide/iam-controls.html | IAM.7 = strong password policy configuration. |
| 4 IAM | GD `CredentialAccess/IAM/UserAnomalousAPI` | WRONG | `CredentialAccess:IAMUser/AnomalousBehavior` | https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-types-iam.html |  |
| 4 IAM | GD `PrivilegeEscalation:IAM/*`, `PrivilegeEscalation:IAM/CreateAccessKey`, `.../UpdateAssumeRolePolicy` | WRONG | `PrivilegeEscalation:IAMUser/AnomalousBehavior`, `Policy:IAMUser/RootCredentialUsage` | https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-types-iam.html | No PrivilegeEscalation:IAM/* family; those names are API events, not findings. |
| 11 VPC | GD `UnauthorizedAccess:EC2/TorIPCaller` | WRONG | `UnauthorizedAccess:EC2/TorRelay` | https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-types-ec2.html | EC2 has TorClient and TorRelay; TorIPCaller exists for IAMUser/S3/RDS only. |
| 11 VPC | IAM action `ec2:AcceptTransitGatewayVpcAttachments` (rows 11 settings + enforcement) | WRONG | `ec2:AcceptTransitGatewayVpcAttachment` | https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonec2.html | Singular. Fixed in both occurrences (one in a Clearlist-settings line). |
| 11 VPC | Config alias `vpc-sg-restricted-common-ports` | WRONG | (alias removed; `restricted-common-ports` is the rule) | https://docs.aws.amazon.com/config/latest/developerguide/managed-rules-by-aws-config.html |  |

## UNVERIFIABLE (not edited)

| Row | Identifier as written | Verdict | Reason |
|---|---|---|---|
| 4 IAM | `PasswordPolicyV2` | UNVERIFIABLE | Not found in IAM password-policy docs; not editable without source. Follow-up. |
| 4 IAM | 'Control Tower mandatory detective controls' claim for the two root rules | UNVERIFIABLE | Mandatory-controls page lists no root MFA/access-key control. Claim, not an identifier; left unchanged. Follow-up. |
| 1 S3 | CT guardrail *Disallow public write to S3* | UNVERIFIABLE | Control Tower titles are Title Case and carry CT.* IDs; paraphrase can't be matched exactly (matrix already says confirm). |
| 2 EC2 | CT *Enable EBS volume encryption by default*, *Disallow EC2 public IP assignment on launch / disallow public write*, *Disallow 0.0.0.0/0 inbound rules* | UNVERIFIABLE | Paraphrases; CT.EC2.PR.* titles are 'Require ...' form. Confirm IDs before deploy. |
| 3 RDS | CT *Disallow public RDS instances*, *Disallow unencrypted RDS storage*, *Enable encryption at rest for RDS*, *Deny RDS instances that are publicly accessible* | UNVERIFIABLE | Real equivalent: 'Require an Amazon RDS database instance to not be publicly accessible' (CT.RDS.PR.*); others paraphrased. |
| 11 VPC | CT *Enable VPC flow logging...*, *Disallow 0.0.0.0/0 inbound to SGs for administrative ports*, *Disallow creation of default VPC* | UNVERIFIABLE | Paraphrases; not matched. |
| 12 CloudTrail | CT *Disallow the deletion of CloudTrail logs*, *Disallow changes to log archive retention settings* | UNVERIFIABLE | Nearest real mandatory controls: 'Disallow Deletion of Log Archive'; 'Disallow Changes to Lifecycle Configuration for AWS Control Tower Created Amazon S3 Buckets'. Not edited (judgment). |
| 1 S3 | `aws_s3_account_settings` (Terraform) | UNVERIFIABLE | Not an AWS-docs identifier; believed not a real resource (`aws_s3_account_public_access_block`). Follow-up. |
| 3 RDS | `aws_iam_authentication` (Terraform 'on the instance') | UNVERIFIABLE | Believed wrong (`iam_database_authentication_enabled`). Not AWS docs; follow-up. |

## CORRECT

| Row | Identifiers verified present in current docs | Verdict |
|---|---|---|
| 1 S3 | Config s3-bucket-public-read-prohibited, s3-bucket-public-write-prohibited, s3-bucket-server-side-encryption-enabled, s3-bucket-ssl-requests-only, s3-bucket-versioning-enabled, s3-bucket-default-lock-enabled, s3-bucket-logging-enabled, s3-bucket-replication-enabled; SecHub S3.1, S3.2 (titles paraphrased); aws:RequestedRegion, aws:SecureTransport; s3:* actions; conformance-pack URLs (HTTP 200) | CORRECT |
| 2 EC2 | Config ec2-ebs-encryption-by-default, ec2-imdsv2-check, ec2-instance-detailed-monitoring-enabled, ec2-instances-in-vpc, restricted-ssh, vpc-sg-open-only-to-authorized-ports; SecHub EC2.1, EC2.6, EC2.8; GD Recon:EC2/PortProbeUnprotectedPort, Trojan:EC2/*; ec2:RunInstances, ec2:ModifySnapshotAttribute | CORRECT |
| 3 RDS | Config rds-instance-public-access-check, rds-storage-encrypted, rds-instance-deletion-protection-enabled, rds-multi-az-support, rds-enhanced-monitoring-enabled; SecHub RDS.1, RDS.2; rds:CreateDBInstance, rds:ModifyDBInstance | CORRECT |
| 4 IAM | Config iam-user-no-policies-check, iam-user-mfa-enabled, iam-policy-no-statements-with-admin-access, access-keys-rotated, iam-password-policy; SecHub IAM.1; GD CredentialAccess:IAMUser/AnomalousBehavior (row 10 too); organizations:LeaveOrganization | CORRECT |
| 5 Lambda | Config lambda-function-public-access-prohibited, lambda-inside-vpc, lambda-function-settings-check, lambda-vpc-multi-az-check, lambda-function-xray-enabled, lambda-dlq-check, lambda-concurrency-check; SecHub Lambda.1/.2/.3/.5/.7; GD Backdoor:Lambda/C&CActivity.B, CryptoCurrency:Lambda/BitcoinTool.B, Trojan:Lambda/BlackholeTraffic, UnauthorizedAccess:Lambda/MaliciousIPCaller.Custom; condition keys lambda:VpcIds, lambda:FunctionUrlAuthType, lambda:CodeSigningConfigArn; lambda actions | CORRECT |
| 6 KMS | Config cmk-backing-key-rotation-enabled, kms-cmk-not-scheduled-for-deletion, kms-key-policy-no-public-access, iam-customer-policy-blocked-kms-actions, iam-inline-policy-blocked-kms-actions; SecHub KMS.1-KMS.5; kms actions, kms:ViaService | CORRECT |
| 7 ECR | Config ecr-private-image-scanning-enabled, ecr-private-tag-immutability-enabled, ecr-private-lifecycle-policy-configured, ecr-repository-cmk-encryption-enabled; SecHub ECR.1, .2, .3, .5; ecr/ecr-public actions | CORRECT |
| 8 CloudFront | Config cloudfront-viewer-policy-https, -traffic-to-origin-encrypted, -no-deprecated-ssl-protocols, -associated-with-waf, -accesslogs-enabled, -s3-origin-access-control-enabled, -s3-origin-non-existent-bucket, -default-root-object-configured, -sni-enabled, -custom-ssl-certificate; SecHub CloudFront.1,.3,.5,.6,.7,.8,.9,.10,.12,.13; cloudfront actions | CORRECT |
| 9 DynamoDB | Config dynamodb-table-encrypted-kms, dynamodb-table-encryption-enabled, dynamodb-pitr-enabled, dynamodb-table-deletion-protection-enabled, dynamodb-autoscaling-enabled, dynamodb-resources-protected-by-backup-plan; SecHub DynamoDB.1,.2,.3,.4,.6,.7; dynamodb actions | CORRECT |
| 10 Secrets Manager | Config secretsmanager-rotation-enabled-check, -scheduled-rotation-success-check, -secret-periodic-rotation, -secret-unused, -using-cmk; SecHub SecretsManager.1-.5; secretsmanager:KmsKeyId exists as a condition key (see follow-up: the matrix claim that it is invalid in SCPs is not verified) | CORRECT |
| 11 VPC | Config vpc-flow-logs-enabled, restricted-ssh, restricted-common-ports, vpc-sg-open-only-to-authorized-ports, nacl-no-unrestricted-ssh-rdp, ec2-transit-gateway-auto-vpc-attach-disabled, ec2-launch-template-public-ip-disabled, ec2-enis-source-destination-check-enabled; SecHub EC2.18,.19,.21,.23,.25,.180; GD UnauthorizedAccess:EC2/SSHBruteForce, RDPBruteForce, TorClient, Recon:EC2/PortProbeUnprotectedPort, Behavior:EC2/NetworkPortUnusual; ec2:DeleteFlowLogs, ec2:AuthorizeSecurityGroupIngress | CORRECT |
| 12 CloudTrail | Config multi-region-cloudtrail-enabled, cloudtrail-enabled, cloud-trail-encryption-enabled, cloud-trail-log-file-validation-enabled, cloud-trail-cloud-watch-logs-enabled, event-data-store-cmk-encryption-enabled; SecHub CloudTrail.1-.7, .10; GD Stealth:IAMUser/CloudTrailLoggingDisabled; cloudtrail actions | CORRECT |

## Summary counts

- CORRECT: about 143 AWS service identifiers (75 Config rules, 57 Security Hub control IDs, 11 GuardDuty finding types) plus about 45 IAM actions and condition keys, all confirmed present in current docs.
- WRONG: 27 table rows (29 distinct identifiers; the IAM PrivilegeEscalation row bundles three), all fixed in the matrix.
- UNVERIFIABLE: 9 items (Control Tower guardrail titles in 5 rows, `PasswordPolicyV2`, the CT-mandatory claim, 2 Terraform names).
- Security Hub title wording: S3.1 and S3.2 titles in the matrix are paraphrases of the current titles (IDs correct); not edited.
- Severity labels (e.g. "Critical", "High") next to controls were not verified.

## Edits made to docs/lockdown-baseline-matrix.md (one line each)

1. Row 1 Detective: `s3-account-level-public-access-block` -> `s3-account-level-public-access-blocks-periodic`
2. Row 1 Detective: `[S3.4] ...server-side encryption` -> `[S3.17] S3 general purpose buckets should be encrypted at rest with AWS KMS keys`
3. Row 1 Detective: `Discovery/S3/BucketEnumeration` -> `Discovery:S3/AnomalousBehavior`
4. Row 1 Detective: `CredentialAccess/S3/TorClient` -> `UnauthorizedAccess:S3/TorIPCaller`
5. Row 1 Detective: `Exfiltration:S3/Object` -> `Exfiltration:S3/AnomalousBehavior`
6. Row 2 Detective: `ec2-ebs-encrypted-volume` -> `encrypted-volumes`
7. Row 2 Detective: `Discovery/EC2/Portscan` -> `Recon:EC2/Portscan`
8. Row 2 Detective: `UnauthorizedAccess/EC2/MetadataCname` -> `UnauthorizedAccess:EC2/MetadataDNSRebind`
9. Row 2 Enforcement (SCP): `ec2:Share` is public -> `ec2:Add/group` is `all`
10. Row 3 Detective: `rds-instance-backup-enabled` -> `db-instance-backup-enabled`
11. Row 3 Detective: `rds-instance-iam-auth-enabled` -> `rds-instance-iam-authentication-enabled`
12. Row 3 Detective: `[RDS.4] Instance backup enabled` -> `[RDS.11] RDS instances should have automatic backups enabled`
13. Row 3 Detective: `[RDS.8] ...use IAM authentication` -> `[RDS.10] IAM authentication should be configured for RDS instances`
14. Row 3 Detective: `CredentialAccess/RDS/AnomalousAPIAccess` -> `CredentialAccess:RDS/AnomalousBehavior.SuccessfulLogin`
15. Row 3 Detective: `Persistence/RDS/AnomalousCreateDBUser` -> `Exfiltration:RDS/AnomalousBehavior` (substitute)
16. Row 4 Detective: `iam-root-user-mfa-enabled` -> `root-account-mfa-enabled`
17. Row 4 Detective: `iam-root-user-no-access-keys` -> `iam-root-access-key-check`
18. Row 4 Detective: removed `iam-policy-blocked-public-check` (no such rule)
19. Row 4 Detective: `AWS.IAMRole.ExternalAccess` -> prose "external access to IAM roles"
20. Row 4 Detective: `[IAM.3] root MFA` -> `[IAM.9] root MFA`
21. Row 4 Detective: `[IAM.6] unused credentials` -> `[IAM.22] unused credentials`
22. Row 4 Detective: `[IAM.7] password rotation` -> `[IAM.17] password expiry`
23. Row 4 Detective: `CredentialAccess/IAM/UserAnomalousAPI` -> `CredentialAccess:IAMUser/AnomalousBehavior`
24. Row 4 Detective: `PrivilegeEscalation:IAM/*` (+2 examples) -> `PrivilegeEscalation:IAMUser/AnomalousBehavior`, `Policy:IAMUser/RootCredentialUsage`
25. Row 11 (2 lines, one in Clearlist settings): `ec2:AcceptTransitGatewayVpcAttachments` -> `ec2:AcceptTransitGatewayVpcAttachment`
26. Row 11 Detective: removed alias "(also known as `vpc-sg-restricted-common-ports`)"
27. Row 11 Detective: `UnauthorizedAccess:EC2/TorIPCaller` -> `UnauthorizedAccess:EC2/TorRelay`

## Follow-up in other files (not edited)

- `docs/compliance-mapping.md` and `scp/README.md`: grepped for every WRONG identifier above (Config rules, IAM.3/6/7, RDS.4/8, S3.4, GuardDuty types, ExternalAccess, ec2:Share, the TGW action, PasswordPolicyV2, aws_s3_account_settings). No matches; no follow-up needed there.
- `scp/*.json` were not audited. If they use `ec2:Share` or the plural TGW action, they need the same fix (a `grep -rlE` over `scp/` found none).
- Matrix claims to review (not identifiers): row 4 says the two root rules are Control Tower mandatory detective controls (not found in the mandatory list); row 10 says `secretsmanager:KmsKeyId` is not a valid SCP condition key, but it is a documented Secrets Manager condition key.
