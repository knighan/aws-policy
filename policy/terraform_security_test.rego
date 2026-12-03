# Unit tests for the terraform.security policy package.
# Run from the policy/ directory:  opa test .
# Fixtures live in test/fixtures/ (mock terraform plan JSON documents).
package terraform.security

good := data.good_plan

bad := data.bad_plan

unknown_plan := data.unknown_plan

# ---- the good plan: fully compliant, zero denies ----

test_good_plan_produces_no_denies if {
	denies := [m | some m in deny with input as good]
	count(denies) == 0
}

# ---- the bad plan: each rule fires on its violation ----

test_region_clearlist_denies_disallowed_region if {
	denies := [m | some m in deny with input as bad]
	some m in denies
	contains(m, "disallowed region")
}

test_mandatory_tags_denies_missing_tags if {
	denies := [m | some m in deny with input as bad]
	some m in denies
	contains(m, "missing mandatory tag")
}

test_mandatory_tags_denies_invalid_data_classification if {
	denies := [m | some m in deny with input as bad]
	some m in denies
	contains(m, "invalid DataClassification")
}

test_service_clearlist_denies_unapproved_type if {
	denies := [m | some m in deny with input as bad]
	some m in denies
	contains(m, "not on the service clearlist")
}

test_s3_denies_public_acl if {
	denies := [m | some m in deny with input as bad]
	some m in denies
	contains(m, "public ACL")
}

test_s3_denies_missing_public_access_block if {
	denies := [m | some m in deny with input as bad]
	some m in denies
	contains(m, "without an aws_s3_bucket_public_access_block")
}

test_s3_denies_missing_sse_kms if {
	denies := [m | some m in deny with input as bad]
	some m in denies
	contains(m, "without an aws_s3_bucket_server_side_encryption_configuration")
}

test_rds_denies_unencrypted_storage if {
	denies := [m | some m in deny with input as bad]
	some m in denies
	contains(m, "storage_encrypted = true")
}

test_rds_denies_publicly_accessible if {
	denies := [m | some m in deny with input as bad]
	some m in denies
	contains(m, "publicly_accessible = false")
}

test_ec2_denies_unapproved_instance_type if {
	denies := [m | some m in deny with input as bad]
	some m in denies
	contains(m, "not on the clearlist")
}

test_ebs_denies_unencrypted_volume if {
	denies := [m | some m in deny with input as bad]
	some m in denies
	contains(m, "encrypted = true")
}

test_iam_denies_wildcard_action if {
	denies := [m | some m in deny with input as bad]
	some m in denies
	contains(m, "wildcard action")
}

test_iam_denies_resource_star if {
	denies := [m | some m in deny with input as bad]
	some m in denies
	contains(m, "Resource=*")
}

test_kms_denies_rotation_disabled if {
	denies := [m | some m in deny with input as bad]
	some m in denies
	contains(m, "enable_key_rotation")
}

# ---- regression: `"tags": null` must not silently pass ----

test_null_tags_still_denied if {
	plan := {"resource_changes": [{
		"address": "aws_db_instance.notags",
		"type": "aws_db_instance",
		"change": {"actions": ["create"], "after": {"tags": null}},
	}]}
	denies := [m | some m in deny with input as plan]
	some m in denies
	contains(m, "missing mandatory tag")
}

# ---- the unknown plan: known-after-apply values ----
# No crash, no silent pass: the RDS instance with an empty `after` fails
# closed on storage_encrypted, the instance with unknown instance_type is
# skipped (not a false positive), the delete with `after: null` is ignored,
# and the variable provider region produces no denial either way.

test_unknown_plan_rds_fails_closed if {
	denies := [m | some m in deny with input as unknown_plan]
	some m in denies
	contains(m, "storage_encrypted = true")
}

test_unknown_plan_instance_type_not_false_positive if {
	denies := [m | some m in deny with input as unknown_plan]
	every m in denies {
		not contains(m, "instance type")
	}
}

test_unknown_plan_delete_after_null_ignored if {
	denies := [m | some m in deny with input as unknown_plan]
	every m in denies {
		not contains(m, "aws_vpc.legacy")
	}
}

test_unknown_plan_provider_region_variable_not_guessed if {
	denies := [m | some m in deny with input as unknown_plan]
	every m in denies {
		not contains(m, "provider region")
	}
}
