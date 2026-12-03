# S3 ENCRYPTION BY DEFAULT -- every new bucket must have a server-side
# encryption configuration using SSE-KMS (aws:kms), not SSE-S3 (AES256).
package terraform.security

kms_bucket_configs[bucket] := alg if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket_server_side_encryption_configuration"
	rc.change.actions[_] in {"create", "update"}
	bucket := object.get(rc.change.after, "bucket", "")
	bucket != ""
	some rule in object.get(rc.change.after, "rule", [])
	alg := rule.apply_server_side_encryption_by_default.sse_algorithm
}

deny contains msg if {
	some t in new_buckets
	name := object.get(t.after, "bucket", t.addr)
	not name in object.keys(kms_bucket_configs)
	msg := sprintf("bucket %s is created without an aws_s3_bucket_server_side_encryption_configuration resource", [name])
}

deny contains msg if {
	some t in new_buckets
	name := object.get(t.after, "bucket", t.addr)
	kms_bucket_configs[name] != "aws:kms"
	msg := sprintf("bucket %s uses SSE algorithm %q; require aws:kms (SSE-KMS with a CMK)", [name, kms_bucket_configs[name]])
}
