# S3 PUBLIC ACCESS -- no public ACLs, and every new bucket must ship with an
# aws_s3_bucket_public_access_block companion resource.
package terraform.security

deny contains msg if {
	some t in touched
	t.type == "aws_s3_bucket"
	acl := object.get(t.after, "acl", "private")
	acl in {"public-read", "public-read-write", "authenticated-read"}
	msg := sprintf("bucket %s uses public ACL %q", [t.addr, acl])
}

deny contains msg if {
	some t in touched
	t.type == "aws_s3_bucket_public_access_block"
	rc := t.after
	not rc.block_public_acls
	msg := sprintf("bucket %s disables block_public_acls", [t.addr])
}

new_buckets contains t if {
	some t in created
	t.type == "aws_s3_bucket"
}

# bucket name -> address of a matching PAB resource, by name or by bucket ref
pab_buckets contains b if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket_public_access_block"
	rc.change.actions[_] in {"create", "update"}
	b := object.get(rc.change.after, "bucket", "")
	b != ""
}

deny contains msg if {
	some t in new_buckets
	name := object.get(t.after, "bucket", t.addr)
	not name in pab_buckets
	msg := sprintf("bucket %s is created without an aws_s3_bucket_public_access_block resource", [name])
}
