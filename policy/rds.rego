# RDS HARDENING -- new DB instances must be storage-encrypted and must not
# be publicly accessible. Both checks FAIL CLOSED: an absent (known-after-
# apply) value is denied, because an unencrypted RDS instance must never be
# created on a guess. `kms_key_id` in plan `after` is a plain string ARN
# (or absent when known-after-apply) -- never an expression object.
package terraform.security

deny contains msg if {
	some t in created
	t.type == "aws_db_instance"
	not object.get(t.after, "storage_encrypted", false)
	msg := sprintf("RDS instance %s must have storage_encrypted = true", [t.addr])
}

deny contains msg if {
	some t in created
	t.type == "aws_db_instance"
	object.get(t.after, "publicly_accessible", false)
	msg := sprintf("RDS instance %s must have publicly_accessible = false", [t.addr])
}
