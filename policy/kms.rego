# KMS KEY ROTATION -- every new CMK must have enable_key_rotation = true.
package terraform.security

deny contains msg if {
	some t in created
	t.type == "aws_kms_key"
	not object.get(t.after, "enable_key_rotation", false)
	msg := sprintf("KMS key %s must set enable_key_rotation = true", [t.addr])
}
