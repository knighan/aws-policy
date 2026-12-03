# EBS ENCRYPTION -- every new EBS volume must set encrypted = true.
# Account-level default encryption is a belt, not a brace: declare it
# explicitly in IaC so the intent is clear and auditable.
package terraform.security

deny contains msg if {
	some t in created
	t.type == "aws_ebs_volume"
	not object.get(t.after, "encrypted", false)
	msg := sprintf("EBS volume %s must set encrypted = true", [t.addr])
}
