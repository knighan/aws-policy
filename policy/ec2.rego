# EC2 APPROVED INSTANCE TYPES -- only instance types on the clearlist may be
# used. An absent instance_type (known-after-apply) is skipped, not denied.
package terraform.security

deny contains msg if {
	some t in created
	t.type == "aws_instance"
	it := t.after.instance_type
	not it in data.allowed_instance_types
	msg := sprintf("EC2 %s uses instance type %q which is not on the clearlist; allowed: %s", [t.addr, it, concat(", ", data.allowed_instance_types)])
}
