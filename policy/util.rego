# Shared helpers for the terraform.security policy package.
#
# Input shape: `terraform show -json <tfplan>` (or conftest over the same),
# i.e. a JSON document whose `resource_changes` array holds one entry per
# changed resource with `address`, `type`, `mode` and `change.actions`.
#
# UNKNOWN VALUES: for delete actions (and some refresh paths) `change.after`
# is null; for create actions with computed attributes, known-after-apply
# attributes are simply absent from `after`. The is_object guard makes the
# null case a skip (never a crash); per-rule handling of absent attributes
# is either "skip" (region, instance type) or "fail closed" (encryption).
package terraform.security

# Every resource_change terraform will create.
# shortcut: "create,delete" replacements are not distinguished from pure creates, add when needed.
created contains t if {
	some rc in input.resource_changes
	rc.change.actions[_] == "create"
	is_object(rc.change.after)
	t := {"addr": rc.address, "type": rc.type, "after": rc.change.after}
}

# Every resource_change terraform will create OR update in place.
touched contains t if {
	some rc in input.resource_changes
	rc.change.actions[_] in {"create", "update"}
	is_object(rc.change.after)
	t := {"addr": rc.address, "type": rc.type, "after": rc.change.after}
}
