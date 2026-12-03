# MANDATORY TAGS -- every new taggable resource must carry the mandatory tag
# set (presence checked by object-key membership: a null value counts as
# present-but-null, and only a missing key is "missing"), and
# DataClassification must hold an allowed value.
package terraform.security

# Terraform emits `"tags": null` for a resource declared with no tags
# argument. object.get returns that null (the key exists), and object.keys(null)
# is undefined, which would silently skip the deny. Coalesce non-objects to {}.
resource_tags(after) := tags if {
	tags := object.get(after, "tags", {})
	is_object(tags)
} else := {}

deny contains msg if {
	some t in created
	t.type in data.taggable_resource_types
	tags := resource_tags(t.after)
	some tag in data.mandatory_tags
	not tag in object.keys(tags)
	msg := sprintf("resource %s (%s) is missing mandatory tag %q", [t.addr, t.type, tag])
}

deny contains msg if {
	some t in created
	t.type in data.taggable_resource_types
	dc := object.get(t.after, "tags", {}).DataClassification
	is_string(dc)
	not dc in data.allowed_data_classifications
	msg := sprintf("resource %s (%s) has invalid DataClassification %q; allowed: %s", [t.addr, t.type, dc, concat(", ", data.allowed_data_classifications)])
}
