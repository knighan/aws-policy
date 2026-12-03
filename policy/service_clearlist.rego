# SERVICE CLEARLIST -- only approved AWS resource types may be provisioned.
# This is the "clearlist the plan" rule: anything not on the list is denied,
# which is how unapproved services stay out of regulated accounts.
package terraform.security

deny contains msg if {
	some t in created
	not t.type in data.allowed_resource_types
	msg := sprintf("resource type %s (%s) is not on the service clearlist; request an exception via the platform team", [t.type, t.addr])
}
