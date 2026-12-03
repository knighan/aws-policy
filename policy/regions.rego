# REGION CLEARLIST -- only approved regions may appear in resource changes.
# Global resources (IAM, Route 53, CloudFront...) carry no `region` attribute
# and are skipped by the first rule.
package terraform.security

deny contains msg if {
	some t in touched
	region := t.after.region
	not region in data.allowed_regions
	msg := sprintf("resource %s (%s) is in disallowed region %q; allowed: %s", [t.addr, t.type, region, concat(", ", data.allowed_regions)])
}

# Resources without their own region inherit a provider region. The provider
# local name may not be "aws" (aliases like "aws.backup" exist), so every
# aws-prefixed provider config is checked. When the provider region is a
# variable, `constant_value` is absent and this rule cannot evaluate it --
# it skips rather than guessing (the region SCP is the hard floor there).
deny contains msg if {
	some t in touched
	not t.after.region
	some name, prov in input.configuration.provider_config
	startswith(name, "aws")
	region := prov.expressions.region.constant_value
	not region in data.allowed_regions
	msg := sprintf("resource %s inherits disallowed provider region %q from provider %q", [t.addr, region, name])
}
