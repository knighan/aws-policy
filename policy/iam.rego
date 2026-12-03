# IAM HYGIENE -- inline role policies must not grant wildcard actions or allow
# "Resource": "*" with any action other than read-only operations.
# This rule evaluates the JSON policy document attached to `aws_iam_role_policy`.
package terraform.security

is_wildcard_action(action) if action == "*"

is_wildcard_action(action) if endswith(action, ":*")

deny contains msg if {
	some t in created
	t.type == "aws_iam_role_policy"
	doc := object.get(t.after, "policy", "{}")
	parsed := json.unmarshal(doc)
	some stmt in parsed.Statement
	stmt.Effect == "Allow"
	some action in _as_array(stmt.Action)
	is_wildcard_action(action)
	msg := sprintf("IAM role policy %s contains wildcard action %q in an Allow statement", [t.addr, action])
}

# "Resource": "*" on a non-read-only Allow statement is also caught.
deny contains msg if {
	some t in created
	t.type == "aws_iam_role_policy"
	doc := object.get(t.after, "policy", "{}")
	parsed := json.unmarshal(doc)
	some stmt in parsed.Statement
	stmt.Effect == "Allow"
	stmt.Resource == "*"
	some action in _as_array(stmt.Action)
	not startswith(lower(action), "get")
	not startswith(lower(action), "list")
	not startswith(lower(action), "describe")
	msg := sprintf("IAM role policy %s has Resource=* with broad Allow action %q", [t.addr, action])
}

# Action can be a string or an array in a policy document.
_as_array(v) := v if is_array(v)

_as_array(v) := [v] if not is_array(v)
