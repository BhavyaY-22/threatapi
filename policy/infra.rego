# Rules for the Terraform plan (terraform show -json). They run on every pull
# request and again right before a deployment.
package infra

import rego.v1

# Everything that will exist after the apply.
resources contains r if {
	some r in input.resource_changes
	r.mode == "managed"
	r.change.after != null
}

of_type(type) := {r | some r in resources; r.type == type}

# --- T09: databases ---------------------------------------------------------------

deny contains msg if {
	some r in of_type("aws_db_instance")
	object.get(r.change.after, "publicly_accessible", false) != false
	msg := sprintf("%s must not be publicly accessible (T09)", [r.address])
}

deny contains msg if {
	some r in of_type("aws_db_instance")
	object.get(r.change.after, "storage_encrypted", false) != true
	msg := sprintf("%s must encrypt its storage (T09)", [r.address])
}

# T08: a password argument would end up in the Terraform state.
deny contains msg if {
	some r in of_type("aws_db_instance")
	object.get(r.change.after, "manage_master_user_password", false) != true
	msg := sprintf("%s must let RDS manage its password (T08)", [r.address])
}

deny contains msg if {
	some r in of_type("aws_db_parameter_group")
	not forces_tls(r)
	msg := sprintf("%s must set rds.force_ssl to 1 (T09)", [r.address])
}

forces_tls(r) if {
	some p in r.change.after.parameter
	p.name == "rds.force_ssl"
	p.value == "1"
}

# --- T02 and T09: nothing is reachable except through CloudFront --------------------

deny contains msg if {
	some r in of_type("aws_vpc_security_group_ingress_rule")
	some field in ["cidr_ipv4", "cidr_ipv6"]
	is_string(object.get(r.change.after, field, null))
	msg := sprintf("%s must allow a security group or prefix list, not an address range (T09)", [r.address])
}

# Rules written inside the group would escape the check above.
deny contains msg if {
	some r in of_type("aws_security_group")
	count(object.get(r.change.after, "ingress", [])) > 0
	msg := sprintf("%s: write inbound rules as separate resources (T09)", [r.address])
}

deny contains msg if {
	some r in resources
	r.type in {"aws_lb", "aws_alb"}
	object.get(r.change.after, "internal", false) != true
	msg := sprintf("%s must be internal (T02)", [r.address])
}

# --- T12: roles -----------------------------------------------------------------------

deny contains msg if {
	some r in of_type("aws_iam_role")
	not endswith(object.get(r.change.after, "permissions_boundary", ""), "-boundary")
	msg := sprintf("%s must carry the permissions boundary (T12)", [r.address])
}

# Policies that contain a not yet known ARN cannot be read from the plan.
# Checkov covers those by reading the source code instead.
deny contains msg if {
	some r in resources
	r.type in {"aws_iam_role_policy", "aws_iam_policy"}
	is_string(r.change.after.policy)
	some statement in as_array(json.unmarshal(r.change.after.policy).Statement)
	statement.Effect == "Allow"
	some action in as_array(statement.Action)
	too_broad(action, as_array(statement.Resource))
	msg := sprintf("%s: '%s' is too broad (T12)", [r.address, action])
}

too_broad(action, _) if contains(action, "*")

too_broad(action, targets) if {
	"*" in targets
	action != "ecr:GetAuthorizationToken" # AWS accepts only "*" for this one
}

as_array(x) := x if is_array(x)

as_array(x) := [x] if not is_array(x)

# --- T13: caching ------------------------------------------------------------------------

caching_disabled := "4135ea2d-6df8-44a3-9df3-4b5a84be39ad"

cacheable_paths := {"/resources/*"}

deny contains msg if {
	some r in of_type("aws_cloudfront_distribution")
	some behavior in r.change.after.default_cache_behavior
	behavior.cache_policy_id != caching_disabled
	msg := sprintf("%s: the default behavior must not cache (T13)", [r.address])
}

deny contains msg if {
	some r in of_type("aws_cloudfront_distribution")
	some behavior in object.get(r.change.after, "ordered_cache_behavior", [])
	behavior.cache_policy_id != caching_disabled
	not behavior.path_pattern in cacheable_paths
	msg := sprintf("%s: '%s' must not be cached (T13)", [r.address, behavior.path_pattern])
}

# T01: a token must never travel unencrypted.
deny contains msg if {
	some r in of_type("aws_cloudfront_distribution")
	some behavior in array.concat(
		r.change.after.default_cache_behavior,
		object.get(r.change.after, "ordered_cache_behavior", []),
	)
	behavior.viewer_protocol_policy != "https-only"
	msg := sprintf("%s must use https-only (T01)", [r.address])
}

# --- A plan without resources would pass everything above by accident -------------------------

deny contains "this does not look like a Terraform plan" if not input.resource_changes
