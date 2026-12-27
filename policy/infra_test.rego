package infra

import rego.v1

# A small plan that follows every rule. Each test below breaks one thing.
resource(type, after) := {"mode": "managed", "type": type, "address": type, "change": {"after": after}}

good := {"resource_changes": [
	resource("aws_db_instance", {"publicly_accessible": false, "storage_encrypted": true, "manage_master_user_password": true}),
	resource("aws_db_parameter_group", {"parameter": [{"name": "rds.force_ssl", "value": "1"}]}),
	resource("aws_vpc_security_group_ingress_rule", {"cidr_ipv4": null, "prefix_list_id": "pl-1"}),
	resource("aws_security_group", {"name": "x"}),
	resource("aws_lb", {"internal": true}),
	resource("aws_iam_role", {"permissions_boundary": "arn:aws:iam::1:policy/x-boundary"}),
	resource("aws_iam_role_policy", {"policy": `{"Statement":[{"Effect":"Allow","Action":["ecr:GetAuthorizationToken"],"Resource":"*"}]}`}),
	resource("aws_cloudfront_distribution", {
		"default_cache_behavior": [{"cache_policy_id": caching_disabled, "viewer_protocol_policy": "https-only"}],
		"ordered_cache_behavior": [{"cache_policy_id": "static", "path_pattern": "/resources/*", "viewer_protocol_policy": "https-only"}],
	}),
]}

broken(index, path, value) := json.patch(good, [{
	"op": "add",
	"path": sprintf("/resource_changes/%d/change/after/%s", [index, path]),
	"value": value,
}])

test_good_plan_passes if count(deny) == 0 with input as good

test_each_bad_change_is_denied if {
	every plan in [
		broken(0, "publicly_accessible", true),
		broken(0, "storage_encrypted", false),
		broken(0, "manage_master_user_password", null),
		broken(1, "parameter", [{"name": "rds.force_ssl", "value": "0"}]),
		broken(2, "cidr_ipv4", "0.0.0.0/0"),
		broken(2, "cidr_ipv6", "::/0"),
		broken(3, "ingress", [{"cidr_blocks": ["0.0.0.0/0"]}]),
		broken(4, "internal", false),
		broken(5, "permissions_boundary", ""),
		broken(6, "policy", `{"Statement":{"Effect":"Allow","Action":"s3:*","Resource":"arn:aws:s3:::x"}}`),
		broken(6, "policy", `{"Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}`),
		broken(7, "default_cache_behavior/0/cache_policy_id", "static"),
		broken(7, "default_cache_behavior/0/viewer_protocol_policy", "allow-all"),
		broken(7, "ordered_cache_behavior/0/path_pattern", "/api/*"),
	] {
		count(deny) == 1 with input as plan
	}
}

test_deleted_resources_are_ignored if {
	count(deny) == 0 with input as {"resource_changes": [{"mode": "managed", "type": "aws_lb", "address": "x", "change": {"after": null}}]}
}

test_wrong_file_is_denied if count(deny) == 1 with input as {}
