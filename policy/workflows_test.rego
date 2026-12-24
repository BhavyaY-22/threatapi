package workflows

import rego.v1

sha := "3d3c42e5aac5ba805825da76410c181273ba90b1"

workflow(uses, trigger) := {
	"true": trigger,
	"permissions": {},
	"jobs": {"build": {"steps": [{"uses": uses}, {"run": "echo hi"}]}},
}

test_sha_is_allowed if {
	count(deny) == 0 with input as workflow(concat("@", ["actions/checkout", sha]), {"pull_request": null})
}

test_local_action_is_allowed if {
	count(deny) == 0 with input as workflow("./.github/actions/x", {"push": null})
}

test_tag_is_denied if {
	count(deny) == 1 with input as workflow("actions/checkout@v7", {"push": null})
}

test_short_sha_is_denied if {
	count(deny) == 1 with input as workflow("actions/checkout@3d3c42e", {"push": null})
}

test_missing_permissions_is_denied if {
	count(deny) == 1 with input as {"true": "push", "jobs": {}}
}

test_write_all_is_denied if {
	count(deny) == 1 with input as {"true": "push", "permissions": "write-all", "jobs": {}}
}

test_pull_request_target_is_denied_in_every_form if {
	every trigger in ["pull_request_target", ["push", "pull_request_target"], {"pull_request_target": null}] {
		count(deny) == 1 with input as {"true": trigger, "permissions": {}, "jobs": {}}
	}
}
