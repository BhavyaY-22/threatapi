# T04 and T05: rules for GitHub Actions workflows.
package workflows

import rego.v1

# A tag can be moved to malicious code. A full commit SHA cannot.
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	uses := step.uses
	not startswith(uses, "./")
	not regex.match(`^[^@]+@[0-9a-f]{40}$`, uses)
	msg := sprintf("job '%s': '%s' must be pinned to a full commit SHA (T04)", [job_name, uses])
}

deny contains msg if {
	some job_name, job in input.jobs
	uses := job.uses
	not startswith(uses, "./")
	not regex.match(`^[^@]+@[0-9a-f]{40}$`, uses)
	msg := sprintf("job '%s': reusable workflow '%s' must be pinned to a full commit SHA (T04)", [job_name, uses])
}

# Without this block, jobs may get broader default rights.
deny contains "set top-level 'permissions' so jobs start with the least access (T05)" if {
	not has_permissions
}

deny contains "top-level 'permissions' must not be write-all (T05)" if {
	input.permissions == "write-all"
}

# This trigger can run a stranger's code with access to repository secrets.
deny contains "the pull_request_target trigger is not allowed (T05)" if {
	uses_trigger("pull_request_target")
}

has_permissions if "permissions" in object.keys(input)

# YAML reads the key 'on' as the boolean true, so check both spellings.
triggers contains input[key] if some key in {"on", "true"}

uses_trigger(name) if name in triggers

uses_trigger(name) if {
	some trigger in triggers
	is_object(trigger)
	name in object.keys(trigger)
}

uses_trigger(name) if {
	some trigger in triggers
	is_array(trigger)
	name in trigger
}
