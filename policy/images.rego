# T04 and T12: rules for the Dockerfile.
package images

import rego.v1

instructions(cmd) := [i | some i in input; lower(i.Cmd) == cmd]

# Names given to earlier build stages: "FROM x AS build".
stage_names contains lower(i.Value[2]) if {
	some i in instructions("from")
	count(i.Value) == 3
}

# A tag can be moved. A digest always means the same image.
deny contains msg if {
	some i in instructions("from")
	image := i.Value[0]
	not lower(image) in stage_names
	not regex.match(`@sha256:[0-9a-f]{64}$`, image)
	msg := sprintf("base image '%s' must be pinned with @sha256:... (T04)", [image])
}

final_user := users[count(users) - 1].Value[0] if {
	last_stage := max([i.Stage | some i in input])
	users := [i | some i in instructions("user"); i.Stage == last_stage]
	count(users) > 0
}

deny contains "the final image must set USER to a non-root user (T12)" if not final_user

deny contains "the final image must not run as root (T12)" if {
	regex.match(`^(root|0)(:|$)`, final_user)
}
