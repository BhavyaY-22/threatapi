package images

import rego.v1

digest64 := "@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

from(stage, value) := {"Cmd": "from", "Stage": stage, "Value": value}

user(stage, name) := {"Cmd": "user", "Stage": stage, "Value": [name]}

good := [
	from(0, [concat("", ["maven:3", digest64]), "AS", "build"]),
	from(1, [concat("", ["jre:21", digest64])]),
	user(1, "10001"),
]

test_good_file_passes if count(deny) == 0 with input as good

test_reusing_a_stage_is_allowed if {
	count(deny) == 0 with input as array.concat(good, [from(2, ["build"]), user(2, "10001")])
}

test_tag_only_is_denied if {
	count(deny) == 1 with input as [from(0, ["jre:21"]), user(0, "10001")]
}

test_missing_user_is_denied if {
	count(deny) == 1 with input as [from(0, [concat("", ["jre:21", digest64])])]
}

test_user_in_an_earlier_stage_does_not_count if {
	count(deny) == 1 with input as [
		from(0, [concat("", ["maven:3", digest64]), "AS", "build"]),
		user(0, "10001"),
		from(1, [concat("", ["jre:21", digest64])]),
	]
}

test_root_is_denied if {
	every name in ["root", "0", "0:0", "root:root"] {
		count(deny) == 1 with input as [from(0, [concat("", ["jre:21", digest64])]), user(0, name)]
	}
}
