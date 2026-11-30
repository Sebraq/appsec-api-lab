package appsec.container_test

import rego.v1

import data.appsec.container

good := {
	"base_image": "python", "base_tag": "3.12-slim-bookworm", "base_digest": "",
	"user": "10001", "healthcheck": true, "env": {"DB_PATH": "/data/app.db"}, "expose": [8000],
}

test_allowed_config_has_no_deny if {
	count(container.deny) == 0 with input as good
}

test_root_user_is_denied if {
	some msg in container.deny with input as object.union(good, {"user": "root"})
	startswith(msg, "C1")
}

test_missing_user_is_denied if {
	container.deny["C1: el contenedor corre como root; definir USER con un usuario sin privilegios"] with input as object.union(good, {"user": ""})
}

test_latest_tag_is_denied if {
	some msg in container.deny with input as object.union(good, {"base_tag": "latest"})
	startswith(msg, "C2")
}

test_hardcoded_secret_is_denied if {
	some msg in container.deny with input as object.union(good, {"env": {"APP_SECRET_KEY": "secret123"}})
	startswith(msg, "C3")
}

test_empty_secret_value_is_allowed if {
	count(container.deny) == 0 with input as object.union(good, {"env": {"APP_SECRET_KEY": ""}})
}

test_missing_healthcheck_is_denied if {
	some msg in container.deny with input as object.union(good, {"healthcheck": false})
	startswith(msg, "C4")
}

test_missing_digest_only_warns if {
	count(container.warn) == 1 with input as good
	count(container.deny) == 0 with input as good
}
