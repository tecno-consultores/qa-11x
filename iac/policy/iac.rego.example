package main

import rego.v1

_as_array(x) := x if is_array(x)

_as_array(x) := [x] if not is_array(x)

deny contains msg if {
	some name, sg in input.resource.aws_security_group
	some body in _as_array(sg)
	some ingress in _as_array(body.ingress)
	some cidr in ingress.cidr_blocks
	cidr == "0.0.0.0/0"
	msg := sprintf("Security group %q must not allow unrestricted 0.0.0.0/0 ingress", [name])
}
