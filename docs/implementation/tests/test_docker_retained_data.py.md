Source: [tests/test_docker_retained_data.py](../../../tests/test_docker_retained_data.py).

The existing SDK/provider fixtures expose real-shaped volume observations; tests
exercise the actual runtime interpreter rather than emulate CPK state. Laws cover
both credential-version directions, exact volume/mount continuity, missing data
without provisioning, malformed metadata, unexpected mounts, and late loss or
substitution without successor start. This is interpreter boundary evidence;
full CPK disposable integration owns real retained-byte and durable-history proof.

Tests-only `138e29d` produced 15 expected assertions, zero errors, in 779 tests
against selected Core `0d4f134` through the unmodified local-core Docker gate.
Additional driver/timestamp and late pre-preparation/create-loss subcases
strengthen those same refusal laws. No separate executed red is claimed for them.
