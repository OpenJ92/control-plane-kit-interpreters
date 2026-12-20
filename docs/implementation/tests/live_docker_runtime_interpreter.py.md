# Docker environment replacement

[Source](../../../tests/live_docker_runtime_interpreter.py)

The pinned suite starts a disposable HTTP workload using the real Docker
interpreter. A second container reads Hello World by node alias. After a public
environment edit the same peer reads Hello Jacob. Docker must report a new
workload ID on exactly the original network ID, with its declared alias. The
original workload must be absent and the peer must retain its start time.
The interpreter executes the product’s declared HTTP readiness check on the
replacement. Only the test workload’s command and hardening options are
supplied by the fixture. The interpreter supplies the network configuration.
This checks the adapter on a disposable daemon workspace. It does not certify
an installed CPK run or public ingress.

## Retained data after compute removal

The same suite starts a disposable product with two named data mounts.
The writer puts a distinct marker in each mount. The interpreter handles
`StopNode` and `RemoveNodeResource` on the next plan. With the writer gone,
the check compares each detached volume's name, creation time and ownership
labels. A fresh, network-disabled reader mounts both read-only and verifies
both markers. Only then does the suite report successful preservation and
cleanup of its own test resources. This exercises the Docker boundary for
[Core #2201](https://github.com/OpenJ92/control-plane-kit/issues/2201).
Application backup consistency and route removal need separate evidence.
