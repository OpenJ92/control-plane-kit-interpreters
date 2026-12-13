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
