# Local Docker service checks

[Source](../../../tests/live_docker_secret.py)

The pinned suite verifies the local daemon identity and resolves its cached
policy image by digest before passing that image to the environment-replacement
check. The replacement check owns and verifies cleanup of its disposable resources.
The same controller calls the [retained data check](live_docker_runtime_interpreter.py.md)
with that cached image and verified Docker client. It uses a separate temporary
workspace and no deployed application credentials.
