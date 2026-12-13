# Local Docker service checks

[Source](../../../tests/live_docker_secret.py)

The pinned suite verifies the local daemon identity and resolves its cached
policy image by digest before passing that image to the environment-replacement
check. The replacement check owns and verifies cleanup of its disposable resources.
