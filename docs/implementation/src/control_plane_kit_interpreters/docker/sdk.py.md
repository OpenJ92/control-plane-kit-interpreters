Source: [src/control_plane_kit_interpreters/docker/sdk.py](../../../../../src/control_plane_kit_interpreters/docker/sdk.py).
Maintain this companion in the same change when the source or its selected imports change the contract.

`DockerSdkClient.create_container` builds the request and endpoint configuration, then calls
the installed Docker SDK’s high-level `containers.create` once. A successful return carries
identity evidence only when the returned model’s `attrs["Id"]` is a canonical 64-character
lowercase hexadecimal ID. Otherwise the adapter returns `None`. A container may exist in
either case. Looking it up by name can resolve to a different container.

The [runtime](../../../../../src/control_plane_kit_interpreters/docker/runtime.py) uses this
distinction during configuration replacement. It starts the replacement by the returned ID
and treats missing identity as an unknown observation. The ordinary StartNode creation path
still starts by name. Keep these two consumers distinct when changing the adapter.
The [creation identity tests](../../../tests/test_docker_creation_identity.py.md) exercise
the return value, name reuse and provider exceptions with a fake SDK.

A provider exception during the high-level create call leaves the effect uncertain.
In the Docker 7.2.0 witness, that call included both creation and a follow-up inspect.
The `sdk-create` diagnostic covers the whole call. The selected Docker extra permits a
version range, so verify installed SDK behavior before attributing a failure to either
operation. See the [StartNode diagnostics](../../../../../README.md#startnode-creation-diagnostics),
[dependency declaration](../../../../../pyproject.toml) and [historical witness](../../../tests/live_docker_start_node_contract.py.md).

`DockerSdkResourceInspection.volume_mounts` is the bounded complete effective
named-volume list (name, destination, read-only mode), or `None` for incomplete,
malformed, duplicate-target or unsupported mount evidence. An empty tuple means
an observed empty volume set. Bind mounts remain under their existing authority
validator. Retained replacement consumes this field together with the existing
local-volume metadata reader; mount names alone never attest continuity.

The optional field is appended to preserve older positional constructors.
Each observed volume also carries `root_mounted`: true only for one congruent
configured whole-volume binding, false for an explicit subpath, unknown for
missing/ambiguous evidence. This distinction is required only for retained data;
existing readonly content-subpath verification remains its own owner.

Ordinary reconciliation uses the same Docker create request as initial startup.
The request selects the workspace network and declares the node aliases on that
endpoint before Docker creates the container. The adapter starts the canonical
container ID returned by that creation. If the response lacks a canonical ID,
creation may already have taken effect and the adapter stops there. A name lookup
could select a different container. The runtime still checks the complete network
set when inspecting the predecessor and the replacement.
