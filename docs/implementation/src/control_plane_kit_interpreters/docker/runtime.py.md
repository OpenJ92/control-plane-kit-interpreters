Source: [docker/runtime.py](../../../../../src/control_plane_kit_interpreters/docker/runtime.py).

For the configured replacement path, Core's old/new material and predecessor
commitment enter `_configuration_node`. Existing image, authority, configuration
and secret-recipient checks remain. `_retained_data_witness` adds complete mounted
volume correlation and local retained-volume metadata before staging/removal,
after creation before startup, and before success evidence. `_prepare_node_container`
refuses to create missing data when `require_retained_data` is selected.

The witness is read-only and owns no graph, approval or durable operation state.
Late ambiguity preserves resources and yields no successful installation receipt.
See [replacement decisions and limits](../../../docker-configuration-replacement.md)
and the [focused laws](../../../tests/test_docker_retained_data.py.md). Ordinary
initial provisioning of retained data keeps its previous behavior.

For a new ordinary Docker StartNode with no files, secrets, retained mounts or
authority deliveries, creation must supply the immutable ID used for startup.
Final inspection must resolve the logical name to that same ID with an empty
volume set and pass ownership, network, image, authority and running checks.
Only this path with a runtime authority reference emits the bounded node
installation receipt. Its request and
incarnation commitments correlate with the original effect. A restart or reuse
cannot supply a new creation receipt. Operations owns durable selection and
acceptance. See the [phase tests](../../../tests/test_docker_start_node_phase_total.py.md).
