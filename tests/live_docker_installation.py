"""I186 finite hosted witness: actual configured runtime and receipt production."""
from contextlib import ExitStack
from dataclasses import replace
import hashlib
import json
import os
import re
from uuid import uuid4
from unittest.mock import patch

from docker.errors import NotFound
from control_plane_kit_core.algebra import BlockSockets
from control_plane_kit_core.configuration import ConfigurationArtifact, ConfigurationFileMode, ConfigurationMediaType
from control_plane_kit_core.configuration_installation import configuration_installation_receipt_for_result
from control_plane_kit_core.configuration_instances import ConfigurationInstanceRef, ConfigurationInstanceSelection
from control_plane_kit_core.configuration_invocation import configuration_invocation_correlation_for_request
from control_plane_kit_core.operations import RunId
from control_plane_kit_core.planning import ActivityId, NodeTarget, ReconcileNode, StartNode
from control_plane_kit_core.products import (
    ContainerServerProduct, OciImageReference, ProductDescriptorCodec, ProductDescriptorDigest,
    ProductIdentity, ProductReference, ProductRuntimeContract,
)
from control_plane_kit_core.runtime_authority import (
    RuntimeAuthorityReference, RuntimeAuthorityAccessDelivery, RuntimeAuthorityAccessDeliveryKind,
)
from control_plane_kit_core.runtime_effects import (
    RetainedImagePredecessor,
    EffectResultKind, RuntimeEffectKind, RuntimeEffectRequest, RuntimeEffectSource, RuntimeProductMaterial,
)
from control_plane_kit_core.types import RuntimeKind
from control_plane_kit_interpreters.docker import (
    DockerRuntimeInterpreter, DockerSdkClient, DockerSdkConfigurationMount, DockerUnixSocketClientConfig,
)
from control_plane_kit_interpreters.docker.authority import DockerAuthorityConformance, docker_authority_conformance
from control_plane_kit_interpreters.docker.sdk import DockerSdkBindMount, matches_image_reference
from control_plane_kit_interpreters.docker.configuration import configuration_volume_name
from control_plane_kit_interpreters.docker.runtime import _container_name, _network_name
from live_docker_configuration import ConfigurationFixtureResources
from test_docker_installation_receipts import expected_identity
from control_plane_kit_core.secret_installation import secret_installation_receipt_for_result, secret_material_selection_fingerprint
from control_plane_kit_core.secret_selections import SecretVersionSelection
from control_plane_kit_core.secret_version_grants import SecretVersionResolutionGrant
from control_plane_kit_core.secrets import SecretEnvironmentDelivery, SecretFileDelivery, SecretReference, SecretUseIntent, SecretResolved, SecretValue
from control_plane_kit_core.runtime_effect_observation import runtime_effect_intent_for_request, runtime_effect_intent_fingerprint
from control_plane_kit_interpreters.docker.runtime import _secret_volume_name
from test_docker_runtime_interpreter import _grant


_LIMITS = {"network": 1, "volume": 6, "reader": 2, "helper": 21}
_PHASES = frozenset({"preflight", "authority-preflight", "network", "configuration-staging",
    "container-preparation", "container-remove", "container-create", "container-start", "installed-verification"})
_FAILURE_CODES = frozenset({
    "docker.configuration-effect-uncertain", "docker.configuration-material-conflict",
    "docker.configuration-evidence-invalid", "docker.configuration-result-capacity",
    "docker.runtime-request-invalid", "docker.unsupported-effect-kind", "docker.unsupported-runtime-kind",
    "docker.unsupported-activity-operation", "docker.runtime-authority-change-unsupported",
    "docker.product-material-required", "docker.image-reference-conflict", "docker.effect-uncertain",
    "docker.container-ownership-conflict", "docker.network-ownership-conflict",
    "docker.container-material-evidence-unsupported", "docker.container-network-conflict",
    "docker.container-image-conflict", "docker.container-not-running", "docker.container-authority-conflict",
    "docker.runtime-authority-delivery-conflict", "docker.runtime-authority-delivery-unsupported",
    "docker.environment-binding-conflict",
})


def _bounded_counts(counts):
    values = counts if type(counts) is dict else {}
    return {key: (values[key] if 0 <= values[key] <= limit else
                  "limit-exceeded" if values[key] > limit else "unavailable")
            if type(values.get(key)) is int else "unavailable" for key, limit in _LIMITS.items()}


def _runtime_diagnostic(step, result, counts):
    evidence = result.evidence if type(result.evidence) is dict else {}
    attempt = evidence.get("configuration_attempt")
    attempt = attempt if type(attempt) is dict else {}
    code = None if result.failure is None else result.failure.code
    phase = attempt.get("phase")
    def indices(key):
        value = attempt.get(key)
        return list(value) if type(value) in (list, tuple) and len(value) <= 32 and all(
            type(item) is int and 0 <= item < 32 for item in value) else "unavailable"
    return {"installation_runtime": "observed",
        "step": step if type(step) is str and step in ("created", "reused", "replaced") else "unavailable",
        "kind": result.kind.value if type(result.kind) is EffectResultKind else "unavailable",
        "failure_code": code if type(code) is str and code in _FAILURE_CODES else "unavailable",
        "phase": phase if type(phase) is str and phase in _PHASES else "unavailable",
        "attempted_indices": indices("attempted_indices"), "staged_indices": indices("staged_indices"),
        "old_removed": attempt.get("old_removed") if type(attempt.get("old_removed")) is bool else None,
        "unknown_created_resource": attempt.get("unknown_created_resource")
            if type(attempt.get("unknown_created_resource")) is bool else None,
        "receipt_present": "configuration_installation_receipt" in evidence,
        "completion_present": "configuration_invocation_completion" in evidence,
        "attempted_calls": _bounded_counts(counts)}


def _cleanup_diagnostic(state, resources):
    counts = {key: 0 for key in _LIMITS}
    for kind, _, _, _ in resources.entries:
        if kind in counts:
            counts[kind] += 1
    unresolved = len(resources.uncertain)
    return {"installation_cleanup": state if state in ("started", "passed", "HOLD") else "unavailable",
        "scope": "existing-acknowledged-resource-predicate",
        "recorded_candidates": _bounded_counts(counts),
        "unresolved_creates": unresolved if 0 <= unresolved <= sum(_LIMITS.values()) else "unavailable"}


def _write_diagnostic(project, *arguments):
    try:
        print(json.dumps(project(*arguments), sort_keys=True))
    except Exception:
        # Formatting or failed output cannot prevent exact fixture cleanup.
        return False
    return True


def _hardened_workload_kwargs(builder, arguments):
    # Preserve the runtime's exact reserved labels; add only fixture hardening.
    return {**builder(**arguments),
        "command": ["python", "-B", "-c", "import time; time.sleep(120)"],
        "user": "10006:10008", "read_only": True, "cap_drop": ["ALL"],
        "security_opt": ["no-new-privileges"]}


def _requests(workspace, image_reference, *, selected_secrets=False):
    def request(generation, suffix, reconcile):
        artifacts = tuple(ConfigurationArtifact(f"config-{index}", f"/etc/cpk-fixture/{index}.json",
            ConfigurationMediaType.JSON, json.dumps({"value": generation if index == 0 else "fixed"}),
            ConfigurationFileMode.READ_ONLY) for index in range(2))
        product = ContainerServerProduct(ProductIdentity("control-plane-kit-test", "installation-receipt", 1),
            OciImageReference("docker.io", "library/python", image_reference.split("@", 1)[1]),
            ProductRuntimeContract(sockets=BlockSockets(), configuration_artifacts=artifacts))
        descriptor = ProductDescriptorCodec().encode_document(product)
        material = RuntimeProductMaterial(node_id="receiver", runtime_id="docker",
            reference=ProductReference(product.identity, ProductDescriptorDigest(descriptor.content_digest)), product=product)
        instances = ConfigurationInstanceSelection(tuple(ConfigurationInstanceRef(
            f"{generation}-{index}", workspace, "docker", "receiver", artifact.artifact_id,
            artifact.target_path, artifact.media_type, artifact.file_mode, artifact.content_digest)
            for index, artifact in enumerate(artifacts)))
        effect = "effect-" + suffix
        request = RuntimeEffectRequest(effect, RuntimeEffectKind.CONFIGURATION_ACTIVITY_V1, RuntimeKind.DOCKER,
            RuntimeEffectSource(workspace, "request-" + suffix, RunId("run-" + suffix), "plan-" + suffix,
                "base-" + suffix, "desired-" + suffix, effect), ActivityId("activity-" + suffix),
            ReconcileNode(NodeTarget("receiver")) if reconcile else StartNode(NodeTarget("receiver")),
            products=(material,), configuration_instances=instances)
        if not selected_secrets:
            return request
        reference = SecretReference("secret://disposable/installation/token")
        intent = SecretUseIntent.APPLICATION_CONTROL_TOKEN
        selection = SecretVersionSelection(reference, intent, "version-" + generation)
        product = replace(product, runtime_contract=replace(product.runtime_contract, secret_deliveries=(
            SecretEnvironmentDelivery("CPK_FIXTURE_TOKEN", reference, intent),
            SecretFileDelivery("/run/secrets/cpk-fixture-token", reference, intent))))
        descriptor = ProductDescriptorCodec().encode_document(product)
        material = replace(material, product=product, secret_selections=(selection,),
            reference=ProductReference(product.identity, ProductDescriptorDigest(descriptor.content_digest)))
        request = replace(request, products=(material,))
        authority = _grant(reference, intent)
        grant = SecretVersionResolutionGrant(
            authorization_id=authority.authorization_id, workspace_id=workspace,
            reference_registration_id=authority.reference_registration_id,
            provider_registration_id=authority.provider_registration_id,
            endpoint_reference=authority.endpoint_reference, credential_reference=authority.credential_reference,
            selection=selection, actor_subject=authority.actor_subject, correlation_id="fixture-" + suffix,
            intent_fingerprint=authority.intent_fingerprint, operation_id=request.source.request_id,
            run_id=request.source.run_id.value, activity_id=request.activity_id.value, effect_id=effect,
            request_fingerprint=runtime_effect_intent_fingerprint(runtime_effect_intent_for_request(request)),
            selection_fingerprint=secret_material_selection_fingerprint(request))
        return replace(request, secret_resolution_grants=(grant,))
    return request("a", "created", False), request("a", "reused", True), request("b", "replaced", True)


def _socket_image_request(template, digest, *, incumbent=None, receipt=None):
    """Preserve all declared deliveries and selected material across the image pair."""
    authority = RuntimeAuthorityReference("fixture-local-docker")
    access = RuntimeAuthorityAccessDelivery(authority, RuntimeAuthorityAccessDeliveryKind.LOCAL_DOCKER_SOCKET_MOUNT)
    material, = template.products
    product = replace(material.product, image=replace(material.product.image, digest=digest),
        identity=replace(material.product.identity, contract_revision=1 if incumbent is None else 2))
    material = replace(material, product=product, runtime_authority_deliveries=(access,),
        reference=ProductReference.from_document(ProductDescriptorCodec().encode_document(product)))
    source = template.source
    proof = None
    if incumbent is not None:
        source = replace(source, base_graph_id=incumbent.source.desired_graph_id)
        proof = RetainedImagePredecessor.for_materials(workspace_id=source.workspace_id, plan_id=source.plan_id,
            base_graph_id=source.base_graph_id, desired_graph_id=source.desired_graph_id, authority_ref=authority,
            previous=incumbent.products[0], desired=material, prior_request_fingerprint=receipt.request_fingerprint,
            current_realization_fingerprint=receipt.current_realization_fingerprint)
    request = replace(template, products=(material,), source=source, authority_ref=authority,
        authority_deliveries=(access,), retained_image_predecessor=proof, secret_resolution_grants=())
    grant, = template.secret_resolution_grants
    return replace(request, secret_resolution_grants=(replace(grant,
        request_fingerprint=runtime_effect_intent_fingerprint(runtime_effect_intent_for_request(request)),
        selection_fingerprint=secret_material_selection_fingerprint(request)),))


def _configuration_templates(requests):
    """One unchanged image, one new file, and one version rotation on the same file use."""
    from control_plane_kit_core.environment import PublicStaticEnvironmentBinding
    from control_plane_kit_core.secret_version_grants import request_intent_commitment, secret_material_commitment

    original, _, rotated = requests
    material, = original.products
    selected_file, = (value for value in material.product.runtime_contract.secret_deliveries
                      if type(value) is SecretFileDelivery)
    product = replace(material.product, runtime_contract=replace(material.product.runtime_contract,
        secret_deliveries=(selected_file,)))
    material = replace(material, product=product,
        reference=ProductReference.from_document(ProductDescriptorCodec().encode_document(product)))
    original_grant, = original.secret_resolution_grants
    original = replace(original, products=(material,), secret_resolution_grants=())
    original = replace(original, secret_resolution_grants=(replace(original_grant,
        request_fingerprint=request_intent_commitment(original.descriptor()),
        selection_fingerprint=secret_material_commitment(original.source.workspace_id, material)),))
    start = _socket_image_request(original, product.image.digest)
    previous, = start.products
    artifact = replace(product.runtime_contract.configuration_artifacts[0], artifact_id="config-2",
        target_path="/etc/cpk-fixture/health.json", content='{"enabled":true}')
    new_contract = replace(previous.product.runtime_contract,
        configuration_artifacts=(*previous.product.runtime_contract.configuration_artifacts, artifact))
    desired = replace(previous, product=replace(previous.product, runtime_contract=new_contract),
        public_environment=(PublicStaticEnvironmentBinding("HEALTH_SETTINGS", artifact.target_path),),
        secret_selections=rotated.products[0].secret_selections)
    added = replace(start.configuration_instances.instances[0], allocation_id="new-health-settings",
        artifact_id=artifact.artifact_id, target_path=artifact.target_path, content_digest=artifact.content_digest)
    successor = replace(rotated, source=replace(rotated.source, base_graph_id=start.source.desired_graph_id),
        authority_ref=start.authority_ref, authority_deliveries=start.authority_deliveries,
        products=(desired,), configuration_instances=ConfigurationInstanceSelection((*start.configuration_instances.instances, added)),
        secret_resolution_grants=())
    return start, successor


def _configuration_successor(start, successor, receipt):
    from control_plane_kit_core.runtime_effects import ConfigurationPredecessor
    from control_plane_kit_core.secret_version_grants import request_intent_commitment, secret_material_commitment

    source = successor.source
    proof = ConfigurationPredecessor.for_materials(workspace_id=source.workspace_id, plan_id=source.plan_id,
        base_graph_id=source.base_graph_id, desired_graph_id=source.desired_graph_id,
        authority_ref=successor.authority_ref, previous=start.products[0], desired=successor.products[0],
        previous_instances=start.configuration_instances, desired_instances=successor.configuration_instances,
        prior_request_fingerprint=receipt.request_fingerprint, current_realization_fingerprint=receipt.current_realization_fingerprint)
    request = replace(successor, configuration_predecessor=proof)
    original_grant, = start.secret_resolution_grants
    grants = tuple(replace(original_grant, selection=owner.secret_selections[0],
        authorization_id="grant-" + owner.secret_selections[0].version_id,
        correlation_id="lookup-" + owner.secret_selections[0].version_id,
        operation_id=source.request_id, run_id=source.run_id.value, activity_id=request.activity_id.value,
        effect_id=request.effect_id, request_fingerprint=request_intent_commitment(request.descriptor()),
        selection_fingerprint=secret_material_commitment(source.workspace_id, owner))
        for owner in (start.products[0], successor.products[0]))
    return replace(request, secret_resolution_grants=grants)


def _installation_steps(requests, receipts, pair, configuration_replacement=False):
    if configuration_replacement:
        start, successor = requests
        yield start, "created"
        yield _configuration_successor(start, successor, receipts[0]), "replaced"
    elif pair is None:
        yield from zip(requests, ("created", "reused", "replaced"), strict=True)
    else:
        start = _socket_image_request(requests[0], pair[0].split("@")[1])
        yield start, "created"
        successor = _socket_image_request(requests[1], pair[1].split("@")[1], incumbent=start, receipt=receipts[0])
        assert successor.configuration_instances == start.configuration_instances
        assert successor.products[0].secret_selections == start.products[0].secret_selections
        yield successor, "replaced"


def run_installation_witness(client, sdk, image_reference, helper_image, *, selected_secrets=False, image_pair=None, configuration_replacement=False):
    workspace = "cpk186-" + uuid4().hex
    requests = _requests(workspace, image_reference, selected_secrets=selected_secrets)
    if configuration_replacement:
        if image_pair is not None or not selected_secrets:
            raise ValueError("configuration replacement needs one selected image and selected secrets")
        requests = _configuration_templates(requests)
    socket_access = image_pair is not None or configuration_replacement
    images = {}
    for reference in image_pair or (image_reference,):
        image = sdk.inspect_image(reference)
        if (image is None or not matches_image_reference(reference, image.repo_digests)
                or client.images.get(reference).id != image.image_id):
            raise RuntimeError("installation fixture image provenance unavailable")
        images[reference] = image
    image = images[image_reference]
    if socket_access:
        if (not selected_secrets or (image_pair is not None and
                (image_pair[0] != image_reference or len({item.image_id for item in images.values()}) != 2))
                or any(item.secret_file_owner_uid() != 0 for item in images.values())
                or any(item.configured_user != "" for item in images.values())):
            raise RuntimeError("retained image pair preflight failed")
        for reference in images:
            attrs = client.images.get(reference).attrs
            config = attrs["Config"]
            health = config.get("Healthcheck")
            if (attrs.get("Os") != "linux" or (image_pair is not None and attrs.get("Architecture") != "amd64")
                    or config.get("Entrypoint") or (health is not None and health != {"Test": ["NONE"]})):
                raise RuntimeError("retained image launch metadata does not match")
        socket = "/var/run/docker.sock"
        if not sdk.uses_local_socket(socket):
            raise RuntimeError("retained image test requires local Docker")
        socket_group = str(os.stat(socket).st_gid)
    if sdk.configuration_helper_image != helper_image or client.images.get(helper_image).id != helper_image:
        raise RuntimeError("installation fixture helper provenance unavailable")
    # Production image admission verifies RepoDigests again, with pull forbidden.
    resources = ConfigurationFixtureResources(client, workspace, image.image_id, helper_image,
        ownership_label="org.openj92.cpk.workspace")
    name, network = _container_name(requests[0], "receiver"), _network_name(requests[0], "docker")
    if configuration_replacement:
        allocations = requests
    else:
        allocations = (requests[0],) if image_pair else (requests[0], requests[2])
    volumes = {configuration_volume_name(ref) for request in allocations for ref in request.configuration_instances.instances}
    secret_volumes = tuple(_secret_volume_name(request, "receiver",
        next(delivery for delivery in request.products[0].product.runtime_contract.secret_deliveries
             if type(delivery) is SecretFileDelivery),
        owner_uid=image.secret_file_owner_uid()) for request in allocations) if selected_secrets else ()
    volumes.update(secret_volumes)
    for manager, coordinate in ((client.containers, name), (client.networks, network),
                                *((client.volumes, volume) for volume in sorted(volumes))):
        try:
            manager.get(coordinate)
        except NotFound:
            continue
        raise RuntimeError("installation fixture coordinate already exists")

    original_create = sdk.create_container
    original_helper = sdk._create_configuration_helper
    original_kwargs = sdk._container_create_kwargs
    network_type, volume_type = type(client.networks), type(client.volumes)
    original_network, original_volume = network_type.create, volume_type.create
    counts = dict(network=0, volume=0, reader=0, helper=0)

    def admit(kind, limit):
        counts[kind] += 1
        if counts[kind] > limit:
            raise RuntimeError("installation fixture resource ceiling exceeded")

    def create_network(manager, *args, **kwargs):
        if manager.client is not client or args or kwargs.get("name") != network:
            raise RuntimeError("installation fixture network out of scope")
        admit("network", 1)
        labels = dict(kwargs["labels"])
        return resources.create("network", network,
            lambda: original_network(manager, **{**kwargs, "labels": labels, "internal": True}), labels=labels)

    def create_volume(manager, *args, **kwargs):
        if manager.client is not client or args or kwargs.get("name") not in volumes:
            raise RuntimeError("installation fixture volume out of scope")
        admit("volume", len(volumes))
        labels = dict(kwargs["labels"])
        return resources.create("volume", kwargs["name"],
            lambda: original_volume(manager, **{**kwargs, "labels": labels}), labels=labels)

    def create_workload(**kwargs):
        reference = kwargs.get("image")
        expected_ref = image_pair[counts["reader"]] if image_pair and counts["reader"] < 2 else image_reference
        if kwargs.get("name") != name or reference != expected_ref:
            raise RuntimeError("installation fixture workload out of scope")
        admit("reader", 2)
        return resources.create("reader", name, lambda: original_create(**kwargs),
            labels=kwargs["labels"], reader_selection=(reference, images[reference].image_id) if socket_access else None)

    def create_helper(volume_name, *, readonly):
        if volume_name not in volumes:
            raise RuntimeError("installation fixture helper out of scope")
        admit("helper", 21 if selected_secrets else 14)
        return resources.create("helper", volume_name,
            lambda: original_helper(volume_name, readonly=readonly), volume=volume_name, readonly=readonly)

    def hardened_kwargs(**kwargs):
        result = _hardened_workload_kwargs(original_kwargs, kwargs)
        if socket_access:
            result["command"] = ["python", "-I", "-S", "-B", "-c", "import time; time.sleep(300)"]
        if selected_secrets:
            # Selected recipients retain the actual admitted image user.
            result.pop("user")
        return result

    def refuse_pull(*args, **kwargs):
        raise RuntimeError("installation fixture image pull prohibited")

    print(json.dumps({"installation_receipts": "planned", "workspace": workspace,
        "network": network, "workload": name, "volumes": sorted(volumes)}, sort_keys=True))
    identities, receipts = [], []
    observed_images = []
    diagnostics_available = True
    def emit(project, *arguments):
        nonlocal diagnostics_available
        diagnostics_available = _write_diagnostic(project, *arguments) and diagnostics_available
    try:
        with ExitStack() as stack:
            for owner, method, replacement in (
                (network_type, "create", create_network), (volume_type, "create", create_volume),
                (sdk, "create_container", create_workload), (sdk, "_create_configuration_helper", create_helper),
                (sdk, "_container_create_kwargs", hardened_kwargs), (sdk, "pull_image", refuse_pull),
            ):
                stack.enter_context(patch.object(owner, method, replacement))
            class Resolver:
                def resolve(self, grant):
                    assert type(grant) is SecretVersionResolutionGrant
                    return SecretResolved(grant.selection.reference, SecretValue("disposable-" + grant.selection.version_id))
            interpreter = DockerRuntimeInterpreter(sdk, authorized_secret_resolver=Resolver() if selected_secrets else None)
            retained_file = None
            for request, disposition in _installation_steps(requests, receipts, image_pair, configuration_replacement):
                image = images[request.products[0].product.image.execution_reference]
                result = interpreter.execute(request)
                emit(_runtime_diagnostic, disposition, result, counts)
                if result.kind is not EffectResultKind.SUCCEEDED:
                    raise RuntimeError("installation fixture runtime did not succeed")
                receipt = configuration_installation_receipt_for_result(
                    configuration_invocation_correlation_for_request(request), result)
                assert receipt is not None and receipt.disposition.value == disposition
                if selected_secrets:
                    secret_receipt = secret_installation_receipt_for_result(request, result)
                    assert secret_receipt is not None and secret_receipt.disposition == receipt.disposition
                    assert secret_receipt.current_realization_fingerprint == receipt.current_realization_fingerprint
                    assert secret_receipt.prior_realization_fingerprint == receipt.prior_realization_fingerprint
                    assert result.evidence["secret_attempt"]["secret_volumes_removed"] == 0
                    assert "disposable-version" not in json.dumps(result.descriptor())
                    if disposition == "created":
                        retained_file = sdk.inspect_secret_file(secret_volumes[0])
                    elif disposition == "replaced":
                        assert sdk.inspect_secret_file(secret_volumes[0]) == retained_file
                identity = result.evidence["configuration_attempt"]["container_id"]
                assert any(kind == "reader" and captured == identity for kind, captured, _, _ in resources.entries)
                assert receipt.current_realization_fingerprint == expected_identity(identity)
                observed = sdk.inspect_container(identity)
                assert observed is not None and observed.container_id == identity and observed.running
                assert observed.image_id == image.image_id
                observed_images.append(observed.image_id)
                resource = client.containers.get(identity)
                resource.reload()
                assert resource.id == identity and resource.attrs["Config"]["User"] == (image.configured_user if selected_secrets else "10006:10008")
                assert resource.attrs["HostConfig"]["ReadonlyRootfs"] is True
                assert resource.attrs["HostConfig"]["CapDrop"] == ["ALL"]
                assert "no-new-privileges" in resource.attrs["HostConfig"]["SecurityOpt"]
                assert not resource.attrs["HostConfig"]["PortBindings"]
                assert set(resource.attrs["NetworkSettings"]["Networks"]) == {network}
                if disposition == "created":
                    # Verify the selected explicit API path on this already-owned
                    # running container; no retained resource or DNS query.
                    dns_sdk = DockerSdkClient.from_authority(DockerUnixSocketClientConfig("/var/run/docker.sock", 5))
                    try:
                        if dns_sdk.client.info().get("ID") != client.info().get("ID"):
                            raise RuntimeError("DNSNames witness daemon differs")
                        dns_observed = dns_sdk.inspect_container(identity)
                        network_id = resource.attrs["NetworkSettings"]["Networks"][network]["NetworkID"]
                        members = () if dns_observed is None or dns_observed.network_attachments is None else tuple(
                            value for value in dns_observed.network_attachments if value.network_id == network_id)
                        if (dns_observed is None or dns_observed.container_id != identity or not dns_observed.running
                                or len(members) != 1 or members[0].dns_names is None):
                            raise RuntimeError("selected local daemon/API1.45 DNSNames is unavailable")
                        raw_dns = dns_sdk.client.api.inspect_container(identity)
                        endpoint = raw_dns["NetworkSettings"]["Networks"][network]
                        assert endpoint["NetworkID"] == network_id
                        assert members[0].dns_names == tuple(sorted(set(endpoint["DNSNames"])))
                        hostname = raw_dns["Config"]["Hostname"]
                        assert hostname in members[0].dns_names and hostname not in (endpoint.get("Aliases") or ())
                        assert resource.name in members[0].dns_names and identity[:12] in members[0].dns_names
                    finally:
                        dns_sdk.close()
                artifacts = {artifact.artifact_id: artifact for artifact in request.products[0].product.runtime_contract.configuration_artifacts}
                if socket_access:
                    assert docker_authority_conformance(observed,
                        expected_mounts=(DockerSdkBindMount(socket, socket, False),),
                        expected_groups=(socket_group,), client=sdk) is DockerAuthorityConformance.CONFORMANT
                assert len(resource.attrs["Mounts"]) == len(artifacts) + int(selected_secrets) + int(socket_access)
                if configuration_replacement and disposition == "replaced":
                    assert "HEALTH_SETTINGS=/etc/cpk-fixture/health.json" in resource.attrs["Config"]["Env"]
                    rotation = sdk.inspect_secret_file(secret_volumes[1])
                    assert rotation is not None and rotation.content_digest == hashlib.sha256(b"disposable-version-b").hexdigest()
                for ref in request.configuration_instances.instances:
                    mount = DockerSdkConfigurationMount(artifacts[ref.artifact_id], configuration_volume_name(ref))
                    actual = sdk.inspect_configuration_mount(identity, mount)
                    assert actual is not None and actual.container_id == identity
                    assert (actual.volume_name, actual.target_path, actual.subpath, actual.read_only) == (
                        mount.volume_name, mount.artifact.target_path, "content", True)
                    assert actual.file.regular_file and actual.file.mode == 0o444
                    assert actual.file.content_digest == mount.artifact.content_digest
                if disposition == "created":
                    assert receipt.prior_realization_fingerprint is None
                elif disposition == "reused":
                    assert identity == identities[0]
                    assert receipt.prior_realization_fingerprint == receipts[0].current_realization_fingerprint
                    assert receipt.request_fingerprint != receipts[0].request_fingerprint
                    assert counts == dict(network=1, volume=3 if selected_secrets else 2, reader=1, helper=12 if selected_secrets else 8)
                else:
                    assert identity != identities[0]
                    assert receipt.prior_realization_fingerprint == receipts[0].current_realization_fingerprint
                    assert receipt.current_realization_fingerprint != receipt.prior_realization_fingerprint
                    assert sdk.inspect_container(identities[0]) is None
                identities.append(identity)
                receipts.append(receipt)
            if configuration_replacement:
                assert (counts["network"], counts["volume"], counts["reader"]) == (1, 5, 2)
                assert len(set(identities)) == 2 and len(set(observed_images)) == 1
            elif image_pair:
                assert (counts["network"], counts["volume"], counts["reader"]) == (1, 3, 2)
                assert len(set(identities)) == 2 and 0 < counts["helper"] <= 21
            else:
                assert counts == dict(network=1, volume=6 if selected_secrets else 4, reader=2, helper=21 if selected_secrets else 14)
            network_ids = [identity for kind, identity, _, _ in resources.entries if kind == "network"]
            assert len(network_ids) == 1
            assert client.networks.get(network_ids[0]).attrs["Internal"] is True
    finally:
        emit(_cleanup_diagnostic, "started", resources)
        try:
            resources.cleanup()
        except Exception:
            emit(_cleanup_diagnostic, "HOLD", resources)
            raise
        else:
            emit(_cleanup_diagnostic, "passed", resources)
    if not diagnostics_available:
        raise RuntimeError("installation fixture diagnostics unavailable")
    print(json.dumps({"installation_receipts": "passed", "sequence": [r.disposition.value for r in receipts],
        "selected_secret_receipts": selected_secrets,
        "configuration_replacement": configuration_replacement,
        "stable_reuse_identity": "not-requested" if socket_access else True, "distinct_replacement_identity": True,
        "retained_image_pair": [
            {"reference": ref, "observed_image_id": image_id,
             "observed_incarnation": receipt.current_realization_fingerprint}
            for ref, image_id, receipt in zip(image_pair, observed_images, receipts, strict=True)
        ] if image_pair else None,
        "prior_absence_verified": True, "all_selected_material_verified": True,
        "dns_names_api145": True,
        "configured_hostname_separate_from_aliases": True,
        "custom_hostname_collision": "unit-fixture-only",
        "resources": counts, "residue": "absent"}, sort_keys=True))


if __name__ == "__main__":
    # Explicit standalone entry point. The owning suite imports the ordinary witness.
    import argparse
    import docker

    cli = argparse.ArgumentParser()
    cli.add_argument("--retained-image-pair", nargs=2, metavar=("PREVIOUS", "SUCCESSOR"), required=True)
    cli.add_argument("--engine-id", required=True)
    cli.add_argument("--helper-image-id", required=True)
    args = cli.parse_args()
    pair = tuple(args.retained_image_pair)
    if any(not re.fullmatch(r"docker\.io/library/python@sha256:[0-9a-f]{64}", value) for value in pair):
        cli.error("the retained image witness accepts only official Python digests")
    client = docker.from_env()
    try:
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", args.helper_image_id):
            cli.error("the helper requires an immutable image ID")
        if client.info().get("ID") != args.engine_id:
            raise RuntimeError("retained image test engine mismatch")
        sdk = DockerSdkClient(client=client, configuration_helper_image=args.helper_image_id)
        controller = client.containers.get("cpk258-retained-pair-01")
        controller.reload()
        if (not re.fullmatch(r"[0-9a-f]{12}", os.environ.get("HOSTNAME", ""))
                or controller.id[:12] != os.environ["HOSTNAME"]
                or controller.attrs["Image"] != args.helper_image_id
                or client.images.get(args.helper_image_id).id != args.helper_image_id
                or controller.labels.get("org.openj92.cpk.test-run") != controller.name):
            raise RuntimeError("retained image controller correlation failed")
        print(json.dumps({"controller_id": controller.id, "controller_image_id": controller.attrs["Image"],
            "engine_id": args.engine_id}, sort_keys=True))
        run_installation_witness(client, sdk, pair[0], args.helper_image_id, selected_secrets=True, image_pair=pair)
    finally:
        client.close()
