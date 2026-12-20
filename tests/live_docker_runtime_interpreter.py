"""Live Docker proof for RuntimeEffectRequest -> Docker SDK interpretation."""

from __future__ import annotations

import json
from dataclasses import replace
from unittest.mock import patch
from uuid import uuid4

from control_plane_kit_core.algebra import BlockSockets, ProviderSocket
from control_plane_kit_core.environment import PublicStaticEnvironmentBinding
from control_plane_kit_core.lifecycle import ResourceLifecycle
from control_plane_kit_core.operations.run_identity import RunId
from control_plane_kit_core.operations.execution import EffectResultKind
from control_plane_kit_core.planning import (
    ActivityId,
    NodeTarget,
    ReconcileNode,
    RemoveNodeResource,
    RuntimeTarget,
    StartNode,
    StartRuntime,
    StopNode,
    WaitForHealthy,
)
from control_plane_kit_core.products import (
    ContainerServerProduct,
    OciImageReference,
    ProductDescriptorCodec,
    ProductDescriptorDigest,
    ProductIdentity,
    ProductReference,
    ProductRuntimeContract,
    ProviderRuntimePort,
    RetainedDataMount,
)
from control_plane_kit_core.runtime_effects import (
    RuntimeEffectKind,
    RuntimeEffectRequest,
    RuntimeEffectSource,
    RuntimeProductMaterial,
)
from control_plane_kit_core.types import Protocol, RuntimeKind
from control_plane_kit_core.verification import HttpCheck, VerificationContract, VerificationOutcome

from control_plane_kit_interpreters.docker import (
    DockerRuntimeInterpreter,
    DockerSdkClient,
)


_GREETING_SERVER = """
from http.server import BaseHTTPRequestHandler, HTTPServer
import os
class Greeting(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/health/ready":
            self.send_response(200)
            self.end_headers()
            return
        self.send_response(200)
        self.end_headers()
        self.wfile.write(os.environ['GREETING'].encode())
HTTPServer(('0.0.0.0', 8080), Greeting).serve_forever()
"""


def _expect_greeting(peer, expected):
    # This separate container exercises Docker DNS and the workload socket.
    probe = """
import http.client, sys, time
deadline = time.monotonic() + 10
while True:
    connection = http.client.HTTPConnection('api', 8080, timeout=2)
    try:
        connection.request('GET', '/')
        reply = connection.getresponse()
        assert (reply.status, reply.read(256)) == (200, sys.argv[1].encode())
        break
    except ConnectionRefusedError:
        if time.monotonic() >= deadline:
            raise
        time.sleep(0.05)
    finally:
        connection.close()
"""
    assert peer.exec_run(["python", "-B", "-c", probe, expected]).exit_code == 0, (
        "sibling could not read the expected greeting through the node alias"
    )


def run_environment_replacement(client, sdk, canonical):
    from live_docker_configuration import ConfigurationFixtureResources
    from control_plane_kit_interpreters.docker.runtime import _container_name, _network_name, _runtime_labels

    workspace = "cpk270-" + uuid4().hex
    ready = HttpCheck(check_id="ready", provider_socket="internal", path="/health/ready")
    product = replace(
        _material().product,
        image=OciImageReference("docker.io", "library/python", canonical.split("@", 1)[1]),
        runtime_contract=ProductRuntimeContract(
            sockets=BlockSockets(providers=(ProviderSocket("internal", Protocol.HTTP),)),
            provider_ports=(ProviderRuntimePort("internal", 8080),),
            verification=VerificationContract((ready,)),
        ),
    )
    descriptor = ProductDescriptorCodec().encode_document(product)
    material = replace(
        _material(),
        product=product,
        reference=ProductReference(product.identity, ProductDescriptorDigest(descriptor.content_digest)),
    )

    def request(operation, greeting, before, after):
        configured = replace(material, public_environment=(PublicStaticEnvironmentBinding("GREETING", greeting),))
        invocation = _request(operation, products=(configured,))
        source = replace(
            invocation.source, workspace_id=workspace, plan_id="plan-" + after,
            base_graph_id=before, desired_graph_id=after,
        )
        return replace(invocation, source=source)

    start = request(StartNode(NodeTarget("api")), "Hello World", "empty", "world")
    change = request(ReconcileNode(NodeTarget("api")), "Hello Jacob", "world", "jacob")
    name, network = _container_name(start, "api"), _network_name(start, "docker")
    labels = _runtime_labels(start, "docker")
    image = client.images.get(canonical)
    resources = ConfigurationFixtureResources(client, workspace, image.id, image.id,
        ownership_label="org.openj92.cpk.workspace")
    create = client.containers.create
    incarnation_ids = []

    def create_workload(manager, reference, **kwargs):
        assert manager.client is client
        assert reference == canonical and kwargs["name"] == name
        assert kwargs["labels"]["org.openj92.cpk.workspace"] == workspace
        assert len(incarnation_ids) < 2
        # Supply a deterministic process to the already-cached Python image.
        # The real SDK retains control of the container network and aliases.
        obj = resources.create("reader", name, lambda: create(
            reference, **dict(kwargs, command=["python", "-B", "-c", _GREETING_SERVER],
                              user="10006:10008", read_only=True, cap_drop=["ALL"],
                              security_opt=["no-new-privileges"])), labels=kwargs["labels"])
        incarnation_ids.append(obj.id)
        return obj

    try:
        assert sdk.inspect_network(network) is None and sdk.inspect_container(name) is None
        net = resources.create("network", network,
            lambda: client.networks.create(network, internal=True, labels=labels), labels=labels)
        peer_name = workspace + "-peer"
        peer_labels = {"org.openj92.cpk.workspace": workspace}
        peer = resources.create("reader", peer_name, lambda: create(
            image.id, name=peer_name, network=net.id, labels=peer_labels, read_only=True,
            user="10006:10008", cap_drop=["ALL"], security_opt=["no-new-privileges"],
            command=["python", "-B", "-c", "import time; time.sleep(120)"]), labels=peer_labels)
        peer.start()
        peer.reload()
        peer_started_at = peer.attrs["State"]["StartedAt"]
        interpreter = DockerRuntimeInterpreter(sdk)
        with patch.object(type(client.containers), "create", new=create_workload):
            for effect, expected in ((start, "Hello World"), (change, "Hello Jacob")):
                result = interpreter.execute(effect)
                if result.kind is not EffectResultKind.SUCCEEDED:
                    diagnostic = {"operation": type(effect.operation).__name__, "kind": result.kind.value,
                        "failure_code": result.failure.code if result.failure else None}
                    if len(incarnation_ids) == (1 if effect is start else 2):
                        actual = client.containers.get(incarnation_ids[-1])
                        attached = actual.attrs["NetworkSettings"]["Networks"]
                        diagnostic.update(owned_runtime=network in attached, default_bridge="bridge" in attached,
                            attachment_count=len(attached), node_alias="api" in (attached.get(network, {}).get("Aliases") or []))
                    raise AssertionError(diagnostic)
                workload = client.containers.get(incarnation_ids[-1])
                networks = workload.attrs["NetworkSettings"]["Networks"]
                assert set(networks) == {network} and networks[network]["NetworkID"] == net.id
                assert "api" in networks[network]["Aliases"]
                assert workload.status == "running"
                _expect_greeting(peer, expected)
        check = request(WaitForHealthy(NodeTarget("api")), "Hello Jacob", "world", "jacob")
        verified = interpreter.execute(check)
        assert verified.kind is EffectResultKind.SUCCEEDED, verified.descriptor()
        assert verified.evidence["action"] == "verified-healthy"
        observation, = verified.observations
        assert observation.outcome is VerificationOutcome.PASSED
        peer.reload()
        assert peer.status == "running" and peer.attrs["State"]["StartedAt"] == peer_started_at
        assert len(set(incarnation_ids)) == 2
        assert not client.containers.list(all=True, filters={"id": incarnation_ids[0]}), (
            "the superseded container still exists"
        )
    finally:
        resources.cleanup()
    print(json.dumps({"environment_replacement": "passed", "greeting_via_alias": True,
        "declared_http_check": "passed", "single_runtime_network": True, "residue": "absent"}))


def run_retained_teardown(client, sdk, canonical):
    """Exercise the interpreter through removal, then inspect the detached data."""
    from live_docker_configuration import ConfigurationFixtureResources
    from control_plane_kit_interpreters.docker.runtime import (
        _container_name, _network_name, _runtime_labels, _volume_name,
    )

    workspace = "cpk2201-" + uuid4().hex
    owner = "org.openj92.cpk.workspace"
    mounts = (RetainedDataMount("primary", "/var/lib/primary"),
              RetainedDataMount("secondary", "/var/lib/secondary"))
    base = _material()
    product = replace(base.product,
        image=OciImageReference("docker.io", "library/python", canonical.split("@", 1)[1]),
        runtime_contract=replace(base.product.runtime_contract, retained_data_mounts=mounts,
            lifecycle=ResourceLifecycle.owned_with_retained_data(*(m.resource_id for m in mounts))))
    digest = ProductDescriptorCodec().encode_document(product).content_digest
    material = replace(base, product=product,
        reference=ProductReference(product.identity, ProductDescriptorDigest(digest)))

    def request(operation, before, after):
        effect = _request(operation(NodeTarget("api")), products=(material,))
        return replace(effect, source=replace(effect.source, workspace_id=workspace,
            plan_id="plan-" + after, base_graph_id=before, desired_graph_id=after))

    start = request(StartNode, "empty", "deployed")
    name, network = _container_name(start, "api"), _network_name(start, "docker")
    labels = _runtime_labels(start, "docker")
    targets = {_volume_name(start, "api", m.resource_id): m.target_path for m in mounts}
    image = client.images.get(canonical)
    resources = ConfigurationFixtureResources(client, workspace, image.id, image.id,
        ownership_label=owner)
    create_volume, create_container = client.volumes.create, client.containers.create
    options = dict(read_only=True, cap_drop=["ALL"], security_opt=["no-new-privileges"])
    created = {}
    workloads = []

    def volume(manager, *, name, labels):
        assert manager.client is client and name in targets and name not in created
        assert labels[owner] == workspace and labels["org.openj92.cpk.volume.kind"] == "retained-data"
        obj = resources.create("volume", name, lambda: create_volume(name=name, labels=labels), labels=labels)
        obj.reload()
        assert obj.name == name and obj.attrs["Labels"] == labels
        created[name] = (obj.attrs["CreatedAt"], labels)
        return obj

    def workload(manager, reference, **kwargs):
        assert manager.client is client and reference == canonical and kwargs["name"] == name
        assert kwargs["labels"][owner] == workspace and not workloads and created.keys() == targets.keys()
        obj = resources.create("reader", name, lambda: create_container(reference,
            **dict(kwargs, **options, command=["python", "-B", "-c", "import time; time.sleep(120)"])),
            labels=kwargs["labels"])
        workloads.append(obj)
        return obj

    interpreter = DockerRuntimeInterpreter(sdk)
    try:
        assert sdk.inspect_network(network) is None and sdk.inspect_container(name) is None
        assert len(targets) == 2 and all(sdk.inspect_volume(v) is None for v in targets)
        resources.create("network", network,
            lambda: client.networks.create(network, internal=True, labels=labels), labels=labels)
        with patch.object(type(client.volumes), "create", new=volume), \
             patch.object(type(client.containers), "create", new=workload):
            result = interpreter.execute(start)
        assert result.kind is EffectResultKind.SUCCEEDED, result.descriptor()
        writer, = workloads
        writer.reload()
        assert writer.status == "running" and writer.attrs["Image"] == image.id
        assert {m["Name"]: m["Destination"] for m in writer.attrs["Mounts"]
                if m["Type"] == "volume" and m["RW"]} == targets
        markers = {path + "/marker": uuid4().hex for path in targets.values()}
        for path, value in markers.items():
            assert writer.exec_run(["python", "-B", "-c",
                "import sys; open(sys.argv[1], 'x').write(sys.argv[2])", path, value]).exit_code == 0
        for operation, action in ((StopNode, "stopped"), (RemoveNodeResource, "removed")):
            outcome = interpreter.execute(request(operation, "deployed", "empty"))
            assert outcome.kind is EffectResultKind.SUCCEEDED, outcome.descriptor()
            assert outcome.evidence["action"] == action
        assert sdk.inspect_container(name) is None
        assert not client.containers.list(all=True, filters={"id": writer.id})
        for key, identity in created.items():
            attrs = client.volumes.get(key).attrs
            assert (attrs["CreatedAt"], attrs["Labels"]) == identity
            assert not client.containers.list(all=True, filters={"volume": key})
        reader_name = workspace + "-reader"
        reader = resources.create("reader", reader_name, lambda: create_container(
            image.id, name=reader_name, network="none", labels={owner: workspace}, **options,
            volumes={v: {"bind": path, "mode": "ro"} for v, path in targets.items()},
            command=["python", "-B", "-c", "import json,sys; "
                "assert all(open(p).read() == v for p,v in json.loads(sys.argv[1]).items())",
                json.dumps(markers)]), labels={owner: workspace})
        reader.start()
        assert reader.wait(timeout=15)["StatusCode"] == 0
        reader.reload()
        assert {m["Name"]: m["Destination"] for m in reader.attrs["Mounts"]
                if m["Type"] == "volume" and not m["RW"]} == targets
    finally:
        resources.cleanup()
    print(json.dumps({"retained_teardown": "passed", "removed": 1,
        "detached_volumes": len(created), "verified_markers": len(markers), "residue": "absent"}))


def main() -> None:
    sdk = DockerSdkClient()
    interpreter = DockerRuntimeInterpreter(sdk)
    start_runtime = _request(
        StartRuntime(RuntimeTarget("docker")),
        products=(),
    )
    start_node = _request(StartNode(NodeTarget("api")))
    container_name = None
    network_name = None
    try:
        runtime_result = interpreter.execute(start_runtime)
        if runtime_result.kind is not EffectResultKind.SUCCEEDED:
            raise AssertionError(runtime_result.descriptor())
        network_name = str(runtime_result.evidence["network"])

        node_result = interpreter.execute(start_node)
        if node_result.kind is not EffectResultKind.SUCCEEDED:
            raise AssertionError(node_result.descriptor())
        container_name = str(node_result.evidence["container"])
        container = sdk.inspect_container(container_name)
        if container is None or not container.running:
            raise AssertionError("runtime interpreter did not leave a running container")
        if not node_result.observations:
            raise AssertionError("runtime interpreter did not return endpoint observations")
    finally:
        for inspect, action, name in (
            (sdk.inspect_container, sdk.remove_container, container_name),
            (sdk.inspect_network, sdk.remove_network, network_name),
        ):
            if name and inspect(name) is not None:
                action(name)

    print(
        json.dumps(
            {
                "status": "passed",
                "runtime_effect": "docker",
                "container_was_running": True,
                "observations": len(node_result.observations),
            },
            sort_keys=True,
        )
    )


def _request(
    operation,
    *,
    products: tuple[RuntimeProductMaterial, ...] | None = None,
) -> RuntimeEffectRequest:
    return RuntimeEffectRequest(
        effect_id=f"effect-{operation.__class__.__name__.lower()}",
        kind=RuntimeEffectKind.REALIZE_ACTIVITY,
        runtime_kind=RuntimeKind.DOCKER,
        source=RuntimeEffectSource(
            workspace_id="live-workspace",
            request_id="live-request",
            run_id=RunId("live-run"),
            plan_id="live-plan",
            base_graph_id="live-base-graph",
            desired_graph_id="live-desired-graph",
            intent_event_id=f"effect-{operation.__class__.__name__.lower()}",
        ),
        activity_id=ActivityId("live-activity"),
        operation=operation,
        products=(_material(),) if products is None else products,
    )


def _material() -> RuntimeProductMaterial:
    identity = ProductIdentity("control-plane-kit", "live-runtime-server", 1)
    product = ContainerServerProduct(
        identity=identity,
        image=OciImageReference(
            registry="docker.io",
            repository="library/nginx",
            digest="sha256:4a73073bd557c65b759505da037898b61f1be6cbcc3c2c3aeac22d2a470c1752",
            tag="alpine",
        ),
        runtime_contract=ProductRuntimeContract(
            sockets=BlockSockets(
                providers=(ProviderSocket("internal", Protocol.HTTP),),
            ),
            provider_ports=(ProviderRuntimePort("internal", 80),),
        ),
    )
    return RuntimeProductMaterial(
        node_id="api",
        runtime_id="docker",
        reference=ProductReference(identity, ProductDescriptorDigest("c" * 64)),
        product=product,
    )


if __name__ == "__main__":
    main()
