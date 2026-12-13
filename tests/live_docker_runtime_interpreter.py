"""Live Docker proof for RuntimeEffectRequest -> Docker SDK interpretation."""

from __future__ import annotations

import json
from dataclasses import replace
from unittest.mock import patch
from uuid import uuid4

from control_plane_kit_core.algebra import BlockSockets, ProviderSocket
from control_plane_kit_core.environment import PublicStaticEnvironmentBinding
from control_plane_kit_core.operations.run_identity import RunId
from control_plane_kit_core.operations.execution import EffectResultKind
from control_plane_kit_core.planning import (
    ActivityId,
    NodeTarget,
    ReconcileNode,
    RuntimeTarget,
    StartNode,
    StartRuntime,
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
