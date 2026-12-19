"""Qualify the unchanged native reader against Core's actual first-binding pair."""
from dataclasses import replace
import unittest

import control_plane_kit_core as core
from control_plane_kit_core.planning import (
    ActivityPlan, ManagementBootstrapStage, ObserveManagementBootstrap, ReconcileNode,
)
from control_plane_kit_core.configuration_instances import ConfigurationInstanceSelection
from control_plane_kit_core.configuration_invocation import configuration_invocation_selection_fingerprint
from control_plane_kit_core.topology import validate_graph
from control_plane_kit_interpreters.docker.configuration import configuration_volume_name
from control_plane_kit_interpreters.docker.connector_connection import ConnectorConnectionQualification
from control_plane_kit_interpreters.docker.runtime import _network_name, _node_labels, _secret_volume_name
from docker_connector_fixtures import sample
from managed_connector_fixtures import managed_world, observer, SELECTION_LABEL, TARGET
from receiver_configuration_fixtures import receiver_artifact
from test_docker_configuration_readback import archive_bytes
from tests import test_first_management_binding as owner


def binding_world(*, ingress=False, explicit=False):
    fixture = owner.FirstManagementBindingTests()
    fixture.setUp()
    old, new = fixture.pair()
    if explicit:
        predecessor = fixture.authored_wire(old)
        del predecessor["management_edges"]["retained-alias"]
        old = fixture.codec.decode(predecessor)
    new = fixture.codec.decode(fixture.authored_wire(new))
    world = managed_world(retained=True, lazy=True)
    # Use the production managed reader, bound to the Core fixture's runtime.
    target = world.receiver.target
    target = replace(target, runtime_id=replace(target.runtime_id, value="runtime"))
    artifact = receiver_artifact(replace(world.receiver, target=target), world.artifact.artifact_id, TARGET)
    world.archive = archive_bytes(name="control.json", body=artifact.content.encode())
    product = world.material.product
    contract = replace(product.runtime_contract, configuration_artifacts=(artifact,))
    world.material = replace(world.material, runtime_id="runtime", product=replace(product, runtime_contract=contract))
    ref, = world.installation_request.configuration_instances.instances
    ref = replace(ref, runtime_id="runtime", content_digest=artifact.content_digest)
    instances = ConfigurationInstanceSelection((ref,))
    world.installation_request = replace(world.installation_request, products=(world.material,),
                                         configuration_instances=instances)
    world.install_receipt()
    node = replace(world.current.graph.node("connector"), runtime_id="runtime", configuration_artifacts=(artifact,))

    def selected(graph):
        runtime = replace(graph.runtimes["runtime"], authority_ref=world.request.authority_ref)
        result = validate_graph(replace(graph.update_node(node), runtimes={"runtime": runtime}))
        result.require_valid()
        return result

    world.current, world.desired = selected(old), selected(new)
    compiler = (core.compile_retained_management_ingress_activity_plan if ingress
                else core.compile_managed_update_activity_plan)
    world.plan = compiler(world.current, world.desired)
    if not world.plan.ready_for_execution:
        raise AssertionError("Core must recognize the selected first binding")
    connected, = (item for item in world.plan.activities if type(item.operation) is ObserveManagementBootstrap
                  and item.operation.stage is ManagementBootstrapStage.CONNECTOR_CONNECTED)
    world.request = replace(world.request, products=(world.material,), activity_id=connected.activity_id,
                            operation=connected.operation)
    origin = world.installation_request
    world.network = _network_name(origin, "runtime")
    world.volume = _secret_volume_name(origin, "connector", world.file, owner_uid=65532)
    for container in world.containers:
        container["Config"]["Labels"] = _node_labels(origin, world.material)
        container["Config"]["Labels"][SELECTION_LABEL] = configuration_invocation_selection_fingerprint(instances)
        container["HostConfig"]["NetworkMode"] = world.network
        container["NetworkSettings"]["Networks"] = {world.network: {}}
        container["HostConfig"]["Mounts"][0]["Source"] = world.volume
        container["Mounts"][0]["Name"] = world.volume
        container["HostConfig"]["Mounts"][1]["Source"] = configuration_volume_name(ref)
        container["Mounts"][1]["Name"] = configuration_volume_name(ref)
    world.mutate("State", "Health", {"Status": "healthy", "Log": [sample()]})
    return world


class FirstBindingConnectorTests(unittest.TestCase):
    def test_retained_reader_requires_both_ordered_reconciliations_and_original_installation(self):
        for ingress in (False, True):
            for explicit in (False, True):
                with self.subTest(ingress=ingress, explicit=explicit):
                    self.check_reader(binding_world(ingress=ingress, explicit=explicit))

    def check_reader(self, world):
        reader = observer(world)
        selection = dict(activity_id=world.request.activity_id, plan=world.plan, current=world.current,
                         desired=world.desired, authority_ref=world.request.authority_ref)
        expected = ConnectorConnectionQualification.RETAINED_CONTENT_UPDATE
        self.assertIs(reader.qualify_shape(**selection, product_document=world.document), expected)
        self.assertIs(reader.qualify(**selection, material=world.material), expected)
        effects = [a for a in world.plan.activities if type(a.operation) is ReconcileNode]
        self.assertEqual({a.operation.target.node_id for a in effects}, {"workload", "gateway"})
        for effect in effects:
            incomplete = ActivityPlan(tuple(replace(a, dependencies=tuple(
                d for d in a.dependencies if d.predecessor != effect.activity_id))
                for a in world.plan.activities if a != effect))
            self.assertIsNone(reader.qualify(**{**selection, "plan": incomplete}, material=world.material))
        unordered = ActivityPlan(tuple(replace(a, dependencies=()) if a in effects else a
                                       for a in world.plan.activities))
        self.assertIsNone(reader.qualify(**{**selection, "plan": unordered}, material=world.material))
        read = dict(request=world.request, plan=world.plan, current=world.current, desired=world.desired,
                    installation_request=world.installation_request)
        self.assertEqual(reader.observe(**read).outcome.value, "refused")
        self.assertEqual(world.initializations + world.api.calls, [])
        self.assertEqual(reader.observe(**read, installation_receipt=world.installation_receipt).outcome.value,
                         "connected")

    def test_retained_ingress_rejects_changed_checks_and_material_before_docker_access(self):
        world = binding_world(ingress=True, explicit=True)
        reader = observer(world)
        activities = world.plan.activities
        check, = (a for a in activities if type(a.operation) is core.ObserveNodeHealth)
        ready, = (a for a in activities if type(a.operation) is ObserveManagementBootstrap
                  and a.operation.stage is ManagementBootstrapStage.GATEWAY_INGRESS_READY)
        altered_image = replace(world.material.product.image, digest="sha256:" + "f" * 64)
        cases = {
            "missing member": (ActivityPlan(tuple(a for a in activities if a != check)), world.request),
            "other receiver": (ActivityPlan(tuple(
                replace(a, operation=replace(a.operation, node_id="peer")) if a == check else a
                for a in activities)), world.request),
            "without gateway proof": (ActivityPlan(tuple(
                replace(a, dependencies=tuple(d for d in a.dependencies if d.predecessor != ready.activity_id))
                if a == check else a for a in activities)), world.request),
            "other authority": (world.plan, replace(world.request,
                authority_ref=replace(world.request.authority_ref, reference_id="foreign"))),
            "other image": (world.plan, replace(world.request, products=(
                replace(world.material, product=replace(world.material.product, image=altered_image)),))),
        }
        for reason, (plan, request) in cases.items():
            with self.subTest(reason=reason):
                self.assertIsNone(reader.qualify(activity_id=request.activity_id, plan=plan,
                    current=world.current, desired=world.desired, authority_ref=request.authority_ref,
                    material=request.products[0]))
                result = reader.observe(request=request, plan=plan, current=world.current, desired=world.desired,
                    installation_request=world.installation_request, installation_receipt=world.installation_receipt)
                self.assertEqual(result.outcome.value, "refused")
                self.assertEqual(world.initializations + world.api.calls, [])

    def test_another_incarnation_cannot_supply_connection_evidence(self):
        for ingress in (False, True):
            with self.subTest(ingress=ingress):
                self.check_incarnation(binding_world(ingress=ingress))

    def check_incarnation(self, world):
        world.install_receipt(container_id="f" * 64)
        result = observer(world).observe(request=world.request, plan=world.plan,
            current=world.current, desired=world.desired, installation_request=world.installation_request,
            installation_receipt=world.installation_receipt)
        self.assertEqual(result.outcome.value, "unknown")
        self.assertEqual(world.api.calls, [("container", world.name)])
