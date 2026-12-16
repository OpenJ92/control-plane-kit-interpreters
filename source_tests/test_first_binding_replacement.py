"""Docker replacement proof using the selected Core's actual first-binding materials."""
from dataclasses import replace
import unittest

from control_plane_kit_core.configuration_installation import (
    ConfigurationInstallationDisposition, configuration_installation_receipt_for_result,
    node_installation_receipt_for_result,
)
from control_plane_kit_core.configuration_instances import ConfigurationInstanceRef, ConfigurationInstanceSelection
from control_plane_kit_core.configuration_invocation import configuration_invocation_correlation_for_request
from control_plane_kit_core.operations.execution import EffectResultKind
from control_plane_kit_core.planning import NodeTarget, ReconcileNode, StartNode
from control_plane_kit_core.products import (
    ProductDescriptorCodec, ProductIdentity, ProductReference, ProductRuntimeContract, ProviderRuntimePort,
)
from control_plane_kit_core.runtime_effects import FirstBindingPredecessor, RuntimeEffectKind, RuntimeProductMaterial
from control_plane_kit_interpreters.docker.configuration import _container_incarnation_fingerprint
from configuration_replacement_fixtures import fixture
from test_docker_runtime_interpreter import _request
from test_docker_sdk_client import FakeImage
from tests import test_first_management_binding as owner
from tests.test_node_authority_delivery import AUTHORITY


def receipt(request, result):
    if request.configuration_instances is None:
        return node_installation_receipt_for_result(request, result)
    return configuration_installation_receipt_for_result(configuration_invocation_correlation_for_request(request), result)


def selected_files(material, workspace, generation):
    files = material.product.runtime_contract.configuration_artifacts
    if not files:
        return None
    return ConfigurationInstanceSelection(tuple(ConfigurationInstanceRef(
        ("kept" if f.artifact_id == "gateway-control" else generation) + "-" + f.artifact_id,
        workspace, material.runtime_id, material.node_id, f.artifact_id, f.target_path,
        f.media_type, f.file_mode, f.content_digest) for f in files))


class FirstBindingReplacementTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        pair = owner.FirstManagementBindingTests()
        pair.setUp()
        old, desired = pair.pair()
        new = pair.codec.decode(pair.authored_wire(desired))
        cls.workspace = pair.fx.routes(old).gateway_target.workspace_id.value
        cls.plan = pair.fx.compile(old, new)
        cls.workloads = pair.revisions
        gateway = old.node("gateway")
        contract = ProductRuntimeContract(sockets=gateway.sockets,
            provider_ports=(ProviderRuntimePort("control", 8000), ProviderRuntimePort("transit", 8001)),
            configuration_artifacts=gateway.configuration_artifacts, public_environment=gateway.public_environment,
            capabilities=gateway.block_spec.capabilities, control_surfaces=gateway.block_spec.control_surfaces,
            gateway_transit=gateway.block_spec.gateway_transit)
        cls.gateway = replace(pair.revisions[1], identity=ProductIdentity("examples", "gateway", 1),
                              runtime_contract=contract)
        cls.graphs = old, new

    def installation(self, node_id):
        raw, _, interpreter, events = fixture()
        def material(revision):
            node = self.graphs[revision - 1].node(node_id)
            registered = self.gateway if node_id == "gateway" else self.workloads[revision]
            reference = ProductReference.from_document(ProductDescriptorCodec().encode_document(registered))
            resolved = replace(registered, runtime_contract=replace(registered.runtime_contract,
                               configuration_artifacts=node.configuration_artifacts))
            image = resolved.image.execution_reference
            raw.images.resources[image] = FakeImage([], image_id=resolved.image.digest, repo_digests=(image,))
            return RuntimeProductMaterial(node_id, node.runtime_id, reference, resolved,
                                          node.public_environment, node.socket_environment)
        previous, desired = material(1), material(2)
        old_files = selected_files(previous, self.workspace, "before")
        new_files = selected_files(desired, self.workspace, "after")
        start = _request(StartNode(NodeTarget(node_id)), products=(previous,), authority_ref=AUTHORITY)
        kind = RuntimeEffectKind.CONFIGURATION_ACTIVITY_V1
        start = replace(start, kind=kind if old_files else start.kind, configuration_instances=old_files,
                        source=replace(start.source, workspace_id=self.workspace))
        initial = interpreter.execute(start)
        self.assertIs(initial.kind, EffectResultKind.SUCCEEDED, repr(initial))
        installed = receipt(start, initial)
        self.assertIsNotNone(installed)
        old = raw.containers.resources[initial.evidence["container"]]
        self.assertEqual(installed.current_realization_fingerprint, _container_incarnation_fingerprint(old.attrs["Id"]))
        source = replace(start.source, plan_id="plan-binding", base_graph_id=start.source.desired_graph_id,
                         desired_graph_id="graph-binding", intent_event_id="binding-" + node_id)
        step, = (s for s in self.plan.activities if isinstance(s.operation, ReconcileNode)
                 and s.operation.target.node_id == node_id)
        prior = FirstBindingPredecessor.for_materials(workspace_id=self.workspace, plan_id=source.plan_id,
            base_graph_id=source.base_graph_id, desired_graph_id=source.desired_graph_id, authority_ref=AUTHORITY,
            previous=previous, desired=desired, previous_instances=old_files, desired_instances=new_files,
            prior_request_fingerprint=installed.request_fingerprint,
            current_realization_fingerprint=installed.current_realization_fingerprint)
        request = replace(start, source=source, effect_id=source.intent_event_id, kind=kind,
            activity_id=step.activity_id, operation=step.operation, products=(desired,),
            configuration_instances=new_files, configuration_predecessor=prior)
        events.clear()
        return raw, interpreter, events, old, request

    def test_each_replacement_attests_the_exact_prior_and_result_once(self):
        for node in ("workload", "gateway"):
            with self.subTest(node=node):
                raw, interpreter, events, old, request = self.installation(node)
                result = interpreter.execute(request)
                self.assertIs(result.kind, EffectResultKind.SUCCEEDED, repr(result))
                installed = receipt(request, result)
                self.assertIs(installed.disposition, ConfigurationInstallationDisposition.REPLACED)
                self.assertEqual(installed.prior_realization_fingerprint,
                                 request.configuration_predecessor.current_realization_fingerprint)
                new = raw.containers.resources[old.name]
                self.assertEqual(installed.current_realization_fingerprint,
                                 _container_incarnation_fingerprint(new.attrs["Id"]))
                self.assertIsNot(interpreter.execute(request).kind, EffectResultKind.SUCCEEDED)
                self.assertEqual([e for e in events if e[:2] == ("remove", "workload")],
                                 [("remove", "workload", old.attrs["Id"])])
                self.assertFalse(new.removed)

    def test_same_name_substitute_or_unexpected_volume_cannot_be_removed(self):
        for node in ("workload", "gateway"):
            for change in ("substitute", "extra-volume", "late-volume"):
                with self.subTest(node=node, change=change):
                    raw, interpreter, events, old, request = self.installation(node)
                    count = len(raw.volumes.created)
                    def add_mount(resource):
                        resource.attrs["Mounts"].append(dict(Type="volume", Name="foreign", Destination="/extra", RW=False))
                    if change == "substitute":
                        old.attrs["Id"] = "f" * 64
                    elif change == "extra-volume":
                        add_mount(old)
                    else:
                        def late(resource):
                            if resource is old and len(raw.volumes.created) > count:
                                raw.containers.after_reload = None
                                add_mount(resource)
                        raw.containers.after_reload = late
                    result = interpreter.execute(request)
                    self.assertIsNot(result.kind, EffectResultKind.SUCCEEDED)
                    self.assertNotIn("configuration_installation_receipt", result.evidence)
                    self.assertFalse(old.removed)
                    self.assertFalse(any(e[:2] == ("remove", "workload") for e in events))
                    if change == "late-volume":
                        self.assertIsNone(raw.containers.after_reload)
                    else:
                        self.assertEqual(len(raw.volumes.created), count)
