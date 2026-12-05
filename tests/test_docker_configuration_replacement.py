"""I177-B2: original allocation selection, ordering, identity and uncertainty."""
from dataclasses import replace
import json
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from control_plane_kit_core.configuration_invocation import (
    configuration_invocation_completion_for_result,
    configuration_invocation_correlation_for_request,
)
from control_plane_kit_core.planning import NodeTarget, ReconcileNode
from control_plane_kit_core.runtime_effect_observation import runtime_effect_result_fingerprint
from control_plane_kit_core.runtime_effects import EffectResultKind, RuntimeEffectKind
from control_plane_kit_core.runtime_authority import (
    RuntimeAuthorityAccessDelivery, RuntimeAuthorityAccessDeliveryKind, RuntimeAuthorityReference,
)
from control_plane_kit_interpreters.docker.sdk import DockerSdkConfigurationFileInspection
from configuration_replacement_fixtures import fixture, legacy_start, selected_request
from test_docker_sdk_client import FakeImage, FakeResource
from test_docker_runtime_interpreter import _local_socket_transport


class DockerConfigurationReplacementTests(unittest.TestCase):
    def succeeded(self, result):
        self.assertIs(result.kind, EffectResultKind.SUCCEEDED, repr(result))
        runtime_effect_result_fingerprint(result)

    def completed(self, request, result):
        return configuration_invocation_completion_for_result(
            configuration_invocation_correlation_for_request(request), result)

    def old(self, raw, interpreter):
        result = legacy_start(interpreter)
        self.succeeded(result)
        return raw.containers.resources[result.evidence["container"]]

    def test_start_and_replay_install_exact_selection_with_correlated_completion(self):
        for with_authority in (False, True):
            with self.subTest(with_authority=with_authority):
                raw, sdk, interpreter, events = fixture()
                request = selected_request(count=2)
                execute = (lambda value: interpreter.execute_with_authority(value,
                    SimpleNamespace(runtime_kind="docker", authority_kind="local-docker-socket"))
                    if with_authority else interpreter.execute(value))
                first = execute(request)
                self.succeeded(first)
                first_id = first.evidence["configuration_attempt"]["container_id"]
                self.assertEqual(len(first_id), 64)
                self.assertIsNotNone(self.completed(request, first))
                replay = execute(request)
                self.succeeded(replay)
                self.assertEqual(replay.evidence["configuration_attempt"]["container_id"], first_id)
                self.assertEqual(len([item for item in events if item[:2] == ("create", "workload")]), 1)
                self.assertEqual(len(raw.volumes.created), 2)

    def test_all_selected_artifacts_are_verified_before_old_identity_removal(self):
        raw, sdk, interpreter, events = fixture()
        old = self.old(raw, interpreter)
        prior_archives = {name: dict(data) for name, data in raw.containers.volume_archives.items()}
        request = selected_request(reconcile=True, count=2, content='{"route":"new"}')
        verified = []
        inspect_file = sdk.inspect_configuration_file

        def staged(name):
            self.assertFalse(old.removed)
            value = inspect_file(name)
            if value is not None:
                verified.append(name)
            return value

        with patch.object(sdk, "inspect_configuration_file", side_effect=staged):
            result = interpreter.execute(request)
        self.succeeded(result)
        self.assertEqual(len(set(verified)), 2)
        self.assertTrue(old.removed)
        attempt = result.evidence["configuration_attempt"]
        self.assertEqual(attempt["old_container_id"], old.attrs["Id"])
        self.assertNotEqual(attempt["container_id"], old.attrs["Id"])
        self.assertEqual(attempt["staged_indices"], [0, 1])
        self.assertTrue(attempt["old_removed"])
        self.assertIn(("get", old.attrs["Id"]), events)
        for name, data in prior_archives.items():
            self.assertEqual(raw.containers.volume_archives[name], data)
        self.assertIsNotNone(self.completed(request, result))

    def test_last_artifact_failure_preserves_old_compute_and_reports_staged_residue(self):
        raw, sdk, interpreter, events = fixture()
        old = self.old(raw, interpreter)
        request = selected_request(reconcile=True, count=2)
        materialize = sdk.materialize_configuration_artifact

        def fail_last(name, artifact):
            if artifact.artifact_id == "config-1":
                raise TimeoutError("private provider response")
            return materialize(name, artifact)

        with patch.object(sdk, "materialize_configuration_artifact", side_effect=fail_last):
            result = interpreter.execute(request)
        self.assertIs(result.kind, EffectResultKind.UNCERTAIN)
        self.assertFalse(old.removed)
        self.assertEqual(result.evidence["configuration_attempt"]["staged_indices"], [0])
        self.assertIsNone(self.completed(request, result))
        self.assertNotIn("private provider response", repr(result))

    def test_same_bytes_new_allocation_replaces_but_same_selection_new_graph_reuses(self):
        raw, sdk, interpreter, events = fixture()
        first_request = selected_request()
        first = interpreter.execute(first_request)
        self.succeeded(first)
        request = selected_request(reconcile=True, generation="b")
        second = interpreter.execute(request)
        self.succeeded(second)
        first_id = first.evidence["configuration_attempt"]["container_id"]
        second_id = second.evidence["configuration_attempt"]["container_id"]
        self.assertNotEqual(first_id, second_id)
        changed = replace(request, source=replace(request.source, desired_graph_id="graph-next", plan_id="plan-next"))
        third = interpreter.execute(changed)
        self.succeeded(third)
        self.assertEqual(third.evidence["configuration_attempt"]["container_id"], second_id)
        self.assertEqual(len(raw.volumes.created), 2)
        self.assertNotEqual(self.completed(request, second).request_fingerprint,
                            self.completed(changed, third).request_fingerprint)

    def test_foreign_or_conflicting_selected_volume_is_not_rewritten(self):
        for changed in ("scope", "material"):
            with self.subTest(changed=changed):
                raw, sdk, interpreter, events = fixture()
                request = selected_request()
                first = interpreter.execute(request)
                self.succeeded(first)
                volume = next(iter(raw.volumes.resources.values()))
                if changed == "scope":
                    volume.attrs["Config"]["Labels"]["org.openj92.cpk.workspace"] = "foreign"
                    patcher = patch.object(sdk, "materialize_configuration_artifact", wraps=sdk.materialize_configuration_artifact)
                    with patcher as write:
                        result = interpreter.execute(request)
                        write.assert_not_called()
                else:
                    with patch.object(sdk, "inspect_configuration_file", return_value=
                        DockerSdkConfigurationFileInspection("0" * 64, 0o444, True)), patch.object(
                        sdk, "materialize_configuration_artifact", wraps=sdk.materialize_configuration_artifact,
                    ) as write:
                        result = interpreter.execute(request)
                        write.assert_not_called()
                self.assertIs(result.kind, EffectResultKind.FAILED)
                self.assertIsNotNone(self.completed(request, result))

    def test_missing_created_identity_stops_without_name_fallback_or_completion(self):
        raw, sdk, interpreter, events = fixture()
        old = self.old(raw, interpreter)
        raw.containers.after_create = lambda resource: resource.attrs.pop("Id")
        request = selected_request(reconcile=True)
        result = interpreter.execute(request)
        self.assertIs(result.kind, EffectResultKind.UNCERTAIN)
        self.assertTrue(old.removed)
        self.assertIsNone(result.evidence["configuration_attempt"]["container_id"])
        self.assertEqual(result.evidence["configuration_attempt"]["phase"], "container-create")
        self.assertIsNone(self.completed(request, result))
        self.assertEqual(len([item for item in events if item[:2] == ("create", "workload")]), 2)
        new = raw.containers.created_containers[-1]
        self.assertFalse(new.started or new.removed)

    def test_installed_file_mismatch_cannot_become_success(self):
        raw, sdk, interpreter, events = fixture()
        request = selected_request()
        inspect_mount = sdk.inspect_configuration_mount

        def wrong(identity, mount):
            value = inspect_mount(identity, mount)
            return replace(value, file=replace(value.file, content_digest="0" * 64))

        with patch.object(sdk, "inspect_configuration_mount", side_effect=wrong):
            result = interpreter.execute(request)
        self.assertIs(result.kind, EffectResultKind.FAILED)
        self.assertTrue(result.evidence["configuration_attempt"]["container_id"])
        self.assertEqual(result.evidence["configuration_attempt"]["phase"], "installed-verification")
        self.assertIsNotNone(self.completed(request, result))

    def test_replacement_follows_created_identity_when_logical_name_changes(self):
        raw, sdk, interpreter, events = fixture()
        old = self.old(raw, interpreter)

        def reuse_name(resource):
            other = FakeResource(resource.name)
            other.attrs["Id"] = "f" * 64
            raw.containers.resources[resource.name] = other

        raw.containers.after_create = reuse_name
        request = selected_request(reconcile=True)
        result = interpreter.execute(request)
        self.succeeded(result)
        identity = result.evidence["configuration_attempt"]["container_id"]
        self.assertNotIn(identity, (old.attrs["Id"], "f" * 64))
        self.assertIn(("start", "workload", identity), events)
        self.assertTrue(any(item[:3] == ("read", "workload", identity) for item in events))
        self.assertFalse(raw.containers.resources[old.name].started)

    def test_stage_mode_conflict_is_terminal_but_preserves_old_compute(self):
        raw, sdk, interpreter, events = fixture()
        old = self.old(raw, interpreter)
        request = selected_request(reconcile=True)
        inspect_file = sdk.inspect_configuration_file

        def wrong_mode(name):
            value = inspect_file(name)
            return None if value is None else replace(value, mode=0o666)

        with patch.object(sdk, "inspect_configuration_file", side_effect=wrong_mode):
            result = interpreter.execute(request)
        self.assertIs(result.kind, EffectResultKind.FAILED)
        self.assertFalse(old.removed)
        self.assertIsNotNone(self.completed(request, result))

    def test_ambiguous_removal_does_not_create_or_complete(self):
        raw, sdk, interpreter, events = fixture()
        old = self.old(raw, interpreter)
        remove = sdk.remove_container

        def removed_but_unknown(identity):
            remove(identity)
            raise TimeoutError("private remove detail")

        request = selected_request(reconcile=True)
        with patch.object(sdk, "remove_container", side_effect=removed_but_unknown):
            result = interpreter.execute(request)
        self.assertIs(result.kind, EffectResultKind.UNCERTAIN)
        self.assertTrue(old.removed)
        self.assertEqual(result.evidence["configuration_attempt"]["phase"], "container-remove")
        self.assertIsNone(self.completed(request, result))
        self.assertEqual(len([item for item in events if item[:2] == ("create", "workload")]), 1)
        self.assertNotIn("private remove detail", repr(result))

    def test_unknown_helper_cleanup_preserves_old_compute_without_completion(self):
        raw, sdk, interpreter, events = fixture()
        old = self.old(raw, interpreter)
        helper = sdk._create_configuration_helper

        def uncertain_helper(*arguments, **kwargs):
            value = helper(*arguments, **kwargs)
            def failed_remove(**ignored):
                raise TimeoutError("private cleanup detail")
            value.remove = failed_remove
            return value

        request = selected_request(reconcile=True)
        with patch.object(sdk, "_create_configuration_helper", side_effect=uncertain_helper):
            result = interpreter.execute(request)
        self.assertIs(result.kind, EffectResultKind.UNCERTAIN)
        self.assertFalse(old.removed)
        self.assertIsNone(self.completed(request, result))
        self.assertNotIn("private cleanup detail", repr(result))

    def test_maximum_selection_has_bounded_whole_result_and_exact_completion(self):
        raw, sdk, interpreter, events = fixture()
        request = selected_request(count=32)
        selection = replace(request.configuration_instances, instances=tuple(
            replace(ref, allocation_id="a" * 124 + format(index, "04d"))
            for index, ref in enumerate(request.configuration_instances.instances)))
        request = replace(request, configuration_instances=selection)
        result = interpreter.execute(request)
        self.succeeded(result)
        self.assertEqual(result.evidence["configuration_attempt"]["staged_indices"], list(range(32)))
        self.assertIsNotNone(self.completed(request, result))
        self.assertLessEqual(len(json.dumps(result.descriptor(), separators=(",", ":")).encode()), 8192)

    def test_changed_material_retains_authority_delivery_refusal_before_staging(self):
        raw, sdk, interpreter, events = fixture()
        _local_socket_transport(raw)
        reference = RuntimeAuthorityReference("local-docker")
        delivery = RuntimeAuthorityAccessDelivery(reference,
            RuntimeAuthorityAccessDeliveryKind.LOCAL_DOCKER_SOCKET_MOUNT)

        def privileged(request):
            return replace(request, authority_ref=reference, authority_deliveries=(delivery,),
                products=(replace(request.products[0], runtime_authority_deliveries=(delivery,)),))

        original = privileged(selected_request())
        legacy = replace(original, kind=RuntimeEffectKind.REALIZE_ACTIVITY, configuration_instances=None)
        with patch("control_plane_kit_interpreters.docker.runtime.os.stat",
                   return_value=SimpleNamespace(st_gid=987)):
            first = interpreter.execute(legacy)
            self.succeeded(first)
            old = raw.containers.resources[first.evidence["container"]]
            before = len(raw.volumes.created), len(raw.containers.created_containers)
            changed = privileged(selected_request(reconcile=True, generation="b", content='{"route":"new"}'))
            result = interpreter.execute(changed)
        self.assertIs(result.kind, EffectResultKind.UNSUPPORTED)
        self.assertEqual(result.failure.code, "docker.runtime-authority-change-unsupported")
        self.assertFalse(old.removed)
        self.assertEqual((len(raw.volumes.created), len(raw.containers.created_containers)), before)

    def image_successor(self, original, installed, *, fingerprint=None):
        from control_plane_kit_core.products import ProductDescriptorCodec, ProductReference
        from control_plane_kit_core.runtime_effects import RetainedImagePredecessor

        previous, = original.products
        product = replace(previous.product,
            identity=replace(previous.product.identity, contract_revision=2),
            image=replace(previous.product.image, digest="sha256:" + "c" * 64))
        reference = ProductReference.from_document(ProductDescriptorCodec().encode_document(product))
        desired = replace(previous, product=product, reference=reference)
        template = selected_request(reconcile=True)
        source = replace(template.source, base_graph_id=original.source.desired_graph_id,
            desired_graph_id="successor-graph", plan_id="replacement-plan")
        proof = RetainedImagePredecessor.for_materials(
            workspace_id=source.workspace_id, plan_id=source.plan_id, base_graph_id=source.base_graph_id,
            desired_graph_id=source.desired_graph_id, authority_ref=original.authority_ref,
            previous=previous, desired=desired, prior_request_fingerprint=installed["request_fingerprint"],
            current_realization_fingerprint=fingerprint or installed["current_realization_fingerprint"])
        return replace(template, source=source, products=(desired,), authority_ref=original.authority_ref,
            configuration_instances=original.configuration_instances,
            authority_deliveries=original.authority_deliveries, retained_image_predecessor=proof)

    def installed_socket_holder(self):
        from control_plane_kit_core.products import ProductDescriptorCodec, ProductReference

        raw, sdk, interpreter, events = fixture()
        _local_socket_transport(raw)
        reference = RuntimeAuthorityReference("local-docker")
        delivery = RuntimeAuthorityAccessDelivery(reference,
            RuntimeAuthorityAccessDeliveryKind.LOCAL_DOCKER_SOCKET_MOUNT)
        template = selected_request()
        material, = template.products
        pin = ProductReference.from_document(ProductDescriptorCodec().encode_document(material.product))
        original = replace(template, authority_ref=reference, authority_deliveries=(delivery,),
            products=(replace(material, reference=pin, runtime_authority_deliveries=(delivery,)),))
        with patch("control_plane_kit_interpreters.docker.runtime.os.stat", return_value=SimpleNamespace(st_gid=987)):
            first = interpreter.execute(original)
        self.succeeded(first)
        holder = raw.containers.resources[first.evidence["container"]]
        return raw, interpreter, original, holder, first.evidence["configuration_installation_receipt"]

    def test_image_successor_transfers_existing_access_to_the_recorded_replacement(self):
        raw, interpreter, original, old, installed = self.installed_socket_holder()
        request = self.image_successor(original, installed)
        with patch("control_plane_kit_interpreters.docker.runtime.os.stat", return_value=SimpleNamespace(st_gid=987)):
            result = interpreter.execute(request)
            self.succeeded(result)
            receipt = result.evidence["configuration_installation_receipt"]
            self.assertEqual(receipt["disposition"], "replaced")
            self.assertEqual(receipt["prior_realization_fingerprint"], installed["current_realization_fingerprint"])
            self.assertNotEqual(receipt["current_realization_fingerprint"], receipt["prior_realization_fingerprint"])
            self.assertTrue(old.removed)
            successor = raw.containers.resources[result.evidence["container"]]
            self.assertTrue(successor.attrs["State"]["Running"])
            replay = interpreter.execute(request)
            self.assertIsNot(replay.kind, EffectResultKind.SUCCEEDED)
            self.assertFalse(successor.removed)

    def test_missing_or_drifted_predecessor_stops_before_staging(self):
        for fault in ("absent", "incarnation", "image-label", "image-id", "authority"):
            with self.subTest(fault=fault):
                raw, interpreter, original, old, installed = self.installed_socket_holder()
                request = self.image_successor(original, installed,
                    fingerprint="f" * 64 if fault == "incarnation" else None)
                if fault == "absent":
                    raw.containers.resources.pop(old.name)
                elif fault == "image-label":
                    old.attrs["Config"]["Labels"]["org.openj92.cpk.image"] = "sha256:" + "0" * 64
                elif fault == "image-id":
                    old.image = FakeImage([], image_id="sha256:" + "0" * 64)
                    old.attrs["Image"] = "sha256:" + "0" * 64
                elif fault == "authority":
                    old.attrs["HostConfig"]["GroupAdd"] = []
                initial = len(raw.volumes.created), len(raw.containers.created_containers)
                with patch("control_plane_kit_interpreters.docker.runtime.os.stat", return_value=SimpleNamespace(st_gid=987)):
                    result = interpreter.execute(request)
                self.assertIsNot(result.kind, EffectResultKind.SUCCEEDED)
                self.assertFalse(old.removed)
                self.assertEqual(initial, (len(raw.volumes.created), len(raw.containers.created_containers)))

    def test_image_only_reconcile_refuses_incumbent_configuration_drift_without_repair(self):
        from control_plane_kit_core.configuration import ConfigurationFileMode
        from control_plane_kit_interpreters.docker.configuration import configuration_volume_name
        from control_plane_kit_interpreters.docker.sdk import _artifact_archive

        for fault in ("selection", "allocation", "owner", "volume", "target", "subpath", "read-only",
                      "missing-file", "digest", "mode", "before-remove"):
            with self.subTest(fault=fault):
                raw, interpreter, original, old, installed = self.installed_socket_holder()
                request = self.image_successor(original, installed)
                artifact, = original.products[0].product.runtime_contract.configuration_artifacts
                reference, = original.configuration_instances.instances
                volume = configuration_volume_name(reference)
                archive = raw.containers.volume_archives[volume]
                configured, = (mount for mount in old.attrs["HostConfig"]["Mounts"]
                               if mount.get("Target") == artifact.target_path)
                effective, = (mount for mount in old.attrs["Mounts"]
                              if mount.get("Destination") == artifact.target_path)
                if fault == "selection":
                    old.attrs["Config"]["Labels"].pop("org.openj92.cpk.configuration.selection")
                elif fault == "allocation":
                    other = selected_request(generation="b").configuration_instances
                    request = replace(request, configuration_instances=other)
                elif fault == "owner":
                    raw.volumes.resources[volume].attrs["Config"]["Labels"].pop("org.openj92.cpk.allocation")
                elif fault == "volume":
                    effective["Name"] = "wrong-volume"
                elif fault == "target":
                    effective["Destination"] = "/wrong"
                elif fault == "subpath":
                    configured["VolumeOptions"]["Subpath"] = "other-file"
                elif fault == "read-only":
                    effective["RW"] = True
                elif fault == "missing-file":
                    archive.clear()
                elif fault == "digest":
                    archive["/artifact"] = _artifact_archive(replace(artifact, content='{"drift":true}'))
                elif fault == "mode":
                    archive["/artifact"] = _artifact_archive(replace(artifact, file_mode=ConfigurationFileMode.OWNER_READ_ONLY))
                expected_archive = {} if fault == "before-remove" else dict(archive)
                original_prepare = type(interpreter)._prepare_node_container

                def prepare(*args, **kwargs):
                    prepared = original_prepare(*args, **kwargs)
                    if fault == "before-remove":
                        archive.clear()
                    return prepared

                with (patch("control_plane_kit_interpreters.docker.runtime.os.stat", return_value=SimpleNamespace(st_gid=987)),
                      patch.object(type(interpreter), "_prepare_node_container", prepare),
                      patch.object(interpreter.client, "materialize_configuration_artifact") as write,
                      patch.object(interpreter.client, "create_volume") as create,
                      patch.object(interpreter.client, "remove_container") as remove):
                    result = interpreter.execute(request)
                self.assertIsNot(result.kind, EffectResultKind.SUCCEEDED)
                write.assert_not_called()
                create.assert_not_called()
                remove.assert_not_called()
                self.assertFalse(old.removed)
                self.assertTrue(old.attrs["State"]["Running"])
                self.assertEqual(archive, expected_archive)

    def test_image_only_reconcile_verifies_incumbent_secret_recipient(self):
        from control_plane_kit_core.products import ProductDescriptorCodec, ProductReference
        from control_plane_kit_core.runtime_effect_observation import runtime_effect_intent_for_request, runtime_effect_intent_fingerprint
        from control_plane_kit_core.secret_installation import secret_material_selection_fingerprint
        from test_docker_selected_secrets import request_for, selected_fixture

        def with_grant(request, grant):
            return replace(request, secret_resolution_grants=(replace(grant,
                request_fingerprint=runtime_effect_intent_fingerprint(runtime_effect_intent_for_request(request)),
                selection_fingerprint=secret_material_selection_fingerprint(request)),))

        for fault in (None, "environment", "mount"):
            with self.subTest(fault=fault):
                template = request_for(configuration=True)
                grant, = template.secret_resolution_grants
                material, = template.products
                pin = ProductReference.from_document(ProductDescriptorCodec().encode_document(material.product))
                original = with_grant(replace(template, authority_ref=RuntimeAuthorityReference("local-docker"),
                    products=(replace(material, reference=pin),), secret_resolution_grants=()), grant)
                raw, sdk, interpreter, events, resolver = selected_fixture(original)
                first = interpreter.execute(original)
                self.succeeded(first)
                old = raw.containers.resources[first.evidence["container"]]
                request = with_grant(self.image_successor(original, first.evidence["configuration_installation_receipt"]), grant)
                ref = request.products[0].product.image.execution_reference
                raw.images.resources[ref] = FakeImage([], image_id="sha256:" + "c" * 64, repo_digests=(ref,))
                raw.images.resources[ref].attrs["Config"]["User"] = "10006"
                if fault == "environment":
                    old.attrs["Config"]["Env"].append("APP_TOKEN=unexpected")
                elif fault == "mount":
                    mount, = (item for item in old.attrs["Mounts"] if item["Destination"] == "/run/secrets/token")
                    mount["RW"] = True
                result = interpreter.execute(request)
                if fault is None:
                    self.succeeded(result)
                    self.assertTrue(old.removed)
                    self.assertEqual(result.evidence["secret_installation_receipt"]["disposition"], "replaced")
                else:
                    self.assertIsNot(result.kind, EffectResultKind.SUCCEEDED)
                    self.assertFalse(old.removed)
                    self.assertTrue(old.attrs["State"]["Running"])
                    self.assertNotIn("secret_installation_receipt", result.evidence)
                self.assertNotIn("private-version", repr(result))
    def configuration_successor(self, original, receipt, *, rotate=False):
        from control_plane_kit_core.environment import PublicStaticEnvironmentBinding
        from control_plane_kit_core.runtime_effects import ConfigurationPredecessor

        previous, = original.products
        template = selected_request(reconcile=True, count=2)
        artifacts = template.products[0].product.runtime_contract.configuration_artifacts
        contract = replace(previous.product.runtime_contract, configuration_artifacts=artifacts)
        selections = previous.secret_selections
        if rotate:
            selections = tuple(replace(selection, version_id="version-b") for selection in selections)
        desired = replace(previous, product=replace(previous.product, runtime_contract=contract),
            public_environment=(*previous.public_environment, PublicStaticEnvironmentBinding("EXTRA_SETTINGS", artifacts[1].target_path)),
            secret_selections=selections)
        source = replace(template.source, base_graph_id=original.source.desired_graph_id,
            desired_graph_id="successor-graph", plan_id="replacement-plan")
        proof = ConfigurationPredecessor.for_materials(
            workspace_id=source.workspace_id, plan_id=source.plan_id, base_graph_id=source.base_graph_id,
            desired_graph_id=source.desired_graph_id, authority_ref=original.authority_ref,
            previous=previous, desired=desired, previous_instances=original.configuration_instances,
            desired_instances=template.configuration_instances, prior_request_fingerprint=receipt["request_fingerprint"],
            current_realization_fingerprint=receipt["current_realization_fingerprint"])
        return replace(template, source=source, products=(desired,), authority_ref=original.authority_ref,
            authority_deliveries=original.authority_deliveries, configuration_predecessor=proof)

    def test_same_image_configuration_replacement_checks_incumbent_and_adds_one_mount(self):
        raw, interpreter, original, old, receipt = self.installed_socket_holder()
        request = self.configuration_successor(original, receipt)
        before = len(raw.volumes.created)
        with patch("control_plane_kit_interpreters.docker.runtime.os.stat", return_value=SimpleNamespace(st_gid=987)):
            result = interpreter.execute(request)
        self.succeeded(result)
        successor = raw.containers.resources[result.evidence["container"]]
        self.assertTrue(old.removed)
        self.assertNotEqual(old.attrs["Id"], successor.attrs["Id"])
        self.assertEqual(len(raw.volumes.created), before + 1)
        self.assertEqual(old.attrs["Image"], successor.attrs["Image"])
        self.assertEqual(old.attrs["HostConfig"]["GroupAdd"], successor.attrs["HostConfig"]["GroupAdd"])
        self.assertIn("EXTRA_SETTINGS=/etc/service/config-1.json", successor.attrs["Config"]["Env"])
        old_mounts = {mount["Destination"]: mount for mount in old.attrs["Mounts"]}
        new_mounts = {mount["Destination"]: mount for mount in successor.attrs["Mounts"]}
        self.assertEqual(old_mounts["/etc/service/config-0.json"], new_mounts["/etc/service/config-0.json"])
        self.assertEqual(old_mounts["/var/run/docker.sock"], new_mounts["/var/run/docker.sock"])
        self.assertFalse(new_mounts["/etc/service/config-1.json"]["RW"])

    def test_configuration_replacement_uses_separate_grants_for_rotated_secret(self):
        from control_plane_kit_core.secrets import SecretFileDelivery
        from control_plane_kit_core.products import ProductDescriptorCodec, ProductReference
        from control_plane_kit_core.secret_version_grants import request_intent_commitment, secret_material_commitment
        from test_docker_selected_secrets import request_for, selected_fixture

        for grant_old in (False, True):
            with self.subTest(grant_old=grant_old):
                start = request_for(configuration=True)
                original_grant, = start.secret_resolution_grants
                material, = start.products
                contract = material.product.runtime_contract
                product = replace(material.product, runtime_contract=replace(contract, secret_deliveries=tuple(
                    delivery for delivery in contract.secret_deliveries if type(delivery) is SecretFileDelivery)))
                reference = ProductReference.from_document(ProductDescriptorCodec().encode_document(product))
                previous = replace(material, product=product, reference=reference)
                start = replace(start, products=(previous,), authority_ref=RuntimeAuthorityReference("local-docker"),
                    secret_resolution_grants=())
                start = replace(start, secret_resolution_grants=(replace(original_grant,
                    request_fingerprint=request_intent_commitment(start.descriptor()),
                    selection_fingerprint=secret_material_commitment(start.source.workspace_id, previous)),))
                raw, sdk, interpreter, events, resolver = selected_fixture(start)
                first = interpreter.execute(start)
                self.succeeded(first)
                old = raw.containers.resources[first.evidence["container"]]
                successor = self.configuration_successor(start, first.evidence["configuration_installation_receipt"], rotate=True)
                desired, = successor.products
                owners = (previous, desired) if grant_old else (desired,)
                grants = tuple(replace(original_grant, selection=owner.secret_selections[0],
                    authorization_id="grant-" + owner.secret_selections[0].version_id,
                    request_fingerprint=request_intent_commitment(successor.descriptor()),
                    selection_fingerprint=secret_material_commitment(successor.source.workspace_id, owner),
                    operation_id=successor.source.request_id, run_id=successor.source.run_id.value,
                    activity_id=successor.activity_id.value, effect_id=successor.effect_id) for owner in owners)
                request = replace(successor, secret_resolution_grants=grants)
                resolver.calls.clear()
                result = interpreter.execute(request)
                if grant_old:
                    self.succeeded(result)
                    self.assertEqual({call.selection.version_id for call in resolver.calls}, {"version-a", "version-b"})
                    self.assertTrue(old.removed)
                    current = raw.containers.resources[result.evidence["container"]]
                    self.assertIn("APP_TOKEN_FILE=/run/secrets/token", current.attrs["Config"]["Env"])
                    target = "/run/secrets/token"
                    old_mount, = [mount for mount in old.attrs["Mounts"] if mount["Destination"] == target]
                    new_mount, = [mount for mount in current.attrs["Mounts"] if mount["Destination"] == target]
                    self.assertNotEqual(old_mount["Name"], new_mount["Name"])
                    self.assertEqual(result.evidence["secret_installation_receipt"]["disposition"], "replaced")
                else:
                    self.assertIs(result.kind, EffectResultKind.FAILED)
                    self.assertFalse(old.removed)
                    self.assertEqual(resolver.calls, [])
                self.assertNotIn("private-version", repr(result))

    def test_configuration_replacement_preserves_incumbent_on_conflict_or_late_drift(self):
        from control_plane_kit_interpreters.docker.configuration import configuration_volume_name

        for fault in ("foreign-allocation", "changed-incumbent", "altered-incarnation"):
            with self.subTest(fault=fault):
                raw, interpreter, original, old, receipt = self.installed_socket_holder()
                if fault == "altered-incarnation":
                    receipt = {**receipt, "current_realization_fingerprint": "f" * 64}
                successor = self.configuration_successor(original, receipt)
                old_reference, = original.configuration_instances.instances
                added, = set(successor.configuration_instances.instances).difference({old_reference})
                if fault == "foreign-allocation":
                    raw.volumes.create(name=configuration_volume_name(added), labels={"owner": "elsewhere"})
                prepare = type(interpreter)._prepare_node_container

                def change_after_preparation(*args, **kwargs):
                    prepared = prepare(*args, **kwargs)
                    if fault == "changed-incumbent":
                        raw.containers.volume_archives[configuration_volume_name(old_reference)].clear()
                    return prepared

                with (patch("control_plane_kit_interpreters.docker.runtime.os.stat", return_value=SimpleNamespace(st_gid=987)),
                      patch.object(type(interpreter), "_prepare_node_container", change_after_preparation),
                      patch.object(interpreter.client, "remove_container") as remove):
                    result = interpreter.execute(successor)
                self.assertIsNot(result.kind, EffectResultKind.SUCCEEDED)
                remove.assert_not_called()
                self.assertFalse(old.removed)
                self.assertTrue(old.attrs["State"]["Running"])
                self.assertNotIn("configuration_installation_receipt", result.evidence)
