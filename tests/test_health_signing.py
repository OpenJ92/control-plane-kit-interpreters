"""#155 effect laws, using canonical receiver owners rather than copied verifiers."""
from dataclasses import replace
import hashlib
import importlib
import importlib.metadata
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

import httpx
import jwt
import control_plane_kit_core as core
import control_plane_kit_interpreters.probes.gateway as old_signer
from control_plane_kit_core.secrets import SecretDenied, SecretMissing, SecretResolved, SecretUseIntent, SecretValue
from control_plane_kit_server_sdk.verification import (
    Ed25519WorkloadNodeHealthReadVerifier, WorkloadNodeHealthReadVerificationError,
)
from control_plane_kit_server_sdk.verifier_keys import (
    AtomicWorkloadNodeHealthReadVerifierKeySet, WorkloadNodeHealthReadVerifierKeySet,
)
from control_plane_kit_servers_cpk_local_gateway.health_transit_verification import (
    GatewayHealthTransitVerificationError, gateway_health_transit_verifier_from_artifact,
)
from health_signing_fixtures import Provider, RecordingResolver, key, private_pem, world
from receiver_configuration_fixtures import gateway_artifact, receiver_artifacts

MODULE = "control_plane_kit_interpreters.probes.health_signing"


class ReceiverHealthMigrationTests(unittest.TestCase):
    def test_admission_rejects_obsolete_pair_and_accepts_receiver_authority_contexts(self):
        from obsolete_health_signing_fixtures import obsolete_world, ObsoleteRecordingResolver
        api = importlib.import_module(MODULE)
        old = obsolete_world()
        resolver = ObsoleteRecordingResolver(old)
        context = api.HealthSigningContext(old.request, "attempt-a", old.gateway,
            old.declaration, "transit-issuer", "workload-issuer")
        arguments = dict(transit_grant=old.transit, workload_grant=old.workload,
            transit_key=api.HealthSigningKey(old.publics[0], old.resolutions[0]),
            workload_key=api.HealthSigningKey(old.publics[1], old.resolutions[1]))
        signer = api.Ed25519HealthCredentialPairSigner(resolver, lambda: 150)
        # Construction is outside the assertion. At target-red the actual old
        # signer signs this lawful pair: only its missing refusal earns red.
        with patch.object(jwt, "encode", wraps=jwt.encode) as signing:
            with patch.object(httpx, "Client") as network:
                with self.assertRaises(api.HealthCredentialSigningError) as caught:
                    signer.sign(context, **arguments)
                signing.assert_not_called()
                network.assert_not_called()
        self.assertEqual(resolver.calls, [])
        self.assertEqual(str(caught.exception), "health credential signing failed")
        self.assertIsNone(caught.exception.__cause__)
        self.assertIsNone(caught.exception.__context__)

        # The successor half of the same admission contract has no target-red
        # credit. It must execute against K/U/Z and the real SB gateway at green.
        value = world()
        self.assertIs(type(value.request), core.ReceiverHealthReadRequest)
        for authored, projection in (("authored-a", "projection-a"), ("authored-b", "projection-b")):
            with self.subTest(authored=authored):
                request = replace(value.request,
                    authority_context=core.NodeControlAuthorityContext(authored, projection))
                changed = dict(authority_context=request.authority_context,
                    request_digest=request.canonical_digest())
                transit = replace(value.transit, **changed)
                workload = replace(value.workload, **changed)
                selected = api.HealthSigningContext(request, "attempt-a", value.gateway_target,
                    value.declaration, "transit-issuer", "workload-issuer")
                current_resolver = RecordingResolver(value)
                pair = api.Ed25519HealthCredentialPairSigner(current_resolver, lambda: 150).sign(
                    selected, transit_grant=transit, workload_grant=workload,
                    transit_key=api.HealthSigningKey(value.publics[0], value.resolutions[0]),
                    workload_key=api.HealthSigningKey(value.publics[1], value.resolutions[1]))
                self.assertEqual(pair.request, request)
                self.assertEqual(pair.request.target, value.target)
                self.assertEqual(current_resolver.calls, list(value.resolutions))
                # Existing helpers call the actual selected gateway and SDK.
                value.request = request
                self.assertEqual(admit_transit(value, pair.transit_credential), request)
                self.assertEqual(admit_workload(value, pair.workload_credential), request)


def workload_verifier(value, now=150):
    return Ed25519WorkloadNodeHealthReadVerifier(
        AtomicWorkloadNodeHealthReadVerifierKeySet(WorkloadNodeHealthReadVerifierKeySet(
            core.DelegationKeyPurpose.WORKLOAD_NODE_HEALTH_READ, (value.publics[1],))),
        expected_issuer="workload-issuer", expected_audience=core.receiver_node_control_audience(value.target),
        clock=lambda: now)


def admit_workload(value, credential, now=150, **changes):
    return workload_verifier(value, now).admit(credential, **{
        "route_kind": value.request.kind, "candidate": None, "expected_target": value.target,
        "expected_declaration": value.declaration, **changes})


def admit_transit(value, credential, now=150, **changes):
    return gateway_health_transit_verifier_from_artifact(gateway_artifact(value)).verify(
        credential, value.request, **{"expected_attempt_id": "attempt-a", "expected_target": value.target,
        "expected_declaration": value.declaration,
        "expected_kind": value.request.kind, "now": now, **changes})


class HealthSigningPrerequisiteTests(unittest.TestCase):
    def test_actual_owner_provenance_and_candidate_origin(self):
        for package, coordinate in (
            ("control-plane-kit-servers", "9921911d3939855a4f7c1989acdf7683fc8961da"),
            ("control-plane-kit-secrets", "66ae71ef953524eeb6865d1147b3fcb0934f95da"),
            ("control-plane-kit-server-sdk", "e825ae127750ca569175cc10cea7595768decfae"),
        ):
            metadata = json.loads(importlib.metadata.distribution(package).read_text("direct_url.json"))
            self.assertEqual(metadata["url"], f"https://github.com/OpenJ92/{package}/archive/{coordinate}.zip")
        origin = json.loads(importlib.metadata.distribution("control-plane-kit-interpreters").read_text("direct_url.json"))
        self.assertEqual(origin["url"], "file:///app")
        source = Path("/app/src/control_plane_kit_interpreters/probes/gateway.py")
        self.assertEqual(hashlib.sha256(source.read_bytes()).digest(),
                         hashlib.sha256(Path(old_signer.__file__).read_bytes()).digest())

    def test_real_health_provider_and_receiver_configuration_prerequisites(self):
        value = world()
        with tempfile.TemporaryDirectory() as directory:
            provider = Provider(self, directory, value)
            for resolution in value.resolutions:
                self.assertIsInstance(provider.resolver.resolve(resolution), SecretResolved)
            self.assertEqual([item["intent"] for item in provider.calls[-2:]],
                             [resolution.intent.value for resolution in value.resolutions])
            self.assertTrue(callable(gateway_health_transit_verifier_from_artifact(gateway_artifact(value)).verify))
            self.assertIsInstance(workload_verifier(value), Ed25519WorkloadNodeHealthReadVerifier)

    def test_selected_receiver_artifacts_reach_sdk_bytes_and_readonly_mount_specifications(self):
        # This recording-client composition proves the Interpreter boundary only.
        # Real mounted bytes and engine cleanup remain the separate #156 gate.
        from io import BytesIO
        import tarfile
        import test_docker_runtime_interpreter as docker
        from control_plane_kit_core.planning import StartNode, NodeTarget
        from control_plane_kit_core.operations.execution import EffectResultKind
        default, selected = world(), world()

        original, chosen = receiver_artifacts(default), receiver_artifacts(selected)
        product = docker._product()
        product = replace(product, runtime_contract=replace(product.runtime_contract, configuration_artifacts=original))
        material = docker._material(product)
        # This is the existing public output of Operations' selected-node join.
        material = replace(material, product=replace(product,
            runtime_contract=replace(product.runtime_contract, configuration_artifacts=chosen)))
        raw = docker.FakeDockerClient()
        sdk = docker.DockerSdkClient(client=raw, docker_module=docker.FakeDockerModule(raw))
        interpreter = docker.DockerRuntimeInterpreter(sdk)
        request = docker._request(StartNode(NodeTarget("api")), products=(material,))
        first = interpreter.execute(request)
        self.assertIs(first.kind, EffectResultKind.SUCCEEDED)
        volumes = docker._configuration_volumes(raw)
        self.assertEqual(len(volumes), 2)
        mounts = docker._workload_container_record(raw)["mounts"]
        for expected, old in zip(chosen, original, strict=True):
            self.assertNotEqual(expected.content_digest, old.content_digest)
            volume = next(item for item in volumes
                if item["labels"]["org.openj92.cpk.artifact.digest"] == expected.content_digest)
            with tarfile.open(fileobj=BytesIO(raw.containers.volume_archives[volume["name"]]["/artifact"]), mode="r") as archive:
                self.assertEqual(archive.extractfile("content").read(), expected.content.encode("utf-8"))
            self.assertIn({"Type": "volume", "Source": volume["name"],
                "Target": expected.target_path, "ReadOnly": True,
                "VolumeOptions": {"Subpath": "content"}}, mounts)
        volume = volumes[0]
        raw.containers.resources.pop(str(first.evidence["container"]))
        raw.containers.volume_archives[volume["name"]].clear()
        sdk.materialize_configuration_artifact(volume["name"], original[0])
        raw.images.pulled.clear()
        result = interpreter.execute(request)
        self.assertIs(result.kind, EffectResultKind.FAILED)
        self.assertEqual(result.failure.code, "docker.configuration-digest-conflict")
        self.assertEqual(raw.images.pulled, [])
        self.assertEqual(len(docker._workload_container_records(raw)), 1)


class HealthCredentialPairTests(unittest.TestCase):
    def setUp(self):
        self.value = world()
        self.resolver = RecordingResolver(self.value)
        # Deliberate causal red, after existing Core/owner imports and fixture construction.
        self.assertIsNotNone(importlib.util.find_spec(MODULE), "#155 paired health signer is missing")
        self.api = importlib.import_module(MODULE)
        self.context = self.api.HealthSigningContext(self.value.request, "attempt-a", self.value.gateway_target,
            self.value.declaration, "transit-issuer", "workload-issuer")

    def arguments(self):
        value = self.value
        return dict(transit_grant=value.transit, workload_grant=value.workload,
            transit_key=self.api.HealthSigningKey(value.publics[0], value.resolutions[0]),
            workload_key=self.api.HealthSigningKey(value.publics[1], value.resolutions[1]))

    def sign(self, *, resolver=None, clock=lambda: 150, context=None, **changes):
        return self.api.Ed25519HealthCredentialPairSigner(
            self.resolver if resolver is None else resolver, clock).sign(
                self.context if context is None else context, **{**self.arguments(), **changes})

    def refused(self, action):
        # Synthetic resolver failures cannot justify opening any HTTP client.
        with patch.object(httpx, "Client") as network:
            with self.assertRaises(self.api.HealthCredentialSigningError) as caught:
                action()
            network.assert_not_called()
        error = caught.exception
        self.assertEqual(str(error), "health credential signing failed")
        self.assertEqual(vars(error), {})
        self.assertIsNone(error.__cause__)
        self.assertIsNone(error.__context__)
        return error

    def test_both_actual_receivers_admit_exact_original_request_and_claims(self):
        pair = self.sign()
        self.assertEqual(pair.request, self.value.request)
        self.assertEqual(self.resolver.calls, list(self.value.resolutions))
        self.assertEqual(admit_transit(self.value, pair.transit_credential), self.value.request)
        self.assertEqual(admit_workload(self.value, pair.workload_credential), self.value.request)
        for credential, grant, claim, typ in (
            (pair.transit_credential, self.value.transit, "gateway_node_health_read_transit",
                "CPK-GATEWAY-NODE-HEALTH-READ-TRANSIT+JWT"),
            (pair.workload_credential, self.value.workload, "workload_node_health_read",
                "CPK-WORKLOAD-NODE-HEALTH-READ+JWT"),
        ):
            self.assertIs(type(credential), bytes)
            self.assertEqual(jwt.get_unverified_header(credential), {"alg": "EdDSA", "kid": grant.key_id, "typ": typ})
            # Owner verifiers above already authenticate; this only checks representation fidelity.
            self.assertEqual(jwt.decode(credential, options={"verify_signature": False}),
                {"iss": grant.issuer, "aud": grant.audience, "iat": grant.issued_at,
                 "nbf": grant.not_before, "exp": grant.expires_at, "jti": grant.jti, claim: grant.descriptor()})
            self.assertNotIn(credential.decode("ascii"), repr(pair))
        again = self.sign()
        self.assertEqual(again.request.canonical_digest(), pair.request.canonical_digest())
        self.assertEqual(again.request.request_id, pair.request.request_id)

    def observation_inputs(self):
        request = self.value.request
        observation_id = request.request_id
        context = replace(self.context, attempt_id=observation_id)
        arguments = self.arguments()
        arguments["transit_grant"] = replace(self.value.transit, attempt_id=observation_id)
        for role in ("transit", "workload"):
            key = arguments[role + "_key"]
            resolution = replace(key.resolution_grant, operation_id=observation_id,
                session_id=None, run_id=None, activity_id=None,
                correlation_id=f"health-observation.{role}.{request.canonical_digest().value}")
            arguments[role + "_key"] = replace(key, resolution_grant=resolution)
        signer = self.api.Ed25519HealthCredentialPairSigner(self.resolver, lambda: 150)
        self.assertTrue(callable(getattr(signer, "sign_observation", None)),
            "the independent Current observation signer is missing")
        return signer, context, arguments

    def test_standalone_observation_signs_one_exact_pair_through_admitted_uses(self):
        signer, context, arguments = self.observation_inputs()
        port = Mock(control_error=PermissionError)
        pair = signer.sign_observation(context, observation_id=context.attempt_id,
            actor_subject="actor-a", invocations=port, **arguments)
        self.assertEqual(admit_transit(self.value, pair.transit_credential,
            expected_attempt_id=context.attempt_id), self.value.request)
        self.assertEqual(admit_workload(self.value, pair.workload_credential), self.value.request)
        grants = [arguments[role + "_key"].resolution_grant for role in ("transit", "workload")]
        self.assertEqual(self.resolver.calls, grants)
        self.assertEqual([call.kwargs["authorization_id"] for call in port.admit.call_args_list],
            [grant.authorization_id for grant in grants])
        self.assertEqual(port.record_outcome.call_count, 2)

    def test_standalone_observation_refuses_role_scope_and_correlation_changes_before_secrets(self):
        signer, context, arguments = self.observation_inputs()
        port = Mock(control_error=PermissionError)
        from control_plane_kit_interpreters.invocations import InvocationPortError
        with self.assertRaises(InvocationPortError):
            signer.sign_observation(context, observation_id=context.attempt_id,
                actor_subject="actor-a", invocations=None, **arguments)

        def sign(selected=context, actor="actor-a", observation_id=context.attempt_id, **changed):
            return signer.sign_observation(selected, observation_id=observation_id,
                actor_subject=actor, invocations=port, **{**arguments, **changed})

        self.refused(lambda: signer.sign(context, **arguments))
        self.refused(lambda: sign(actor="actor-b"))
        self.refused(lambda: sign(observation_id="observation-b"))
        self.refused(lambda: sign(transit_grant=replace(arguments["transit_grant"],
            gateway_target=replace(context.gateway_target, receiver_id="d" * 32))))
        for role in ("transit", "workload"):
            name = role + "_key"
            key = arguments[name]
            self.refused(lambda: sign(**{name: self.arguments()[name]}))
            for field, value in (("workspace_id", "other"), ("actor_subject", "other"),
                    ("operation_id", "other"), ("run_id", "run"), ("activity_id", "activity"),
                    ("session_id", "session"), ("effect_id", "effect"), ("probe_id", "probe"),
                    ("correlation_id", "other")):
                with self.subTest(role=role, field=field):
                    changed = replace(key.resolution_grant, **{field: value})
                    self.refused(lambda: sign(**{name: replace(key, resolution_grant=changed)}))
        # Both wire grants still fit the redirected request. Retained key uses do not.
        other_target = replace(context.request.target, receiver_id="d" * 32)
        other = replace(context.request, target=other_target)
        changes = dict(target=other_target, request_digest=other.canonical_digest())
        self.refused(lambda: sign(replace(context, request=other),
            transit_grant=replace(arguments["transit_grant"], **changes),
            workload_grant=replace(arguments["workload_grant"],
                audience=core.receiver_node_control_audience(other_target), **changes)))
        self.assertEqual(self.resolver.calls, [])
        port.admit.assert_not_called()

    def test_actual_receivers_refuse_wrong_local_context_expiry_and_other_family(self):
        pair = self.sign()
        for action in (
            lambda: admit_transit(self.value, pair.transit_credential, expected_attempt_id="attempt-b"),
            lambda: admit_transit(self.value, pair.transit_credential, now=200),
            lambda: admit_transit(self.value, pair.workload_credential),
        ):
            with self.assertRaises(GatewayHealthTransitVerificationError):
                action()
        for action in (
            lambda: admit_workload(self.value, pair.workload_credential,
                expected_target=replace(self.value.target, runtime_id=replace(self.value.runtime, value="runtime-b"))),
            lambda: admit_workload(self.value, pair.workload_credential, now=200),
            lambda: admit_workload(self.value, pair.transit_credential),
        ):
            with self.assertRaises(WorkloadNodeHealthReadVerificationError):
                action()

    def test_both_families_are_preflighted_before_either_material_resolution(self):
        value = self.value
        wrong_resolution = replace(value.resolutions[1], intent=SecretUseIntent.GATEWAY_PROBE_SIGNING_KEY)
        arguments = self.arguments()
        for changes in (
            {"workload_grant": None}, {"transit_key": None},
            {"transit_grant": replace(value.transit, attempt_id="attempt-b")},
            {"workload_grant": replace(value.workload, request_id="observation-b")},
            {"workload_grant": replace(value.workload,
                target=replace(value.target, runtime_id=replace(value.runtime, value="runtime-b")))},
            {"workload_grant": replace(value.workload, expires_at=199)},
            {"workload_key": self.api.HealthSigningKey(value.publics[1], wrong_resolution)},
            {"workload_key": self.api.HealthSigningKey(value.publics[1], replace(value.resolutions[1], operation_id="attempt-b"))},
            {"workload_key": self.api.HealthSigningKey(value.publics[1], replace(value.resolutions[1], workspace_id="workspace-b"))},
            {"workload_key": self.api.HealthSigningKey(value.publics[1], replace(value.resolutions[1], session_id="session-b"))},
            {"workload_key": self.api.HealthSigningKey(value.publics[1], replace(value.resolutions[1], reference=value.resolutions[0].reference))},
            {"workload_key": arguments["transit_key"]},
        ):
            with self.subTest(fields=tuple(changes)):
                self.refused(lambda: self.sign(**changes))
                self.assertEqual(self.resolver.calls, [])
        self.refused(lambda: self.sign(context=replace(self.context,
            request=replace(value.request, declaration_identity=replace(value.request.declaration_identity, value="a" * 64)))))
        self.assertEqual(self.resolver.calls, [])

    def test_full_gateway_scope_and_authority_mismatch_refuse_before_material(self):
        value = self.value
        for field in ("workspace_id", "runtime_id", "node_id", "provider_socket_name", "receiver_id"):
            with self.subTest(field=field):
                replacement = ("f" * 32 if field == "receiver_id" else
                    replace(getattr(value.gateway_target, field), value="foreign"))
                context = replace(self.context,
                    gateway_target=replace(value.gateway_target, **{field:replacement}))
                self.refused(lambda: self.sign(context=context))
                self.assertEqual(self.resolver.calls, [])
        for field in ("authored_graph_id", "realized_projection_id"):
            with self.subTest(field=field):
                request = replace(value.request,
                    authority_context=replace(value.authority_context, **{field:"foreign"}))
                self.refused(lambda: self.sign(context=replace(self.context, request=request)))
                self.assertEqual(self.resolver.calls, [])

    def test_original_window_is_checked_before_between_and_after_effects(self):
        for now in (100, 200, True, -1):
            with self.subTest(now=now):
                self.refused(lambda: self.sign(clock=lambda: now))
                self.assertEqual(self.resolver.calls, [])
        for expires_after in (1, 2):
            self.resolver.calls.clear()
            self.refused(lambda: self.sign(clock=lambda: 200 if len(self.resolver.calls) >= expires_after else 150))
            self.assertEqual(len(self.resolver.calls), expires_after)
        self.resolver.calls.clear()
        encoded = []
        original = jwt.encode

        def slow_encode(*args, **kwargs):
            result = original(*args, **kwargs)
            encoded.append(True)
            return result

        for expires_after in (1, 2):
            encoded.clear()
            with patch.object(jwt, "encode", side_effect=slow_encode):
                self.refused(lambda: self.sign(clock=lambda: 200 if len(encoded) >= expires_after else 150))
            self.assertGreaterEqual(len(encoded), expires_after)

    def test_partial_resolution_and_wrong_private_identity_publish_no_pair(self):
        value = self.value
        for index in (0, 1):
            reference = value.resolutions[index].reference
            for result in (SecretMissing(reference), SecretDenied(reference),
                    SecretResolved(value.resolutions[1 - index].reference, SecretValue("substituted")),
                    SecretResolved(reference, SecretValue("hostile-private-sentinel")),
                    SecretResolved(reference, SecretValue(private_pem(key("other")[0]))),
                    RuntimeError("hostile-provider-payload")):
                with self.subTest(family=index, result_type=type(result).__name__):
                    self.resolver = RecordingResolver(value)
                    self.resolver.results[reference] = result
                    error = self.refused(self.sign)
                    self.assertLessEqual(len(self.resolver.calls), index + 1)
                    self.assertNotIn("hostile", repr(error))
                    self.assertNotIn(private_pem(value.privates[index]), repr(error))

    def test_real_provider_exact_health_purposes_flow_into_receiver_accepted_pair(self):
        with tempfile.TemporaryDirectory() as directory:
            provider = Provider(self, directory, self.value)
            pair = self.sign(resolver=provider.resolver)
            self.assertEqual(admit_transit(self.value, pair.transit_credential), self.value.request)
            self.assertEqual(admit_workload(self.value, pair.workload_credential), self.value.request)
            self.assertEqual([(item["intent"], item["correlation_id"]) for item in provider.calls[-2:]],
                [(grant.intent.value, grant.correlation_id) for grant in self.value.resolutions])

    def test_context_key_and_signer_representations_hide_protected_inputs(self):
        arguments = self.arguments()
        values = (self.context, arguments["transit_key"], arguments["workload_key"],
            self.api.Ed25519HealthCredentialPairSigner(self.resolver, lambda: 150))
        protected = tuple(grant.reference.reference_id for grant in self.value.resolutions)
        for value in values:
            for sentinel in (*protected, "attempt-a", "observation-a"):
                self.assertNotIn(sentinel, repr(value))
