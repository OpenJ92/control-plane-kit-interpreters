from __future__ import annotations

from contextlib import redirect_stdout
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import BytesIO, StringIO
import hashlib
import inspect
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
from threading import Thread
import time
import unittest
from unittest.mock import patch

import control_plane_kit_interpreters.docker.sdk as docker_sdk

from control_plane_kit_core.configuration import (
    ConfigurationArtifact,
    ConfigurationFileMode,
    ConfigurationMediaType,
)
from control_plane_kit_core.probe_intents import EndpointContext
from control_plane_kit_core.secrets import SecretFileMode, SecretValue
from control_plane_kit_core.types import Protocol, Transport

from control_plane_kit_interpreters.docker.sdk import (
    DockerLocalAmbientClientConfig,
    DockerRegistryAuthConfig,
    DockerSdkBindMount,
    DockerSdkClient,
    DockerSdkConfigurationMount,
    DockerSdkImageInspection,
    DockerSdkPortBinding,
    DockerSdkPublishedPort,
    DockerSdkResourceInspection,
    DockerSdkSecretMount,
    DockerTlsClientConfig,
    runtime_endpoint_observations,
    verify_published_ports,
)


class FakeNotFound(Exception):
    pass


class FakeErrors:
    NotFound = FakeNotFound


class FakeTlsFactory:
    def __init__(self) -> None:
        self.calls: list[dict[str, object]] = []

    def TLSConfig(self, **kwargs: object) -> dict[str, object]:
        self.calls.append(dict(kwargs))
        return {"tls_config": dict(kwargs)}


class FakeDockerModule:
    errors = FakeErrors

    def __init__(self, client: FakeDockerClient) -> None:
        self.client = client
        self.tls = FakeTlsFactory()
        self.docker_clients: list[dict[str, object]] = []
        self.from_env_calls = 0

    def from_env(self) -> FakeDockerClient:
        self.from_env_calls += 1
        return self.client

    def DockerClient(self, **kwargs: object) -> FakeDockerClient:
        self.docker_clients.append(dict(kwargs))
        return self.client


class FakeImage:
    def __init__(
        self,
        tags: list[str],
        *,
        image_id: str = "sha256:" + "b" * 64,
        repo_digests: tuple[str, ...] = (),
    ) -> None:
        self.tags = tags
        self.id = image_id
        self.attrs = {"RepoDigests": list(repo_digests), "Config": {"User": ""}}


class FakeResource:
    def __init__(
        self,
        name: str,
        *,
        labels: dict[str, str] | None = None,
        image: str | None = None,
        image_id: str = "sha256:" + "b" * 64,
        running: bool = False,
        published_ports: dict[str, object] | None = None,
        private_addresses: dict[str, str] | None = None,
    ) -> None:
        self.name = name
        self.image = FakeImage([image], image_id=image_id) if image else None
        self.attrs = {
            "Config": {"Labels": labels or {}, "User": ""},
            "HostConfig": {"GroupAdd": None},
            "Mounts": [],
            "State": {"Running": running},
            "NetworkSettings": {
                "Ports": published_ports or {},
                "Networks": {
                    name: {"IPAddress": address}
                    for name, address in (private_addresses or {}).items()
                },
            },
        }
        self.started = False
        self.stopped = False
        self.removed = False
        self.force_removed = False
        self.archives: dict[str, bytes] = {}
        self.execs: list[list[str]] = []
        self.connections: list[dict[str, object]] = []
        self.wait_result: object = {"StatusCode": 0}
        self.log_output: bytes = (
            b'{"category":"completed","match":null,'
            b'"response_bytes":3,"status_code":200}\n'
        )

    def start(self) -> None:
        self.started = True
        self.attrs["State"]["Running"] = True

    def stop(self) -> None:
        self.stopped = True

    def remove(self, *, force: bool = False) -> None:
        self.removed = True
        self.force_removed = force

    def put_archive(self, path: str, data: bytes) -> None:
        self.archives[path] = data

    def get_archive(self, path: str) -> tuple[list[bytes], dict[str, object]]:
        if path != "/artifact/content" or "/artifact" not in self.archives:
            raise FakeNotFound(path)
        return [self.archives["/artifact"]], {}

    def exec_run(self, command: list[str]) -> tuple[int, bytes]:
        self.execs.append(command)
        return (0, b"")

    def wait(self, *, timeout: int | None = None) -> object:
        return self.wait_result

    def logs(self, *, stdout: bool, stderr: bool, tail: int) -> bytes:
        return self.log_output

    def connect(self, container: FakeResource, *, aliases: list[str]) -> None:
        self.connections.append({"container": container.name, "aliases": aliases})
        container.attrs["NetworkSettings"]["Networks"][self.name] = {
            "IPAddress": ""
        }


MALFORMED_CONTAINER_STATES = (
    "attrs-missing", "attrs-none", "attrs-list", "attrs-text",
    "state-missing", "state-none", "state-list", "state-text",
    "running-missing", "running-none", "running-text", "running-zero", "running-one",
)
MISLEADING_CONTAINER_STATUSES = ("running", "exited", "unknown")


class StateInspectionResource(FakeResource):
    def __init__(self, *args, misleading_status: str, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.misleading_status = misleading_status
        self.status_reads = 0

    @property
    def status(self) -> str:
        self.status_reads += 1
        return self.misleading_status


def malform_container_state(resource: FakeResource, case: str) -> None:
    if case == "attrs-missing":
        del resource.attrs
    elif case.startswith("attrs-"):
        resource.attrs = {"attrs-none": None, "attrs-list": [], "attrs-text": "provider-state"}[case]
    elif case == "state-missing":
        del resource.attrs["State"]
    elif case.startswith("state-"):
        resource.attrs["State"] = {"state-none": None, "state-list": [], "state-text": "provider-state"}[case]
    elif case == "running-missing":
        del resource.attrs["State"]["Running"]
    else:
        resource.attrs["State"]["Running"] = {
            "running-none": None, "running-text": "false", "running-zero": 0, "running-one": 1,
        }[case]


class FakeManager:
    def __init__(self) -> None:
        self.resources: dict[str, FakeResource] = {}
        self.image_resources: dict[str, FakeImage] = {}
        self.created: list[dict[str, object]] = []
        self.created_containers: list[FakeResource] = []
        self.volume_archives: dict[str, dict[str, bytes]] = {}
        self.pulled: list[object] = []
        self.get_error: Exception | None = None
        self.next_container_log_output: bytes | None = None
        self.next_container_wait_result: object | None = None

    def get(self, name: str) -> FakeResource:
        if self.get_error is not None:
            raise self.get_error
        if name in self.resources:
            return self.resources[name]
        for resource in self.created_containers:
            if resource.attrs.get("Id") == name and not resource.removed:
                return resource
        raise FakeNotFound(name)

    def create(self, *, name: str, labels: dict[str, str]) -> FakeResource:
        resource = FakeResource(name, labels=labels)
        self.resources[name] = resource
        self.created.append({"name": name, "labels": labels})
        return resource

    def create_container(self, image: str, **kwargs: object) -> FakeResource:
        network = kwargs.get("network")
        resource = FakeResource(
            str(kwargs["name"]),
            labels=dict(kwargs.get("labels", {})),
            image=image,
            running=False,
            private_addresses={str(network): ""} if network is not None else {},
        )
        resource.attrs["Id"] = format(len(self.created_containers) + 1, "064x")
        resource.attrs["HostConfig"] = {
            "Mounts": list(kwargs.get("mounts", [])),
            "GroupAdd": kwargs.get("group_add"),
        }
        selected_image = self.image_resources.get(image)
        if selected_image is None:
            selected_image = next((item for item in self.image_resources.values() if item.id == image), None)
        if selected_image is not None:
            resource.image = FakeImage([image], image_id=selected_image.id)
            resource.attrs["Config"]["User"] = selected_image.attrs.get("Config", {}).get("User")
        resource.attrs["Mounts"] = [
            {"Type": mount.get("Type"), "Name": mount.get("Source"),
             "Source": mount.get("Source"),
             "Destination": mount.get("Target"), "RW": not mount.get("ReadOnly", False)}
            for mount in kwargs.get("mounts", [])
        ]
        if self.next_container_log_output is not None:
            resource.log_output = self.next_container_log_output
            self.next_container_log_output = None
        if self.next_container_wait_result is not None:
            resource.wait_result = self.next_container_wait_result
            self.next_container_wait_result = None
        volumes = kwargs.get("volumes", {})
        if isinstance(volumes, dict) and volumes:
            volume_name = next(iter(volumes))
            resource.archives = self.volume_archives.setdefault(str(volume_name), {})
        self.resources[resource.name] = resource
        self.created_containers.append(resource)
        self.created.append({"image": image, **kwargs})
        return resource

    def pull(self, image: str, **kwargs: object) -> None:
        self.pulled.append({"image": image, **kwargs})
        self.resources[image] = FakeImage([], repo_digests=(image,))


class FakeDockerClient:
    def __init__(self) -> None:
        self.api = FakeDockerApi()
        self.networks = FakeManager()
        self.volumes = FakeManager()
        self.images = FakeManager()
        self.containers = FakeManager()
        self.containers.image_resources = self.images.resources
        self.containers.create = self.containers.create_container
        self.close_calls = 0

    def close(self) -> None:
        self.close_calls += 1


class FakeDockerApi:
    def create_endpoint_config(self, *, aliases: list[str]) -> dict[str, object]:
        return {"Aliases": aliases}


def _known_empty_authority(inspection):
    object.__setattr__(inspection, "bind_mounts", ())
    object.__setattr__(inspection, "supplementary_groups", ())
    return inspection


class ProbeHttpHandler(BaseHTTPRequestHandler):
    routes: dict[str, tuple[int, bytes, dict[str, str]]] = {}
    requests: list[str] = []

    def do_GET(self) -> None:
        self.__class__.requests.append(self.path)
        status, body, headers = self.__class__.routes[self.path]
        if self.path == "/slow":
            time.sleep(1.25)
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            return

    def log_message(self, format: str, *args: object) -> None:
        pass


REJECTED_HELPER_RECORD = {
    "category": "response-rejected",
    "match": None,
    "response_bytes": 0,
    "status_code": 302,
}
OVERSIZED_HELPER_RECORD = {
    "category": "response-oversized",
    "match": None,
    "response_bytes": 4,
    "status_code": 200,
}


class ProbeReadResponse:
    def __init__(self, body: bytes, *, maximum_read_size: int | None = None) -> None:
        self.status = 200
        self.body = body
        self.maximum_read_size = maximum_read_size
        self.offset = 0
        self.read_requests: list[int] = []
        self.read_results: list[bytes] = []
        self.events: list[tuple[str, bytes]] = []

    def __enter__(self) -> ProbeReadResponse:
        return self

    def __exit__(self, *args: object) -> None:
        pass

    def read(self, size: int = -1) -> bytes:
        self.read_requests.append(size)
        if size < 0:
            size = len(self.body) - self.offset
        if self.maximum_read_size is not None:
            size = min(size, self.maximum_read_size)
        result = self.body[self.offset : self.offset + size]
        self.offset += len(result)
        self.read_results.append(result)
        self.events.append(("read", result))
        return result


class ProbeOpener:
    def __init__(self, response: ProbeReadResponse) -> None:
        self.response = response

    def open(self, request: object, *, timeout: float) -> ProbeReadResponse:
        return self.response


class DockerSdkClientTests(unittest.TestCase):
    def test_configured_binds_preserve_omission_separately_from_actual_mounts(self):
        for readonly in ("omitted", False, True, None, "false"):
            with self.subTest(readonly=readonly):
                raw = FakeDockerClient()
                resource = FakeResource("recipient", image="fixture")
                configured = {"Type": "bind", "Source": "/var/run/docker.sock", "Target": "/var/run/docker.sock"}
                if readonly != "omitted":
                    configured["ReadOnly"] = readonly
                resource.attrs["HostConfig"]["Mounts"] = [configured]
                resource.attrs["Mounts"] = [{"Type": "bind", "Source": "/run/host-services/docker.proxy.sock",
                                            "Destination": "/var/run/docker.sock", "RW": True}]
                raw.containers.resources["recipient"] = resource
                observed = DockerSdkClient(client=raw, docker_module=FakeDockerModule(raw)).inspect_container("recipient")
                self.assertEqual(observed.bind_mounts[0].source_path, "/run/host-services/docker.proxy.sock")
                evidence = getattr(observed, "configured_bind_mounts", None)
                if readonly is None or readonly == "false":
                    self.assertIsNone(evidence)
                else:
                    self.assertIsInstance(evidence, tuple)
                    self.assertEqual(len(evidence), 1)
                    self.assertEqual(evidence[0].source_path, "/var/run/docker.sock")
                    self.assertIs(evidence[0].read_only, None if readonly == "omitted" else readonly)
                self.assertEqual(resource.attrs["HostConfig"]["Mounts"], [configured])

    def test_provider_facts_are_bounded_fresh_and_from_bound_client(self):
        raw = FakeDockerClient()
        calls = []
        raw.info = lambda: calls.append("info") or {"OperatingSystem": "Docker Desktop", "OSType": "linux", "ignored": "private"}
        raw.version = lambda: calls.append("version") or {"Version": "29.7.2", "ApiVersion": "1.55"}
        sdk = DockerSdkClient(client=raw, docker_module=FakeDockerModule(raw))
        inspect_facts = getattr(sdk, "inspect_authority_provider_facts", None)
        self.assertTrue(callable(inspect_facts))
        facts = inspect_facts()
        self.assertEqual((facts.operating_system, facts.os_type, facts.engine_version, facts.api_version),
                         ("Docker Desktop", "linux", "29.7.2", "1.55"))
        self.assertNotIn("private", repr(facts))
        raw.version = lambda: calls.append("version") or {"Version": "x" * 129, "ApiVersion": "1.55"}
        self.assertIsNone(inspect_facts())
        self.assertEqual(calls, ["info", "version", "info", "version"])

    def test_inspection_reports_actual_bind_and_supplementary_group_evidence(self):
        raw = FakeDockerClient()
        resource = FakeResource("recipient", image="fixture")
        resource.attrs["Mounts"] = [
            {"Type": "bind", "Source": "/var/run/docker.sock",
             "Destination": "/var/run/docker.sock", "RW": True},
            {"Type": "bind", "Source": "/unexpected", "Destination": "/extra", "RW": False},
        ]
        resource.attrs["HostConfig"]["GroupAdd"] = ["987", "extra", "987"]
        raw.containers.resources["recipient"] = resource
        sdk = DockerSdkClient(client=raw, docker_module=FakeDockerModule(raw))
        observed = sdk.inspect_container("recipient")
        self.assertEqual(getattr(observed, "bind_mounts", None), (
            DockerSdkBindMount("/var/run/docker.sock", "/var/run/docker.sock", False),
            DockerSdkBindMount("/unexpected", "/extra", True),
        ))
        self.assertEqual(getattr(observed, "supplementary_groups", None), ("987", "extra", "987"))
        self.assertEqual(resource.attrs["HostConfig"]["GroupAdd"], ["987", "extra", "987"])
        self.assertEqual(raw.containers.created, [])

    def test_authority_inspection_distinguishes_known_empty_from_unknown(self):
        for mounts in (None, []):
            for groups in (None, []):
                with self.subTest(mounts=mounts, groups=groups):
                    raw = FakeDockerClient()
                    resource = FakeResource("sibling", image="fixture")
                    resource.attrs["Mounts"] = mounts
                    resource.attrs["HostConfig"]["GroupAdd"] = groups
                    raw.containers.resources["sibling"] = resource
                    observed = DockerSdkClient(client=raw, docker_module=FakeDockerModule(raw)).inspect_container("sibling")
                    self.assertEqual(getattr(observed, "bind_mounts", None), ())
                    self.assertEqual(getattr(observed, "supplementary_groups", None), ())

        cases = (
            ("Mounts", "missing"), ("Mounts", {}), ("Mounts", [None]),
            ("Mounts", [{"Type": "bind", "Source": "/x", "Destination": "/y", "RW": "false"}]),
            ("Mounts", [{"Type": "unknown", "Destination": "/elsewhere"}]),
            ("Mounts", [{"Type": "volume", "Name": "socket", "Destination": "/var/run/docker.sock", "RW": True}]),
            ("GroupAdd", "missing"), ("GroupAdd", "987"), ("GroupAdd", [987]),
            ("GroupAdd", [""]), ("HostConfig", None),
        )
        for field, value in cases:
            with self.subTest(field=field, value=value):
                raw = FakeDockerClient()
                resource = FakeResource("sibling", image="fixture")
                target = resource.attrs["HostConfig"] if field == "GroupAdd" else resource.attrs
                if value == "missing":
                    del target[field]
                else:
                    target[field] = value
                raw.containers.resources["sibling"] = resource
                observed = DockerSdkClient(client=raw, docker_module=FakeDockerModule(raw)).inspect_container("sibling")
                evidence_field = "bind_mounts" if field == "Mounts" else "supplementary_groups"
                self.assertIsNone(getattr(observed, evidence_field, None))
                self.assertEqual(raw.containers.created, [])

    def test_local_socket_proof_uses_the_actual_transport_and_exact_path(self):
        from docker.transport import UnixHTTPAdapter
        from requests.adapters import HTTPAdapter

        for adapter, expected in (
            (UnixHTTPAdapter("http+unix:///var/run/docker.sock"), True),
            (UnixHTTPAdapter("http+unix:///another/docker.sock"), False),
            (HTTPAdapter(), False), (None, False),
        ):
            with self.subTest(adapter=type(adapter).__name__, expected=expected):
                raw = FakeDockerClient()
                raw.api.base_url = "http+docker://localhost"
                raw.api.get_adapter = lambda url: adapter
                sdk = DockerSdkClient(client=raw, docker_module=FakeDockerModule(raw))
                predicate = getattr(sdk, "uses_local_socket", None)
                self.assertTrue(callable(predicate), "missing actual local socket transport proof")
                self.assertIs(predicate("/var/run/docker.sock"), expected)
                self.assertEqual(raw.containers.created, [])

    def test_immutable_reference_comparison_rejects_malformed_expected_values(self):
        matches = getattr(docker_sdk, "matches_image_reference", None)
        self.assertTrue(callable(matches), "missing shared immutable-reference comparison")
        digest = "sha256:" + "a" * 64
        for expected in ("postgres:latest", digest, "postgres@sha256:bad", "postgres@" + digest.upper(),
                         "https://docker.io/library/postgres@" + digest, "docker.io/library/postgres:latest@" + digest,
                         "docker.io//postgres@" + digest, "docker.io/../postgres@" + digest,
                         "docker.io/library/postgres@" + digest + "\n"):
            with self.subTest(expected=expected):
                self.assertFalse(matches(expected, (expected,)))
        canonical = "ghcr.io/openj92/example@" + digest
        self.assertTrue(matches(canonical, (canonical,)))
        self.assertFalse(matches(canonical, ("openj92/example@" + digest,)))

    def test_protected_file_recipient_uses_explicit_numeric_image_user(self) -> None:
        for configured_user, expected in (("", 0), ("0", 0), ("10006", 10006), ("2147483647", 2147483647),
                                          ("10006:10006", 10006), ("65532:65532", 65532),
                                          ("10006:10008", 10006), ("0:0", 0),
                                          ("2147483647:2147483647", 2147483647)):
            with self.subTest(configured_user=configured_user):
                raw = FakeDockerClient()
                observed = FakeImage([], repo_digests=("fixture@sha256:" + "a" * 64,))
                observed.attrs["Config"]["User"] = configured_user
                raw.images.resources["fixture"] = observed
                inspected = DockerSdkClient(client=raw, docker_module=FakeDockerModule(raw)).inspect_image("fixture")
                self.assertEqual(getattr(inspected, "configured_user", None), configured_user)
                self.assertTrue(callable(getattr(inspected, "secret_file_owner_uid", None)),
                                "missing protected-file recipient admission")
                self.assertEqual(inspected.secret_file_owner_uid(), expected)

    def test_image_user_omission_uses_documented_provider_default_only(self) -> None:
        raw = FakeDockerClient()
        observed = FakeImage([])
        observed.attrs["Config"] = {}
        raw.images.resources["fixture"] = observed
        sdk = DockerSdkClient(client=raw, docker_module=FakeDockerModule(raw))
        inspected = sdk.inspect_image("fixture")
        self.assertEqual(inspected.configured_user, "")
        self.assertEqual(inspected.secret_file_owner_uid(), 0)
        del observed.attrs["Config"]
        self.assertIsNone(sdk.inspect_image("fixture").configured_user)
        with self.assertRaises(ValueError):
            sdk.inspect_image("fixture").secret_file_owner_uid()
        self.assertEqual(raw.containers.created, [])

    def test_protected_file_recipient_rejects_unsupported_or_missing_evidence(self) -> None:
        for config in (None, [], "", {"User": None}, {"User": 0}, {"User": "secrets"},
                       {"User": "00"}, {"User": "+1"}, {"User": " 1"},
                       {"User": "2147483648"}, {"User": "١"},
                       *({"User": value} for value in ("1:", ":1", "1:2:3", "1:group", "user:1",
                           "1:01", "01:1", "1:+1", "1:-1", "1: 1", "1:١",
                           "1:2147483648", "2147483648:1"))):
            with self.subTest(config=config):
                raw = FakeDockerClient()
                observed = FakeImage([])
                observed.attrs["Config"] = config
                raw.images.resources["fixture"] = observed
                inspected = DockerSdkClient(client=raw, docker_module=FakeDockerModule(raw)).inspect_image("fixture")
                method = getattr(inspected, "secret_file_owner_uid", None)
                self.assertIsNotNone(method, "missing protected-file recipient admission")
                with self.assertRaisesRegex(ValueError, "secret file.*user"):
                    method()
                self.assertEqual(raw.containers.created, [])

    def test_secret_archive_and_observation_preserve_owner_mode_and_content(self) -> None:
        raw = FakeDockerClient()
        sdk = DockerSdkClient(client=raw, docker_module=FakeDockerModule(raw))
        value = SecretValue("owner-only-fixture")
        self.assertIn("owner_uid", inspect.signature(sdk.materialize_secret_file).parameters,
                      "missing recipient-aware materialization contract")
        sdk.materialize_secret_file("owned", value, SecretFileMode.OWNER_READ_ONLY, owner_uid=10006)
        evidence = sdk.inspect_secret_file("owned")
        self.assertEqual(evidence.uid, 10006)
        self.assertEqual(evidence.mode, 0o400)
        self.assertTrue(evidence.regular_file)
        self.assertEqual(evidence.content_digest, hashlib.sha256(value.reveal().encode()).hexdigest())
        self.assertNotIn(value.reveal(), repr(evidence))
        self.assertTrue(all(item.force_removed for item in raw.containers.created_containers))
        self.assertEqual(raw.containers.created[-1]["volumes"]["owned"]["mode"], "ro")

    def test_secret_observation_rejects_links_without_following(self) -> None:
        raw = FakeDockerClient()
        sdk = DockerSdkClient(client=raw, docker_module=FakeDockerModule(raw))
        content = BytesIO()
        with tarfile.open(fileobj=content, mode="w") as archive:
            member = tarfile.TarInfo("content")
            member.type = tarfile.SYMTYPE
            member.linkname = "/unrelated"
            archive.addfile(member)
        raw.containers.volume_archives["owned"] = {"/artifact": content.getvalue()}
        method = getattr(sdk, "inspect_secret_file", None)
        self.assertIsNotNone(method, "missing protected-file observation")
        with self.assertRaisesRegex(RuntimeError, "secret file"):
            method("owned")
        self.assertTrue(all(item.force_removed for item in raw.containers.created_containers))

    def test_client_surface_matches_operations_realization_boundary(self) -> None:
        self.assertEqual(
            {
                name
                for name in dir(DockerSdkClient)
                if not name.startswith("_")
                and callable(getattr(DockerSdkClient, name))
            },
            {
                "configuration_artifact_digest",
                "inspect_configuration_file",
                "inspect_configuration_mount",
                "inspect_configuration_volume",
                "configuration_volume_in_use",
                "remove_configuration_volume",
                "close",
                "create_network",
                "create_volume",
                "from_authority",
                "inspect_container",
                "inspect_connector_container",
                "inspect_connector_image",
                "inspect_authority_provider_facts",
                "inspect_image",
                "inspect_network",
                "inspect_volume",
                "inspect_secret_file",
                "verify_secret_recipient",
                "materialize_configuration_artifact",
                "materialize_secret_file",
                "pull_image",
                "remove_container",
                "remove_network",
                "remove_volume",
                "run_http_probe",
                "run_container",
                "create_container",
                "secret_file_digest",
                "start_container",
                "stop_container",
                "uses_local_socket",
            },
        )

    def test_module_import_does_not_eagerly_import_docker_sdk(self) -> None:
        script = """
import sys
import control_plane_kit_interpreters.docker.sdk

assert "docker" not in sys.modules
"""

        completed = subprocess.run(
            [sys.executable, "-c", script],
            check=False,
            text=True,
            capture_output=True,
        )

        self.assertEqual(completed.returncode, 0, completed.stderr)

    def test_http_probe_runs_bounded_helper_in_runtime_network(self) -> None:
        fake_client = FakeDockerClient()
        client = DockerSdkClient(
            client=fake_client,
            docker_module=FakeDockerModule(fake_client),
        )

        result = client.run_http_probe(
            network="cpk-net-workspace-docker",
            url="http://hello:8000/health/ready",
            timeout_seconds=5.0,
            maximum_response_bytes=128,
        )

        self.assertEqual(result.status_code, 200)
        self.assertEqual(result.response_size, 3)
        self.assertEqual(result.exit_code, 0)
        self.assertEqual(result.classification, "completed")
        self.assertIsNone(result.body_sha256_matches)
        helper = fake_client.containers.created[0]
        self.assertEqual(helper["network"], "cpk-net-workspace-docker")
        self.assertEqual(helper["read_only"], True)
        self.assertEqual(helper["cap_drop"], ["ALL"])
        self.assertEqual(helper["security_opt"], ["no-new-privileges"])
        self.assertIn("http://hello:8000/health/ready", helper["command"])
        self.assertTrue(fake_client.containers.created_containers[0].force_removed)

    def test_http_probe_emitted_helper_is_bounded_and_transport_isolated(self) -> None:
        self.assertIn(
            "expected_body_sha256",
            inspect.signature(DockerSdkClient.run_http_probe).parameters,
        )
        handler = type(
            "BoundedProbeHttpHandler",
            (ProbeHttpHandler,),
            {
                "routes": {
                    "/match": (200, b"hello", {}),
                    "/mismatch": (200, b"wrong", {}),
                    "/empty": (200, b"", {}),
                    "/missing": (404, b"missing", {}),
                    "/unavailable": (503, b"later", {}),
                    "/redirect": (
                        302,
                        b"redirect-body",
                        {"Location": "http://credential.example/secret-location"},
                    ),
                    "/slow": (200, b"too-late", {}),
                },
                "requests": [],
            },
        )
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()

        def emitted_command(
            path: str,
            *,
            limit: int,
            expected: str,
            timeout_seconds: float = 2.0,
        ) -> list[str]:
            fake_client = FakeDockerClient()
            fake_client.containers.next_container_log_output = (
                b'{"category":"completed","match":null,'
                b'"response_bytes":0,"status_code":200}\n'
            )
            client = DockerSdkClient(
                client=fake_client,
                docker_module=FakeDockerModule(fake_client),
            )
            client.run_http_probe(
                network="cpk-net-workspace-docker",
                url=f"http://127.0.0.1:{server.server_port}{path}",
                timeout_seconds=timeout_seconds,
                maximum_response_bytes=limit,
                expected_body_sha256=expected,
            )
            self.assertTrue(
                fake_client.containers.created_containers[0].force_removed
            )
            return list(fake_client.containers.created[0]["command"])

        def execute(
            path: str,
            *,
            limit: int,
            expected: str,
            expected_exit: int = 0,
            timeout_seconds: float = 2.0,
        ) -> tuple[dict[str, object], bytes]:
            command = emitted_command(
                path,
                limit=limit,
                expected=expected,
                timeout_seconds=timeout_seconds,
            )
            environment = dict(os.environ)
            environment.update(
                {
                    "HTTP_PROXY": "http://127.0.0.1:1",
                    "HTTPS_PROXY": "http://127.0.0.1:1",
                    "NO_PROXY": "",
                    "http_proxy": "http://127.0.0.1:1",
                    "https_proxy": "http://127.0.0.1:1",
                    "no_proxy": "",
                }
            )
            completed = subprocess.run(
                command,
                check=False,
                text=True,
                capture_output=True,
                timeout=5,
                env=environment,
            )
            self.assertEqual(completed.returncode, expected_exit, completed.stderr)
            self.assertEqual(completed.stderr, "")
            for protected in (
                "hello",
                "wrong",
                "missing",
                "later",
                "redirect-body",
                "too-late",
                "credential.example",
                "secret-location",
                expected,
                path,
                str(server.server_port),
            ):
                self.assertNotIn(protected, completed.stdout)
            return json.loads(completed.stdout), completed.stdout.encode("ascii")

        def execute_with_response(
            body: bytes,
            *,
            limit: int,
            expected: str,
            maximum_read_size: int | None = None,
        ) -> tuple[dict[str, object], bytes, ProbeReadResponse]:
            command = emitted_command("/bounded", limit=limit, expected=expected)
            response = ProbeReadResponse(
                body,
                maximum_read_size=maximum_read_size,
            )
            output = StringIO()
            exit_code = 0
            real_sha256 = hashlib.sha256

            class RecordingDigest:
                def __init__(self, data: bytes = b"") -> None:
                    self.digest = real_sha256()
                    if data:
                        self.update(data)

                def update(self, data: bytes) -> None:
                    response.events.append(("hash", bytes(data)))
                    self.digest.update(data)

                def hexdigest(self) -> str:
                    return self.digest.hexdigest()

            with (
                patch("urllib.request.build_opener", return_value=ProbeOpener(response)),
                patch("hashlib.sha256", RecordingDigest),
                patch.object(sys, "argv", ["-c", *command[3:]]),
                redirect_stdout(output),
            ):
                try:
                    exec(command[2], {})
                except SystemExit as error:
                    exit_code = int(error.code or 0)
            self.assertEqual(exit_code, 0)
            self.assertNotIn(body.decode("ascii"), output.getvalue())
            return (
                json.loads(output.getvalue()),
                output.getvalue().encode("ascii"),
                response,
            )

        def parse_emitted(
            output: bytes,
            *,
            wait_exit: int,
            expected: str,
            limit: int,
        ):
            fake_client = FakeDockerClient()
            fake_client.containers.next_container_log_output = output
            fake_client.containers.next_container_wait_result = {
                "StatusCode": wait_exit
            }
            result = DockerSdkClient(
                client=fake_client,
                docker_module=FakeDockerModule(fake_client),
            ).run_http_probe(
                network="cpk-net-workspace-docker",
                url="http://hello:8000/health/ready",
                timeout_seconds=2.0,
                maximum_response_bytes=limit,
                expected_body_sha256=expected,
            )
            self.assertTrue(
                fake_client.containers.created_containers[0].force_removed
            )
            return result

        try:
            cases = (
                ("match", "/match", b"hello", b"hello", 200),
                ("mismatch", "/mismatch", b"wrong", b"hello", 200),
                ("empty", "/empty", b"", b"", 200),
                ("not-found-is-response", "/missing", b"missing", b"missing", 404),
                ("server-error-is-response", "/unavailable", b"later", b"later", 503),
            )
            emitted: dict[str, bytes] = {}
            for boundary, path, body, expected_body, status in cases:
                with self.subTest(boundary=boundary):
                    actual, raw = execute(
                        path,
                        limit=len(body) or 1,
                        expected=hashlib.sha256(expected_body).hexdigest(),
                    )
                    emitted[boundary] = raw
                    self.assertEqual(
                        actual,
                        {
                            "category": "completed",
                            "match": body == expected_body,
                            "response_bytes": len(body),
                            "status_code": status,
                        },
                    )

            exact, _, exact_response = execute_with_response(
                b"1234",
                limit=4,
                expected=hashlib.sha256(b"1234").hexdigest(),
            )
            self.assertEqual(
                exact,
                {
                    "category": "completed",
                    "match": True,
                    "response_bytes": 4,
                    "status_code": 200,
                },
            )
            self.assertEqual(sum(map(len, exact_response.read_results)), 4)
            self.assertEqual(exact_response.read_results[-1], b"")
            eof_index = next(
                index
                for index, event in enumerate(exact_response.events)
                if event == ("read", b"")
            )
            hash_indexes = [
                index
                for index, (kind, _) in enumerate(exact_response.events)
                if kind == "hash"
            ]
            self.assertTrue(hash_indexes)
            self.assertLess(eof_index, min(hash_indexes))
            self.assertEqual(
                b"".join(
                    value
                    for kind, value in exact_response.events
                    if kind == "hash"
                ),
                b"1234",
            )

            chunked, _, chunked_response = execute_with_response(
                b"1234",
                limit=4,
                expected=hashlib.sha256(b"1234").hexdigest(),
                maximum_read_size=2,
            )
            self.assertEqual(
                chunked,
                {
                    "category": "completed",
                    "match": True,
                    "response_bytes": 4,
                    "status_code": 200,
                },
            )
            self.assertLessEqual(
                sum(map(len, chunked_response.read_results)),
                5,
            )
            chunked_eof = next(
                index
                for index, event in enumerate(chunked_response.events)
                if event == ("read", b"")
            )
            chunked_hashes = [
                (index, value)
                for index, (kind, value) in enumerate(chunked_response.events)
                if kind == "hash"
            ]
            self.assertTrue(chunked_hashes)
            self.assertLess(chunked_eof, min(index for index, _ in chunked_hashes))
            self.assertEqual(
                b"".join(value for _, value in chunked_hashes),
                b"1234",
            )

            oversize, oversize_raw, oversize_response = execute_with_response(
                b"123456789",
                limit=4,
                expected=hashlib.sha256(b"1234").hexdigest(),
            )
            self.assertEqual(oversize, OVERSIZED_HELPER_RECORD)
            self.assertEqual(sum(map(len, oversize_response.read_results)), 5)
            self.assertNotIn("hash", [event for event, _ in oversize_response.events])
            self.assertNotIn(b"123456789", oversize_raw)

            requests_before_redirect = tuple(handler.requests)
            redirect, redirect_raw = execute(
                "/redirect",
                limit=64,
                expected=hashlib.sha256(b"redirect-body").hexdigest(),
            )
            self.assertEqual(redirect, REJECTED_HELPER_RECORD)
            self.assertNotIn(b"credential.example", redirect_raw)
            self.assertNotIn(b"secret-location", redirect_raw)
            self.assertEqual(
                tuple(handler.requests)[len(requests_before_redirect) :],
                ("/redirect",),
            )

            timeout, timeout_raw = execute(
                "/slow",
                limit=64,
                expected=hashlib.sha256(b"too-late").hexdigest(),
                expected_exit=124,
                timeout_seconds=1.0,
            )
            self.assertEqual(
                timeout,
                {
                    "category": "timed-out",
                    "match": None,
                    "response_bytes": 0,
                    "status_code": None,
                },
            )

            parsed = (
                ("mismatch", emitted["mismatch"], 0, 5, b"hello", "completed", False),
                (
                    "not-found",
                    emitted["not-found-is-response"],
                    0,
                    7,
                    b"missing",
                    "completed",
                    True,
                ),
                (
                    "server-error",
                    emitted["server-error-is-response"],
                    0,
                    5,
                    b"later",
                    "completed",
                    True,
                ),
                ("redirect", redirect_raw, 0, 64, b"redirect-body", "response-rejected", None),
                ("oversize", oversize_raw, 0, 4, b"1234", "response-oversized", None),
                ("timeout", timeout_raw, 124, 64, b"too-late", "timed-out", None),
            )
            for boundary, raw, exit_code, limit, expected_body, category, matches in parsed:
                with self.subTest(boundary=f"parsed-{boundary}"):
                    emitted_record = json.loads(raw)
                    result = parse_emitted(
                        raw,
                        wait_exit=exit_code,
                        expected=hashlib.sha256(expected_body).hexdigest(),
                        limit=limit,
                    )
                    self.assertEqual(
                        (
                            result.status_code,
                            result.response_size,
                            result.classification,
                            result.body_sha256_matches,
                            result.exit_code,
                        ),
                        (
                            emitted_record["status_code"],
                            emitted_record["response_bytes"],
                            category,
                            matches,
                            exit_code,
                        ),
                    )
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_http_probe_protocol_is_closed_and_helper_is_always_removed(self) -> None:
        self.assertIn(
            "expected_body_sha256",
            inspect.signature(DockerSdkClient.run_http_probe).parameters,
        )
        cases = (("transport-unavailable", {
            "category": "unavailable",
            "match": None,
            "response_bytes": 0,
            "status_code": None,
        }, (None, 0, 1, "unavailable", None)),)
        for boundary, output, expected in cases:
            with self.subTest(boundary=boundary):
                fake_client = FakeDockerClient()
                fake_client.containers.next_container_log_output = (
                    json.dumps(output, sort_keys=True, separators=(",", ":"))
                    + "\n"
                ).encode("ascii")
                client = DockerSdkClient(
                    client=fake_client,
                    docker_module=FakeDockerModule(fake_client),
                )
                result = client.run_http_probe(
                    network="cpk-net-workspace-docker",
                    url="http://hello:8000/health/ready",
                    timeout_seconds=5.0,
                    maximum_response_bytes=128,
                    expected_body_sha256=hashlib.sha256(b"hello").hexdigest(),
                )
                self.assertEqual(
                    (
                        result.status_code,
                        result.response_size,
                        result.exit_code,
                        result.classification,
                        result.body_sha256_matches,
                    ),
                    expected,
                )
                self.assertTrue(
                    fake_client.containers.created_containers[0].force_removed
                )

        for output in (b"provider failure\n", b"{}\n", b"[]\n"):
            with self.subTest(boundary="malformed-helper-output", output=output):
                fake_client = FakeDockerClient()
                fake_client.containers.next_container_log_output = output
                client = DockerSdkClient(
                    client=fake_client,
                    docker_module=FakeDockerModule(fake_client),
                )
                result = client.run_http_probe(
                    network="cpk-net-workspace-docker",
                    url="http://hello:8000/health/ready",
                    timeout_seconds=5.0,
                    maximum_response_bytes=128,
                    expected_body_sha256=hashlib.sha256(b"hello").hexdigest(),
                )
                self.assertEqual(result.classification, "unavailable")
                self.assertIsNone(result.status_code)
                self.assertIsNone(result.body_sha256_matches)
                self.assertNotIn("provider failure", repr(result))
                self.assertTrue(
                    fake_client.containers.created_containers[0].force_removed
                )

    def test_client_creation_lazily_uses_docker_from_env(self) -> None:
        fake_client = FakeDockerClient()
        client = DockerSdkClient(docker_module=FakeDockerModule(fake_client))

        self.assertIs(client.client, fake_client)

    def test_from_authority_can_defer_local_ambient_connection_until_effect(self) -> None:
        fake_client = FakeDockerClient()
        fake_module = FakeDockerModule(fake_client)
        client = DockerSdkClient.from_authority(
            DockerLocalAmbientClientConfig(),
            docker_module=fake_module,
            connect_on_init=False,
        )

        self.assertIsNone(client.client)
        self.assertEqual(fake_module.from_env_calls, 0)

        self.assertIsNone(client.inspect_network("missing"))

        self.assertIs(client.client, fake_client)
        self.assertEqual(fake_module.from_env_calls, 1)

    def test_tls_client_creation_uses_docker_client_without_leaking_secret_material(self) -> None:
        fake_client = FakeDockerClient()
        fake_module = FakeDockerModule(fake_client)
        config = DockerTlsClientConfig(
            endpoint="tcp://mac-mini.local:2376",
            ca_certificate=SecretValue("ca-certificate-secret"),
            client_certificate=SecretValue("client-certificate-secret"),
            client_key=SecretValue("client-key-secret"),
        )

        client = DockerSdkClient.from_authority(
            config,
            docker_module=fake_module,
        )

        self.assertIs(client.client, fake_client)
        self.assertEqual(fake_module.from_env_calls, 0)
        self.assertEqual(
            fake_module.docker_clients,
            [
                {
                    "base_url": "tcp://mac-mini.local:2376",
                    "tls": {"tls_config": fake_module.tls.calls[0]},
                }
            ],
        )
        tls_call = fake_module.tls.calls[0]
        self.assertEqual(tls_call["verify"], True)
        self.assertTrue(str(tls_call["ca_cert"]).endswith("ca.pem"))
        self.assertTrue(str(tls_call["client_cert"][0]).endswith("cert.pem"))
        self.assertTrue(str(tls_call["client_cert"][1]).endswith("key.pem"))
        self.assertNotIn("ca-certificate-secret", repr(config))
        self.assertNotIn("client-certificate-secret", repr(client))
        self.assertNotIn("client-key-secret", repr(fake_module.docker_clients))

    def test_tls_client_close_removes_credentials_and_closes_sdk_once(self) -> None:
        fake_client = FakeDockerClient()
        fake_module = FakeDockerModule(fake_client)
        client = DockerSdkClient.from_authority(
            DockerTlsClientConfig(
                endpoint="tcp://mac-mini.local:2376",
                ca_certificate=SecretValue("ca-certificate-secret"),
                client_certificate=SecretValue("client-certificate-secret"),
                client_key=SecretValue("client-key-secret"),
            ),
            docker_module=fake_module,
        )
        tls_call = fake_module.tls.calls[0]
        paths = (
            Path(str(tls_call["ca_cert"])),
            Path(str(tls_call["client_cert"][0])),
            Path(str(tls_call["client_cert"][1])),
        )
        directory = paths[0].parent

        self.assertTrue(directory.is_dir())
        for path in paths:
            self.assertTrue(path.is_file())
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)

        client.close()
        client.close()

        self.assertEqual(fake_client.close_calls, 1)
        self.assertIsNone(client.client)
        self.assertIsNone(client.tls_config)
        self.assertFalse(directory.exists())
        for path in paths:
            self.assertFalse(path.exists())
            self.assertNotIn(str(path), repr(client))

    def test_missing_resources_are_absent_only_for_sdk_not_found_errors(self) -> None:
        fake_client = FakeDockerClient()
        sdk = DockerSdkClient(
            client=fake_client,
            docker_module=FakeDockerModule(fake_client),
        )

        self.assertIsNone(sdk.inspect_network("missing"))
        self.assertIsNone(sdk.inspect_volume("missing"))
        self.assertIsNone(sdk.inspect_container("missing"))

        inspect_image = getattr(sdk, "inspect_image", None)
        self.assertTrue(callable(inspect_image))
        self.assertIsNone(inspect_image("ghcr.io/openj92/missing@sha256:" + "a" * 64))

    def test_image_absence_does_not_swallow_non_not_found_sdk_errors(self) -> None:
        fake_client = FakeDockerClient()
        fake_client.images.get_error = TimeoutError("daemon transport detail")
        sdk = DockerSdkClient(
            client=fake_client,
            docker_module=FakeDockerModule(fake_client),
        )
        inspect_image = getattr(sdk, "inspect_image", None)

        self.assertTrue(callable(inspect_image))
        with self.assertRaises(TimeoutError):
            inspect_image("ghcr.io/openj92/example@sha256:" + "a" * 64)

    def test_exact_reference_image_inspection_normalizes_id_and_repo_digests(self) -> None:
        reference = "ghcr.io/openj92/example@sha256:" + "a" * 64
        image_id = "sha256:" + "b" * 64
        fake_client = FakeDockerClient()
        fake_client.images.resources[reference] = FakeImage(
            [],
            image_id=image_id,
            repo_digests=(reference, "ghcr.io/openj92/foreign@sha256:" + "c" * 64),
        )
        sdk = DockerSdkClient(
            client=fake_client,
            docker_module=FakeDockerModule(fake_client),
        )
        inspect_image = getattr(sdk, "inspect_image", None)

        self.assertTrue(callable(inspect_image))
        inspection = inspect_image(reference)
        self.assertEqual(getattr(inspection, "image_id", None), image_id)
        self.assertEqual(
            getattr(inspection, "repo_digests", None),
            (
                reference,
                "ghcr.io/openj92/foreign@sha256:" + "c" * 64,
            ),
        )

    def test_image_inspection_rejects_noncanonical_provider_image_ids(self) -> None:
        reference = "ghcr.io/openj92/example@sha256:" + "a" * 64
        cases = (
            "sha256:" + "B" * 64,
            "sha256:" + "b" * 63,
            "sha256:" + "b" * 65,
            "sha256:" + "g" * 64,
        )
        for image_id in cases:
            with self.subTest(image_id=image_id):
                with self.assertRaises(ValueError):
                    DockerSdkImageInspection(image_id, (reference,))

                fake_client = FakeDockerClient()
                fake_client.images.resources[reference] = FakeImage(
                    [],
                    image_id=image_id,
                    repo_digests=(reference,),
                )
                sdk = DockerSdkClient(
                    client=fake_client,
                    docker_module=FakeDockerModule(fake_client),
                )

                with self.assertRaises(RuntimeError):
                    sdk.inspect_image(reference)

    def test_inspection_is_normalized_to_operations_shape(self) -> None:
        fake_client = FakeDockerClient()
        fake_client.containers.resources["web"] = FakeResource(
            "web",
            labels={"cpk.owner": "workspace-a"},
            image="ghcr.io/openj92/example@sha256:abc",
            running=True,
            published_ports={
                "8080/tcp": [{"HostIp": "127.0.0.1", "HostPort": "49152"}],
                "53/udp": [{"HostIp": "127.0.0.1", "HostPort": "10053"}],
            },
            private_addresses={"cpk-net": "172.18.0.2"},
        )
        sdk = DockerSdkClient(
            client=fake_client,
            docker_module=FakeDockerModule(fake_client),
        )

        inspection = sdk.inspect_container("web")

        self.assertEqual(
            inspection,
            _known_empty_authority(DockerSdkResourceInspection(
                volume_mounts=(),
                name="web",
                running=True,
                image="ghcr.io/openj92/example@sha256:abc",
                labels={"cpk.owner": "workspace-a"},
                published_ports=(
                    DockerSdkPublishedPort(
                        53,
                        Transport.UDP,
                        "127.0.0.1",
                        10053,
                    ),
                    DockerSdkPublishedPort(
                        8080,
                        Transport.TCP,
                        "127.0.0.1",
                        49152,
                    ),
                ),
                private_addresses={"cpk-net": "172.18.0.2"},
                image_id="sha256:" + "b" * 64,
                network_names=("cpk-net",),
                configured_user="",
            )),
        )

    def test_container_inspection_retains_process_generation_across_same_id_restart(self) -> None:
        raw = FakeDockerClient()
        resource = FakeResource("web", image="fixture", running=True)
        resource.attrs["Id"] = "c" * 64
        raw.containers.resources["web"] = resource
        sdk = DockerSdkClient(client=raw, docker_module=FakeDockerModule(raw))
        self.addCleanup(sdk.close)
        stamps = ("2026-11-08T10:20:30.123456789Z", "2026-11-08T10:21:00.123456789Z")
        resource.attrs["State"]["StartedAt"] = stamps[0]
        first = sdk.inspect_container("web")
        resource.attrs["State"]["StartedAt"] = stamps[1]
        second = sdk.inspect_container("web")
        self.assertEqual(first.container_id, second.container_id)
        self.assertEqual(getattr(first, "started_at", None), stamps[0])
        self.assertEqual(second.started_at, stamps[1])
        self.assertNotEqual(first.started_at, second.started_at)
        self.assertEqual(first, second, "new metadata must preserve existing effect snapshot equality")
        self.assertFalse(resource.started or resource.stopped or resource.removed)

    def test_container_process_generation_preserves_missing_and_invalid_as_unknown(self) -> None:
        raw = FakeDockerClient()
        resource = FakeResource("web", image="fixture", running=True)
        resource.attrs["Id"] = "c" * 64
        resource.attrs["Created"] = "2026-11-08T10:00:00Z"
        raw.containers.resources["web"] = resource
        sdk = DockerSdkClient(client=raw, docker_module=FakeDockerModule(raw))
        self.addCleanup(sdk.close)
        self.assertIsNone(sdk.inspect_container("web").started_at)
        for stamp in (None, 42, "", "PRIVATE", "2026-02-30T00:00:00Z",
                "2026-11-08T10:00:00+00:60", "2026-11-08T10:00:00.1234567890Z",
                "0001-01-01T00:00:00Z", "2026-11-08T10:00:00Z\x00", "x" * 41):
            with self.subTest(stamp=stamp):
                resource.attrs["State"]["StartedAt"] = stamp
                value = sdk.inspect_container("web")
                self.assertIsNone(value.started_at)
                self.assertTrue(value.running)
                self.assertEqual(value.container_id, "c" * 64)

    def test_container_inspection_rejects_ambiguous_image_identity(self) -> None:
        cases = (
            ("missing", None),
            ("blank", " "),
            ("malformed", "sha256:not-a-digest"),
            ("wrong-length", "sha256:" + "a" * 63),
        )
        for name, image_id in cases:
            with self.subTest(case=name):
                fake_client = FakeDockerClient()
                resource = FakeResource(
                    "web",
                    image="ghcr.io/openj92/example@sha256:" + "a" * 64,
                    image_id=image_id,
                )
                if name == "missing":
                    del resource.image.id
                fake_client.containers.resources["web"] = resource
                sdk = DockerSdkClient(
                    client=fake_client,
                    docker_module=FakeDockerModule(fake_client),
                )

                with self.assertRaisesRegex(
                    RuntimeError,
                    "Docker container image inspection was malformed",
                ):
                    sdk.inspect_container("web")

    def test_container_inspection_rejects_unknown_state_without_status_fallback(self) -> None:
        for case in MALFORMED_CONTAINER_STATES:
            for status in MISLEADING_CONTAINER_STATUSES:
                with self.subTest(case=case, status=status):
                    raw = FakeDockerClient()
                    resource = StateInspectionResource(
                        "web", image="ghcr.io/openj92/example@sha256:" + "a" * 64,
                        misleading_status=status,
                    )
                    malform_container_state(resource, case)
                    raw.containers.resources["web"] = resource
                    sdk = DockerSdkClient(client=raw, docker_module=FakeDockerModule(raw))
                    caught = None
                    try:
                        sdk.inspect_container("web")
                    except RuntimeError as error:
                        caught = error
                    with self.subTest(boundary="reject-malformed-state"):
                        self.assertIsNotNone(caught)
                        self.assertIs(type(caught), RuntimeError)
                        self.assertEqual(caught.args, ("Docker container state inspection was malformed",))
                    with self.subTest(boundary="never-read-status"):
                        self.assertEqual(resource.status_reads, 0)
                    self.assertFalse(resource.started or resource.stopped or resource.removed)

    def test_container_inspection_uses_only_exact_boolean_running(self) -> None:
        for running in (True, False):
            for status in MISLEADING_CONTAINER_STATUSES:
                with self.subTest(running=running, status=status):
                    raw = FakeDockerClient()
                    resource = StateInspectionResource(
                        "web", image="ghcr.io/openj92/example@sha256:" + "a" * 64,
                        running=running, misleading_status=status,
                    )
                    raw.containers.resources["web"] = resource
                    sdk = DockerSdkClient(client=raw, docker_module=FakeDockerModule(raw))
                    inspection = sdk.inspect_container("web")
                    self.assertIs(inspection.running, running)
                    self.assertEqual(resource.status_reads, 0)
                    self.assertFalse(resource.started or resource.stopped or resource.removed)

    def test_resource_inspection_equality_includes_runtime_identity(self) -> None:
        inspection = DockerSdkResourceInspection(
            name="web",
            running=True,
            image="ghcr.io/openj92/example@sha256:" + "a" * 64,
            labels={"cpk.owner": "workspace-a"},
            image_id="sha256:" + "b" * 64,
            network_names=("cpk-net",),
        )

        self.assertNotEqual(
            inspection,
            replace(inspection, image_id="sha256:" + "c" * 64),
        )
        self.assertNotEqual(
            inspection,
            replace(inspection, network_names=("foreign-net",)),
        )

    def test_create_container_attaches_exact_intended_network_and_aliases(self) -> None:
        fake_client = FakeDockerClient()
        sdk = DockerSdkClient(
            client=fake_client,
            docker_module=FakeDockerModule(fake_client),
        )
        create_container = getattr(sdk, "create_container", None)

        self.assertTrue(callable(create_container))
        try:
            create_container(
                name="web",
                image="ghcr.io/openj92/example@sha256:" + "a" * 64,
                environment={"PORT": "8080"},
                labels={"cpk.workspace": "w"},
                volumes={},
                network="cpk-net",
                aliases=("web", "api"),
            )
        except TypeError:
            self.fail("create_container lacks exact network attachment material")
        created = fake_client.containers.created[0]
        self.assertEqual(created["network"], "cpk-net")
        self.assertEqual(
            created["networking_config"],
            {
                "cpk-net": {"Aliases": ["web", "api"]},
            },
        )
        self.assertNotIn("network_mode", created)
        self.assertNotIn("network_disabled", created)
        self.assertEqual(
            tuple(
                fake_client.containers.resources["web"]
                .attrs["NetworkSettings"]["Networks"]
            ),
            ("cpk-net",),
        )
        self.assertFalse(fake_client.containers.resources["web"].started)

    def test_start_container_is_distinct_from_create_with_network(self) -> None:
        fake_client = FakeDockerClient()
        fake_client.containers.resources["web"] = FakeResource("web")
        sdk = DockerSdkClient(
            client=fake_client,
            docker_module=FakeDockerModule(fake_client),
        )

        sdk.start_container("web")

        self.assertTrue(fake_client.containers.resources["web"].started)
        self.assertEqual(fake_client.networks.created, [])

    def test_network_volume_image_and_container_calls_use_sdk_boundary(self) -> None:
        fake_client = FakeDockerClient()
        sdk = DockerSdkClient(
            client=fake_client,
            docker_module=FakeDockerModule(fake_client),
        )

        sdk.create_network(name="cpk-net", labels={"cpk.workspace": "w"})
        sdk.create_volume(name="cpk-vol", labels={"cpk.workspace": "w"})
        sdk.pull_image("ghcr.io/openj92/example@sha256:abc")
        sdk.run_container(
            name="web",
            image="ghcr.io/openj92/example@sha256:abc",
            network="cpk-net",
            aliases=("web", "api"),
            environment={"PORT": "8080"},
            labels={"cpk.workspace": "w"},
            volumes={"cpk-vol": "/data"},
            command=("python", "-V"),
            configuration_mounts=(
                DockerSdkConfigurationMount(_artifact(), "cpk-config"),
            ),
            secret_mounts=(
                DockerSdkSecretMount("/run/secrets/api-token", "cpk-secret"),
            ),
            port_bindings=(
                DockerSdkPortBinding(
                    "internal",
                    Protocol.HTTP,
                    8080,
                    "127.0.0.1",
                    None,
                ),
                DockerSdkPortBinding(
                    "dns",
                    Protocol.DNS_UDP,
                    53,
                    "127.0.0.1",
                    10053,
                ),
            ),
        )

        self.assertEqual(
            fake_client.networks.created,
            [{"name": "cpk-net", "labels": {"cpk.workspace": "w"}}],
        )
        self.assertEqual(
            fake_client.volumes.created,
            [{"name": "cpk-vol", "labels": {"cpk.workspace": "w"}}],
        )
        self.assertEqual(
            fake_client.images.pulled,
            [{"image": "ghcr.io/openj92/example@sha256:abc"}],
        )
        self.assertEqual(
            fake_client.containers.created,
            [
                {
                    "image": "ghcr.io/openj92/example@sha256:abc",
                    "detach": True,
                    "network": "cpk-net",
                    "networking_config": {"cpk-net": {"Aliases": ["web", "api"]}},
                    "name": "web",
                    "environment": {"PORT": "8080"},
                    "labels": {"cpk.workspace": "w"},
                    "volumes": {"cpk-vol": {"bind": "/data", "mode": "rw"}},
                    "mounts": [
                        {
                            "Type": "volume",
                            "Source": "cpk-config",
                            "Target": "/etc/service/config.json",
                            "ReadOnly": True,
                            "VolumeOptions": {"Subpath": "content"},
                        },
                        {
                            "Type": "volume",
                            "Source": "cpk-secret",
                            "Target": "/run/secrets/api-token",
                            "ReadOnly": True,
                            "VolumeOptions": {"Subpath": "content"},
                        }
                    ],
                    "command": ["python", "-V"],
                    "ports": {
                        "53/udp": ("127.0.0.1", 10053),
                        "8080/tcp": ("127.0.0.1", 0),
                    },
                }
            ],
        )
        self.assertEqual(
            fake_client.networks.resources["cpk-net"].connections,
            [],
        )
        self.assertTrue(fake_client.containers.resources["web"].started)

    def test_bind_mounts_are_explicit_create_container_material(self) -> None:
        fake_client = FakeDockerClient()
        sdk = DockerSdkClient(
            client=fake_client,
            docker_module=FakeDockerModule(fake_client),
        )
        sdk.create_network(name="cpk-net", labels={"cpk.workspace": "w"})

        sdk.run_container(
            name="web",
            image="ghcr.io/openj92/example@sha256:abc",
            network="cpk-net",
            aliases=("web",),
            environment={},
            labels={"cpk.workspace": "w"},
            volumes={},
            bind_mounts=(
                DockerSdkBindMount(
                    "/var/run/docker.sock",
                    "/var/run/docker.sock",
                    read_only=False,
                ),
            ),
            supplementary_groups=("987",),
        )

        self.assertEqual(
            fake_client.containers.created[0]["mounts"],
            [
                {
                    "Type": "bind",
                    "Source": "/var/run/docker.sock",
                    "Target": "/var/run/docker.sock",
                    "ReadOnly": False,
                }
            ],
        )
        self.assertEqual(fake_client.containers.created[0]["group_add"], ["987"])

    def test_pull_image_passes_bounded_auth_config_to_sdk_boundary(self) -> None:
        fake_client = FakeDockerClient()
        sdk = DockerSdkClient(
            client=fake_client,
            docker_module=FakeDockerModule(fake_client),
        )
        auth = DockerRegistryAuthConfig(
            username="cpk",
            password=SecretValue("registry-token-not-for-evidence"),
        )

        sdk.pull_image(
            "ghcr.io/openj92/private@sha256:" + "c" * 64,
            auth_config=auth,
        )

        self.assertEqual(
            fake_client.images.pulled,
            [
                {
                    "image": "ghcr.io/openj92/private@sha256:" + "c" * 64,
                    "auth_config": {
                        "username": "cpk",
                        "password": "registry-token-not-for-evidence",
                    },
                }
            ],
        )
        self.assertNotIn("registry-token-not-for-evidence", repr(auth))
        self.assertNotIn("registry-token-not-for-evidence", repr(sdk))

    def test_container_and_network_lifecycle_delegate_to_sdk_resources(self) -> None:
        fake_client = FakeDockerClient()
        network = FakeResource("cpk-net")
        container = FakeResource("web")
        volume = FakeResource("cpk-vol")
        fake_client.networks.resources["cpk-net"] = network
        fake_client.containers.resources["web"] = container
        fake_client.volumes.resources["cpk-vol"] = volume
        sdk = DockerSdkClient(
            client=fake_client,
            docker_module=FakeDockerModule(fake_client),
        )

        sdk.start_container("web")
        sdk.stop_container("web")
        sdk.remove_container("web")
        sdk.remove_network("cpk-net")
        sdk.remove_volume("cpk-vol")

        self.assertTrue(container.started)
        self.assertTrue(container.stopped)
        self.assertTrue(container.removed)
        self.assertTrue(container.force_removed)
        self.assertFalse(network.started)
        self.assertTrue(network.removed)
        self.assertFalse(network.force_removed)
        self.assertTrue(volume.removed)
        self.assertFalse(volume.force_removed)

    def test_configuration_materialization_uses_bounded_helper_and_digest(self) -> None:
        fake_client = FakeDockerClient()
        sdk = DockerSdkClient(
            client=fake_client,
            docker_module=FakeDockerModule(fake_client),
        )
        artifact = _artifact()

        sdk.materialize_configuration_artifact("cpk-config", artifact)
        digest = sdk.configuration_artifact_digest("cpk-config")

        helpers = fake_client.containers.created
        self.assertEqual(len(helpers), 2)
        self.assertEqual(helpers[0]["network_disabled"], True)
        self.assertEqual(helpers[0]["read_only"], True)
        self.assertEqual(helpers[0]["cap_drop"], ["ALL"])
        self.assertEqual(helpers[0]["security_opt"], ["no-new-privileges"])
        self.assertEqual(
            helpers[0]["volumes"],
            {"cpk-config": {"bind": "/artifact", "mode": "rw"}},
        )
        self.assertEqual(
            helpers[1]["volumes"],
            {"cpk-config": {"bind": "/artifact", "mode": "ro"}},
        )
        self.assertEqual(digest, artifact.content_digest)
        self.assertTrue(
            all(
                resource.force_removed
                for resource in fake_client.containers.created_containers
            )
        )

    def test_configuration_content_is_not_passed_as_helper_command(self) -> None:
        fake_client = FakeDockerClient()
        sdk = DockerSdkClient(
            client=fake_client,
            docker_module=FakeDockerModule(fake_client),
        )
        artifact = _artifact('{"marker":"configuration-content-not-in-argv"}\n')

        sdk.materialize_configuration_artifact("cpk-config", artifact)

        helper_command = fake_client.containers.created[0]["command"]
        self.assertNotIn(artifact.content, helper_command)
        helper = fake_client.containers.created_containers[0]
        with tarfile.open(fileobj=BytesIO(helper.archives["/artifact"]), mode="r") as tar:
            member = tar.extractfile("content")
            self.assertIsNotNone(member)
            assert member is not None
            self.assertEqual(member.read().decode("utf-8"), artifact.content)
        self.assertEqual(
            helper.execs,
            [["chmod", artifact.file_mode.value, "/artifact/content"]],
        )

    def test_missing_configuration_content_returns_absent_digest(self) -> None:
        fake_client = FakeDockerClient()
        sdk = DockerSdkClient(
            client=fake_client,
            docker_module=FakeDockerModule(fake_client),
        )

        self.assertIsNone(sdk.configuration_artifact_digest("missing-config"))

    def test_secret_materialization_uses_bounded_helper_and_digest(self) -> None:
        fake_client = FakeDockerClient()
        sdk = DockerSdkClient(
            client=fake_client,
            docker_module=FakeDockerModule(fake_client),
        )
        secret = SecretValue("correct-horse-battery-staple")

        sdk.materialize_secret_file(
            "cpk-secret",
            secret,
            SecretFileMode.OWNER_READ_ONLY,
        )
        digest = sdk.secret_file_digest("cpk-secret")

        helpers = fake_client.containers.created
        self.assertEqual(len(helpers), 2)
        self.assertEqual(helpers[0]["network_disabled"], True)
        self.assertEqual(helpers[0]["read_only"], True)
        self.assertEqual(helpers[0]["cap_drop"], ["ALL"])
        self.assertEqual(helpers[0]["security_opt"], ["no-new-privileges"])
        self.assertEqual(
            helpers[0]["volumes"],
            {"cpk-secret": {"bind": "/artifact", "mode": "rw"}},
        )
        self.assertEqual(
            helpers[1]["volumes"],
            {"cpk-secret": {"bind": "/artifact", "mode": "ro"}},
        )
        self.assertEqual(
            digest,
            hashlib.sha256(secret.reveal().encode("utf-8")).hexdigest(),
        )
        self.assertNotIn(secret.reveal(), repr(fake_client.containers.created))
        self.assertNotIn(secret.reveal(), repr(sdk))
        self.assertTrue(
            all(
                resource.force_removed
                for resource in fake_client.containers.created_containers
            )
        )

    def test_secret_value_is_not_passed_as_helper_command(self) -> None:
        fake_client = FakeDockerClient()
        sdk = DockerSdkClient(
            client=fake_client,
            docker_module=FakeDockerModule(fake_client),
        )
        secret = SecretValue("secret-content-not-in-argv")

        sdk.materialize_secret_file(
            "cpk-secret",
            secret,
            SecretFileMode.OWNER_READ_ONLY,
        )

        helper_command = fake_client.containers.created[0]["command"]
        self.assertNotIn(secret.reveal(), helper_command)
        helper = fake_client.containers.created_containers[0]
        with tarfile.open(fileobj=BytesIO(helper.archives["/artifact"]), mode="r") as tar:
            member = tar.extractfile("content")
            self.assertIsNotNone(member)
            assert member is not None
            self.assertEqual(member.read().decode("utf-8"), secret.reveal())
        self.assertEqual(
            helper.execs,
            [["chmod", SecretFileMode.OWNER_READ_ONLY.value, "/artifact/content"]],
        )

    def test_missing_secret_content_returns_absent_digest(self) -> None:
        fake_client = FakeDockerClient()
        sdk = DockerSdkClient(
            client=fake_client,
            docker_module=FakeDockerModule(fake_client),
        )

        self.assertIsNone(sdk.secret_file_digest("missing-secret"))

    def test_runtime_endpoint_observations_preserve_private_and_host_context(self) -> None:
        observations = runtime_endpoint_observations(
            subject_id="api",
            graph_id="graph-a",
            private_host="api",
            provider_ports=(
                DockerSdkPortBinding(
                    "internal",
                    Protocol.HTTP,
                    8080,
                    "127.0.0.1",
                    None,
                ),
                DockerSdkPortBinding(
                    "dns-udp",
                    Protocol.DNS_UDP,
                    53,
                    "127.0.0.1",
                    None,
                ),
            ),
            published_ports=(
                DockerSdkPublishedPort(53, Transport.UDP, "127.0.0.1", 10053),
                DockerSdkPublishedPort(8080, Transport.TCP, "127.0.0.1", 49152),
            ),
        )

        self.assertEqual(
            [
                (
                    value.socket_name,
                    value.protocol,
                    value.context,
                    value.address.value,
                )
                for value in observations
            ],
            [
                (
                    "dns-udp",
                    Protocol.DNS_UDP,
                    EndpointContext.RUNTIME_PRIVATE,
                    "dns+udp://api:53",
                ),
                (
                    "dns-udp",
                    Protocol.DNS_UDP,
                    EndpointContext.HOST_LOCAL,
                    "dns+udp://127.0.0.1:10053",
                ),
                (
                    "internal",
                    Protocol.HTTP,
                    EndpointContext.RUNTIME_PRIVATE,
                    "http://api:8080",
                ),
                (
                    "internal",
                    Protocol.HTTP,
                    EndpointContext.HOST_LOCAL,
                    "http://127.0.0.1:49152",
                ),
            ],
        )

    def test_udp_publication_is_not_inferred_from_tcp_publication(self) -> None:
        observations = runtime_endpoint_observations(
            subject_id="dns",
            graph_id="graph-a",
            private_host="dns",
            provider_ports=(
                DockerSdkPortBinding(
                    "dns-udp",
                    Protocol.DNS_UDP,
                    53,
                    "127.0.0.1",
                    None,
                ),
            ),
            published_ports=(
                DockerSdkPublishedPort(53, Transport.TCP, "127.0.0.1", 10053),
            ),
        )

        self.assertEqual(len(observations), 1)
        self.assertIs(observations[0].context, EndpointContext.RUNTIME_PRIVATE)

    def test_publication_postcondition_requires_exact_transport_and_host(self) -> None:
        requested = (
            DockerSdkPortBinding(
                "dns-udp",
                Protocol.DNS_UDP,
                53,
                "127.0.0.1",
                10053,
            ),
        )

        self.assertEqual(
            verify_published_ports(
                requested,
                (
                    DockerSdkPublishedPort(53, Transport.UDP, "127.0.0.1", 10053),
                ),
            ),
            (DockerSdkPublishedPort(53, Transport.UDP, "127.0.0.1", 10053),),
        )
        with self.assertRaisesRegex(RuntimeError, "postcondition"):
            verify_published_ports(
                requested,
                (
                    DockerSdkPublishedPort(53, Transport.TCP, "127.0.0.1", 10053),
                    DockerSdkPublishedPort(53, Transport.UDP, "0.0.0.0", 10053),
                ),
            )


def _artifact(content: str = '{"workers":2}\n') -> ConfigurationArtifact:
    return ConfigurationArtifact(
        "service-config",
        "/etc/service/config.json",
        ConfigurationMediaType.JSON,
        content,
        ConfigurationFileMode.READ_ONLY,
    )


class _ProviderBoundaryFixture:
    """Call-through specimen for observer laws, with no provider effects."""

    def __init__(self, create_error=None, inspect_error=None):
        from types import SimpleNamespace
        self.calls = []
        self.created = {"Id": "synthetic-created-id"}
        self.inspected = {"running": False}
        self.create_error = create_error
        self.inspect_error = inspect_error

        def create(image, **kwargs):
            self.calls.append(("create", image, kwargs))
            if self.create_error is not None:
                raise self.create_error
            return self.created

        def inspect(identity):
            self.calls.append(("inspect", identity))
            if self.inspect_error is not None:
                raise self.inspect_error
            return self.inspected

        self.api = SimpleNamespace(create_container=create, inspect_container=inspect)
        self.client = SimpleNamespace(api=self.api)

    def _client(self):
        return self.client

    def create_container(self, *, name, image="fixture-image", environment=None):
        created = self.api.create_container(image, name=name, environment=environment)
        self.calls.append(("create-return", created))
        inspected = self.api.inspect_container(created["Id"])
        self.calls.append(("inspect-return", inspected))
        return inspected

    def pull_image(self, *args, **kwargs):
        self.calls.append(("pull", args, kwargs))
        return object()


class ProviderContractObservationTests(unittest.TestCase):
    def _observation(self, fixture, record=None):
        from live_docker_start_node_contract import ProviderContractObservation
        return ProviderContractObservation(fixture, "recipient", record)

    def test_synthetic_fixture_uses_pinned_abi_and_exact_fresh_grants(self):
        import base64
        from live_docker_start_node_contract import prepare_fixture, IMAGE_REFERENCE
        from control_plane_kit_core.secrets import SecretMissing
        fixture = prepare_fixture("cpk141-unit-contract")
        product = fixture.material.product
        self.assertEqual(product.image.execution_reference, IMAGE_REFERENCE)
        self.assertEqual(product.identity.namespace, "control-plane-kit-test")
        self.assertIsNone(fixture.material.pull_authority)
        self.assertEqual(fixture.material.public_environment, ())
        self.assertEqual(product.runtime_contract.public_environment, ())
        self.assertEqual(fixture.material.runtime_authority_deliveries, ())
        self.assertEqual(len(fixture.volume_labels), 3)
        self.assertEqual(len(product.runtime_contract.secret_deliveries), 2)
        for delivery in product.runtime_contract.secret_deliveries:
            self.assertEqual(delivery.file_mode.value, "0400")
        values = {grant.selection.intent.value: fixture.resolver.resolve(grant).value.reveal()
                  for grant in fixture.grants}
        self.assertTrue(len(base64.urlsafe_b64decode(values["secrets.custody-root-key"])) == 32)
        document = json.loads(values["secrets.provider-credentials-document"])
        self.assertTrue(len(document) == 1 and set(document[0]) == {"subject", "token", "grants"})
        self.assertTrue(len(document[0]["token"]) >= 48)
        self.assertEqual(document[0]["grants"], [{"action": "secret.metadata", "workspace_id": fixture.node.source.workspace_id}])
        denied = fixture.resolver.resolve(replace(fixture.grants[0], workspace_id="foreign-workspace"))
        self.assertIsInstance(denied, SecretMissing)

    def test_cleanup_preserves_unexpected_attachments_and_allows_owned_stopped_recipient(self):
        import tempfile
        from types import SimpleNamespace
        import docker
        from live_docker_start_node_contract import prepare_fixture, FixtureJournal
        for extra in ("mount", "bind", "port", "effective-mount", None):
            with self.subTest(unexpected_attachment=extra):
                fixture = prepare_fixture("cpk141-unit-cleanup")
                fixture.image_id = "sha256:" + "c" * 64
                fixture.container_labels = fixture.node_labels
                state = {"removed": False}
                attrs = {"Image": fixture.image_id,
                    "Config": {"User": "10006", "Labels": fixture.container_labels},
                    "State": {"Running": False},
                    "NetworkSettings": {"Networks": {fixture.network: {"Aliases": [fixture.material.node_id]}}},
                    "HostConfig": {"PortBindings": {},
                        "Binds": [fixture.data_volume + ":/var/lib/cpk-secrets:rw"],
                        "Mounts": [{"Type": "volume", "Source": name, "Target": target,
                            "ReadOnly": True, "VolumeOptions": {"Subpath": "content"}}
                            for name,target in zip(fixture.secret_volumes, fixture.targets)]}}
                attrs["Mounts"] = [{"Type": "volume", "Name": name, "Destination": target, "RW": False}
                    for name,target in zip(fixture.secret_volumes, fixture.targets)] + [
                    {"Type": "volume", "Name": fixture.data_volume, "Destination": "/var/lib/cpk-secrets", "RW": True}]
                if extra == "effective-mount":
                    attrs["Mounts"].append({"Type": "bind", "Source": "/foreign-host", "Destination": "/foreign", "RW": True})
                if extra == "mount":
                    attrs["HostConfig"]["Mounts"].append({"Type": "volume", "Source": "foreign-volume", "Target": "/foreign"})
                elif extra == "bind":
                    attrs["HostConfig"]["Binds"].append("/foreign-host:/foreign:rw")
                elif extra == "port":
                    attrs["HostConfig"]["PortBindings"] = {"8081/tcp": [{"HostPort": "12345"}]}

                def remove(*, force):
                    self.assertTrue(force)
                    state["removed"] = True

                resource = SimpleNamespace(id="synthetic-recipient-id", attrs=attrs, remove=remove)

                def get_container(_identity):
                    if state["removed"]:
                        raise docker.errors.NotFound("synthetic absent")
                    return resource

                def absent(_identity):
                    raise docker.errors.NotFound("synthetic absent")

                client = SimpleNamespace(containers=SimpleNamespace(get=get_container),
                    volumes=SimpleNamespace(get=absent), networks=SimpleNamespace(get=absent))
                sdk = SimpleNamespace(_client=lambda: client)
                with tempfile.TemporaryDirectory() as directory:
                    journal = FixtureJournal(directory, fixture, sdk, "synthetic-helper-image")
                    try:
                        self.assertEqual(journal.cleanup(), extra is None)
                        self.assertEqual(state["removed"], extra is None)
                    finally:
                        journal.close()

    def test_real_calls_receive_original_values_and_return_objects_once(self):
        fixture = _ProviderBoundaryFixture()
        environment = {"OPAQUE": object()}
        observation = self._observation(fixture)
        with observation:
            result = fixture.create_container(name="recipient", environment=environment)
        self.assertIs(result, fixture.inspected)
        self.assertEqual([call[0] for call in fixture.calls],
                         ["create", "create-return", "inspect", "inspect-return"])
        self.assertIs(fixture.calls[0][2]["environment"], environment)
        self.assertIs(fixture.calls[1][1], fixture.created)
        self.assertIs(fixture.calls[3][1], fixture.inspected)
        self.assertEqual(observation.report()["create"],
                         {"method": "POST", "outcome": "returned", "status": None})
        self.assertEqual(observation.report()["inspect"],
                         {"method": "GET", "outcome": "returned", "status": None})

    def test_create_failure_preserves_exception_and_inspect_not_reached(self):
        error = RuntimeError("fixture-private-message")
        fixture = _ProviderBoundaryFixture(create_error=error)
        observation = self._observation(fixture)
        with observation:
            with self.assertRaises(RuntimeError) as caught:
                fixture.create_container(name="recipient")
        self.assertIs(caught.exception, error)
        self.assertEqual([call[0] for call in fixture.calls], ["create"])
        self.assertEqual(observation.report()["create"]["outcome"], "raised")
        self.assertEqual(observation.report()["inspect"]["outcome"], "not-reached")
        self.assertNotIn("fixture-private-message", json.dumps(observation.report()))

    def test_inspect_failure_is_distinct_and_preserves_original_exception(self):
        from docker.errors import APIError
        from requests import Response
        response = Response()
        response.status_code = 404
        error = APIError("fixture-private-inspection", response=response)
        fixture = _ProviderBoundaryFixture(inspect_error=error)
        observation = self._observation(fixture)
        with observation:
            with self.assertRaises(APIError) as caught:
                fixture.create_container(name="recipient")
        self.assertIs(caught.exception, error)
        self.assertEqual([call[0] for call in fixture.calls], ["create", "create-return", "inspect"])
        self.assertEqual(observation.report()["create"]["outcome"], "returned")
        self.assertEqual(observation.report()["inspect"],
                         {"method": "GET", "outcome": "raised", "status": 404})
        self.assertNotIn("fixture-private-inspection", json.dumps(observation.report()))

    def test_unrelated_and_outside_inspections_do_not_enter_recipient_evidence(self):
        fixture = _ProviderBoundaryFixture()
        observation = self._observation(fixture)
        with observation:
            fixture.api.inspect_container("preflight")
            fixture.create_container(name="helper")
            self.assertEqual(observation.report()["create"]["outcome"], "not-reached")
            self.assertEqual(observation.report()["inspect"]["outcome"], "not-reached")
            fixture.create_container(name="recipient")
            fixture.api.inspect_container("final-inspection")
        self.assertTrue(observation.report()["diagnostic_available"])
        self.assertEqual(observation.report()["inspect"]["outcome"], "returned")
        self.assertEqual(sum(call[0] == "inspect" for call in fixture.calls), 4)

    def test_observer_failure_does_not_mask_success_or_actual_failure(self):
        def broken_record(_record):
            raise RuntimeError("fixture-observer-failure")
        for error in (None, RuntimeError("fixture-original-error")):
            with self.subTest(failing_effect=error is not None):
                fixture = _ProviderBoundaryFixture(create_error=error)
                observation = self._observation(fixture, broken_record)
                with observation:
                    if error is None:
                        self.assertIs(fixture.create_container(name="recipient"), fixture.inspected)
                    else:
                        with self.assertRaises(RuntimeError) as caught:
                            fixture.create_container(name="recipient")
                        self.assertIs(caught.exception, error)
                self.assertFalse(observation.report()["diagnostic_available"])
                self.assertNotIn("fixture-observer-failure", json.dumps(observation.report()))

    def test_status_accessor_failure_preserves_effect_exception(self):
        from docker.errors import APIError
        class StatusFailure(APIError):
            def __init__(self, message):
                Exception.__init__(self, message)

            @property
            def response(self):
                raise ValueError("fixture-status-accessor")
        error = StatusFailure("fixture-original")
        fixture = _ProviderBoundaryFixture(create_error=error)
        observation = self._observation(fixture)
        with observation:
            with self.assertRaises(StatusFailure) as caught:
                fixture.create_container(name="recipient")
        self.assertIs(caught.exception, error)
        self.assertFalse(observation.report()["diagnostic_available"])

    def test_pull_guard_stops_before_any_downstream_call_and_restores(self):
        fixture = _ProviderBoundaryFixture()
        original = fixture.pull_image
        observation = self._observation(fixture)
        with observation:
            with self.assertRaisesRegex(RuntimeError, "fixture image pull prohibited"):
                fixture.pull_image("absent-image", auth_config=None)
            self.assertEqual(fixture.calls, [])
        self.assertTrue(observation.report()["pull_attempted"])
        self.assertEqual(fixture.pull_image, original)
        fixture.pull_image("outside-phase")
        self.assertEqual([call[0] for call in fixture.calls], ["pull"])

    def test_all_original_methods_are_restored_when_effect_raises(self):
        error = RuntimeError("fixture-failure")
        fixture = _ProviderBoundaryFixture(create_error=error)
        originals = (fixture.create_container, fixture.pull_image,
                     fixture.api.create_container, fixture.api.inspect_container)
        observation = self._observation(fixture)
        with self.assertRaises(RuntimeError) as caught:
            with observation:
                fixture.create_container(name="recipient")
        self.assertIs(caught.exception, error)
        self.assertEqual((fixture.create_container, fixture.pull_image,
                          fixture.api.create_container, fixture.api.inspect_container), originals)


def unix_policy(test, path="/var/run/cpk-owned.sock", timeout=5.0):
    config = getattr(docker_sdk, "DockerUnixSocketClientConfig", None)
    test.assertIsNotNone(config, "I216 missing explicit Unix policy")
    return config(path, timeout)


class UnixAcquisitionRawClient(FakeDockerClient):
    """Existing resource fake plus a real Unix adapter and ordered handshake."""

    def __init__(self, *, path="/var/run/cpk-owned.sock", version=None):
        super().__init__()
        from docker.transport import UnixHTTPAdapter
        self.adapter = UnixHTTPAdapter("http+unix://" + path)
        self.api.base_url = "http+docker://localhost"
        self.events = []
        self.api.get_adapter = self.get_adapter
        self.version_value = version if version is not None else {
            "MinAPIVersion": "1.24", "ApiVersion": "1.45",
        }
        self.version_error = None
        self.close_error = None

    def get_adapter(self, url):
        self.events.append("transport")
        return self.adapter

    def version(self, *, api_version):
        if api_version is not False or "transport" not in self.events:
            raise AssertionError("compatibility read preceded transport verification")
        self.events.append("version")
        if self.version_error is not None:
            raise self.version_error
        return self.version_value

    def close(self):
        super().close()
        self.events.append("close")
        self.adapter.close()
        if self.close_error is not None:
            raise self.close_error


class DockerUnixAcquisitionTests(unittest.TestCase):
    def test_sdk_rejects_contradictory_unix_configuration_before_construction(self):
        policy = unix_policy(self)
        raw = FakeDockerClient()
        module = FakeDockerModule(raw)
        tls = DockerTlsClientConfig("tcp://remote.invalid:2376", SecretValue("ca"),
                                    SecretValue("cert"), SecretValue("key"))
        for kwargs in ({"client": raw}, {"tls_config": tls}):
            with self.subTest(keys=tuple(kwargs)):
                with self.assertRaises((TypeError, ValueError)):
                    DockerSdkClient(local_client_config=policy, docker_module=module, **kwargs)
        self.assertEqual(module.from_env_calls, 0)
        self.assertEqual(module.docker_clients, [])

    def test_unix_policy_is_pure_frozen_redacted_and_exported(self):
        from dataclasses import FrozenInstanceError
        import control_plane_kit_interpreters.docker as public
        policy = unix_policy(self)
        with patch.object(docker_sdk, "import_module", side_effect=AssertionError("import")), \
                patch("os.stat", side_effect=AssertionError("stat")), \
                patch("pathlib.Path.resolve", side_effect=AssertionError("resolve")), \
                patch("os.getenv", side_effect=AssertionError("environment")):
            self.assertEqual(unix_policy(self), policy)
        self.assertIs(public.DockerUnixSocketClientConfig, type(policy))
        self.assertNotIn(policy.socket_path, repr(policy))
        with self.assertRaises(FrozenInstanceError):
            policy.socket_path = "/other.sock"

    def test_unix_policy_rejects_invalid_paths_and_timeouts_without_value_echo(self):
        config = type(unix_policy(self))
        paths = (None, 42, b"/socket", "", "/", "relative", "//sock", "/a//b", "/a/./b",
                 "/a/../b", "/socket/", "/sock?secret", "/sock#secret", "/a\x00b",
                 "/a\nb", "/a\x7fb", "/" + "x" * 4096)
        for path in paths:
            with self.subTest(path_type=type(path).__name__):
                with self.assertRaises((TypeError, ValueError)) as caught:
                    config(path, 5)
                self.assertLess(len(str(caught.exception)), 160)
                if isinstance(path, str) and len(path) > 3:
                    self.assertNotIn(path, str(caught.exception))
        for timeout in (True, False, None, "5", 0, -1, 60.001, float("nan"),
                        float("inf"), -float("inf"), 10 ** 1000):
            with self.subTest(timeout_type=type(timeout).__name__):
                with self.assertRaises((TypeError, ValueError)) as caught:
                    config("/socket", timeout)
                self.assertLess(len(str(caught.exception)), 160)
        for timeout in (0.001, 1, 60):
            self.assertEqual(config("/" + "x" * 4095, timeout).request_timeout, timeout)

    def test_unix_eager_and_lazy_acquisition_use_explicit_endpoint_and_version(self):
        policy = unix_policy(self)
        for eager in (False, True):
            with self.subTest(eager=eager):
                raw = UnixAcquisitionRawClient()
                module = FakeDockerModule(raw)
                with patch.dict(os.environ, {"DOCKER_HOST": "tcp://hostile.invalid:2376",
                        "DOCKER_TLS_VERIFY": "1", "DOCKER_CERT_PATH": "/nonexistent/private"}):
                    sdk = DockerSdkClient.from_authority(policy, docker_module=module, connect_on_init=eager)
                    self.assertEqual(len(module.docker_clients), int(eager))
                    self.assertIsNone(sdk.inspect_network("missing"))
                self.assertEqual(module.from_env_calls, 0)
                self.assertEqual(module.docker_clients, [{"base_url": "unix://" + policy.socket_path,
                    "timeout": 5.0, "version": "1.45"}])
                self.assertEqual(raw.events, ["transport", "version"])
                sdk.close()
                sdk.close()
                self.assertEqual(raw.close_calls, 1)
                with self.assertRaises(RuntimeError):
                    sdk.inspect_network("missing")
                self.assertEqual(len(module.docker_clients), 1)

    def test_actual_installed_sdk_returns_and_verifies_transport_before_handshake(self):
        import docker
        from docker.api.client import APIClient
        from docker.transport import UnixHTTPAdapter
        from requests.sessions import Session
        policy = unix_policy(self)
        events, handles, arguments = [], [], []
        constructor, adapter_lookup = docker.DockerClient, APIClient.get_adapter

        def construct(**kwargs):
            arguments.append(kwargs)
            handle = constructor(**kwargs)
            handles.append(handle)
            events.append("returned")
            return handle

        def lookup(api, url):
            adapter = adapter_lookup(api, url)
            self.assertIsInstance(adapter, UnixHTTPAdapter)
            self.assertEqual(adapter.socket_path, policy.socket_path)
            events.append("verified")
            return adapter

        def version(api, api_version=True):
            self.assertEqual(events, ["returned", "verified"])
            self.assertIs(api_version, False)
            events.append("version")
            return {"MinAPIVersion": "1.24", "ApiVersion": "1.45"}

        try:
            with patch.dict(os.environ, {"DOCKER_HOST": "tcp://hostile.invalid:2376",
                    "DOCKER_TLS_VERIFY": "1", "DOCKER_CERT_PATH": "/nonexistent/private"}), \
                    patch.object(docker, "DockerClient", side_effect=construct), \
                    patch.object(docker, "from_env", side_effect=AssertionError("ambient")), \
                    patch.object(APIClient, "get_adapter", lookup), \
                    patch.object(APIClient, "version", version), \
                    patch.object(Session, "send", side_effect=AssertionError("Engine contact")):
                sdk = DockerSdkClient.from_authority(policy, docker_module=docker)
                self.assertEqual(events, ["returned", "verified", "version"])
                self.assertIs(sdk.client, handles[0])
                self.assertEqual(arguments, [{"base_url": "unix://" + policy.socket_path,
                    "timeout": 5.0, "version": "1.45"}])
                sdk.close()
        finally:
            for handle in handles:
                handle.close()

    def test_transport_mismatch_closes_before_handshake_or_resources(self):
        from requests.adapters import HTTPAdapter
        policy = unix_policy(self)
        for wrong_path in (True, False):
            with self.subTest(wrong_path=wrong_path):
                raw = UnixAcquisitionRawClient(path="/another.sock")
                if not wrong_path:
                    raw.adapter.close()
                    raw.adapter = HTTPAdapter()
                module = FakeDockerModule(raw)
                with self.assertRaises(RuntimeError) as caught:
                    DockerSdkClient.from_authority(policy, docker_module=module)
                self.assertNotIn("/another.sock", str(caught.exception))
                self.assertEqual(raw.events, ["transport", "close"])
                self.assertEqual(raw.close_calls, 1)
                self.assertEqual(raw.networks.created, [])

    def test_compatibility_range_is_strict_bounded_and_numeric(self):
        policy = unix_policy(self)
        invalid = [None, [], {}, {"ApiVersion": "1.45"}]
        for value in (None, True, 1.45, b"1.45", " 1.45", "1.45\n", "+1.45", "1e0.45",
                      "1.45.0", "01.45", "1.045", "١.45", "1." + "9" * 1000):
            invalid.extend(({"MinAPIVersion": value, "ApiVersion": "1.45"},
                            {"MinAPIVersion": "1.24", "ApiVersion": value}))
        invalid.extend({"MinAPIVersion": low, "ApiVersion": high} for low, high in
                       (("1.46", "1.50"), ("1.24", "1.44"), ("1.50", "1.24"), ("1.9", "1.10")))
        cases = [(value, False) for value in invalid]
        cases.extend(({"MinAPIVersion": low, "ApiVersion": high, "Version": "ordinary"}, True)
                     for low, high in (("1.45", "1.45"), ("1.9", "1.100"), ("1.24", "1.45")))
        for index, (value, valid) in enumerate(cases):
            with self.subTest(index=index, valid=valid):
                raw = UnixAcquisitionRawClient()
                raw.version_value = value
                module = FakeDockerModule(raw)
                if valid:
                    sdk = DockerSdkClient.from_authority(policy, docker_module=module)
                    self.assertEqual(raw.close_calls, 0)
                    sdk.close()
                else:
                    with self.assertRaises(RuntimeError) as caught:
                        DockerSdkClient.from_authority(policy, docker_module=module)
                    self.assertLess(len(str(caught.exception)), 160)
                self.assertEqual(raw.events, ["transport", "version", "close"])
                self.assertEqual(raw.close_calls, 1)
                self.assertEqual(raw.networks.created, [])

    def test_failed_lazy_acquisition_is_terminal_even_without_returned_handle(self):
        policy = unix_policy(self)
        for phase in ("constructor", "handshake", "cleanup"):
            with self.subTest(phase=phase):
                raw = UnixAcquisitionRawClient()
                module = FakeDockerModule(raw)
                error = RuntimeError("unexpected-private-detail")
                raw.version_error = error
                if phase == "cleanup":
                    raw.close_error = OSError("private-close-detail")
                sdk = DockerSdkClient.from_authority(policy, docker_module=module, connect_on_init=False)
                with patch.object(module, "DockerClient", wraps=module.DockerClient) as factory:
                    if phase == "constructor":
                        factory.side_effect = error
                    with self.assertRaises(RuntimeError) as caught:
                        sdk.inspect_network("missing")
                    if phase != "cleanup":
                        self.assertIs(caught.exception, error)
                    else:
                        self.assertNotIn("private", str(caught.exception))
                    with self.assertRaises(RuntimeError):
                        sdk.inspect_network("missing")
                    sdk.close()
                    sdk.close()
                    self.assertEqual(factory.call_count, 1)
                self.assertEqual(raw.close_calls, int(phase != "constructor"))
                raw.adapter.close()

    def test_acquisition_interruptions_survive_cleanup_faults(self):
        policy = unix_policy(self)
        for interruption_at in ("constructor", "version", "close"):
            for close_fault in (False, True):
                with self.subTest(interruption_at=interruption_at, close_fault=close_fault):
                    raw = UnixAcquisitionRawClient()
                    module = FakeDockerModule(raw)
                    interrupt = KeyboardInterrupt("private-interruption")
                    raw.version_error = interrupt if interruption_at == "version" else OSError("private-read")
                    raw.close_error = interrupt if interruption_at == "close" else (
                        OSError("private-close") if close_fault else None)
                    sdk = DockerSdkClient.from_authority(policy, docker_module=module, connect_on_init=False)
                    with patch.object(module, "DockerClient", wraps=module.DockerClient) as factory:
                        if interruption_at == "constructor":
                            factory.side_effect = interrupt
                        with self.assertRaises(KeyboardInterrupt) as caught:
                            sdk.inspect_network("missing")
                        self.assertIs(caught.exception, interrupt)
                        with self.assertRaises(RuntimeError):
                            sdk.inspect_network("missing")
                        sdk.close()
                        self.assertEqual(factory.call_count, 1)
                    self.assertEqual(raw.close_calls, int(interruption_at != "constructor"))
                    raw.adapter.close()


if __name__ == "__main__":
    unittest.main()
