from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
import hashlib
import json
import math
import os
import re
from io import BytesIO
from importlib import import_module
from ipaddress import ip_address
from pathlib import Path
import tarfile
import tempfile
from typing import Any, Callable, Mapping, Sequence
from uuid import uuid4

from control_plane_kit_core.configuration import ConfigurationArtifact, MAX_CONFIGURATION_BYTES
from control_plane_kit_core.products import OciImageReference, OciImageReferenceError
from control_plane_kit_core.probe_intents import (
    EndpointContext,
    LiteralEndpointMaterial,
    RuntimeEndpointObservation,
)
from control_plane_kit_core.secrets import SecretFileMode, SecretValue
from control_plane_kit_core.types import Protocol, Transport


class ConnectorConnectionProfile(Enum):
    NATIVE_READER_V1 = "native-reader-v1"
    MANAGED_WRAPPER_V1 = "managed-wrapper-v1"


_MANAGED_CONNECTOR_CONFIGURATION_PATH = "/etc/cpk/cloudflared/control.json"


class _ContainerCreateSuboperation(Enum):
    INSPECTION = "container-inspection"
    REQUEST = "request-construction"
    ENDPOINT = "endpoint-construction"
    CREATE = "sdk-create"
    UNKNOWN = "unknown"


class _DockerFailureCategory(Enum):
    TIMEOUT = "timeout"
    TRANSPORT = "transport"
    API = "provider-api"
    MATERIAL = "invalid-request-material"
    UNEXPECTED = "unexpected"


def _docker_failure_category(
    error: Exception, suboperation: _ContainerCreateSuboperation,
) -> _DockerFailureCategory:
    timeout_types: tuple[type[Exception], ...] = (TimeoutError,)
    transport_types: tuple[type[Exception], ...] = (ConnectionError,)
    api_types: tuple[type[Exception], ...] = ()
    material_types: tuple[type[Exception], ...] = (TypeError, ValueError)
    # Keep the package root usable without the optional Docker dependencies.
    try:
        from requests.exceptions import ConnectionError as RequestConnectionError
        from requests.exceptions import Timeout as RequestTimeout
        from docker.errors import APIError, InvalidArgument
    except ImportError:
        pass
    else:
        timeout_types += (RequestTimeout,)
        transport_types += (RequestConnectionError,)
        api_types = (APIError,)
        material_types += (InvalidArgument,)
    # ConnectTimeout is both Timeout and ConnectionError: precedence is a law.
    if isinstance(error, timeout_types):
        return _DockerFailureCategory.TIMEOUT
    if isinstance(error, transport_types):
        return _DockerFailureCategory.TRANSPORT
    if isinstance(error, api_types):
        return _DockerFailureCategory.API
    if (
        suboperation in (_ContainerCreateSuboperation.REQUEST, _ContainerCreateSuboperation.ENDPOINT)
        and type(error) in material_types
    ):
        return _DockerFailureCategory.MATERIAL
    return _DockerFailureCategory.UNEXPECTED


class _DockerContainerCreateError(RuntimeError):
    def __init__(
        self, suboperation: _ContainerCreateSuboperation, category: _DockerFailureCategory,
    ) -> None:
        if (type(suboperation) is not _ContainerCreateSuboperation
                or type(category) is not _DockerFailureCategory):
            raise TypeError("Docker creation diagnostic is invalid")
        super().__init__("Docker container creation is uncertain")
        self.suboperation = suboperation
        self.category = category


def _container_create_call(
    suboperation: _ContainerCreateSuboperation, operation: Callable[[], Any],
) -> Any:
    try:
        return operation()
    except Exception as error:
        raise _DockerContainerCreateError(
            suboperation, _docker_failure_category(error, suboperation),
        ) from error


def _is_canonical_sha256_image_id(value: object) -> bool:
    if not isinstance(value, str) or not value.startswith("sha256:"):
        return False
    digest = value.removeprefix("sha256:")
    return len(digest) == 64 and all(
        character in "0123456789abcdef" for character in digest
    )


def matches_image_reference(expected: str, repo_digests: tuple[str, ...]) -> bool:
    """Match a canonical immutable pin against raw Docker repository digests.

    Only Docker Hub official-library familiar spellings are equivalent. The
    registry, repository and full digest remain mandatory identity components.
    """
    if not isinstance(expected, str):
        return False
    name, separator, digest = expected.partition("@")
    registry, slash, repository = name.partition("/")
    if not separator or not slash:
        return False
    try:
        image = OciImageReference(registry=registry, repository=repository, digest=digest)
    except OciImageReferenceError:
        return False
    permitted = {expected}
    if image.registry == "docker.io" and image.repository.startswith("library/"):
        official = image.repository.removeprefix("library/")
        if "/" not in official:
            permitted.update(f"{prefix}{official}@{image.digest}"
                             for prefix in ("", "library/", "docker.io/"))
    return any(isinstance(reference, str) and reference in permitted for reference in repo_digests)


@dataclass(frozen=True, repr=False)
class DockerLocalAmbientClientConfig:
    """Explicit local Docker authority material using the process Docker context."""

    def __repr__(self) -> str:
        return "DockerLocalAmbientClientConfig()"


@dataclass(frozen=True, repr=False)
class DockerUnixSocketClientConfig:
    """Pure explicit endpoint policy, not runtime authority or daemon identity."""

    socket_path: str
    request_timeout: float

    def __post_init__(self) -> None:
        path = self.socket_path
        if type(path) is not str:
            raise TypeError("Docker Unix socket path must be a string")
        if (not 1 < len(path) <= 4096 or not path.startswith("/")
                or any(part in ("", ".", "..") for part in path.split("/")[1:])
                or any(ord(char) < 32 or 127 <= ord(char) <= 159 or char in "?#" for char in path)):
            raise ValueError("Docker Unix socket path must be canonical and absolute")
        timeout = self.request_timeout
        if type(timeout) not in (int, float):
            raise TypeError("Docker Unix request timeout must be numeric")
        # Bound integers before conversion in isfinite, including enormous ones.
        if not 0 < timeout <= 60 or not math.isfinite(timeout):
            raise ValueError("Docker Unix request timeout must be finite and within bounds")

    def __repr__(self) -> str:
        return "DockerUnixSocketClientConfig(<redacted>)"


class _DockerUnixClientAcquisitionError(RuntimeError):
    """Only fixed acquisition/cleanup failures, never arbitrary SDK faults."""


def _uses_unix_socket(client: Any, path: str) -> bool:
    api = getattr(client, "api", None)
    base_url = getattr(api, "base_url", None)
    get_adapter = getattr(api, "get_adapter", None)
    if not isinstance(base_url, str) or not callable(get_adapter):
        return False
    from docker.transport import UnixHTTPAdapter
    from requests.exceptions import InvalidSchema

    try:
        adapter = get_adapter(base_url)
    except InvalidSchema:
        return False
    return isinstance(adapter, UnixHTTPAdapter) and adapter.socket_path == path


def _unix_api_version(value: object) -> tuple[int, int]:
    if type(value) is str and len(value) <= 7:
        match = re.fullmatch(r"(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})", value)
        if match is not None:
            return int(match[1]), int(match[2])
    raise _DockerUnixClientAcquisitionError("Docker Unix API compatibility is unavailable")


def _verify_unix_api_range(version: object) -> None:
    if not isinstance(version, Mapping):
        raise _DockerUnixClientAcquisitionError("Docker Unix API compatibility is unavailable")
    minimum = _unix_api_version(version.get("MinAPIVersion"))
    maximum = _unix_api_version(version.get("ApiVersion"))
    if not minimum <= (1, 45) <= maximum:
        raise _DockerUnixClientAcquisitionError("Docker Unix API compatibility is unsupported")


@dataclass(frozen=True, repr=False)
class DockerTlsClientConfig:
    """Ephemeral remote Docker TLS client material with redacted representation."""

    endpoint: str
    ca_certificate: SecretValue
    client_certificate: SecretValue
    client_key: SecretValue

    def __post_init__(self) -> None:
        if not isinstance(self.endpoint, str) or not self.endpoint.startswith("tcp://"):
            raise ValueError("Docker TLS endpoint must be a tcp:// URL")
        for name, value in (
            ("ca_certificate", self.ca_certificate),
            ("client_certificate", self.client_certificate),
            ("client_key", self.client_key),
        ):
            if not isinstance(value, SecretValue):
                raise TypeError(f"Docker TLS {name} must be SecretValue")

    def __repr__(self) -> str:
        return "DockerTlsClientConfig(<redacted>)"


@dataclass(frozen=True, repr=False)
class DockerRegistryAuthConfig:
    """Bounded Docker SDK auth config with redacted representation."""

    username: str | None = None
    password: SecretValue | None = None
    identitytoken: SecretValue | None = None

    def __post_init__(self) -> None:
        if self.identitytoken is not None:
            if not isinstance(self.identitytoken, SecretValue):
                raise TypeError("Docker registry identity token must be SecretValue")
            if self.username is not None or self.password is not None:
                raise ValueError(
                    "Docker registry auth config must use either identity token or username/password"
                )
            return
        if not isinstance(self.username, str) or not self.username.strip():
            raise ValueError("Docker registry auth config username must not be empty")
        if not isinstance(self.password, SecretValue):
            raise TypeError("Docker registry auth config password must be SecretValue")

    def docker_auth_config(self) -> Mapping[str, str]:
        if self.identitytoken is not None:
            return {"identitytoken": self.identitytoken.reveal()}
        assert self.username is not None
        assert self.password is not None
        return {"username": self.username, "password": self.password.reveal()}

    def __repr__(self) -> str:
        return "DockerRegistryAuthConfig(<redacted>)"


@dataclass(frozen=True, slots=True)
class DockerSdkNetworkAttachment:
    """One observed membership, not route authority or a readiness result."""

    network_id: str
    private_address: str | None = field(repr=False)
    aliases: tuple[str, ...] | None = field(default=None, repr=False, compare=False)
    dns_names: tuple[str, ...] | None = field(default=None, repr=False, compare=False)

    def __post_init__(self) -> None:
        valid = _is_docker_identity(self.network_id)
        if self.private_address is not None:
            address = self.private_address
            valid = valid and type(address) is str and 1 <= len(address) <= 45 and "%" not in address
            if valid:
                try:
                    valid = str(ip_address(address)) == address
                except ValueError:
                    valid = False
        for names in (self.aliases, self.dns_names):
            if names is not None:
                valid = valid and type(names) is tuple and len(names) <= 64
                if valid:
                    valid = all(_is_network_alias(name) for name in names)
        if not valid:
            raise ValueError("Docker network attachment is invalid")


@dataclass(frozen=True)
class DockerSdkVolumeMount:
    """Bounded effective named-volume facts; not a volume-incarnation claim."""

    volume_name: str
    target_path: str
    read_only: bool
    root_mounted: bool | None = None


@dataclass(frozen=True)
class DockerSdkResourceInspection:
    name: str
    running: bool
    image: str | None
    labels: Mapping[str, str]
    published_ports: tuple["DockerSdkPublishedPort", ...] = ()
    private_addresses: Mapping[str, str] = field(default_factory=dict)
    image_id: str | None = None
    network_names: tuple[str, ...] = ()
    configured_user: str | None = None
    readonly_secret_mounts: tuple["DockerSdkSecretMount", ...] = ()
    bind_mounts: tuple["DockerSdkBindMount", ...] | None = None
    supplementary_groups: tuple[str, ...] | None = None
    configured_bind_mounts: tuple["DockerSdkConfiguredBindMount", ...] | None = None
    container_id: str | None = None
    network_id: str | None = None
    network_attachments: tuple[DockerSdkNetworkAttachment, ...] | None = None
    started_at: str | None = field(default=None, repr=False, compare=False)
    network_container_ids: tuple[str, ...] | None = field(default=None, repr=False, compare=False)
    volume_mounts: tuple[DockerSdkVolumeMount, ...] | None = None


@dataclass(frozen=True)
class DockerSdkConfigurationVolumeInspection:
    name: str
    created_at: str
    labels: Mapping[str, str]
    local_storage: bool


class DockerSdkConfigurationVolumeInUse(RuntimeError):
    """The volume-delete endpoint returned its typed in-use conflict."""


@dataclass(frozen=True)
class DockerSdkConfigurationFileInspection:
    content_digest: str
    mode: int
    regular_file: bool


@dataclass(frozen=True)
class DockerSdkConfigurationMountInspection:
    container_id: str
    volume_name: str
    target_path: str
    subpath: str
    read_only: bool
    file: DockerSdkConfigurationFileInspection


class DockerSdkConfigurationEvidenceError(RuntimeError):
    """Provider material cannot establish the selected configuration facts."""


@dataclass(frozen=True)
class DockerSdkImageInspection:
    image_id: str
    repo_digests: tuple[str, ...]
    configured_user: str | None = None

    def __post_init__(self) -> None:
        if not _is_canonical_sha256_image_id(self.image_id):
            raise ValueError("Docker image ID must be canonical lowercase sha256")

    def secret_file_owner_uid(self) -> int:
        return _secret_file_owner_uid(self.configured_user)


@dataclass(frozen=True, repr=False)
class DockerSdkConnectorSample:
    start: str
    end: str
    exit_code: int
    output: str


@dataclass(frozen=True, repr=False)
class DockerSdkConnectorConfigurationMount:
    target_path: str
    volume_name: str


@dataclass(frozen=True, repr=False)
class DockerSdkConnectorInspection:
    container_id: str
    name: str
    image_id: str
    labels: tuple[tuple[str, str], ...]
    launch_digest: str
    network: str
    secret_mount: "DockerSdkSecretMount"
    started_at: str
    sample: DockerSdkConnectorSample
    configuration_mount: DockerSdkConnectorConfigurationMount | None = None


@dataclass(frozen=True, repr=False)
class DockerSdkConnectorImage:
    image_id: str
    launch_digest: str
    owner_uid: int


class DockerSdkConnectorEvidenceError(ValueError):
    """Closed postdecode projection failure; contains no provider material."""


class _ConnectorEvidenceReason(Enum):
    CONTAINER_STATE_INELIGIBLE = "container-state-ineligible"
    SAMPLE_MISSING = "sample-missing"
    SAMPLE_INVALID = "sample-invalid"


class _ConnectorEvidenceRejection(DockerSdkConnectorEvidenceError):
    def __init__(self, reason: _ConnectorEvidenceReason):
        if type(reason) is not _ConnectorEvidenceReason:
            raise TypeError("invalid connector evidence reason")
        self.reason = reason
        super().__init__("connector evidence rejected")


@dataclass(frozen=True, repr=False)
class DockerSdkSecretFileInspection:
    content_digest: str
    uid: int
    mode: int
    regular_file: bool

    def __repr__(self) -> str:
        return "DockerSdkSecretFileInspection(<redacted>)"


class DockerSdkSecretFileEvidenceError(RuntimeError):
    """The provider returned an archive that cannot prove protected material."""


@dataclass(frozen=True, order=True)
class DockerSdkPublishedPort:
    container_port: int
    transport: Transport
    host_address: str
    host_port: int

    def __post_init__(self) -> None:
        _validate_port(self.container_port, "published container")
        _validate_port(self.host_port, "published host")
        if not isinstance(self.transport, Transport):
            raise TypeError("published port transport must be Transport")
        _validate_host_address(self.host_address)


@dataclass(frozen=True, order=True)
class DockerSdkPortBinding:
    socket_name: str
    protocol: Protocol
    container_port: int
    host_address: str
    host_port: int | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.socket_name, str) or not self.socket_name.strip():
            raise ValueError("Docker port binding socket name must not be empty")
        if not isinstance(self.protocol, Protocol):
            raise TypeError("Docker port binding protocol must be Protocol")
        _validate_port(self.container_port, "Docker container")
        _validate_host_address(self.host_address)
        if self.host_port is not None:
            _validate_port(self.host_port, "Docker host")

    def docker_port_key(self) -> str:
        return f"{self.container_port}/{self.protocol.transport.value}"

    def docker_port_value(self) -> tuple[str, int]:
        return (self.host_address, 0 if self.host_port is None else self.host_port)


@dataclass(frozen=True)
class DockerSdkConfigurationMount:
    artifact: ConfigurationArtifact
    volume_name: str

    def docker_mount(self) -> Mapping[str, object]:
        return {
            "Type": "volume",
            "Source": self.volume_name,
            "Target": self.artifact.target_path,
            "ReadOnly": True,
            "VolumeOptions": {"Subpath": "content"},
        }


@dataclass(frozen=True)
class DockerSdkSecretMount:
    target_path: str
    volume_name: str

    def docker_mount(self) -> Mapping[str, object]:
        return {
            "Type": "volume",
            "Source": self.volume_name,
            "Target": self.target_path,
            "ReadOnly": True,
            "VolumeOptions": {"Subpath": "content"},
        }


@dataclass(frozen=True)
class DockerSdkBindMount:
    source_path: str
    target_path: str
    read_only: bool = False

    def __post_init__(self) -> None:
        _validate_absolute_path(self.source_path, "Docker bind mount source")
        _validate_absolute_path(self.target_path, "Docker bind mount target")

    def docker_mount(self) -> Mapping[str, object]:
        return {
            "Type": "bind",
            "Source": self.source_path,
            "Target": self.target_path,
            "ReadOnly": self.read_only,
        }


@dataclass(frozen=True)
class DockerSdkConfiguredBindMount:
    """Configured intent; None preserves an omitted ReadOnly field, not null."""

    source_path: str
    target_path: str
    read_only: bool | None


@dataclass(frozen=True)
class DockerAuthorityProviderFacts:
    operating_system: str
    os_type: str
    engine_version: str
    api_version: str


@dataclass(frozen=True)
class DockerSdkHttpProbeResult:
    status_code: int | None
    response_size: int
    exit_code: int
    classification: str = "completed"
    body_sha256_matches: bool | None = None

    @property
    def timed_out(self) -> bool:
        return self.classification == "timed-out"


@dataclass
class DockerSdkClient:
    client: Any | None = None
    docker_module: Any | None = None
    tls_config: DockerTlsClientConfig | None = field(default=None, repr=False)
    connect_on_init: bool = field(default=True, repr=False)
    _tls_directory: tempfile.TemporaryDirectory[str] | None = field(default=None, init=False, repr=False)
    _closed: bool = field(default=False, init=False, repr=False)
    # Private per-call orchestration; ordinary runtime/observer clients omit it.
    _before_provider_call: Any = field(default=None, init=False, repr=False)
    configuration_helper_image: str = (
        "python:3.14-slim@sha256:"
        "cea0e6040540fb2b965b6e7fb5ffa00871e632eef63719f0ea54bca189ce14a6"
    )
    local_client_config: DockerUnixSocketClientConfig | None = field(
        default=None, repr=False, kw_only=True,
    )

    def __post_init__(self) -> None:
        if self.local_client_config is not None:
            if not isinstance(self.local_client_config, DockerUnixSocketClientConfig):
                raise TypeError("Docker Unix client policy is invalid")
            if self.client is not None or self.tls_config is not None:
                raise ValueError("Docker Unix client policy requires an unbound client")
        docker_module = self.docker_module
        if docker_module is None:
            docker_module = import_module("docker")

        self.docker_module = docker_module
        if self.client is not None or not self.connect_on_init:
            return

        self.client = self._connect()

    @classmethod
    def from_authority(
        cls,
        authority: DockerLocalAmbientClientConfig | DockerTlsClientConfig | DockerUnixSocketClientConfig,
        *,
        docker_module: Any | None = None,
        connect_on_init: bool = True,
    ) -> "DockerSdkClient":
        if isinstance(authority, DockerUnixSocketClientConfig):
            return cls(docker_module=docker_module, local_client_config=authority,
                       connect_on_init=connect_on_init)
        if isinstance(authority, DockerLocalAmbientClientConfig):
            return cls(
                docker_module=docker_module,
                connect_on_init=connect_on_init,
            )
        if isinstance(authority, DockerTlsClientConfig):
            return cls(
                docker_module=docker_module,
                tls_config=authority,
                connect_on_init=connect_on_init,
            )
        raise TypeError("Docker SDK client authority is unsupported")

    def _connect(self) -> Any:
        if self._closed:
            raise RuntimeError("Docker SDK client is closed")
        docker_module = self.docker_module
        if docker_module is None:
            docker_module = import_module("docker")
            self.docker_module = docker_module
        if self.local_client_config is not None:
            return self._unix_client(docker_module, self.local_client_config)
        if self.tls_config is None:
            return docker_module.from_env()
        return self._remote_tls_client(docker_module, self.tls_config)

    def _unix_client(self, docker_module: Any, policy: DockerUnixSocketClientConfig) -> Any:
        client = None
        try:
            if self._before_provider_call is not None:
                self._before_provider_call()
            # An explicit API avoids Engine negotiation inside the constructor.
            # Construction may still read the SDK's ordinary config/auth files.
            client = docker_module.DockerClient(
                base_url="unix://" + policy.socket_path,
                timeout=policy.request_timeout,
                version="1.45",
            )
            if not _uses_unix_socket(client, policy.socket_path):
                raise _DockerUnixClientAcquisitionError("Docker Unix transport is unverified")
            if self._before_provider_call is not None:
                self._before_provider_call()
            _verify_unix_api_range(client.version(api_version=False))
            return client
        except BaseException as error:
            # Failed deferred acquisition is terminal even without a returned
            # handle. Never retry implicitly or expose an unverified client.
            self._closed = True
            self.client = None
            close_error = None
            if client is not None:
                try:
                    client.close()
                except BaseException as caught:
                    close_error = caught
            if not isinstance(error, Exception):
                raise
            if close_error is not None:
                if not isinstance(close_error, Exception):
                    raise close_error
                raise _DockerUnixClientAcquisitionError("Docker Unix acquisition cleanup is uncertain") from None
            raise

    def _client(self) -> Any:
        if self._closed:
            raise RuntimeError("Docker SDK client is closed")
        if self.client is None:
            self.client = self._connect()
        return self.client

    def _connector_api(self) -> Any:
        # The normal factory may negotiate version before this check. Its
        # supported SDK default is finite; injected clients must prove theirs.
        api = self._client().api
        timeout = getattr(api, "timeout", None)
        if type(timeout) not in (int, float) or not math.isfinite(timeout) or not 0 < timeout <= 60:
            raise DockerSdkConnectorEvidenceError("connector acquisition configuration is invalid")
        return api

    def inspect_connector_container(self, identity: str, *,
                                    profile=ConnectorConnectionProfile.NATIVE_READER_V1) -> DockerSdkConnectorInspection:
        try:
            if type(profile) is not ConnectorConnectionProfile:
                raise ValueError
            return _connector_container(self._connector_api().inspect_container(identity), profile=profile)
        except _ConnectorEvidenceRejection:
            raise
        except Exception:
            raise DockerSdkConnectorEvidenceError("connector evidence is unavailable") from None

    def inspect_connector_image(self, reference: str, *, token_path: str,
                                profile=ConnectorConnectionProfile.NATIVE_READER_V1) -> DockerSdkConnectorImage:
        try:
            if type(profile) is not ConnectorConnectionProfile:
                raise ValueError
            attrs = _connector_mapping(self._connector_api().inspect_image(reference))
            identity = attrs["Id"]
            if not _is_canonical_sha256_image_id(identity):
                raise ValueError
            digests = _connector_strings(attrs["RepoDigests"], 32)
            if not matches_image_reference(reference, digests):
                raise ValueError
            launch = _connector_launch(attrs["Config"], token_path=token_path, profile=profile)
            return DockerSdkConnectorImage(identity, launch,
                _secret_file_owner_uid(attrs["Config"]["User"]))
        except Exception:
            raise DockerSdkConnectorEvidenceError("connector image evidence is unavailable") from None

    def uses_local_socket(self, path: str) -> bool:
        """Prove the active SDK transport/path, not daemon-host provenance.

        Lazy clients may perform their ordinary configured version read here.
        Never replace the configured endpoint to manufacture local evidence.
        """
        if self.tls_config is not None:
            return False
        return _uses_unix_socket(self._client(), path)

    def inspect_authority_provider_facts(self) -> DockerAuthorityProviderFacts | None:
        """Read compatibility facts from this bound client; never cache or reconnect."""
        try:
            client = self._client()
            info, version = client.info(), client.version()
            if not isinstance(info, Mapping) or not isinstance(version, Mapping):
                return None
            values = (info.get("OperatingSystem"), info.get("OSType"),
                      version.get("Version"), version.get("ApiVersion"))
            if any(type(value) is not str or not 0 < len(value) <= 128
                   or any(ord(char) < 32 for char in value) for value in values):
                return None
            return DockerAuthorityProviderFacts(*values)
        except Exception:
            # Provider exceptions may contain endpoint or credential details.
            return None

    def _remote_tls_client(
        self,
        docker_module: Any,
        tls_config: DockerTlsClientConfig,
    ) -> Any:
        directory = tempfile.TemporaryDirectory(prefix="cpk-docker-tls-")
        self._tls_directory = directory
        try:
            root = Path(directory.name)
            ca_path = _write_secret_file(root / "ca.pem", tls_config.ca_certificate)
            cert_path = _write_secret_file(root / "cert.pem", tls_config.client_certificate)
            key_path = _write_secret_file(root / "key.pem", tls_config.client_key)
            tls_factory = getattr(getattr(docker_module, "tls", None), "TLSConfig", None)
            if tls_factory is None:
                raise RuntimeError("Docker SDK TLSConfig is unavailable")
            tls = tls_factory(
                ca_cert=str(ca_path),
                client_cert=(str(cert_path), str(key_path)),
                verify=True,
            )
            return docker_module.DockerClient(
                base_url=tls_config.endpoint,
                tls=tls,
            )
        except Exception:
            self._tls_directory = None
            try:
                directory.cleanup()
            except Exception:
                pass
            raise

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        client = self.client
        directory = self._tls_directory
        self.client = None
        self.tls_config = None
        self.local_client_config = None
        self._tls_directory = None

        client_error: Exception | None = None
        close = getattr(client, "close", None)
        if callable(close):
            try:
                close()
            except Exception as error:
                client_error = error
        try:
            if directory is not None:
                directory.cleanup()
        except Exception:
            if client_error is None:
                raise
        if client_error is not None:
            raise client_error

    def __del__(self) -> None:
        if getattr(self, "_tls_directory", None) is None:
            return
        try:
            self.close()
        except Exception:
            pass

    def inspect_network(self, name: str) -> DockerSdkResourceInspection | None:
        try:
            network = self._client().networks.get(name)
        except Exception as error:
            if self._is_not_found(error):
                return None
            raise

        return self._inspection(network, running=False, image=None, include_network_identity=True)

    def create_network(self, *, name: str, labels: Mapping[str, str]) -> None:
        self._client().networks.create(name=name, labels=dict(labels))

    def inspect_volume(self, name: str) -> DockerSdkResourceInspection | None:
        try:
            volume = self._client().volumes.get(name)
        except Exception as error:
            if self._is_not_found(error):
                return None
            raise

        return self._inspection(volume, running=False, image=None)

    def create_volume(self, *, name: str, labels: Mapping[str, str]) -> None:
        self._client().volumes.create(name=name, labels=dict(labels))

    def inspect_configuration_volume(self, name: str) -> DockerSdkConfigurationVolumeInspection | None:
        try:
            volume = self._client().volumes.get(name)
        except Exception as error:
            if self._is_not_found(error):
                return None
            raise
        return _configuration_volume_inspection(volume, name)

    def configuration_volume_in_use(self, name: str) -> bool:
        # The daemon applies the exact volume filter and limits matching rows.
        # all=True includes stopped/created containers, which still own mounts.
        rows = self._client().api.containers(all=True, limit=1, filters={"volume": name})
        if type(rows) is not list or len(rows) > 1:
            _invalid_configuration_evidence()
        if not rows:
            return False
        row = rows[0]
        if (type(row) is not dict or type(row.get("Id")) is not str
                or re.fullmatch(r"[0-9a-f]{64}", row["Id"]) is None):
            _invalid_configuration_evidence()
        mounts = row.get("Mounts")
        if (type(mounts) is not list or len(mounts) > 256
                or not any(type(mount) is dict and mount.get("Type") == "volume"
                    and mount.get("Name") == name for mount in mounts)):
            _invalid_configuration_evidence()
        return True

    def remove_configuration_volume(self, expected: DockerSdkConfigurationVolumeInspection) -> None:
        if type(expected) is not DockerSdkConfigurationVolumeInspection or not expected.local_storage:
            _invalid_configuration_evidence()
        volume = self._client().volumes.get(expected.name)
        if _configuration_volume_inspection(volume, expected.name) != expected:
            _invalid_configuration_evidence()
        try:
            volume.remove(force=False)
        except Exception as error:
            api_error = getattr(getattr(self.docker_module, "errors", None), "APIError", None)
            if api_error is not None and isinstance(error, api_error) and error.status_code == 409:
                raise DockerSdkConfigurationVolumeInUse("configuration volume is in use") from None
            raise

    def pull_image(
        self,
        image: str,
        *,
        auth_config: DockerRegistryAuthConfig | None = None,
    ) -> None:
        if auth_config is None:
            self._client().images.pull(image)
            return
        self._client().images.pull(
            image,
            auth_config=dict(auth_config.docker_auth_config()),
        )

    def inspect_image(self, image: str) -> DockerSdkImageInspection | None:
        try:
            observed = self._client().images.get(image)
        except Exception as error:
            if self._is_not_found(error):
                return None
            raise

        image_id = getattr(observed, "id", None)
        attrs = getattr(observed, "attrs", {})
        repo_digests = attrs.get("RepoDigests", ()) if isinstance(attrs, Mapping) else ()
        if not _is_canonical_sha256_image_id(image_id):
            raise RuntimeError("Docker image inspection was malformed")
        if repo_digests is None:
            repo_digests = ()
        if not isinstance(repo_digests, Sequence) or isinstance(repo_digests, (str, bytes)):
            raise RuntimeError("Docker image inspection was malformed")
        if not all(isinstance(value, str) and value.strip() for value in repo_digests):
            raise RuntimeError("Docker image inspection was malformed")
        return DockerSdkImageInspection(
            image_id=image_id,
            repo_digests=tuple(sorted(repo_digests)),
            configured_user=_image_configured_user(attrs),
        )

    def inspect_container(self, name: str) -> DockerSdkResourceInspection | None:
        try:
            container = self._client().containers.get(name)
        except Exception as error:
            if self._is_not_found(error):
                return None
            raise

        return self._inspection(
            container,
            running=self._container_running(container),
            image=self._image_name(container),
            include_runtime_identity=True,
        )

    def create_container(
        self,
        *,
        name: str,
        image: str,
        environment: Mapping[str, str],
        labels: Mapping[str, str],
        volumes: Mapping[str, str],
        command: Sequence[str] = (),
        configuration_mounts: Sequence[DockerSdkConfigurationMount] = (),
        secret_mounts: Sequence[DockerSdkSecretMount] = (),
        bind_mounts: Sequence[DockerSdkBindMount] = (),
        supplementary_groups: Sequence[str] = (),
        port_bindings: Sequence[DockerSdkPortBinding] = (),
        network: str,
        aliases: Sequence[str],
    ) -> str | None:
        """Return the created object's canonical ID, without a later name lookup.

        None means creation returned without usable identity evidence. The
        resource may exist: callers must not infer absence or safe retry.
        """
        kwargs = _container_create_call(
            _ContainerCreateSuboperation.REQUEST,
            lambda: self._container_create_kwargs(
                name=name,
                environment=environment,
                labels=labels,
                volumes=volumes,
                command=command,
                configuration_mounts=configuration_mounts,
                secret_mounts=secret_mounts,
                bind_mounts=bind_mounts,
                supplementary_groups=supplementary_groups,
                port_bindings=port_bindings,
            ),
        )
        endpoint_config = _container_create_call(
            _ContainerCreateSuboperation.ENDPOINT,
            lambda: self._client().api.create_endpoint_config(aliases=list(aliases)),
        )
        kwargs["network"] = network
        kwargs["networking_config"] = {network: endpoint_config}
        created = _container_create_call(
            _ContainerCreateSuboperation.CREATE,
            lambda: self._client().containers.create(image, **kwargs),
        )
        return _container_identity(created)

    def run_container(
        self,
        *,
        name: str,
        image: str,
        network: str,
        aliases: Sequence[str],
        environment: Mapping[str, str],
        labels: Mapping[str, str],
        volumes: Mapping[str, str],
        command: Sequence[str] = (),
        configuration_mounts: Sequence[DockerSdkConfigurationMount] = (),
        secret_mounts: Sequence[DockerSdkSecretMount] = (),
        bind_mounts: Sequence[DockerSdkBindMount] = (),
        supplementary_groups: Sequence[str] = (),
        port_bindings: Sequence[DockerSdkPortBinding] = (),
    ) -> None:
        identity = self.create_container(
            name=name,
            image=image,
            network=network,
            aliases=aliases,
            environment=environment,
            labels=labels,
            volumes=volumes,
            command=command,
            configuration_mounts=configuration_mounts,
            secret_mounts=secret_mounts,
            bind_mounts=bind_mounts,
            supplementary_groups=supplementary_groups,
            port_bindings=port_bindings,
        )
        if identity is None:
            raise RuntimeError("Docker did not return the identity of the created container")
        self.start_container(identity)

    def _container_create_kwargs(
        self,
        *,
        name: str,
        environment: Mapping[str, str],
        labels: Mapping[str, str],
        volumes: Mapping[str, str],
        command: Sequence[str],
        configuration_mounts: Sequence[DockerSdkConfigurationMount],
        secret_mounts: Sequence[DockerSdkSecretMount],
        bind_mounts: Sequence[DockerSdkBindMount],
        supplementary_groups: Sequence[str],
        port_bindings: Sequence[DockerSdkPortBinding],
    ) -> dict[str, object]:
        mounts = {
            volume_name: {"bind": target_path, "mode": "rw"}
            for volume_name, target_path in volumes.items()
        }
        kwargs: dict[str, object] = {
            "detach": True,
            "name": name,
            "environment": dict(environment),
            "labels": dict(labels),
            "volumes": mounts,
            "mounts": [
                dict(mount.docker_mount())
                for mount in sorted(
                    configuration_mounts,
                    key=lambda value: value.artifact.artifact_id,
                )
            ]
            + [
                dict(mount.docker_mount())
                for mount in sorted(
                    secret_mounts,
                    key=lambda value: value.target_path,
                )
            ]
            + [
                dict(mount.docker_mount())
                for mount in sorted(
                    bind_mounts,
                    key=lambda value: (value.target_path, value.source_path),
                )
            ],
            "ports": {
                binding.docker_port_key(): binding.docker_port_value()
                for binding in sorted(port_bindings)
            },
        }
        if command:
            kwargs["command"] = list(command)
        if supplementary_groups:
            kwargs["group_add"] = list(supplementary_groups)
        return kwargs

    def materialize_configuration_artifact(
        self,
        volume_name: str,
        artifact: ConfigurationArtifact,
    ) -> None:
        if not isinstance(artifact, ConfigurationArtifact):
            raise TypeError("configuration materialization requires an artifact")
        helper = self._create_configuration_helper(
            volume_name,
            readonly=False,
        )
        try:
            helper.start()
            helper.put_archive(
                "/artifact",
                _artifact_archive(artifact),
            )
            result = helper.exec_run(
                ["chmod", artifact.file_mode.value, "/artifact/content"]
            )
            exit_code = _exit_code(result)
            if exit_code != 0:
                raise RuntimeError("configuration helper chmod failed")
        finally:
            helper.remove(force=True)

    def configuration_artifact_digest(self, volume_name: str) -> str | None:
        helper = self._create_configuration_helper(
            volume_name,
            readonly=True,
        )
        try:
            helper.start()
            try:
                archive, _metadata = helper.get_archive("/artifact/content")
            except Exception as error:
                if self._is_not_found(error):
                    return None
                raise
            digest = _content_digest(archive)
        finally:
            helper.remove(force=True)
        return digest

    def inspect_configuration_file(
        self, volume_name: str,
    ) -> DockerSdkConfigurationFileInspection | None:
        """Read staged file facts; helper/provider failures are not absence."""
        helper = self._create_configuration_helper(volume_name, readonly=True)
        try:
            helper.start()
            try:
                archive, _metadata = helper.get_archive("/artifact/content")
            except Exception as error:
                if self._is_not_found(error):
                    return None
                raise
            return _configuration_file_inspection(archive, expected_name="content")
        finally:
            helper.remove(force=True)

    def inspect_configuration_mount(
        self, container_id: str, mount: DockerSdkConfigurationMount,
    ) -> DockerSdkConfigurationMountInspection | None:
        """Inspect installed material on a captured provider ID, never a name."""
        if type(container_id) is not str or re.fullmatch(r"[0-9a-f]{64}", container_id) is None:
            raise ValueError("configuration inspection requires a canonical container identity")
        if type(mount) is not DockerSdkConfigurationMount:
            raise ValueError("configuration inspection requires selected mount material")
        try:
            container = self._client().containers.get(container_id)
        except Exception as error:
            if self._is_not_found(error):
                return None
            raise
        if _container_identity(container) != container_id:
            _invalid_configuration_evidence()
        volume, target, subpath = _configuration_mount_facts(container, mount)
        try:
            archive, _metadata = container.get_archive(target)
        except Exception as error:
            if self._is_not_found(error):
                return None
            raise
        observed = _configuration_file_inspection(archive, expected_name=target.rsplit("/", 1)[-1])
        if (_container_identity(container) != container_id
                or _configuration_mount_facts(container, mount) != (volume, target, subpath)):
            _invalid_configuration_evidence()
        return DockerSdkConfigurationMountInspection(
            container_id, volume, target, subpath, True, observed,
        )

    def materialize_secret_file(
        self,
        volume_name: str,
        value: SecretValue,
        file_mode: SecretFileMode,
        *,
        owner_uid: int = 0,
    ) -> None:
        if not isinstance(value, SecretValue):
            raise TypeError("secret file materialization requires SecretValue")
        if not isinstance(file_mode, SecretFileMode):
            raise TypeError("secret file materialization requires SecretFileMode")
        if type(owner_uid) is not int or not 0 <= owner_uid <= 2147483647:
            raise ValueError("secret file owner UID is invalid")
        helper = self._create_configuration_helper(
            volume_name,
            readonly=False,
        )
        try:
            helper.start()
            helper.put_archive(
                "/artifact",
                _secret_archive(value, file_mode, owner_uid=owner_uid),
            )
            # Preserve the root path. Nonroot ownership/mode come from the archive;
            # a capability-dropped root helper cannot chmod another UID's file.
            if owner_uid == 0:
                result = helper.exec_run(
                    ["chmod", file_mode.value, "/artifact/content"]
                )
                if _exit_code(result) != 0:
                    raise RuntimeError("secret helper chmod failed")
        finally:
            helper.remove(force=True)

    def verify_secret_recipient(self, container_id, *, expected_environment,
            mounts, expected_files, admitted_image, owner_uid):
        """Private actual-recipient readback; never return material or its digest."""
        if (type(container_id) is not str or re.fullmatch(r"[0-9a-f]{64}", container_id) is None
                or len(expected_files) != len(mounts) or len(mounts) > 32
                or (not expected_files and owner_uid is not None)):
            raise DockerSdkSecretFileEvidenceError("secret recipient evidence is invalid")
        container = self._client().containers.get(container_id)

        def facts():
            container.reload()
            attrs = getattr(container, "attrs", None)
            config = attrs.get("Config") if isinstance(attrs, Mapping) else None
            state = attrs.get("State") if isinstance(attrs, Mapping) else None
            if (not isinstance(config, Mapping) or not isinstance(state, Mapping)
                    or _container_identity(container) != container_id
                    or attrs.get("Image") != admitted_image.image_id
                    or config.get("User") != admitted_image.configured_user
                    or state.get("Running") is not True
                    or state.get("Paused", False) is not False
                    or state.get("Restarting", False) is not False):
                raise DockerSdkSecretFileEvidenceError("secret recipient evidence is invalid")
            if expected_files and _secret_file_owner_uid(config.get("User")) != owner_uid:
                raise DockerSdkSecretFileEvidenceError("secret recipient evidence is invalid")
            raw = config.get("Env")
            if type(raw) is not list or len(raw) > 1024:
                raise DockerSdkSecretFileEvidenceError("secret recipient environment is invalid")
            environment, size = {}, 0
            for item in raw:
                if type(item) is not str or "=" not in item or "\x00" in item:
                    raise DockerSdkSecretFileEvidenceError("secret recipient environment is invalid")
                size += len(item.encode("utf-8"))
                key, value = item.split("=", 1)
                if not key or key in environment or size > 1_048_576:
                    raise DockerSdkSecretFileEvidenceError("secret recipient environment is invalid")
                environment[key] = value
            if any(environment.get(key) != value for key, value in expected_environment.items()):
                raise DockerSdkSecretFileEvidenceError("secret recipient environment does not match")
            mounted = tuple(_readonly_content_mount_facts(container, mount.target_path, mount.volume_name)
                for mount in mounts)
            return (attrs["Id"], attrs["Image"], config.get("User"),
                tuple(sorted(environment.items())), mounted)

        before = facts()
        for mount, secret in zip(mounts, expected_files):
            if mount.target_path != secret.target_path:
                raise DockerSdkSecretFileEvidenceError("secret recipient mount is invalid")
            chunks, _metadata = container.get_archive(mount.target_path)
            observed = _secret_file_inspection(chunks,
                expected_name=mount.target_path.rsplit("/", 1)[-1])
            expected_digest = hashlib.sha256(secret.value.reveal().encode("utf-8")).hexdigest()
            if (observed.content_digest != expected_digest or observed.uid != owner_uid
                    or observed.mode != int(secret.file_mode.value, 8) or not observed.regular_file):
                raise DockerSdkSecretFileEvidenceError("secret recipient file does not match")
        if facts() != before:
            raise DockerSdkSecretFileEvidenceError("secret recipient changed during verification")

    def inspect_secret_file(self, volume_name: str) -> DockerSdkSecretFileInspection | None:
        helper = self._create_configuration_helper(volume_name, readonly=True)
        try:
            helper.start()
            try:
                chunks, _metadata = helper.get_archive("/artifact/content")
            except Exception as error:
                if self._is_not_found(error):
                    return None
                raise
            return _secret_file_inspection(chunks)
        finally:
            helper.remove(force=True)

    def secret_file_digest(self, volume_name: str) -> str | None:
        return self.configuration_artifact_digest(volume_name)

    def start_container(self, name: str) -> None:
        self._client().containers.get(name).start()

    def stop_container(self, name: str) -> None:
        self._client().containers.get(name).stop()

    def remove_container(self, name: str) -> None:
        self._client().containers.get(name).remove(force=True)

    def remove_network(self, name: str) -> None:
        self._client().networks.get(name).remove()

    def remove_volume(self, name: str) -> None:
        self._client().volumes.get(name).remove()

    def run_http_probe(
        self,
        *,
        network: str,
        url: str,
        timeout_seconds: float,
        maximum_response_bytes: int,
        expected_body_sha256: str | None = None,
    ) -> DockerSdkHttpProbeResult:
        if not isinstance(network, str) or not network.strip():
            raise ValueError("HTTP probe network must not be empty")
        if not isinstance(url, str) or not url.startswith(("http://", "https://")):
            raise ValueError("HTTP probe URL must be absolute")
        if expected_body_sha256 is not None and not _is_canonical_sha256(
            expected_body_sha256
        ):
            raise ValueError("HTTP probe expected body SHA-256 must be canonical")
        timeout = max(1, min(int(timeout_seconds), 30))
        maximum_bytes = max(0, min(int(maximum_response_bytes), 65536))
        script = (
            "import hashlib,json,socket,sys,urllib.error,urllib.request\n"
            "url=sys.argv[1]\n"
            "limit=int(sys.argv[2])\n"
            "timeout=float(sys.argv[3])\n"
            "expected=sys.argv[4] or None\n"
            "class NoRedirect(urllib.request.HTTPRedirectHandler):\n"
            "    def redirect_request(self, req, fp, code, msg, headers, newurl):\n"
            "        return None\n"
            "def finish(category,status,size,match,code=0):\n"
            "    print(json.dumps({'category':category,'match':match,'response_bytes':size,'status_code':status},sort_keys=True,separators=(',',':')))\n"
            "    raise SystemExit(code)\n"
            "opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())\n"
            "try:\n"
            "    try:\n"
            "        response=opener.open(urllib.request.Request(url,method='GET'),timeout=timeout)\n"
            "    except urllib.error.HTTPError as error:\n"
            "        if 300 <= error.code < 400:\n"
            "            finish('response-rejected',error.code,0,None)\n"
            "        response=error\n"
            "    with response:\n"
            "        status=getattr(response,'status',None)\n"
            "        if type(status) is not int or not 100 <= status <= 599:\n"
            "            finish('unavailable',None,0,None,1)\n"
            "        chunks=[]\n"
            "        remaining=limit + 1\n"
            "        while remaining:\n"
            "            chunk=response.read(remaining)\n"
            "            if not isinstance(chunk,bytes):\n"
            "                finish('unavailable',None,0,None,1)\n"
            "            if not chunk:\n"
            "                break\n"
            "            if len(chunk) > remaining:\n"
            "                finish('unavailable',None,0,None,1)\n"
            "            chunks.append(chunk)\n"
            "            remaining-=len(chunk)\n"
            "        data=b''.join(chunks)\n"
            "        if len(data) > limit:\n"
            "            finish('response-oversized',status,limit,None)\n"
            "        match=None if expected is None else hashlib.sha256(data).hexdigest() == expected\n"
            "        finish('completed',status,len(data),match)\n"
            "except (TimeoutError,socket.timeout):\n"
            "    finish('timed-out',None,0,None,124)\n"
            "except urllib.error.URLError as error:\n"
            "    if isinstance(error.reason,(TimeoutError,socket.timeout)):\n"
            "        finish('timed-out',None,0,None,124)\n"
            "    finish('unavailable',None,0,None,1)\n"
            "except SystemExit:\n"
            "    raise\n"
            "except Exception:\n"
            "    finish('unavailable',None,0,None,1)\n"
        )
        helper = self._client().containers.create(
            self.configuration_helper_image,
            command=[
                "python",
                "-c",
                script,
                url,
                str(maximum_bytes),
                str(timeout),
                "" if expected_body_sha256 is None else expected_body_sha256,
            ],
            detach=True,
            name=f"cpk-http-probe-{uuid4().hex}",
            network=network,
            read_only=True,
            cap_drop=["ALL"],
            security_opt=["no-new-privileges"],
        )
        try:
            helper.start()
            wait_result = helper.wait(timeout=timeout + 2)
            exit_code = _wait_status_code(wait_result)
            output = _container_logs(helper, maximum_bytes=256).strip()
        finally:
            helper.remove(force=True)
        return _http_probe_result(
            output,
            exit_code=exit_code,
            maximum_response_bytes=maximum_bytes,
            expected_body_sha256=expected_body_sha256,
        )

    def _create_configuration_helper(
        self,
        volume_name: str,
        *,
        readonly: bool,
    ) -> Any:
        return self._client().containers.create(
            self.configuration_helper_image,
            command=["sleep", "30"],
            detach=True,
            name=f"cpk-config-{uuid4().hex}",
            network_disabled=True,
            read_only=True,
            cap_drop=["ALL"],
            security_opt=["no-new-privileges"],
            volumes={
                volume_name: {
                    "bind": "/artifact",
                    "mode": "ro" if readonly else "rw",
                }
            },
        )

    def _is_not_found(self, error: Exception) -> bool:
        docker_module = self.docker_module
        if docker_module is None:
            return False

        not_found = getattr(getattr(docker_module, "errors", None), "NotFound", None)
        return not_found is not None and isinstance(error, not_found)

    def _inspection(
        self,
        resource: Any,
        *,
        running: bool,
        image: str | None,
        include_runtime_identity: bool = False,
        include_network_identity: bool = False,
    ) -> DockerSdkResourceInspection:
        # All new identity/address facts come from this already-fetched payload.
        # No second resource lookup or reconstruction through name-keyed maps.
        attrs = getattr(resource, "attrs", None)
        network_id = _network_identity(attrs) if include_network_identity else None
        attachments = _network_attachments(attrs) if include_runtime_identity else None
        return DockerSdkResourceInspection(
            name=str(getattr(resource, "name", "")),
            running=running,
            image=image,
            labels=self._labels(resource),
            published_ports=self._published_ports(resource),
            private_addresses=self._private_addresses(resource),
            image_id=self._image_id(resource) if include_runtime_identity else None,
            network_names=(
                self._network_names(resource) if include_runtime_identity else ()
            ),
            configured_user=_configured_user(getattr(resource, "attrs", None)),
            readonly_secret_mounts=_readonly_secret_mounts(getattr(resource, "attrs", None)),
            volume_mounts=_observed_volume_mounts(attrs) if include_runtime_identity else None,
            bind_mounts=(
                _observed_bind_mounts(getattr(resource, "attrs", None))
                if include_runtime_identity else None
            ),
            supplementary_groups=(
                _observed_supplementary_groups(getattr(resource, "attrs", None))
                if include_runtime_identity else None
            ),
            configured_bind_mounts=(
                _configured_bind_mounts(getattr(resource, "attrs", None))
                if include_runtime_identity else None
            ),
            container_id=_resource_identity(attrs) if include_runtime_identity else None,
            network_id=network_id,
            network_attachments=attachments,
            started_at=_container_started_at(attrs) if include_runtime_identity else None,
            network_container_ids=_network_container_ids(attrs) if include_network_identity else None,
        )

    def _labels(self, resource: Any) -> Mapping[str, str]:
        attrs = getattr(resource, "attrs", {})
        config = attrs.get("Config", {}) if isinstance(attrs, Mapping) else {}
        labels = attrs.get("Labels", {}) if isinstance(attrs, Mapping) else {}
        if not labels and isinstance(config, Mapping):
            labels = config.get("Labels", {})
        if not isinstance(labels, Mapping):
            return {}
        return {str(key): str(value) for key, value in labels.items()}

    def _container_running(self, container: Any) -> bool:
        attrs = getattr(container, "attrs", None)
        state = attrs.get("State") if isinstance(attrs, Mapping) else None
        if isinstance(state, Mapping) and type(state.get("Running")) is bool:
            return state["Running"]
        raise RuntimeError("Docker container state inspection was malformed")

    def _image_name(self, container: Any) -> str | None:
        image = getattr(container, "image", None)
        tags = getattr(image, "tags", None)
        if isinstance(tags, Sequence) and not isinstance(tags, str) and tags:
            return str(tags[0])
        short_id = getattr(image, "short_id", None)
        if short_id is not None:
            return str(short_id)
        return None

    def _image_id(self, container: Any) -> str | None:
        image = getattr(container, "image", None)
        image_id = getattr(image, "id", None)
        if not _is_canonical_sha256_image_id(image_id):
            raise RuntimeError("Docker container image inspection was malformed")
        assert isinstance(image_id, str)
        return image_id

    def _network_names(self, container: Any) -> tuple[str, ...]:
        attrs = getattr(container, "attrs", {})
        settings = attrs.get("NetworkSettings", {}) if isinstance(attrs, Mapping) else {}
        networks = settings.get("Networks", {}) if isinstance(settings, Mapping) else {}
        if not isinstance(networks, Mapping):
            raise RuntimeError("Docker network membership inspection was malformed")
        if not all(isinstance(name, str) and name.strip() for name in networks):
            raise RuntimeError("Docker network membership inspection was malformed")
        return tuple(sorted(networks))

    def _published_ports(self, container: Any) -> tuple[DockerSdkPublishedPort, ...]:
        attrs = getattr(container, "attrs", {})
        settings = attrs.get("NetworkSettings", {}) if isinstance(attrs, Mapping) else {}
        ports = settings.get("Ports", {}) if isinstance(settings, Mapping) else {}
        if ports is None:
            return ()
        if not isinstance(ports, Mapping):
            raise RuntimeError("Docker published port inspection was malformed")
        values: list[DockerSdkPublishedPort] = []
        for key, bindings in ports.items():
            if not isinstance(key, str) or "/" not in key:
                raise RuntimeError("Docker published port inspection was malformed")
            port_value, transport_value = key.rsplit("/", 1)
            try:
                container_port = int(port_value)
                transport = Transport(transport_value)
            except ValueError as error:
                raise RuntimeError(
                    "Docker published port inspection was malformed"
                ) from error
            if bindings is None:
                continue
            if not isinstance(bindings, Sequence) or isinstance(bindings, (str, bytes)):
                raise RuntimeError("Docker published port inspection was malformed")
            for binding in bindings:
                if not isinstance(binding, Mapping):
                    raise RuntimeError("Docker published port inspection was malformed")
                host_address = binding.get("HostIp")
                host_port = binding.get("HostPort")
                if not isinstance(host_address, str) or not isinstance(host_port, str):
                    raise RuntimeError("Docker published port inspection was malformed")
                try:
                    values.append(
                        DockerSdkPublishedPort(
                            container_port,
                            transport,
                            host_address,
                            int(host_port),
                        )
                    )
                except ValueError as error:
                    raise RuntimeError(
                        "Docker published port inspection was malformed"
                    ) from error
        return tuple(sorted(values))

    def _private_addresses(self, container: Any) -> Mapping[str, str]:
        attrs = getattr(container, "attrs", {})
        settings = attrs.get("NetworkSettings", {}) if isinstance(attrs, Mapping) else {}
        networks = settings.get("Networks", {}) if isinstance(settings, Mapping) else {}
        if not isinstance(networks, Mapping):
            raise RuntimeError("Docker private address inspection was malformed")
        values: dict[str, str] = {}
        for name, details in networks.items():
            if not isinstance(name, str) or not isinstance(details, Mapping):
                raise RuntimeError("Docker private address inspection was malformed")
            address = details.get("IPAddress")
            if not isinstance(address, str) or not address:
                continue
            try:
                ip_address(address)
            except ValueError as error:
                raise RuntimeError(
                    "Docker private address inspection was malformed"
                ) from error
            values[name] = address
        return dict(sorted(values.items()))


def _write_secret_file(path: Path, value: SecretValue) -> Path:
    path.write_text(value.reveal(), encoding="utf-8")
    os.chmod(path, 0o600)
    return path


def runtime_endpoint_observations(
    *,
    subject_id: str,
    graph_id: str,
    private_host: str,
    provider_ports: Sequence[DockerSdkPortBinding],
    published_ports: Sequence[DockerSdkPublishedPort] = (),
) -> tuple[RuntimeEndpointObservation, ...]:
    observations: list[RuntimeEndpointObservation] = []
    for binding in sorted(provider_ports):
        observations.append(
            RuntimeEndpointObservation(
                subject_id,
                binding.socket_name,
                graph_id,
                binding.protocol,
                EndpointContext.RUNTIME_PRIVATE,
                LiteralEndpointMaterial(
                    _endpoint_url(
                        binding.protocol,
                        private_host,
                        binding.container_port,
                    )
                ),
            )
        )
        for published in sorted(published_ports):
            if (
                published.container_port == binding.container_port
                and published.transport is binding.protocol.transport
            ):
                observations.append(
                    RuntimeEndpointObservation(
                        subject_id,
                        binding.socket_name,
                        graph_id,
                        binding.protocol,
                        _host_endpoint_context(published.host_address),
                        LiteralEndpointMaterial(
                            _endpoint_url(
                                binding.protocol,
                                published.host_address,
                                published.host_port,
                            )
                        ),
                    )
                )
    return tuple(observations)


def verify_published_ports(
    requested: Sequence[DockerSdkPortBinding],
    published: Sequence[DockerSdkPublishedPort],
) -> tuple[DockerSdkPublishedPort, ...]:
    verified: list[DockerSdkPublishedPort] = []
    for binding in sorted(requested):
        matches = tuple(
            value
            for value in sorted(published)
            if value.container_port == binding.container_port
            and value.transport is binding.protocol.transport
            and value.host_address == binding.host_address
            and (
                binding.host_port is None
                or value.host_port == binding.host_port
            )
        )
        if not matches:
            raise RuntimeError(
                "Docker host publication postcondition was not observed"
            )
        verified.extend(matches)
    return tuple(verified)


def _artifact_archive(artifact: ConfigurationArtifact) -> bytes:
    encoded = artifact.content.encode("utf-8")
    info = tarfile.TarInfo("content")
    info.size = len(encoded)
    info.mode = int(artifact.file_mode.value, 8)
    archive = BytesIO()
    with tarfile.open(fileobj=archive, mode="w") as tar:
        tar.addfile(info, BytesIO(encoded))
    return archive.getvalue()


def _secret_archive(value: SecretValue, file_mode: SecretFileMode, *, owner_uid: int = 0) -> bytes:
    encoded = value.reveal().encode("utf-8")
    info = tarfile.TarInfo("content")
    info.size = len(encoded)
    info.mode = int(file_mode.value, 8)
    info.uid = owner_uid
    archive = BytesIO()
    with tarfile.open(fileobj=archive, mode="w") as tar:
        tar.addfile(info, BytesIO(encoded))
    return archive.getvalue()


def _image_configured_user(attrs: Any) -> str | None:
    # Docker API 1.52+ omits unset image Config.User. Only this documented
    # omission means the existing empty/default user; malformed data does not.
    config = attrs.get("Config") if isinstance(attrs, Mapping) else None
    if isinstance(config, Mapping) and "User" not in config:
        return ""
    return _configured_user(attrs)


def _configured_user(attrs: Any) -> str | None:
    config = attrs.get("Config") if isinstance(attrs, Mapping) else None
    user = config.get("User") if isinstance(config, Mapping) else None
    return user if isinstance(user, str) else None


def _secret_file_owner_uid(user: str | None) -> int:
    if user == "":
        return 0
    if not isinstance(user, str) or len(user) > 21:
        raise ValueError("secret file requires a supported numeric image user")
    components = user.split(":")
    if (len(components) not in (1, 2)
            or any(re.fullmatch(r"0|[1-9][0-9]*", component) is None
                   or len(component) > 10 or int(component) > 2147483647
                   for component in components)):
        raise ValueError("secret file requires a supported numeric image user")
    return int(components[0])


def _configured_bind_mounts(attrs: object) -> tuple[DockerSdkConfiguredBindMount, ...] | None:
    host = attrs.get("HostConfig") if isinstance(attrs, Mapping) else None
    if not isinstance(host, Mapping) or "Mounts" not in host:
        return None
    mounts = host["Mounts"]
    if mounts is None:
        return ()
    if type(mounts) is not list or len(mounts) > 64:
        return None
    configured = []
    for mount in mounts:
        if not isinstance(mount, Mapping):
            return None
        kind, target = mount.get("Type"), mount.get("Target")
        if type(target) is not str or not target.startswith("/") or len(target) > 1024:
            return None
        if kind != "bind":
            if kind not in ("volume", "tmpfs", "image", "cluster") or target == "/var/run/docker.sock":
                return None
            continue
        source = mount.get("Source")
        if type(source) is not str or not source.startswith("/") or len(source) > 1024:
            return None
        if "ReadOnly" in mount and type(mount["ReadOnly"]) is not bool:
            return None
        configured.append(DockerSdkConfiguredBindMount(source, target, mount.get("ReadOnly")))
        if len(configured) > 4:
            return None
    return tuple(configured)


def _observed_bind_mounts(attrs: object) -> tuple[DockerSdkBindMount, ...] | None:
    if not isinstance(attrs, Mapping) or "Mounts" not in attrs:
        return None
    mounts = attrs["Mounts"]
    # Docker serializes an explicit nil slice as null; absence is unknown.
    if mounts is None:
        return ()
    if type(mounts) is not list:
        return None
    observed = []
    for mount in mounts:
        if not isinstance(mount, Mapping):
            return None
        kind, target = mount.get("Type"), mount.get("Destination")
        if not isinstance(target, str) or not target.startswith("/"):
            return None
        if kind != "bind":
            if kind not in ("volume", "tmpfs", "image", "cluster"):
                return None
            if target == "/var/run/docker.sock":
                return None
            continue
        source, writable = mount.get("Source"), mount.get("RW")
        if type(writable) is not bool:
            return None
        try:
            observed.append(DockerSdkBindMount(source, target, not writable))
        except (TypeError, ValueError):
            return None
    return tuple(observed)


def _observed_supplementary_groups(attrs: object) -> tuple[str, ...] | None:
    config = attrs.get("HostConfig") if isinstance(attrs, Mapping) else None
    if not isinstance(config, Mapping) or "GroupAdd" not in config:
        return None
    groups = config["GroupAdd"]
    if groups is None:
        return ()
    if type(groups) is not list or any(type(group) is not str or not group for group in groups):
        return None
    return tuple(groups)


def _connector_text(value: Any, limit: int = 4096) -> str:
    if type(value) is not str or len(value) > limit or len(value.encode("utf-8")) > limit or "\x00" in value:
        raise ValueError
    return value


def _connector_mapping(value: Any, limit: int = 128) -> dict:
    if type(value) is not dict or len(value) > limit or any(type(key) is not str for key in value):
        raise ValueError
    return value


def _connector_strings(value: Any, count: int = 64) -> tuple[str, ...]:
    if type(value) is not list or len(value) > count:
        raise ValueError
    return tuple(_connector_text(item) for item in value)


def _connector_command(value: Any) -> tuple[str, ...]:
    """Docker encodes an empty command as either null or an empty list."""
    return () if value is None else _connector_strings(value)


def _connector_launch(raw: Any, *, token_path: str | None = None,
                      profile=ConnectorConnectionProfile.NATIVE_READER_V1) -> str:
    """Hash only after exact bounded validation; never truncate candidate data.

    Image mode checks the selected closed program and overlays the admitted token
    path. Container mode hashes actual launch. Environment order is immaterial;
    argv order and every environment value remain material to equality.
    """
    config = _connector_mapping(raw)
    entrypoint = _connector_strings(config["Entrypoint"])
    command = _connector_command(config["Cmd"])
    user = _connector_text(config["User"], 128)
    cwd = _connector_text(config["WorkingDir"])
    stop = _connector_text(config["StopSignal"], 32)
    shell = () if config.get("Shell") is None else _connector_strings(config["Shell"])
    if config.get("Volumes") not in (None, {}):
        raise ValueError
    environment = {}
    for item in _connector_strings(config["Env"], 128):
        name, separator, value = item.partition("=")
        if not separator or re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name) is None or name in environment:
            raise ValueError
        environment[name] = value
    health = _connector_mapping(config["Healthcheck"], 6)
    if not {"Test", "Interval", "Timeout", "Retries"} <= set(health) <= {
            "Test", "Interval", "Timeout", "Retries", "StartPeriod", "StartInterval"}:
        raise ValueError
    probe = _connector_strings(health["Test"])
    timing = []
    for key in ("Interval", "Timeout", "Retries", "StartPeriod", "StartInterval"):
        value = health.get(key, 0)
        if type(value) is not int or not 0 <= value <= 2**63 - 1:
            raise ValueError
        timing.append(value)
    if token_path is not None:
        managed = profile is ConnectorConnectionProfile.MANAGED_WRAPPER_V1
        expected_program = (("python", "-m", "control_plane_kit_servers_cloudflared_connector.entrypoint")
            if managed else ("cloudflared", "--no-autoupdate", "--metrics", "127.0.0.1:20241"))
        if (entrypoint != expected_program
                or command != (() if managed else ("tunnel", "run")) or user != "65532:65532" or stop != "SIGTERM"
                or probe != ("CMD", "python", "-m", "control_plane_kit_servers_cloudflared_connector.readiness")
                or timing != [5_000_000_000, 3_000_000_000, 1, 0, 0]
                or shell or cwd != ("/app" if managed else "")
                or "TUNNEL_TOKEN" in environment or "TUNNEL_TOKEN_FILE" in environment):
            raise ValueError
        if managed and environment.get("CPK_WRAPPER_CONFIGURATION_FILE") != _MANAGED_CONNECTOR_CONFIGURATION_PATH:
            raise ValueError
        environment["TUNNEL_TOKEN_FILE"] = _connector_text(token_path)
    payload = (entrypoint, command, user, cwd, stop, shell, environment, probe, timing)
    return hashlib.sha256(json.dumps(payload, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode()).hexdigest()


def _connector_container(raw: Any, *, profile=ConnectorConnectionProfile.NATIVE_READER_V1) -> DockerSdkConnectorInspection:
    attrs = _connector_mapping(raw)
    identity = _connector_text(attrs["Id"], 64)
    if re.fullmatch(r"[0-9a-f]{64}", identity) is None or not _is_canonical_sha256_image_id(attrs["Image"]):
        raise ValueError
    name = _connector_text(attrs["Name"], 256)
    state = _connector_mapping(attrs["State"])
    if any(type(state[key]) is not bool for key in ("Running", "Paused", "Restarting")):
        raise ValueError
    if state["Running"] is not True or state["Paused"] is not False or state["Restarting"] is not False:
        raise _ConnectorEvidenceRejection(_ConnectorEvidenceReason.CONTAINER_STATE_INELIGIBLE)
    started_at = _connector_text(state["StartedAt"], 40)
    config = _connector_mapping(attrs["Config"])
    labels = _connector_mapping(config["Labels"])
    labels = tuple(sorted((_connector_text(key, 256), _connector_text(value)) for key, value in labels.items()))
    launch = _connector_launch(config)
    argv = _connector_strings(config["Entrypoint"]) + _connector_command(config["Cmd"])
    if not argv or _connector_text(attrs["Path"]) != argv[0] or _connector_strings(attrs["Args"]) != argv[1:]:
        raise ValueError
    host = _connector_mapping(attrs["HostConfig"])
    network = _connector_text(host["NetworkMode"], 256)
    networks = _connector_mapping(_connector_mapping(attrs["NetworkSettings"])["Networks"], 1)
    if tuple(networks) != (network,):
        raise ValueError
    if any(host.get(key) not in (None, [], {}) for key in ("Binds", "Tmpfs", "VolumesFrom")):
        raise ValueError
    configured, observed = host["Mounts"], attrs["Mounts"]
    managed = profile is ConnectorConnectionProfile.MANAGED_WRAPPER_V1
    count = 2 if managed else 1
    if type(configured) is not list or type(observed) is not list or len(configured) != count or len(observed) != count:
        raise ValueError
    for item in configured + observed:
        _connector_mapping(item)
    mounts = _readonly_secret_mounts(attrs)
    if len(mounts) != count:
        raise ValueError
    configuration_mount = None
    if managed:
        configuration, = (value for value in mounts if value.target_path == _MANAGED_CONNECTOR_CONFIGURATION_PATH)
        mount, = (value for value in mounts if value != configuration)
        for left, right in ((mount.target_path, configuration.target_path), (configuration.target_path, mount.target_path)):
            if left == right or right.startswith(left.rstrip("/") + "/"):
                raise ValueError
        # Never read token storage as configuration, even if mounted twice.
        if mount.volume_name == configuration.volume_name:
            raise ValueError
        configuration_mount = DockerSdkConnectorConfigurationMount(
            _connector_text(configuration.target_path), _connector_text(configuration.volume_name, 256))
    else:
        mount, = mounts
    _connector_text(mount.target_path)
    _connector_text(mount.volume_name, 256)
    try:
        if "Health" not in state:
            raise _ConnectorEvidenceRejection(_ConnectorEvidenceReason.SAMPLE_MISSING)
        health = _connector_mapping(state["Health"])
        if "Log" not in health or health["Log"] == []:
            raise _ConnectorEvidenceRejection(_ConnectorEvidenceReason.SAMPLE_MISSING)
        log = health["Log"]
        if type(log) is not list or not 1 <= len(log) <= 32:
            raise ValueError
        latest = _connector_mapping(log[-1], 4)
        if set(latest) != {"Start", "End", "ExitCode", "Output"} or type(latest["ExitCode"]) is not int:
            raise ValueError
        if latest["ExitCode"] not in (0, 1):
            raise ValueError
        sample = DockerSdkConnectorSample(_connector_text(latest["Start"], 40), _connector_text(latest["End"], 40),
            latest["ExitCode"], _connector_text(latest["Output"], 256))
    except _ConnectorEvidenceRejection:
        raise
    except (ValueError, TypeError, KeyError, OverflowError, RecursionError):
        raise _ConnectorEvidenceRejection(_ConnectorEvidenceReason.SAMPLE_INVALID) from None
    return DockerSdkConnectorInspection(identity, name, attrs["Image"], labels, launch, network,
        mount, started_at, sample, configuration_mount)


def _volume_root_mount(attrs, name, target, read_only):
    """Correlate effective volume with exactly one configured whole-volume bind."""
    host = attrs.get("HostConfig") if isinstance(attrs, Mapping) else None
    if not isinstance(host, Mapping):
        return None
    binds, mounts = host.get("Binds"), host.get("Mounts")
    binds = [] if binds is None else binds
    mounts = [] if mounts is None else mounts
    if type(binds) is not list or type(mounts) is not list or len(binds) + len(mounts) > 64:
        return None
    candidates = []
    for bind in binds:
        if type(bind) is not str or len(bind) > 8192 or any(ord(c) < 32 for c in bind):
            return None
        parts = bind.split(":")
        if len(parts) not in (2, 3):
            return None
        if parts[1] == target:
            mode = parts[2] if len(parts) == 3 else "rw"
            if mode not in ("rw", "ro"):
                return None
            candidates.append((parts[0], mode == "ro", True))
    for mount in mounts:
        if not isinstance(mount, Mapping):
            return None
        if mount.get("Target") != target:
            continue
        if mount.get("Type") != "volume" or type(mount.get("ReadOnly", False)) is not bool:
            return None
        options = mount.get("VolumeOptions", {})
        if not isinstance(options, Mapping):
            return None
        subpath = options.get("Subpath", "")
        if type(subpath) is not str or len(subpath) > 4096:
            return None
        candidates.append((mount.get("Source"), mount.get("ReadOnly", False), subpath == ""))
    if len(candidates) != 1 or candidates[0][:2] != (name, read_only):
        return None
    return candidates[0][2]


def _observed_volume_mounts(attrs: Any) -> tuple[DockerSdkVolumeMount, ...] | None:
    mounts = attrs.get("Mounts") if isinstance(attrs, Mapping) else None
    if type(mounts) is not list or len(mounts) > 64:
        return None
    result, targets = [], set()
    for mount in mounts:
        if not isinstance(mount, Mapping) or mount.get("Type") not in ("bind", "volume"):
            return None
        target = mount.get("Destination")
        try:
            _validate_absolute_path(target, "Docker mount destination")
        except (ValueError, TypeError):
            return None
        if (len(target) > 4096 or any(ord(c) < 32 or ord(c) == 127 for c in target)
                or target in targets or type(mount.get("RW")) is not bool):
            return None
        targets.add(target)
        if mount["Type"] == "volume":
            name = mount.get("Name")
            if type(name) is not str or re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,255}", name) is None:
                return None
            read_only = not mount["RW"]
            result.append(DockerSdkVolumeMount(name, target, read_only,
                _volume_root_mount(attrs, name, target, read_only)))
    # Docker enumerates effective mounts from a map. Destination is unique above.
    return tuple(sorted(result, key=lambda mount: mount.target_path))


def _readonly_secret_mounts(attrs: Any) -> tuple[DockerSdkSecretMount, ...]:
    if not isinstance(attrs, Mapping):
        return ()
    host = attrs.get("HostConfig")
    configured = host.get("Mounts") if isinstance(host, Mapping) else None
    observed = attrs.get("Mounts")
    if not isinstance(configured, list) or not isinstance(observed, list):
        return ()
    result = []
    for mount in configured:
        if not isinstance(mount, Mapping):
            continue
        options = mount.get("VolumeOptions")
        if (mount.get("Type") != "volume" or mount.get("ReadOnly") is not True
                or not isinstance(options, Mapping) or options.get("Subpath") != "content"):
            continue
        source, target = mount.get("Source"), mount.get("Target")
        if not isinstance(source, str) or not isinstance(target, str):
            continue
        matches = [item for item in observed if isinstance(item, Mapping)
                   and item.get("Destination") == target]
        if (len(matches) == 1 and matches[0].get("Type") == "volume"
                and matches[0].get("Name") == source and matches[0].get("RW") is False):
            result.append(DockerSdkSecretMount(target, source))
    return tuple(result)


def _secret_file_inspection(chunks: Any, *, expected_name="content") -> DockerSdkSecretFileInspection:
    # Bound untrusted archive metadata and content together; never expose either
    # in errors. This boundary supports at most 16 MiB of archived material.
    maximum_archive_bytes = 16 * 1024 * 1024
    archive = BytesIO()
    # A lazy provider stream can fail after a prefix. That is an incomplete
    # observation, not established malformed material; preserve uncertainty.
    for index, chunk in enumerate(chunks):
        if index >= 1024 or type(chunk) is not bytes or archive.tell() + len(chunk) > maximum_archive_bytes:
            raise DockerSdkSecretFileEvidenceError("secret file inspection evidence is invalid")
        archive.write(chunk)
    try:
        archive.seek(0)
        with tarfile.open(fileobj=archive, mode="r:") as tar:
            member = tar.next()
            if (member is None or member.name != expected_name or not member.isfile()
                    or member.sparse is not None or not 0 <= member.size <= maximum_archive_bytes
                    or type(member.uid) is not int or not 0 <= member.uid <= 2147483647
                    or type(member.mode) is not int or not 0 <= member.mode <= 0o7777):
                raise ValueError("archive type")
            content = tar.extractfile(member)
            if content is None:
                raise ValueError("archive content")
            body = content.read(maximum_archive_bytes + 1)
            if len(body) != member.size or tar.next() is not None:
                raise ValueError("archive content")
            digest = hashlib.sha256(body).hexdigest()
            return DockerSdkSecretFileInspection(digest, member.uid, member.mode, True)
    except Exception:
        raise DockerSdkSecretFileEvidenceError("secret file inspection evidence is invalid") from None


def _endpoint_url(protocol: Protocol, host: str, port: int) -> str:
    scheme = sorted(protocol.endpoint_schemes())[0]
    return f"{scheme}://{_url_host(host)}:{port}"


def _url_host(host: str) -> str:
    try:
        parsed = ip_address(host)
    except ValueError:
        return host
    return f"[{host}]" if parsed.version == 6 else host


def _host_endpoint_context(host: str) -> EndpointContext:
    parsed = ip_address(host)
    return EndpointContext.PUBLIC if parsed.is_global else EndpointContext.HOST_LOCAL


def _validate_host_address(value: str) -> None:
    if not isinstance(value, str):
        raise TypeError("Docker host address must be text")
    try:
        ip_address(value)
    except ValueError as error:
        raise ValueError("Docker host address must be an IP address") from error


def _validate_absolute_path(value: str, label: str) -> None:
    if not isinstance(value, str) or not value.startswith("/") or "\x00" in value:
        raise ValueError(f"{label} must be an absolute path")
    if "://" in value:
        raise ValueError(f"{label} must not be a URL")


def _validate_port(value: int, label: str) -> None:
    if type(value) is not int or value < 1 or value > 65_535:
        raise ValueError(f"{label} port must be between 1 and 65535")


def _configuration_volume_inspection(volume, name: str) -> DockerSdkConfigurationVolumeInspection:
    attrs = getattr(volume, "attrs", None)
    if type(attrs) is not dict or attrs.get("Name") != name:
        _invalid_configuration_evidence()
    for key in ("Name", "CreatedAt", "Driver", "Scope"):
        value = attrs.get(key)
        if type(value) is not str or not 1 <= len(value) <= 128 or "\x00" in value:
            _invalid_configuration_evidence()
    labels = attrs.get("Labels")
    if labels is None:
        labels = {}
    if (type(labels) is not dict or len(labels) > 128 or any(
            type(key) is not str or type(value) is not str or len(key) > 512 or len(value) > 512
            for key, value in labels.items())):
        _invalid_configuration_evidence()
    options = attrs.get("Options")
    if options is not None and type(options) is not dict:
        _invalid_configuration_evidence()
    local = (attrs["Driver"] == "local" and attrs["Scope"] == "local"
        and not options and attrs.get("ClusterVolume") is None)
    # Snapshot the labels: later provider metadata mutation must not mutate
    # the admitted comparison value through a shared dictionary alias.
    return DockerSdkConfigurationVolumeInspection(name, attrs["CreatedAt"], dict(labels), local)


def _invalid_configuration_evidence() -> None:
    raise DockerSdkConfigurationEvidenceError("configuration inspection evidence is invalid")


def _is_docker_identity(identity: object) -> bool:
    return type(identity) is str and re.fullmatch(r"[0-9a-f]{64}", identity) is not None


def _network_identity(attrs: Any) -> str | None:
    if not isinstance(attrs, Mapping) or "Id" not in attrs:
        return None
    identity = attrs["Id"]
    if not _is_docker_identity(identity):
        raise RuntimeError("Docker network identity inspection was malformed")
    return identity


def _network_attachments(attrs: Any) -> tuple[DockerSdkNetworkAttachment, ...] | None:
    if not isinstance(attrs, Mapping) or "NetworkSettings" not in attrs:
        return None
    settings = attrs["NetworkSettings"]
    if isinstance(settings, Mapping) and "Networks" not in settings:
        return None
    networks = settings.get("Networks") if isinstance(settings, Mapping) else None
    if not isinstance(networks, Mapping) or len(networks) > 64:
        raise RuntimeError("Docker network membership inspection was malformed")
    state = attrs.get("State")
    nonrunning = isinstance(state, Mapping) and state.get("Running") is False
    values, identities, unavailable = [], set(), False
    for details in networks.values():
        if not isinstance(details, Mapping):
            raise RuntimeError("Docker network membership inspection was malformed")
        if "NetworkID" not in details:
            unavailable = True
            continue
        # Docker may expose an unassigned attachment before container start.
        # Keep the whole projection unknown, but validate all other entries.
        if (nonrunning and type(details["NetworkID"]) is str and details["NetworkID"] == ""
                and type(details.get("IPAddress")) is str and details["IPAddress"] == ""):
            unavailable = True
            continue
        address = details.get("IPAddress")
        if address == "":
            address = None
        try:
            value = DockerSdkNetworkAttachment(details["NetworkID"], address,
                _observed_network_names(details, "Aliases"),
                _observed_network_names(details, "DNSNames"))
        except ValueError:
            raise RuntimeError("Docker network membership inspection was malformed") from None
        if value.network_id in identities:
            raise RuntimeError("Docker network membership inspection was malformed")
        identities.add(value.network_id)
        values.append(value)
    if unavailable:
        return None
    return tuple(sorted(values, key=lambda value: value.network_id))


def _network_container_ids(attrs: Any) -> tuple[str, ...] | None:
    participants = attrs.get("Containers") if isinstance(attrs, Mapping) else None
    if not isinstance(participants, Mapping) or len(participants) > 64:
        return None
    if any(not _is_docker_identity(identity) or not isinstance(details, Mapping)
            for identity, details in participants.items()):
        return None
    return tuple(sorted(participants))


def _is_network_alias(value: Any) -> bool:
    return type(value) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,254}", value) is not None


def _observed_network_names(details: Mapping[str, Any], field_name: str) -> tuple[str, ...] | None:
    names = details.get(field_name)
    if type(names) is not list or len(names) > 64 or not all(_is_network_alias(value) for value in names):
        return None
    return tuple(sorted(set(names)))


def _container_started_at(attrs: Any) -> str | None:
    state = attrs.get("State") if isinstance(attrs, Mapping) else None
    if not isinstance(state, Mapping):
        return None
    try:
        value = _connector_text(state.get("StartedAt"), 40)
        # Match the connector consumer's RFC3339/nanosecond shape. Preserve the
        # exact provider text, never round it or substitute container creation.
        match = re.fullmatch(r"([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})(?:\.([0-9]{1,9}))?(Z|[+-][0-9]{2}:[0-9]{2})", value)
        if match is None:
            return None
        whole, _fraction, zone = match.groups()
        if zone != "Z" and (int(zone[1:3]) > 23 or int(zone[4:6]) > 59):
            return None
        parsed = datetime.fromisoformat(whole + ("+00:00" if zone == "Z" else zone))
        # Docker's zero timestamp means no observed process generation.
        return value if parsed.year > 1 else None
    except (ValueError, UnicodeError):
        return None


def _resource_identity(attrs: Any) -> str | None:
    identity = attrs.get("Id") if isinstance(attrs, Mapping) else None
    if _is_docker_identity(identity):
        return identity
    return None


def _container_identity(resource: Any) -> str | None:
    return _resource_identity(getattr(resource, "attrs", None))


def _configuration_mount_facts(
    resource: Any, mount: DockerSdkConfigurationMount,
) -> tuple[str, str, str]:
    return _readonly_content_mount_facts(resource, mount.artifact.target_path, mount.volume_name)


def _readonly_content_mount_facts(resource, target_path, volume_name):
    attrs = getattr(resource, "attrs", None)
    host = attrs.get("HostConfig") if isinstance(attrs, Mapping) else None
    configured = host.get("Mounts") if isinstance(host, Mapping) else None
    observed = attrs.get("Mounts") if isinstance(attrs, Mapping) else None
    for values in (configured, observed):
        if (type(values) is not list or len(values) > 64
                or any(not isinstance(value, Mapping) for value in values)):
            _invalid_configuration_evidence()
    selected = [value for value in configured if value.get("Target") == target_path]
    effective = [value for value in observed if value.get("Destination") == target_path]
    if len(selected) != 1 or len(effective) != 1:
        _invalid_configuration_evidence()
    selected, effective = selected[0], effective[0]
    options = selected.get("VolumeOptions")
    if (selected.get("Type") != "volume" or selected.get("Source") != volume_name
            or selected.get("ReadOnly") is not True or not isinstance(options, Mapping)
            or options.get("Subpath") != "content" or effective.get("Type") != "volume"
            or effective.get("Name") != volume_name or effective.get("RW") is not False):
        _invalid_configuration_evidence()
    return effective["Name"], effective["Destination"], options["Subpath"]


def _configuration_file_inspection(
    chunks: Any, *, expected_name: str,
) -> DockerSdkConfigurationFileInspection:
    archive = BytesIO()
    # Provider stream failures deliberately escape parsing: they are uncertain
    # observations, not malformed complete archives or established absence.
    for index, chunk in enumerate(chunks):
        if (index >= 1024 or type(chunk) is not bytes
                or archive.tell() + len(chunk) > 1_048_576):
            _invalid_configuration_evidence()
        archive.write(chunk)
    result = None
    try:
        archive.seek(0)
        with tarfile.open(fileobj=archive, mode="r:") as tar:
            members = tar.getmembers()
            if len(members) != 1:
                raise ValueError("member count")
            member = members[0]
            if (member.name != expected_name or not member.isfile() or member.sparse is not None
                    or not 1 <= member.size <= MAX_CONFIGURATION_BYTES
                    or type(member.mode) is not int or not 0 <= member.mode <= 0o7777):
                raise ValueError("file metadata")
            stream = tar.extractfile(member)
            if stream is None:
                raise ValueError("file body")
            content = stream.read(MAX_CONFIGURATION_BYTES + 1)
            if len(content) != member.size:
                raise ValueError("incomplete body")
            result = DockerSdkConfigurationFileInspection(hashlib.sha256(content).hexdigest(), member.mode, True)
    except (ValueError, TypeError, OSError, tarfile.TarError):
        pass
    if result is None:
        _invalid_configuration_evidence()
    return result


def _content_digest(archive_chunks: Any) -> str:
    archive = BytesIO(b"".join(archive_chunks))
    with tarfile.open(fileobj=archive, mode="r") as tar:
        member = tar.extractfile("content")
        if member is None:
            raise RuntimeError("configuration digest archive has no content file")
        return hashlib.sha256(member.read()).hexdigest()


def _exit_code(result: Any) -> int:
    if isinstance(result, tuple) and result:
        return int(result[0])
    value = getattr(result, "exit_code", None)
    if value is None:
        raise RuntimeError("configuration helper returned malformed exec result")
    return int(value)


def _wait_status_code(result: Any) -> int:
    if isinstance(result, Mapping):
        status = result.get("StatusCode")
        if isinstance(status, int):
            return status
    if isinstance(result, int):
        return result
    raise RuntimeError("Docker wait result was malformed")


def _http_probe_result(
    output: str,
    *,
    exit_code: int,
    maximum_response_bytes: int,
    expected_body_sha256: str | None,
) -> DockerSdkHttpProbeResult:
    unavailable = DockerSdkHttpProbeResult(
        None,
        0,
        1,
        "unavailable",
        None,
    )
    try:
        record = json.loads(output)
    except (TypeError, ValueError):
        return unavailable
    if not isinstance(record, Mapping) or set(record) != {
        "category",
        "match",
        "response_bytes",
        "status_code",
    }:
        return unavailable

    category = record["category"]
    status_code = record["status_code"]
    response_size = record["response_bytes"]
    matches = record["match"]
    if (
        not isinstance(category, str)
        or type(response_size) is not int
        or response_size < 0
        or response_size > maximum_response_bytes
    ):
        return unavailable

    if category == "completed":
        if (
            exit_code != 0
            or type(status_code) is not int
            or not 100 <= status_code <= 599
            or (
                (expected_body_sha256 is None and matches is not None)
                or (
                    expected_body_sha256 is not None
                    and type(matches) is not bool
                )
            )
        ):
            return unavailable
    elif category == "response-rejected":
        if not (
            exit_code == 0
            and type(status_code) is int
            and 300 <= status_code < 400
            and response_size == 0
            and matches is None
        ):
            return unavailable
    elif category == "response-oversized":
        if not (
            exit_code == 0
            and type(status_code) is int
            and 100 <= status_code <= 599
            and response_size == maximum_response_bytes
            and matches is None
        ):
            return unavailable
    elif category == "timed-out":
        if not (
            exit_code == 124
            and status_code is None
            and response_size == 0
            and matches is None
        ):
            return unavailable
    elif category == "unavailable":
        if not (
            exit_code == 1
            and status_code is None
            and response_size == 0
            and matches is None
        ):
            return unavailable
    else:
        return unavailable

    return DockerSdkHttpProbeResult(
        status_code,
        response_size,
        exit_code,
        category,
        matches,
    )


def _container_logs(container: Any, *, maximum_bytes: int) -> str:
    logs = container.logs(stdout=True, stderr=False, tail=1)
    if isinstance(logs, bytes):
        return logs[:maximum_bytes].decode("utf-8", errors="replace")
    if isinstance(logs, str):
        return logs[:maximum_bytes]
    raise RuntimeError("Docker logs result was malformed")


def _is_canonical_sha256(value: object) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(character in "0123456789abcdef" for character in value)
    )
