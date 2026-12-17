from __future__ import annotations

from dataclasses import dataclass, field, replace
from enum import Enum
from datetime import datetime
import hashlib
import json
import os
import re
from typing import Callable, Mapping, TypeVar, TYPE_CHECKING

from control_plane_kit_core import runtime_effects
from control_plane_kit_core.planning import (
    ActivityOperation,
    CleanupConfigurationInstances,
    ReconcileNode,
    ReconcileRuntime,
    RemoveNodeResource,
    RemoveRuntimeResource,
    StartNode,
    StartRuntime,
    StopNode,
    StopRuntime,
    WaitForHealthy,
)
from control_plane_kit_core.probe_intents import EndpointContext, LiteralEndpointMaterial
from control_plane_kit_core.runtime_authority import (
    RuntimeAuthorityAccessDeliveryKind,
    RuntimeEffectContractError,
)
from control_plane_kit_core.configuration_invocation import configuration_invocation_selection_fingerprint
from control_plane_kit_core.runtime_effect_observation import (
    runtime_effect_intent_fingerprint, runtime_effect_intent_for_request,
)
from control_plane_kit_core.secret_selections import SecretVersionSelection
from control_plane_kit_core.runtime_effects import (
    EffectResultKind,
    RuntimeEffectFailure,
    RuntimeEffectKind,
    RuntimeEffectRequest,
    RuntimeEffectResult,
    RuntimeProductMaterial,
)
from control_plane_kit_core.secrets import (
    AuthorizedSecretResolver,
    SecretFileDelivery,
    SecretReference,
    SecretResolutionCode,
    SecretResolutionError,
    SecretResolutionGrant,
    SecretResolver,
    SecretUseIntent,
    require_authorized_secret,
    require_resolved_secret,
)
from control_plane_kit_core.types import RuntimeKind
from control_plane_kit_core.verification import (
    HttpCheck,
    HttpVerificationEvidence,
    PostgresQueryCheck,
    VerificationCapability,
    VerificationCompleted,
    VerificationOutcome,
    VerificationUnsupported,
)

from control_plane_kit_interpreters.docker.authority import (
    DockerAuthorityConformance,
    docker_authority_conformance,
)
from control_plane_kit_interpreters.docker.configuration import (
    ConfigurationAttempt, ConfigurationMaterialConflict, ConfigurationObservationUnknown,
    _container_incarnation_fingerprint, _installation_receipt, installed_configuration_matches, stage_configuration,
    retained_configuration_mounts, secret_installation_evidence,
)
from control_plane_kit_interpreters.docker.configuration_cleanup import (
    cleanup_configuration, refused_cleanup_authority,
)
from control_plane_kit_interpreters.docker.sdk import (
    _ContainerCreateSuboperation,
    _DockerContainerCreateError,
    _DockerFailureCategory,
    _docker_failure_category,
    _is_docker_identity,
    DockerRegistryAuthConfig,
    DockerSdkBindMount,
    DockerSdkClient,
    DockerSdkImageInspection,
    DockerSdkResourceInspection,
    DockerTlsClientConfig,
    DockerUnixSocketClientConfig,
    DockerSdkConfigurationMount,
    DockerSdkConfigurationEvidenceError,
    DockerSdkPortBinding,
    DockerSdkSecretMount,
    DockerSdkSecretFileEvidenceError,
    matches_image_reference,
    runtime_endpoint_observations,
    verify_published_ports,
)
from control_plane_kit_interpreters.probes.security import ProbeAddressPolicy
from control_plane_kit_interpreters.invocations import InvocationPortError, control_errors, invoke
if TYPE_CHECKING:
    from control_plane_kit_interpreters.probes.http_sample_check import HttpSampleCheckExecutor
from control_plane_kit_interpreters.secrets import (
    _PreparedSecretResolver,
    ImagePullCredentialDenied,
    ImagePullCredentialMissing,
    ImagePullCredentialResolved,
    ImagePullCredentialResolver,
    ResolvedSecretDeliveries,
    SecretFileRuntimeMaterial,
    parse_image_pull_credential,
    resolve_authorized_secret_deliveries,
    resolve_secret_deliveries,
    resolve_selected_secret_deliveries, validate_selected_secret_grants,
    secret_resolution_grant_for,
)
from control_plane_kit_interpreters.timing import verification_attempts
from control_plane_kit_interpreters.verification import (
    HttpVerificationInterpreter,
    PostgresSelectOneTransport,
    PostgresVerificationInterpreter,
    VerificationCheckMaterial,
    verification_identity,
)

_LOCAL_DOCKER_SOCKET_PATH = "/var/run/docker.sock"


_LABEL_PREFIX = "org.openj92.cpk"
_NODE_MATERIAL_PROFILE = "node-material.v1"
_SEGMENT = re.compile(r"[^a-zA-Z0-9_.-]+")


@dataclass(frozen=True)
class _AuthorityDeliveryMaterial:
    mounts: tuple[DockerSdkBindMount, ...] = ()
    supplementary_groups: tuple[str, ...] = ()


@dataclass(frozen=True)
class _RuntimeAuthorityClientBinding:
    client: DockerSdkClient
    close_after_execution: bool


class _StartNodePhase(Enum):
    IMAGE_AVAILABILITY = "image-availability"
    NETWORK = "network"
    CONFIGURATION = "configuration"
    CONTAINER_CREATE = "container-create"
    CONTAINER_START = "container-start"
    FINAL_INSPECT = "final-inspect"


@dataclass(frozen=True)
class _NodeContainerCreateMaterial:
    environment: Mapping[str, str]
    volumes: Mapping[str, str]
    configuration_mounts: tuple[DockerSdkConfigurationMount, ...]
    secret_mounts: tuple[DockerSdkSecretMount, ...]


class _DockerStartNodeUncertainError(RuntimeError):
    def __init__(
        self, phase: _StartNodePhase,
        suboperation: _ContainerCreateSuboperation = _ContainerCreateSuboperation.UNKNOWN,
        category: _DockerFailureCategory = _DockerFailureCategory.UNEXPECTED,
    ) -> None:
        super().__init__(phase.value)
        self.phase = phase
        self.suboperation = suboperation
        self.category = category


_T = TypeVar("_T")


def _start_node_provider_call(
    phase: _StartNodePhase,
    operation: Callable[[], _T],
    *,
    suboperation: _ContainerCreateSuboperation | None = None,
) -> _T:
    try:
        return operation()
    except _DockerInterpreterPreconditionError:
        raise
    except Exception as error:
        if phase is _StartNodePhase.CONTAINER_CREATE:
            if suboperation is not None:
                raise _DockerStartNodeUncertainError(
                    phase, suboperation, _docker_failure_category(error, suboperation),
                ) from error
            if (type(error) is _DockerContainerCreateError
                    and type(error.suboperation) is _ContainerCreateSuboperation
                    and type(error.category) is _DockerFailureCategory):
                raise _DockerStartNodeUncertainError(
                    phase, error.suboperation, error.category,
                ) from error
        raise _DockerStartNodeUncertainError(phase) from error


@dataclass(frozen=True)
class DockerRuntimeInterpreter:
    """Interpret pure runtime-effect requests with the Python Docker SDK."""

    client: DockerSdkClient | None = None
    http_transport: object | None = None
    postgres_transport: PostgresSelectOneTransport | None = None
    image_pull_credentials: ImagePullCredentialResolver | None = None
    secret_resolver: SecretResolver | None = None
    authorized_secret_resolver: AuthorizedSecretResolver | None = None
    local_client_config: DockerUnixSocketClientConfig | None = field(
        default=None, repr=False, kw_only=True,
    )
    docker_module: object | None = field(default=None, repr=False, kw_only=True)
    require_invocations: bool = field(default=False, kw_only=True)
    http_sample_executor: HttpSampleCheckExecutor | None = field(default=None, repr=False, kw_only=True)
    postgres_readiness_executor: object | None = field(default=None, repr=False, kw_only=True)
    _invocations: object | None = field(default=None, repr=False, kw_only=True)

    def __post_init__(self) -> None:
        if type(self.require_invocations) is not bool:
            raise TypeError("require_invocations must be a bool")
        if self.http_sample_executor is not None:
            from control_plane_kit_interpreters.probes.http_sample_check import HttpSampleCheckExecutor
            if type(self.http_sample_executor) is not HttpSampleCheckExecutor:
                raise TypeError("HTTP sample executor must be the configured native executor")
        if self.postgres_readiness_executor is not None:
            from control_plane_kit_interpreters.probes.postgres_readiness_check import PostgresReadinessCheckExecutor
            if (type(self.postgres_readiness_executor) is not PostgresReadinessCheckExecutor
                    or getattr(self.postgres_readiness_executor.managed_verification_support, "http_samples", None)
                        is not self.http_sample_support):
                raise TypeError("managed verification must consume the configured native executors")
        if (self.client is None) == (self.local_client_config is None):
            raise ValueError("Docker runtime requires exactly one client or local policy")
        if self.local_client_config is not None:
            if not isinstance(self.local_client_config, DockerUnixSocketClientConfig):
                raise TypeError("Docker runtime local policy is invalid")
        elif self.docker_module is not None:
            raise ValueError("Docker runtime module injection requires a local policy")

    @property
    def http_sample_support(self):
        return None if self.http_sample_executor is None else self.http_sample_executor.http_sample_support

    @property
    def managed_verification_support(self):
        return (None if self.postgres_readiness_executor is None
            else self.postgres_readiness_executor.managed_verification_support)

    def execute(self, request: RuntimeEffectRequest, *, invocations=None) -> RuntimeEffectResult:
        controls = (InvocationPortError, *control_errors(
            invocations if invocations is not None else self._invocations,
            required=self.require_invocations))
        if invocations is not None:
            return self._execute_invoked(request, invocations)
        if not isinstance(request, RuntimeEffectRequest):
            raise TypeError("DockerRuntimeInterpreter requires RuntimeEffectRequest")
        if request.kind not in (RuntimeEffectKind.REALIZE_ACTIVITY, RuntimeEffectKind.CONFIGURATION_ACTIVITY_V1):
            return _unsupported(request, "docker.unsupported-effect-kind")
        if request.runtime_kind is not RuntimeKind.DOCKER:
            return _unsupported(request, "docker.unsupported-runtime-kind")

        try:
            runtime_effect_intent_for_request(request)
            _admit_selected_secrets(request, self.authorized_secret_resolver)
            if self.local_client_config is not None:
                return _unsupported(request, "docker.runtime-authority-required")
            if type(request.operation) is CleanupConfigurationInstances:
                return cleanup_configuration(self.client, request)
            if request.kind is RuntimeEffectKind.CONFIGURATION_ACTIVITY_V1 or _has_selected_secrets(request):
                return self._execute_configuration_node(request)
            match request.operation:
                case StartRuntime():
                    return self._start_runtime(request)
                case ReconcileRuntime():
                    return self._reconcile_runtime(request)
                case StopRuntime():
                    return self._stop_runtime(request)
                case RemoveRuntimeResource():
                    return self._remove_runtime(request)
                case StartNode():
                    return self._start_node(request)
                case ReconcileNode():
                    return self._reconcile_node(request)
                case WaitForHealthy():
                    return self._wait_for_healthy(request)
                case StopNode():
                    return self._stop_node(request)
                case RemoveNodeResource():
                    return self._remove_node(request)
                case _:
                    return _unsupported(
                        request,
                        "docker.unsupported-activity-operation",
                    )
        except controls:
            raise
        except RuntimeEffectContractError:
            return _failed(request, "docker.runtime-request-invalid", "Docker runtime request is invalid")
        except _DockerInterpreterUnsupportedAuthorityError as error:
            return _unsupported(request, error.code)
        except _DockerInterpreterPreconditionError as error:
            return _failed(request, error.code, str(error))
        except _DockerStartNodeUncertainError as error:
            details = {"phase": error.phase.value}
            if error.phase is _StartNodePhase.CONTAINER_CREATE:
                details.update(suboperation=error.suboperation.value, category=error.category.value)
            return RuntimeEffectResult.uncertain(
                request.effect_id,
                RuntimeEffectFailure(
                    "docker.effect-uncertain",
                    "Docker runtime effect is uncertain",
                    details=details,
                ),
            )
        except Exception as error:
            return RuntimeEffectResult.uncertain(
                request.effect_id,
                RuntimeEffectFailure(
                    "docker.effect-uncertain",
                    _bounded_error_message(error),
                ),
            )

    def execute_with_authority(
        self,
        request: RuntimeEffectRequest,
        authority: object,
        *,
        invocations=None,
    ) -> RuntimeEffectResult:
        controls = (InvocationPortError, *control_errors(
            invocations if invocations is not None else self._invocations,
            required=self.require_invocations))
        if invocations is not None:
            return self._execute_invoked(request, invocations, authority=authority, with_authority=True)
        if not isinstance(request, RuntimeEffectRequest):
            raise TypeError("DockerRuntimeInterpreter requires RuntimeEffectRequest")
        if request.kind not in (RuntimeEffectKind.REALIZE_ACTIVITY, RuntimeEffectKind.CONFIGURATION_ACTIVITY_V1):
            return _unsupported(request, "docker.unsupported-effect-kind")
        if request.runtime_kind is not RuntimeKind.DOCKER:
            return _unsupported(request, "docker.unsupported-runtime-kind")
        try:
            runtime_effect_intent_for_request(request)
            _admit_selected_secrets(request, self.authorized_secret_resolver)
            if type(request.operation) is CleanupConfigurationInstances:
                # Refuse before resolver/client construction. Per-call TLS
                # custody failure has no separate canonical cleanup carrier.
                if (_authority_value(getattr(authority, "runtime_kind", None)) != RuntimeKind.DOCKER.value
                        or _authority_value(getattr(authority, "authority_kind", None)) != "local-docker-socket"):
                    return refused_cleanup_authority(request)
            client_binding = _client_for_runtime_authority(
                self.client,
                authority,
                request,
                self.authorized_secret_resolver,
                self.secret_resolver,
                local_client_config=self.local_client_config,
                docker_module=self.docker_module,
            )
        except controls:
            raise
        except RuntimeEffectContractError:
            return _failed(request, "docker.runtime-request-invalid", "Docker runtime request is invalid")
        except _DockerInterpreterUnsupportedAuthorityError as error:
            return _unsupported(request, error.code)
        except _DockerInterpreterPreconditionError as error:
            return _failed(request, error.code, str(error))
        except Exception as error:
            return RuntimeEffectResult.uncertain(
                request.effect_id,
                RuntimeEffectFailure(
                    "docker.runtime-authority-uncertain",
                    _bounded_error_message(error),
                ),
            )
        return self._execute_bound(request, client_binding)

    def _execute_bound(self, request, client_binding):
        if not client_binding.close_after_execution:
            return replace(self, client=client_binding.client,
                           local_client_config=None, docker_module=None).execute(request)

        result: RuntimeEffectResult | None = None
        execution_error: Exception | None = None
        close_error: Exception | None = None
        try:
            result = replace(self, client=client_binding.client,
                             local_client_config=None, docker_module=None).execute(request)
        except Exception as error:
            execution_error = error
        finally:
            try:
                client_binding.client.close()
            except Exception as error:
                close_error = error
        if execution_error is not None:
            raise execution_error
        if close_error is not None:
            if (request.kind is RuntimeEffectKind.CONFIGURATION_ACTIVITY_V1 or _has_selected_secrets(request)) and result is not None:
                evidence = dict(result.evidence)
                evidence.pop("configuration_invocation_completion", None)
                evidence.pop("configuration_installation_receipt", None)
                evidence.pop("secret_resolution_receipt", None)
                evidence.pop("secret_installation_receipt", None)
                if "secret_attempt" in evidence:
                    evidence["secret_attempt"] = {**evidence["secret_attempt"], "authority_close_unknown": True}
                return replace(result, kind=EffectResultKind.UNCERTAIN, evidence=evidence,
                    observations=(), failure=RuntimeEffectFailure(
                        "docker.runtime-authority-client-close-uncertain",
                        "Docker runtime authority client cleanup failed"))
            return RuntimeEffectResult.uncertain(
                request.effect_id,
                RuntimeEffectFailure(
                    "docker.runtime-authority-client-close-uncertain",
                    "Docker runtime authority client cleanup failed",
                ),
            )
        assert result is not None
        return result

    def _execute_invoked(self, request, invocations, *, authority=None, with_authority=False):
        controls = (InvocationPortError, *control_errors(invocations))
        if not isinstance(request, RuntimeEffectRequest):
            raise TypeError("DockerRuntimeInterpreter requires RuntimeEffectRequest")
        if request.kind not in (RuntimeEffectKind.REALIZE_ACTIVITY, RuntimeEffectKind.CONFIGURATION_ACTIVITY_V1):
            return _unsupported(request, "docker.unsupported-effect-kind")
        if request.runtime_kind is not RuntimeKind.DOCKER:
            return _unsupported(request, "docker.unsupported-runtime-kind")
        if type(request.operation) is WaitForHealthy and not callable(getattr(invocations, "for_check", None)):
            raise InvocationPortError("ordinary verification requires a per-check invocation port")
        sample_support = getattr(invocations, "http_sample_support", None)
        postgres_readiness = False
        managed_support = getattr(invocations, "managed_verification_support", None)
        if type(request.operation) is WaitForHealthy and managed_support is not None:
            if managed_support is not self.managed_verification_support:
                raise InvocationPortError("managed verification capability does not match the configured executor")
            checks = _single_product(request).product.runtime_contract.verification.checks
            if len(checks) == 1 and type(checks[0]) is PostgresQueryCheck:
                if (not with_authority
                        or _authority_value(getattr(authority, "runtime_kind", None)) != RuntimeKind.DOCKER.value
                        or _authority_value(getattr(authority, "authority_kind", None)) != "local-docker-socket"):
                    return _unsupported(request, "docker.postgres-readiness-local-authority-required")
                postgres_readiness = True
            elif not checks or any(type(check) is not HttpCheck for check in checks):
                return _unsupported(request, "docker.managed-verification-check-unsupported")
            elif sample_support is not self.http_sample_support or sample_support is None:
                raise InvocationPortError("managed HTTP verification does not match the configured executor")
        if type(request.operation) is WaitForHealthy and sample_support is not None and not postgres_readiness:
            if self.http_sample_executor is None or sample_support is not self.http_sample_support:
                raise InvocationPortError("HTTP sample capability does not match the configured executor")
            from control_plane_kit_interpreters.probes.http_sample_check import HttpSampleUnavailable
            # Select this arm before Docker acquisition, endpoint inspection or
            # private helper selection. A missing sample capability never falls
            # through to the ordinary private verification branch.
            try:
                acquired = invoke(invocations, "ordinary-verification-acquisition",
                    lambda: self.http_sample_executor.acquire(request, invocations))
                return self._wait_for_healthy(request, invocations=invocations,
                                             http_samples=True, http_sample_route=acquired)
            except controls:
                raise
            except HttpSampleUnavailable:
                return RuntimeEffectResult.uncertain(request.effect_id, RuntimeEffectFailure(
                    "docker.http-sample-unavailable", "Authenticated HTTP sample is unavailable"))
        resolver = (_PreparedSecretResolver(self.authorized_secret_resolver, invocations)
            if self.authorized_secret_resolver is not None else None)
        prepared = replace(self, authorized_secret_resolver=resolver,
            secret_resolver=None, image_pull_credentials=None, _invocations=invocations)
        try:
            runtime_effect_intent_for_request(request)
            _admit_selected_secrets(request, self.authorized_secret_resolver)
            if (request.kind is RuntimeEffectKind.CONFIGURATION_ACTIVITY_V1
                    and type(request.operation) not in (StartNode, ReconcileNode, CleanupConfigurationInstances)):
                return _unsupported(request, "docker.unsupported-activity-operation")
            if with_authority:
                if type(request.operation) is CleanupConfigurationInstances and (
                        _authority_value(getattr(authority, "runtime_kind", None)) != RuntimeKind.DOCKER.value
                        or _authority_value(getattr(authority, "authority_kind", None)) != "local-docker-socket"):
                    return refused_cleanup_authority(request)
                acquire = _prepare_runtime_authority_client(self.client, authority, request,
                    resolver, None, local_client_config=self.local_client_config,
                    docker_module=self.docker_module)
            else:
                if self.local_client_config is not None:
                    return _unsupported(request, "docker.runtime-authority-required")
                acquire = lambda: _RuntimeAuthorityClientBinding(self.client, False)
            if type(request.operation) in (StartNode, ReconcileNode):
                material = _single_product(request)
                if request.configuration_predecessor is not None:
                    previous = request.configuration_predecessor.previous
                    if previous.secret_selections != material.secret_selections:
                        _resolve_product_secret_deliveries(previous, request, resolver, None)
                _resolve_product_secret_deliveries(material, request, resolver, None)
                _image_pull_auth_config(material, request, resolver, None)
            if resolver is not None:
                resolver.seal()
        except controls:
            raise
        except RuntimeEffectContractError:
            return _failed(request, "docker.runtime-request-invalid", "Docker runtime request is invalid")
        except _DockerInterpreterUnsupportedAuthorityError as error:
            return _unsupported(request, error.code)
        except _DockerInterpreterPreconditionError as error:
            return _failed(request, error.code, str(error))
        except Exception:
            return RuntimeEffectResult.uncertain(request.effect_id, RuntimeEffectFailure(
                "docker.runtime-authority-uncertain", "Docker runtime preparation is uncertain"))

        if type(request.operation) is WaitForHealthy:
            return self._execute_ordinary_invoked(request, invocations, acquire, postgres_readiness=postgres_readiness)

        def dispatch():
            try:
                binding = acquire()
            except controls:
                raise
            except Exception as error:
                return RuntimeEffectResult.uncertain(request.effect_id, RuntimeEffectFailure(
                    "docker.runtime-authority-uncertain", _bounded_error_message(error)))
            return prepared._execute_bound(request, binding)

        return invoke(invocations, "prepared-runtime-dispatch", dispatch)

    def _execute_ordinary_invoked(self, request, invocations, acquire, *, postgres_readiness=False):
        controls = (InvocationPortError, *control_errors(invocations))
        binding, bound, endpoints = None, None, None
        acquired = None
        result, execution_error, close_error = None, None, None

        def acquisition():
            nonlocal binding, bound, endpoints, acquired
            # Establish custody before inspection or recording can fail. The
            # returned binding cannot otherwise be recovered from a failed ack.
            binding = acquire()
            bound = replace(self, client=binding.client, local_client_config=None,
                docker_module=None, secret_resolver=None, image_pull_credentials=None,
                _invocations=invocations)
            material = _single_product(request)
            if postgres_readiness:
                acquired = bound.postgres_readiness_executor.acquire(request, invocations)
            else:
                endpoints = ({observation.socket_name: observation
                    for observation in bound._runtime_private_endpoint_observations(request, material)}
                    if material.product.runtime_contract.verification.checks else {})

        try:
            invoke(invocations, "ordinary-verification-acquisition", acquisition)
            if postgres_readiness:
                material = _single_product(request)
                check, = material.product.runtime_contract.verification.checks
                child = invocations.for_check(check.check_id)
                control_errors(child, required=True)
                if (child.control_error is not invocations.control_error
                        or not callable(getattr(child, "prepare_postgres_readiness", None))):
                    raise InvocationPortError("original SQL verification child port is invalid")
                item = bound.postgres_readiness_executor.execute(request, check, child,
                    docker=binding.client, acquired=acquired)
                result = RuntimeEffectResult.succeeded(request.effect_id, evidence={
                    "action": "verified-healthy", "node_id": material.node_id,
                    "postgres_readiness_checks": [item]})
            else:
                result = bound._wait_for_healthy(request, endpoints=endpoints, invocations=invocations)
        except BaseException as error:
            execution_error = error
        if binding is not None and binding.close_after_execution:
            try:
                binding.client.close()
            except BaseException as error:
                close_error = error
        # Propagate outside both handlers so close failure cannot add private
        # context or replace a closed control/cancellation from reached work.
        if execution_error is not None:
            if isinstance(execution_error, controls) or not isinstance(execution_error, Exception):
                raise execution_error
            return RuntimeEffectResult.uncertain(request.effect_id, RuntimeEffectFailure(
                "docker.effect-uncertain", _bounded_error_message(execution_error)))
        if close_error is not None:
            if isinstance(close_error, controls) or not isinstance(close_error, Exception):
                raise close_error
            return RuntimeEffectResult.uncertain(request.effect_id, RuntimeEffectFailure(
                "docker.runtime-authority-client-close-uncertain",
                "Docker runtime authority client cleanup failed"))
        assert result is not None
        return result

    def _execute_configuration_node(self, request: RuntimeEffectRequest) -> RuntimeEffectResult:
        if type(request.operation) not in (StartNode, ReconcileNode):
            return _unsupported(request, "docker.unsupported-activity-operation")
        attempt = ConfigurationAttempt(request)
        controls = (InvocationPortError, *control_errors(self._invocations))
        try:
            return self._configuration_node(request, attempt)
        except controls:
            raise
        except _DockerInterpreterUnsupportedAuthorityError as error:
            return attempt.result(EffectResultKind.UNSUPPORTED, failure=RuntimeEffectFailure(
                error.code, "Docker runtime authority does not support this replacement"))
        except (ConfigurationMaterialConflict, _DockerInterpreterPreconditionError) as error:
            if attempt.secret_correlation is not None and (
                    attempt.phase == "installed-verification" or attempt.unknown_materialization
                    or attempt.unknown_created_resource):
                return attempt.uncertain()
            return attempt.result(EffectResultKind.FAILED, failure=RuntimeEffectFailure(
                getattr(error, "code", "docker.configuration-material-conflict"), str(error)))
        except DockerSdkConfigurationEvidenceError:
            if attempt.phase == "installed-verification":
                return attempt.uncertain()
            return attempt.result(EffectResultKind.FAILED, failure=RuntimeEffectFailure(
                "docker.configuration-evidence-invalid", "Selected configuration evidence is invalid"))
        except Exception:
            # Includes ambiguous helper cleanup, remove/create/start and readback.
            # Never convert an exception into a terminal invocation assertion.
            return attempt.uncertain()

    def _configuration_node(
        self, request: RuntimeEffectRequest, attempt: ConfigurationAttempt,
    ) -> RuntimeEffectResult:
        material = _single_product(request)
        container_name = _container_name(request, material.node_id)
        network_name = _network_name(request, material.runtime_id)
        labels = _node_labels(request, material)
        if attempt.correlation is not None:
            labels = {**labels, f"{_LABEL_PREFIX}.configuration.selection": attempt.selection_fingerprint}
        common = {"node_id": material.node_id, "runtime_id": material.runtime_id,
                  "container": container_name, "network": network_name,
                  "image": material.product.image.execution_reference}
        # Reserve the largest bounded attempt state, error envelope and IP-host
        # growth before invoking any provider mutation. Final results are checked too.
        ports = _private_provider_ports(material)
        planned_observations = runtime_endpoint_observations(
            subject_id=material.node_id, graph_id=request.source.desired_graph_id,
            private_host=material.node_id, provider_ports=ports, published_ports=())
        inspection = self.client.inspect_container(container_name)
        if attempt.secret_correlation is not None and inspection is not None:
            retained = sorted({mount.volume_name for mount in inspection.readonly_secret_mounts})
            if len(retained) > 32 or any(type(name) is not str or len(name) > 256 for name in retained):
                raise _DockerInterpreterPreconditionError("docker.secret-result-capacity",
                    "Secret attempt exceeds its bounded resource context")
            attempt.retained_mounts = retained
        config_count = len(request.configuration_instances.instances) if attempt.correlation is not None else 0
        file_count = sum(type(value) is SecretFileDelivery for value in material.product.runtime_contract.secret_deliveries)
        maximum = replace(attempt, phase="installed-verification",
            attempted_indices=list(range(config_count)), staged_indices=list(range(config_count)),
            secret_attempted_indices=list(range(file_count)), secret_staged_indices=list(range(file_count)),
            file_owner_uid=2147483647 if file_count else None,
            old_container_id="e" * 64, container_id="f" * 64,
            old_removed=True, unknown_created_resource=False)
        try:
            # Sizing only: the largest valid (replaced) receipt is never returned.
            maximum_receipts = secret_installation_evidence(maximum)
            if attempt.correlation is not None:
                maximum_receipts["configuration_installation_receipt"] = _installation_receipt(maximum).descriptor()
            maximum.unknown_created_resource = True
            maximum.result(EffectResultKind.SUCCEEDED, observations=planned_observations,
                extra={**common, **maximum_receipts,
                    "capacity_reserve": ["x" * 256]
                    * ((1024 + 64 * len(ports) + 255) // 256)})
        except RuntimeEffectContractError:
            raise _DockerInterpreterPreconditionError(
                "docker.configuration-result-capacity", "Configuration result cannot fit its bounded envelope") from None

        attempt.phase = "authority-preflight"
        authority_delivery = _authority_delivery_material(request, self.client)
        reconcile = type(request.operation) is ReconcileNode
        same_installation = False
        configuration_predecessor = request.configuration_predecessor
        # The pinned Core has no first-binding variant. Only the selected
        # owner's validated type may assert a predecessor with no files.
        first_binding = type(configuration_predecessor) is getattr(runtime_effects, "FirstBindingPredecessor", None)
        predecessor = configuration_predecessor or request.retained_image_predecessor
        retained_mounts = None
        retained_data = None
        if predecessor is not None and inspection is None:
            raise _DockerInterpreterPreconditionError(
                "docker.replacement-predecessor-conflict", "The approved predecessor is absent")
        if inspection is not None:
            if inspection.container_id is None:
                raise ConfigurationObservationUnknown()
            attempt.old_container_id = inspection.container_id
            _require_node_owner(inspection.labels, labels, "container")
            _require_node_material_evidence(inspection.labels)
            _require_node_network(inspection, network_name)
            _require_node_container_authority(inspection, authority_delivery, self.client)
            same_installation = (_fingerprint_matches(inspection.labels, labels)
                and (attempt.correlation is None or inspection.labels.get(
                    f"{_LABEL_PREFIX}.configuration.selection") == attempt.selection_fingerprint))
            if predecessor is not None:
                if configuration_predecessor is not None:
                    prior = configuration_predecessor.previous
                    prior_instances = configuration_predecessor.previous_instances
                else:
                    prior = replace(material, reference=predecessor.prior_reference,
                        product=replace(material.product, identity=predecessor.prior_reference.identity,
                            image=replace(material.product.image, digest=predecessor.prior_image_digest)))
                    prior_instances = request.configuration_instances
                fileless = first_binding and prior_instances is None
                prior_selection = None if fileless else configuration_invocation_selection_fingerprint(prior_instances)
                prior_labels = _node_labels(request, prior)
                if first_binding:
                    if not fileless:
                        prior_labels[f"{_LABEL_PREFIX}.configuration.selection"] = prior_selection
                    _require_node_container_correlation(inspection, prior_labels, network_name,
                        allow_prior_plan=True, allow_prior_graph=True)
                    if inspection.name != container_name or same_installation:
                        raise ConfigurationMaterialConflict()
                stable_labels = ("product", "descriptor", "image", "fingerprint", "material-profile")
                if (not inspection.running
                        or inspection.labels.get(f"{_LABEL_PREFIX}.configuration.selection") != prior_selection
                        or _container_incarnation_fingerprint(inspection.container_id)
                        != predecessor.current_realization_fingerprint or any(
                            inspection.labels.get(f"{_LABEL_PREFIX}.{key}") != prior_labels[f"{_LABEL_PREFIX}.{key}"]
                            for key in stable_labels)):
                    raise _DockerInterpreterPreconditionError("docker.replacement-predecessor-conflict",
                        "The installed container does not match the approved predecessor")
                prior_reference = prior.product.image.execution_reference
                prior_image = self.client.inspect_image(prior_reference)
                if (prior_image is None or prior_image.image_id != inspection.image_id
                        or not matches_image_reference(prior_reference, prior_image.repo_digests)):
                    raise _DockerInterpreterPreconditionError("docker.container-image-conflict",
                        "The installed image does not match the approved predecessor")
                retained_mounts = () if fileless else retained_configuration_mounts(
                    self.client, prior, prior_instances, inspection.container_id)
                if first_binding:
                    _require_first_binding_mounts(inspection, retained_mounts)
            elif not reconcile:
                _require_node_container_correlation(inspection, labels, network_name)
            elif request.authority_deliveries and not same_installation:
                # Neither labels nor a new allocation supplies the missing pinned
                # prior authority declaration needed to replace a privileged node.
                raise _DockerInterpreterUnsupportedAuthorityError("docker.runtime-authority-change-unsupported")

        secrets = _resolve_product_secret_deliveries(material, request,
            self.authorized_secret_resolver, self.secret_resolver)
        verify_prior_recipient = predecessor is not None and (
            attempt.secret_correlation is not None or configuration_predecessor is not None)
        if verify_prior_recipient:
            prior_secrets = (secrets if prior.secret_selections == material.secret_selections
                else _resolve_product_secret_deliveries(prior, request, self.authorized_secret_resolver, None))
            prior_uid = self._preflight_secret_files(request, prior, prior_secrets, prior_image)
            self._verify_secret_recipient(request, prior, prior_secrets, prior_uid, prior_image, inspection.container_id)
        if configuration_predecessor is not None and material.product.runtime_contract.retained_data_mounts:
            if prior.product.runtime_contract.retained_data_mounts != material.product.runtime_contract.retained_data_mounts:
                raise _DockerInterpreterPreconditionError("docker.retained-data-conflict", "Retained data declarations changed")
            retained_data = self._retained_data_witness(request, prior, inspection.container_id,
                retained_mounts, prior_secrets, prior_uid)
        auth_config = _image_pull_auth_config(material, request,
            self.authorized_secret_resolver, self.image_pull_credentials)
        admitted_image = self._admit_start_node_image(material, auth_config)
        owner_uid = self._preflight_secret_files(request, material, secrets, admitted_image)
        attempt.file_owner_uid = owner_uid if secrets.files else None
        attempt.phase = "network"
        runtime_labels = _runtime_labels(request, material.runtime_id)
        network = self.client.inspect_network(network_name)
        if network is None:
            if first_binding:
                raise _DockerInterpreterPreconditionError(
                    "docker.replacement-predecessor-conflict", "The approved runtime network is absent")
            self.client.create_network(name=network_name, labels=runtime_labels)
        else:
            _require_runtime_owner(network.labels, runtime_labels, "network")

        if configuration_predecessor is not None:
            mounts = stage_configuration(self.client, request, attempt, retained_mounts=retained_mounts)
        elif retained_mounts is not None:
            mounts = retained_mounts
        elif attempt.correlation is not None:
            mounts = stage_configuration(self.client, request, attempt)
        else:
            mounts = tuple(DockerSdkConfigurationMount(artifact,
                _volume_name(request, material.node_id, artifact.artifact_id))
                for artifact in material.product.runtime_contract.configuration_artifacts)
        if inspection is not None and same_installation:
            attempt.container_id = inspection.container_id
            attempt.secret_staged_indices = list(range(len(secrets.files)))
            _require_start_node_container(inspection, labels=labels, admitted_image=admitted_image,
                network_name=network_name, require_running=False,
                allow_prior_plan=reconcile, allow_prior_graph=reconcile)
            attempt.phase = "installed-verification"
            installed_configuration_matches(self.client, attempt.container_id, mounts)
            if not inspection.running:
                attempt.phase = "container-start"
                self.client.start_container(attempt.container_id)
                attempt.action = "started"
            else:
                attempt.action = "reused"
        else:
            attempt.phase = "container-preparation"
            prepared = self._prepare_node_container(request, material, labels, secrets,
                owner_uid=owner_uid, configuration_mounts=mounts if attempt.correlation is not None else None,
                attempt=attempt, require_retained_data=retained_data is not None)
            mounts = prepared.configuration_mounts
            if inspection is not None:
                # Fresh exact-ID evidence must still equal the admitted old
                # container before its destructive call; never remove by name.
                if predecessor is not None:
                    if not fileless:
                        retained_configuration_mounts(self.client, prior, prior_instances, inspection.container_id)
                    if verify_prior_recipient:
                        self._verify_secret_recipient(request, prior, prior_secrets, prior_uid, prior_image, inspection.container_id)
                if retained_data is not None and self._retained_data_witness(
                        request, prior, inspection.container_id, retained_mounts, prior_secrets, prior_uid) != retained_data:
                    raise ConfigurationObservationUnknown()
                current = self.client.inspect_container(inspection.container_id)
                if current != inspection:
                    raise ConfigurationObservationUnknown()
                attempt.phase = "container-remove"
                self.client.remove_container(inspection.container_id)
                if self.client.inspect_container(inspection.container_id) is not None:
                    raise ConfigurationObservationUnknown()
                attempt.old_removed = True
            attempt.phase = "container-create"
            attempt.unknown_created_resource = True
            identity = self.client.create_container(
                name=container_name, image=material.product.image.execution_reference,
                environment=prepared.environment, labels=labels, volumes=prepared.volumes,
                configuration_mounts=prepared.configuration_mounts, secret_mounts=prepared.secret_mounts,
                bind_mounts=authority_delivery.mounts,
                supplementary_groups=authority_delivery.supplementary_groups,
                port_bindings=(), network=network_name, aliases=(material.node_id,))
            if type(identity) is not str or re.fullmatch(r"[0-9a-f]{64}", identity) is None:
                raise ConfigurationObservationUnknown()
            attempt.container_id = identity
            attempt.unknown_created_resource = False
            if retained_data is not None:
                attempt.phase = "installed-verification"
                if self._retained_data_witness(request, material, identity, mounts, secrets, owner_uid) != retained_data:
                    raise ConfigurationObservationUnknown()
            attempt.phase = "container-start"
            self.client.start_container(identity)
            attempt.action = "created" if inspection is None else "recreated"

        attempt.phase = "installed-verification"
        observed = self.client.inspect_container(attempt.container_id)
        if observed is None or observed.container_id != attempt.container_id:
            raise ConfigurationObservationUnknown()
        _require_start_node_container(observed, labels=labels, admitted_image=admitted_image,
            network_name=network_name, require_running=True,
            allow_prior_plan=reconcile, allow_prior_graph=reconcile)
        _require_node_container_authority(observed, authority_delivery, self.client, final=True)
        if first_binding:
            if observed.name != container_name or not attempt.old_removed:
                raise ConfigurationObservationUnknown()
            _require_first_binding_mounts(observed, mounts)
        if retained_data is not None and self._retained_data_witness(
                request, material, attempt.container_id, mounts, secrets, owner_uid) != retained_data:
            raise ConfigurationObservationUnknown()
        installed_configuration_matches(self.client, attempt.container_id, mounts)
        if attempt.secret_correlation is not None or configuration_predecessor is not None:
            self._verify_secret_recipient(request, material, secrets, owner_uid, admitted_image, attempt.container_id)
        private_host = _private_host_for_runtime(request, material, observed)
        if len(private_host) > max(64, len(material.node_id)):
            raise ConfigurationObservationUnknown()
        observations = runtime_endpoint_observations(subject_id=material.node_id,
            graph_id=request.source.desired_graph_id, private_host=private_host,
            provider_ports=ports, published_ports=verify_published_ports((), observed.published_ports))
        receipts = secret_installation_evidence(attempt)
        if attempt.correlation is not None:
            receipts["configuration_installation_receipt"] = _installation_receipt(attempt).descriptor()
        return attempt.result(EffectResultKind.SUCCEEDED, observations=observations, extra={**common, **receipts})

    def _reconcile_runtime(self, request: RuntimeEffectRequest) -> RuntimeEffectResult:
        runtime_id = _runtime_target(request.operation)
        network_name = _network_name(request, runtime_id)
        labels = _runtime_labels(request, runtime_id)
        inspection = self.client.inspect_network(network_name)
        if inspection is None:
            self.client.create_network(name=network_name, labels=labels)
            action = "created"
        else:
            _require_runtime_owner(inspection.labels, labels, "network")
            action = "reused"
        return RuntimeEffectResult.succeeded(
            request.effect_id,
            evidence={
                "action": action,
                "runtime_id": runtime_id,
                "network": network_name,
            },
        )

    def _start_runtime(self, request: RuntimeEffectRequest) -> RuntimeEffectResult:
        runtime_id = _runtime_target(request.operation)
        network_name = _network_name(request, runtime_id)
        labels = _runtime_labels(request, runtime_id)
        inspection = self.client.inspect_network(network_name)
        if inspection is None:
            self.client.create_network(name=network_name, labels=labels)
            action = "created"
        else:
            _require_owned(inspection.labels, labels, "network")
            action = "reused"
        return RuntimeEffectResult.succeeded(
            request.effect_id,
            evidence={
                "action": action,
                "runtime_id": runtime_id,
                "network": network_name,
            },
        )

    def _stop_runtime(self, request: RuntimeEffectRequest) -> RuntimeEffectResult:
        runtime_id = _runtime_target(request.operation)
        network_name = _network_name(request, runtime_id)
        labels = _runtime_labels(request, runtime_id)
        inspection = self.client.inspect_network(network_name)
        if inspection is not None:
            _require_runtime_owner(inspection.labels, labels, "network")
        return RuntimeEffectResult.succeeded(
            request.effect_id,
            evidence={
                "action": "logical-stop",
                "runtime_id": runtime_id,
                "network": network_name,
            },
        )

    def _remove_runtime(self, request: RuntimeEffectRequest) -> RuntimeEffectResult:
        runtime_id = _runtime_target(request.operation)
        network_name = _network_name(request, runtime_id)
        labels = _runtime_labels(request, runtime_id)
        inspection = self.client.inspect_network(network_name)
        if inspection is None:
            action = "absent"
        else:
            _require_runtime_owner(inspection.labels, labels, "network")
            self.client.remove_network(network_name)
            action = "removed"
        return RuntimeEffectResult.succeeded(
            request.effect_id,
            evidence={
                "action": action,
                "runtime_id": runtime_id,
                "network": network_name,
            },
        )

    def _start_node(self, request: RuntimeEffectRequest) -> RuntimeEffectResult:
        material = _single_product(request)
        authority_delivery = _authority_delivery_material(request, self.client)
        container_name = _container_name(request, material.node_id)
        labels = _node_labels(request, material)
        network_name = _network_name(request, material.runtime_id)
        inspection = _start_node_provider_call(
            _StartNodePhase.CONTAINER_CREATE,
            lambda: self.client.inspect_container(container_name),
            suboperation=_ContainerCreateSuboperation.INSPECTION,
        )
        if inspection is not None:
            _require_node_container_correlation(inspection, labels, network_name)
            _require_node_container_authority(inspection, authority_delivery, self.client)
        secrets = _resolve_product_secret_deliveries(
            material,
            request,
            self.authorized_secret_resolver,
            self.secret_resolver,
        )
        auth_config = _image_pull_auth_config(
            material,
            request,
            self.authorized_secret_resolver,
            self.image_pull_credentials,
        )
        admitted_image = self._admit_start_node_image(material, auth_config)
        owner_uid = self._preflight_secret_files(request, material, secrets, admitted_image)
        runtime_id = material.runtime_id
        network_name = _network_name(request, runtime_id)
        runtime_labels = _runtime_labels(request, runtime_id)
        network = _start_node_provider_call(
            _StartNodePhase.NETWORK,
            lambda: self.client.inspect_network(network_name),
        )
        if network is None:
            _start_node_provider_call(
                _StartNodePhase.NETWORK,
                lambda: self.client.create_network(
                    name=network_name,
                    labels=runtime_labels,
                ),
            )
        else:
            _require_runtime_owner(network.labels, runtime_labels, "network")

        # Only a new, ordinary mount-free installation can establish the
        # zero-file predecessor. Never infer a creation from a later lookup.
        contract = material.product.runtime_contract
        ordinary = not (contract.configuration_artifacts or contract.secret_deliveries
                        or contract.retained_data_mounts or request.authority_deliveries)
        created_id = None
        if inspection is None:
            create_material = _start_node_provider_call(
                _StartNodePhase.CONFIGURATION,
                lambda: self._prepare_node_container(
                    request,
                    material,
                    labels,
                    secrets,
                    owner_uid=owner_uid,
                ),
            )
            identity = _start_node_provider_call(
                _StartNodePhase.CONTAINER_CREATE,
                lambda: self.client.create_container(
                    name=container_name,
                    image=material.product.image.execution_reference,
                    environment=create_material.environment,
                    labels=labels,
                    volumes=create_material.volumes,
                    configuration_mounts=create_material.configuration_mounts,
                    secret_mounts=create_material.secret_mounts,
                    bind_mounts=authority_delivery.mounts,
                    supplementary_groups=authority_delivery.supplementary_groups,
                    port_bindings=(),
                    network=network_name,
                    aliases=(material.node_id,),
                ),
            )
            if ordinary:
                if not _is_docker_identity(identity):
                    raise _DockerStartNodeUncertainError(_StartNodePhase.CONTAINER_CREATE)
                created_id = identity
            _start_node_provider_call(
                _StartNodePhase.CONTAINER_START,
                lambda: self.client.start_container(created_id or container_name),
            )
            action = "created"
        else:
            _require_start_node_container(
                inspection,
                labels=labels,
                admitted_image=admitted_image,
                network_name=network_name,
                require_running=False,
            )
            if inspection.running:
                action = "reused"
            else:
                _start_node_provider_call(
                    _StartNodePhase.CONTAINER_START,
                    lambda: self.client.start_container(container_name),
                )
                action = "started"

        observed = _start_node_provider_call(
            _StartNodePhase.FINAL_INSPECT,
            lambda: self.client.inspect_container(container_name),
        )
        # The logical name must still resolve to the exact object returned by
        # create. A matching image and labels alone cannot establish this.
        if observed is None or (created_id is not None and (
                observed.container_id != created_id or observed.name != container_name)):
            raise _DockerStartNodeUncertainError(_StartNodePhase.FINAL_INSPECT)
        _require_start_node_container(
            observed,
            labels=labels,
            admitted_image=admitted_image,
            network_name=network_name,
            require_running=True,
        )
        _require_node_container_authority(observed, authority_delivery, self.client, final=True)
        published = observed.published_ports
        private_host = _private_host_for_runtime(request, material, observed)
        port_bindings = _private_provider_ports(material)
        observations = runtime_endpoint_observations(
            subject_id=material.node_id,
            graph_id=request.source.desired_graph_id,
            private_host=private_host,
            provider_ports=port_bindings,
            published_ports=verify_published_ports((), published),
        )
        evidence: dict[str, object] = {
            "action": action,
            "node_id": material.node_id,
            "runtime_id": runtime_id,
            "container": container_name,
            "network": network_name,
            "image": material.product.image.execution_reference,
        }
        # Image-declared volumes may exist on a valid ordinary start. Only
        # positive absence can qualify this installation for the fileless path.
        if created_id is not None and request.authority_ref is not None and observed.volume_mounts == ():
            evidence["node_installation_receipt"] = {
                "profile": "node-installation-receipt.v1",
                "request_fingerprint": runtime_effect_intent_fingerprint(runtime_effect_intent_for_request(request)),
                "current_realization_fingerprint": _container_incarnation_fingerprint(created_id),
            }
        return RuntimeEffectResult.succeeded(request.effect_id, evidence=evidence, observations=observations)

    def _admit_start_node_image(
        self,
        material: RuntimeProductMaterial,
        auth_config: DockerRegistryAuthConfig | None,
    ) -> DockerSdkImageInspection:
        reference = material.product.image.execution_reference
        inspection = _start_node_provider_call(
            _StartNodePhase.IMAGE_AVAILABILITY,
            lambda: self.client.inspect_image(reference),
        )
        if inspection is None:
            _start_node_provider_call(
                _StartNodePhase.IMAGE_AVAILABILITY,
                lambda: self.client.pull_image(reference, auth_config=auth_config),
            )
            inspection = _start_node_provider_call(
                _StartNodePhase.IMAGE_AVAILABILITY,
                lambda: self.client.inspect_image(reference),
            )
        if inspection is None or not matches_image_reference(reference, inspection.repo_digests):
            raise _DockerInterpreterPreconditionError(
                "docker.image-reference-conflict",
                "Docker image does not match the declared immutable reference",
            )
        return inspection

    def _reconcile_node(self, request: RuntimeEffectRequest) -> RuntimeEffectResult:
        material = _single_product(request)
        authority_delivery = _authority_delivery_material(request, self.client)
        container_name = _container_name(request, material.node_id)
        labels = _node_labels(request, material)
        network_name = _network_name(request, material.runtime_id)
        inspection = self.client.inspect_container(container_name)
        if inspection is not None:
            _require_node_owner(inspection.labels, labels, "container")
            _require_node_material_evidence(inspection.labels)
            _require_node_network(inspection, network_name)
            _require_node_container_authority(inspection, authority_delivery, self.client)
            if request.authority_deliveries and not _fingerprint_matches(inspection.labels, labels):
                # There is no pinned prior declaration in this request. Mounts
                # and labels cannot establish approval for replacing it.
                raise _DockerInterpreterUnsupportedAuthorityError(
                    "docker.runtime-authority-change-unsupported"
                )
            if _fingerprint_matches(inspection.labels, labels):
                _require_node_container_correlation(
                    inspection, labels, network_name,
                    allow_prior_plan=True, allow_prior_graph=True,
                )
        secrets = _resolve_product_secret_deliveries(
            material,
            request,
            self.authorized_secret_resolver,
            self.secret_resolver,
        )
        auth_config = _image_pull_auth_config(
            material,
            request,
            self.authorized_secret_resolver,
            self.image_pull_credentials,
        )
        admitted_image = self._admit_start_node_image(material, auth_config)
        owner_uid = self._preflight_secret_files(request, material, secrets, admitted_image)
        runtime_id = material.runtime_id
        network_name = _network_name(request, runtime_id)
        runtime_labels = _runtime_labels(request, runtime_id)
        network = self.client.inspect_network(network_name)
        if network is None:
            self.client.create_network(name=network_name, labels=runtime_labels)
        else:
            _require_runtime_owner(network.labels, runtime_labels, "network")

        if inspection is None:
            self._create_node_container(
                request,
                material,
                container_name,
                labels,
                secrets,
                authority_delivery,
                owner_uid=owner_uid,
            )
            action = "created"
        elif _fingerprint_matches(inspection.labels, labels):
            _require_start_node_container(
                inspection, labels=labels, admitted_image=admitted_image,
                network_name=network_name, require_running=False,
                allow_prior_plan=True, allow_prior_graph=True,
            )
            if inspection.running:
                action = "reused"
            else:
                self.client.start_container(container_name)
                action = "started"
        else:
            _require_node_owner(inspection.labels, labels, "container")
            self.client.remove_container(container_name)
            self._create_node_container(
                request,
                material,
                container_name,
                labels,
                secrets,
                authority_delivery,
                owner_uid=owner_uid,
            )
            action = "recreated"

        observed = self.client.inspect_container(container_name)
        if observed is None:
            raise _DockerStartNodeUncertainError(_StartNodePhase.FINAL_INSPECT)
        _require_start_node_container(
            observed, labels=labels, admitted_image=admitted_image,
            network_name=network_name, require_running=True,
            allow_prior_plan=True, allow_prior_graph=True,
        )
        _require_node_container_authority(observed, authority_delivery, self.client, final=True)
        published = observed.published_ports
        private_host = _private_host_for_runtime(request, material, observed)
        observations = runtime_endpoint_observations(
            subject_id=material.node_id,
            graph_id=request.source.desired_graph_id,
            private_host=private_host,
            provider_ports=_private_provider_ports(material),
            published_ports=verify_published_ports((), published),
        )
        return RuntimeEffectResult.succeeded(
            request.effect_id,
            evidence={
                "action": action,
                "node_id": material.node_id,
                "runtime_id": runtime_id,
                "container": container_name,
                "network": network_name,
                "image": material.product.image.execution_reference,
            },
            observations=observations,
        )

    def _wait_for_healthy(
        self,
        request: RuntimeEffectRequest,
        *,
        endpoints=None,
        invocations=None,
        http_samples=False,
        http_sample_route=None,
    ) -> RuntimeEffectResult:
        material = _single_product(request)
        checks = material.product.runtime_contract.verification.checks
        if not checks:
            return RuntimeEffectResult.succeeded(
                request.effect_id,
                evidence={
                    "action": "no-verification-contract",
                    "node_id": material.node_id,
                },
            )
        if endpoints is None and not http_samples:
            endpoints = {
                observation.socket_name: observation
                for observation in self._runtime_private_endpoint_observations(request, material)
            }
        completed: list[dict[str, object]] = []
        observations: list[VerificationCompleted] = []
        for check in checks:
            endpoint = None if http_samples else endpoints.get(check.provider_socket)
            if endpoint is None and not http_samples:
                return _failed(
                    request,
                    "docker.health-endpoint-missing",
                    "health check provider socket has no runtime endpoint",
                )
            if not http_samples and not isinstance(endpoint.address, LiteralEndpointMaterial):
                return _failed(
                    request,
                    "docker.health-endpoint-unresolved",
                    "health endpoint is not literal runtime material",
                )
            if not isinstance(check, (HttpCheck, PostgresQueryCheck)):
                return _unsupported(request, "docker.health-check-unsupported")
            if http_samples and type(check) is not HttpCheck:
                return _unsupported(request, "docker.http-sample-check-unsupported")
            child = None
            if invocations is not None:
                child = invocations.for_check(check.check_id)
                control_errors(child, required=True)
                if (child.control_error is not invocations.control_error
                        or (not http_samples and not hasattr(child, "credential_grant"))
                        or (http_samples and not callable(getattr(child, "prepare_http_sample", None)))):
                    raise InvocationPortError("ordinary verification child port is invalid")
            if http_samples:
                result = self.http_sample_executor.execute(request, check, child, acquired=http_sample_route)
            elif isinstance(check, HttpCheck):
                result = invoke(child, "ordinary-verification-check",
                    lambda: self._execute_http_health_check(material, request, check, endpoint))
            elif isinstance(check, PostgresQueryCheck):
                result = self._execute_postgres_health_check(
                    material,
                    request,
                    check,
                    endpoint,
                    invocations=child,
                )
            if isinstance(result, VerificationUnsupported):
                return _unsupported(request, "docker.health-check-unsupported")
            if not isinstance(result, VerificationCompleted):
                return _failed(
                    request,
                    "docker.health-result-malformed",
                    "health verification returned malformed result",
                )
            if isinstance(check, HttpCheck):
                observations.append(result)
            else:
                completed.append(result.descriptor())
            if result.outcome is not VerificationOutcome.PASSED:
                details = {} if not completed else {"checks": completed}
                return RuntimeEffectResult.failed(
                    request.effect_id,
                    RuntimeEffectFailure(
                        "docker.health-check-failed",
                        "health verification did not pass",
                        details,
                    ),
                    observations=tuple(observations),
                )
        evidence: dict[str, object] = {
            "action": "verified-healthy",
            "node_id": material.node_id,
        }
        if completed:
            evidence["checks"] = completed
        return RuntimeEffectResult.succeeded(
            request.effect_id,
            evidence=evidence,
            observations=tuple(observations),
        )

    def _execute_http_health_check(
        self,
        material: RuntimeProductMaterial,
        request: RuntimeEffectRequest,
        check: HttpCheck,
        endpoint,
    ):
        if endpoint.context is EndpointContext.RUNTIME_PRIVATE:
            return self._execute_runtime_private_http_health_check(
                material,
                request,
                check,
                endpoint,
            )
        single_attempt = replace(
            check,
            policy=replace(check.policy, maximum_attempts=1),
        )
        policy = ProbeAddressPolicy(
            runtime_private_authorities=frozenset((endpoint.address.value,)),
        )
        interpreter = HttpVerificationInterpreter(
            policy,
            transport=self.http_transport,
        )
        result = None
        for attempt in verification_attempts(check.policy):
            result = interpreter.execute(
                VerificationCheckMaterial(
                    material.node_id,
                    request.source.desired_graph_id,
                    single_attempt,
                    endpoint,
                )
            )
            if (
                isinstance(result, VerificationCompleted)
                and result.outcome is VerificationOutcome.PASSED
            ):
                return replace(result, attempts=attempt)
        assert result is not None
        if isinstance(result, VerificationCompleted):
            return replace(result, attempts=check.policy.maximum_attempts)
        return result

    def _execute_runtime_private_http_health_check(
        self,
        material: RuntimeProductMaterial,
        request: RuntimeEffectRequest,
        check: HttpCheck,
        endpoint,
    ):
        materialized = VerificationCheckMaterial(
            material.node_id,
            request.source.desired_graph_id,
            check,
            endpoint,
        )
        result = None
        for attempt in verification_attempts(check.policy):
            probe = self.client.run_http_probe(
                network=_network_name(request, material.runtime_id),
                url=endpoint.address.value + check.path,
                timeout_seconds=check.policy.timeout_seconds,
                maximum_response_bytes=check.policy.maximum_evidence_bytes,
                expected_body_sha256=check.expected_body_sha256,
            )
            evidence = (
                None
                if probe.classification != "completed"
                or probe.status_code is None
                else HttpVerificationEvidence(
                    probe.status_code,
                    probe.response_size,
                    check.expected_body_sha256,
                    probe.body_sha256_matches,
                )
            )
            if probe.classification == "timed-out":
                outcome = VerificationOutcome.TIMED_OUT
            elif probe.classification == "response-rejected":
                outcome = VerificationOutcome.REJECTED
            elif probe.classification == "response-oversized":
                outcome = VerificationOutcome.MALFORMED
            elif probe.classification != "completed" or probe.status_code is None:
                outcome = VerificationOutcome.FAILED
            elif (
                probe.status_code in check.expected_statuses
                and (
                    check.expected_body_sha256 is None
                    or probe.body_sha256_matches is True
                )
            ):
                outcome = VerificationOutcome.PASSED
            else:
                outcome = VerificationOutcome.FAILED
            result = VerificationCompleted(
                verification_identity(materialized),
                VerificationCapability.HTTP,
                outcome,
                attempt,
                evidence,
            )
            if result.outcome is VerificationOutcome.PASSED:
                return result
        assert result is not None
        return replace(result, attempts=check.policy.maximum_attempts)

    def _execute_postgres_health_check(
        self,
        material: RuntimeProductMaterial,
        request: RuntimeEffectRequest,
        check: PostgresQueryCheck,
        endpoint,
        *,
        invocations=None,
    ):
        policy = ProbeAddressPolicy(
            runtime_private_authorities=frozenset((endpoint.address.value,)),
        )
        interpreter = PostgresVerificationInterpreter(
            policy,
            transport=self.postgres_transport,
            credential_resolver=(
                None
                if self.authorized_secret_resolver is not None
                else self.secret_resolver
            ),
            authorized_credential_resolver=self.authorized_secret_resolver,
            credential_grant=(invocations.credential_grant if invocations is not None else _optional_secret_resolution_grant(
                request,
                None
                if check.authentication is None
                else check.authentication.password_reference,
                SecretUseIntent.POSTGRES_PASSWORD,
            )),
        )
        return interpreter.execute(
            VerificationCheckMaterial(
                material.node_id,
                request.source.desired_graph_id,
                check,
                endpoint,
            ),
            invocations=invocations,
        )

    def _runtime_private_endpoint_observations(
        self,
        request: RuntimeEffectRequest,
        material: RuntimeProductMaterial,
    ):
        private_host = material.node_id
        inspection = self._owned_container_inspection(request, material)
        if inspection is not None:
            private_host = _private_host_for_runtime(request, material, inspection)
        return runtime_endpoint_observations(
            subject_id=material.node_id,
            graph_id=request.source.desired_graph_id,
            private_host=private_host,
            provider_ports=_private_provider_ports(material),
            published_ports=(),
        )

    def _owned_container_inspection(
        self,
        request: RuntimeEffectRequest,
        material: RuntimeProductMaterial,
    ):
        container_name = _container_name(request, material.node_id)
        labels = _node_labels(request, material)
        inspection = self.client.inspect_container(container_name)
        if inspection is not None:
            _require_owned(inspection.labels, labels, "container")
            # Health lookup retains graph correlation even though material
            # equality no longer includes that authored coordinate.
            if any(inspection.labels.get(key) != labels[key] for key in (
                f"{_LABEL_PREFIX}.material-profile", f"{_LABEL_PREFIX}.desired-graph",
            )):
                raise _DockerInterpreterPreconditionError(
                    "docker.container-ownership-conflict",
                    "Docker container is not owned by this runtime effect",
                )
        return inspection

    def _verify_secret_recipient(self, request, material, secrets, owner_uid, image, container_id):
        mounts = tuple(DockerSdkSecretMount(secret.target_path,
            _secret_volume_name(request, material.node_id, secret, owner_uid=owner_uid))
            for secret in secrets.files)
        expected_environment = secrets.environment
        if request.configuration_predecessor is not None:
            expected_environment = _container_environment(
                {binding.name: binding.value for binding in material.public_environment},
                {binding.name: binding.value for binding in material.socket_environment}, secrets.environment)
        self.client.verify_secret_recipient(container_id,
            expected_environment=expected_environment, mounts=mounts, expected_files=secrets.files,
            admitted_image=image, owner_uid=owner_uid if secrets.files else None)

    def _preflight_secret_files(
        self,
        request: RuntimeEffectRequest,
        material: RuntimeProductMaterial,
        secrets: ResolvedSecretDeliveries,
        admitted_image: DockerSdkImageInspection,
    ) -> int:
        if not secrets.files:
            return 0
        try:
            owner_uid = admitted_image.secret_file_owner_uid()
        except ValueError:
            raise _DockerInterpreterPreconditionError(
                "docker.secret-recipient-unsupported",
                "secret file requires a supported numeric image user",
            ) from None
        labels = _node_labels(request, material)
        container = self.client.inspect_container(_container_name(request, material.node_id))
        replacing = (container is not None and isinstance(request.operation, ReconcileNode)
                     and not _fingerprint_matches(container.labels, labels))
        if container is not None:
            _require_node_owner(container.labels, labels, "container")
            if (not replacing and (container.image_id != admitted_image.image_id
                    or container.configured_user != admitted_image.configured_user)):
                raise _DockerInterpreterPreconditionError(
                    "docker.secret-recipient-conflict",
                    "existing container does not match the admitted secret recipient",
                )
        # Inspect all existing secret resources before any configuration or
        # retained-data preparation. Observation helpers are readonly effects.
        for secret in secrets.files:
            volume_name = _secret_volume_name(request, material.node_id, secret, owner_uid=owner_uid)
            volume = self.client.inspect_volume(volume_name)
            if volume is not None:
                _require_node_owner(volume.labels, {
                    **labels,
                    f"{_LABEL_PREFIX}.volume.kind": "secret-file",
                    f"{_LABEL_PREFIX}.secret.target": secret.target_path,
                    f"{_LABEL_PREFIX}.secret.reference": secret.reference.reference_id,
                }, "secret volume")
                _require_selected_secret_identity(volume.labels, request, material.node_id, secret, owner_uid)
                self._require_secret_file(volume_name, secret, owner_uid)
            elif container is not None and not replacing:
                raise _DockerInterpreterPreconditionError(
                    "docker.secret-material-conflict",
                    "existing container secret material is missing",
                )
            if container is not None and not replacing:
                expected = DockerSdkSecretMount(secret.target_path, volume_name)
                if container.readonly_secret_mounts.count(expected) != 1:
                    raise _DockerInterpreterPreconditionError(
                        "docker.secret-mount-conflict",
                        "existing container secret mount does not match the approved delivery",
                    )
        return owner_uid

    def _require_secret_file(
        self, volume_name: str, secret: SecretFileRuntimeMaterial, owner_uid: int,
    ) -> None:
        try:
            observed = self.client.inspect_secret_file(volume_name)
        except DockerSdkSecretFileEvidenceError:
            raise _DockerInterpreterPreconditionError(
                "docker.secret-material-conflict",
                "owned secret file evidence is invalid",
            ) from None
        if (observed is None or not observed.regular_file or observed.uid != owner_uid
                or observed.mode != int(secret.file_mode.value, 8)
                or observed.content_digest != _secret_value_digest(secret)):
            raise _DockerInterpreterPreconditionError(
                "docker.secret-material-conflict",
                "owned secret file does not match approved material and recipient",
            )

    def _create_node_container(
        self,
        request: RuntimeEffectRequest,
        material: RuntimeProductMaterial,
        container_name: str,
        labels: Mapping[str, str],
        secrets: ResolvedSecretDeliveries,
        authority_delivery: _AuthorityDeliveryMaterial,
        *,
        owner_uid: int,
    ) -> None:
        create_material = self._prepare_node_container(
            request,
            material,
            labels,
            secrets,
            owner_uid=owner_uid,
        )
        self.client.run_container(
            name=container_name,
            image=material.product.image.execution_reference,
            network=_network_name(request, material.runtime_id),
            aliases=(material.node_id,),
            environment=create_material.environment,
            labels=labels,
            volumes=create_material.volumes,
            configuration_mounts=create_material.configuration_mounts,
            secret_mounts=create_material.secret_mounts,
            bind_mounts=authority_delivery.mounts,
            supplementary_groups=authority_delivery.supplementary_groups,
            port_bindings=(),
        )

    def _retained_data_witness(self, request, material, identity, configuration_mounts, secrets, owner_uid):
        """Read only: joint volume evidence and the complete effective mount set."""
        declarations = material.product.runtime_contract.retained_data_mounts
        volumes = {_volume_name(request, material.node_id, mount.resource_id): mount.target_path
                   for mount in declarations}
        if len(volumes) != len(declarations):
            raise _DockerInterpreterPreconditionError("docker.retained-data-conflict", "Retained data is ambiguous")
        expected = [(name, target, False) for name, target in volumes.items()]
        expected.extend((mount.volume_name, mount.artifact.target_path, True) for mount in configuration_mounts)
        expected.extend((_secret_volume_name(request, material.node_id, secret, owner_uid=owner_uid),
                         secret.target_path, True) for secret in secrets.files)
        container = self.client.inspect_container(identity)
        if container is None or container.container_id != identity or container.volume_mounts is None:
            raise ConfigurationObservationUnknown()
        actual = [(mount.volume_name, mount.target_path, mount.read_only) for mount in container.volume_mounts]
        if (sorted(actual) != sorted(expected) or any(
                mount.root_mounted is not True for mount in container.volume_mounts
                if mount.volume_name in volumes and mount.target_path == volumes[mount.volume_name])):
            raise _DockerInterpreterPreconditionError("docker.retained-data-mount-conflict", "Retained data mounts do not match")
        witnesses = []
        for name in sorted(volumes):
            volume = self.client.inspect_configuration_volume(name)
            if volume is None:
                raise _DockerInterpreterPreconditionError("docker.retained-data-missing", "Retained data is unavailable")
            _require_node_owner(volume.labels, _node_labels(request, material), "retained volume")
            if not volume.local_storage or volume.labels.get(f"{_LABEL_PREFIX}.volume.kind") != "retained-data":
                raise _DockerInterpreterPreconditionError("docker.retained-data-conflict", "Retained data ownership is unavailable")
            try:
                if datetime.fromisoformat(volume.created_at.replace("Z", "+00:00")).tzinfo is None:
                    raise ValueError
            except ValueError:
                raise ConfigurationObservationUnknown() from None
            witnesses.append(volume)
        return tuple(witnesses)

    def _prepare_node_container(
        self,
        request: RuntimeEffectRequest,
        material: RuntimeProductMaterial,
        labels: Mapping[str, str],
        secrets: ResolvedSecretDeliveries,
        *,
        owner_uid: int = 0,
        configuration_mounts: tuple[DockerSdkConfigurationMount, ...] | None = None,
        attempt: ConfigurationAttempt | None = None,
        require_retained_data: bool = False,
    ) -> _NodeContainerCreateMaterial:
        contract = material.product.runtime_contract
        retained_volumes = {
            _volume_name(request, material.node_id, mount.resource_id): mount.target_path
            for mount in contract.retained_data_mounts
        }
        prepared_configuration_mounts = list(configuration_mounts or ())
        for artifact in (() if configuration_mounts is not None else contract.configuration_artifacts):
            volume_name = _volume_name(request, material.node_id, artifact.artifact_id)
            volume_labels = {
                **labels,
                f"{_LABEL_PREFIX}.volume.kind": "configuration",
                f"{_LABEL_PREFIX}.artifact": artifact.artifact_id,
                f"{_LABEL_PREFIX}.artifact.digest": artifact.content_digest,
            }
            inspection = self.client.inspect_volume(volume_name)
            if inspection is None:
                self.client.create_volume(name=volume_name, labels=volume_labels)
                self.client.materialize_configuration_artifact(volume_name, artifact)
                digest = self.client.configuration_artifact_digest(volume_name)
            else:
                _require_node_owner(
                    inspection.labels,
                    volume_labels,
                    "configuration volume",
                )
                digest = self.client.configuration_artifact_digest(volume_name)
                if digest is None:
                    self.client.materialize_configuration_artifact(volume_name, artifact)
                    digest = self.client.configuration_artifact_digest(volume_name)
            if digest != artifact.content_digest:
                raise _DockerInterpreterPreconditionError(
                    "docker.configuration-digest-conflict",
                    "owned configuration volume has unexpected digest",
                )
            prepared_configuration_mounts.append(
                DockerSdkConfigurationMount(artifact, volume_name)
            )
        for volume_name in retained_volumes:
            volume_labels = {
                **labels,
                f"{_LABEL_PREFIX}.volume.kind": "retained-data",
            }
            inspection = self.client.inspect_volume(volume_name)
            if inspection is None:
                if require_retained_data:
                    raise _DockerInterpreterPreconditionError("docker.retained-data-missing", "Retained data is unavailable")
                self.client.create_volume(name=volume_name, labels=volume_labels)
            else:
                _require_node_owner(inspection.labels, volume_labels, "retained volume")

        secret_mounts = []
        for index, secret in enumerate(secrets.files):
            volume_name = _secret_volume_name(request, material.node_id, secret, owner_uid=owner_uid)
            volume_labels = {
                **labels,
                f"{_LABEL_PREFIX}.volume.kind": "secret-file",
                f"{_LABEL_PREFIX}.secret.target": secret.target_path,
                f"{_LABEL_PREFIX}.secret.reference": secret.reference.reference_id,
            }
            if secret.selection is not None:
                volume_labels[f"{_LABEL_PREFIX}.secret.identity"] = _selected_secret_identity(
                    request, material.node_id, secret, secret.selection, owner_uid)
            if attempt is not None and attempt.secret_correlation is not None:
                attempt.secret_attempted_indices.append(index)
            inspection = self.client.inspect_volume(volume_name)
            if inspection is None:
                if (attempt is not None and volume_name in attempt.retained_mounts
                        and (request.retained_image_predecessor is not None or request.configuration_predecessor is not None)):
                    raise ConfigurationObservationUnknown()
                if attempt is not None:
                    attempt.unknown_created_resource = True
                self.client.create_volume(name=volume_name, labels=volume_labels)
                created = self.client.inspect_volume(volume_name)
                if created is None:
                    raise ConfigurationObservationUnknown()
                _require_node_owner(created.labels, volume_labels, "secret volume")
                _require_selected_secret_identity(created.labels, request, material.node_id, secret, owner_uid)
                if attempt is not None:
                    attempt.unknown_created_resource = False
                    attempt.unknown_materialization = True
                self.client.materialize_secret_file(
                    volume_name,
                    secret.value,
                    secret.file_mode,
                    owner_uid=owner_uid,
                )
            else:
                _require_node_owner(inspection.labels, volume_labels, "secret volume")
                _require_selected_secret_identity(inspection.labels, request, material.node_id, secret, owner_uid)
            self._require_secret_file(volume_name, secret, owner_uid)
            observed = self.client.inspect_volume(volume_name)
            if observed is None:
                raise ConfigurationObservationUnknown()
            _require_node_owner(observed.labels, volume_labels, "secret volume")
            _require_selected_secret_identity(observed.labels, request, material.node_id, secret, owner_uid)
            if attempt is not None and attempt.secret_correlation is not None:
                attempt.unknown_materialization = False
                attempt.secret_staged_indices.append(index)
            secret_mounts.append(DockerSdkSecretMount(secret.target_path, volume_name))

        return _NodeContainerCreateMaterial(
            environment=_container_environment(
                {
                    binding.name: binding.value
                    for binding in material.public_environment
                },
                {
                    binding.name: binding.value
                    for binding in material.socket_environment
                },
                secrets.environment,
            ),
            volumes=retained_volumes,
            configuration_mounts=tuple(prepared_configuration_mounts),
            secret_mounts=tuple(secret_mounts),
        )

    def _stop_node(self, request: RuntimeEffectRequest) -> RuntimeEffectResult:
        material = _single_product(request)
        container_name = _container_name(request, material.node_id)
        labels = _node_labels(request, material)
        inspection = self.client.inspect_container(container_name)
        if inspection is None:
            action = "absent"
        else:
            _require_node_owner(inspection.labels, labels, "container")
            if inspection.running:
                self.client.stop_container(container_name)
                action = "stopped"
            else:
                action = "already-stopped"
        return RuntimeEffectResult.succeeded(
            request.effect_id,
            evidence={
                "action": action,
                "node_id": material.node_id,
                "container": container_name,
            },
        )

    def _remove_node(self, request: RuntimeEffectRequest) -> RuntimeEffectResult:
        material = _single_product(request)
        container_name = _container_name(request, material.node_id)
        labels = _node_labels(request, material)
        inspection = self.client.inspect_container(container_name)
        if inspection is None:
            action = "absent"
        else:
            _require_node_owner(inspection.labels, labels, "container")
            self.client.remove_container(container_name)
            action = "removed"
        return RuntimeEffectResult.succeeded(
            request.effect_id,
            evidence={
                "action": action,
                "node_id": material.node_id,
                "container": container_name,
            },
        )


class _DockerInterpreterPreconditionError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class _DockerInterpreterUnsupportedAuthorityError(ValueError):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def _unsupported(request: RuntimeEffectRequest, code: str) -> RuntimeEffectResult:
    return RuntimeEffectResult.unsupported(
        request.effect_id,
        RuntimeEffectFailure(code, "Docker runtime interpreter does not support request"),
    )


def _failed(
    request: RuntimeEffectRequest,
    code: str,
    message: str,
) -> RuntimeEffectResult:
    return RuntimeEffectResult.failed(
        request.effect_id,
        RuntimeEffectFailure(code, message),
    )


def _single_product(request: RuntimeEffectRequest) -> RuntimeProductMaterial:
    if len(request.products) != 1:
        raise _DockerInterpreterPreconditionError(
            "docker.product-material-required",
            "Docker node activity requires exactly one product material",
        )
    return request.products[0]



def _client_for_runtime_authority(
    ambient_client: DockerSdkClient | None,
    authority: object,
    request: RuntimeEffectRequest,
    authorized_resolver: AuthorizedSecretResolver | None,
    legacy_resolver: SecretResolver | None,
    *,
    local_client_config: DockerUnixSocketClientConfig | None = None,
    docker_module: object | None = None,
) -> _RuntimeAuthorityClientBinding:
    return _prepare_runtime_authority_client(ambient_client, authority, request,
        authorized_resolver, legacy_resolver, local_client_config=local_client_config,
        docker_module=docker_module)()


def _prepare_runtime_authority_client(
    ambient_client, authority, request, authorized_resolver, legacy_resolver,
    *, local_client_config=None, docker_module=None,
):
    """Validate and prepare connection material without acquiring a Docker client."""
    if _authority_value(getattr(authority, "runtime_kind", None)) != RuntimeKind.DOCKER.value:
        raise _DockerInterpreterUnsupportedAuthorityError(
            "docker.runtime-authority-runtime-unsupported"
        )
    authority_kind = _authority_value(getattr(authority, "authority_kind", None))
    if local_client_config is not None:
        if authority_kind != "local-docker-socket":
            raise _DockerInterpreterUnsupportedAuthorityError(
                "docker.runtime-authority-kind-unsupported"
            )
        return lambda: _RuntimeAuthorityClientBinding(
            DockerSdkClient.from_authority(local_client_config, docker_module=docker_module),
            close_after_execution=True,
        )
    if authority_kind == "local-docker-socket":
        return lambda: _RuntimeAuthorityClientBinding(
            ambient_client,
            close_after_execution=False,
        )
    if authority_kind != "remote-docker-tls":
        raise _DockerInterpreterUnsupportedAuthorityError(
            "docker.runtime-authority-kind-unsupported"
        )
    if request.authority_deliveries:
        raise _DockerInterpreterUnsupportedAuthorityError(
            "docker.runtime-authority-delivery-unsupported"
        )
    material = getattr(authority, "authority", None)
    endpoint = getattr(material, "endpoint", None)
    if not isinstance(endpoint, str) or not endpoint.startswith("tcp://"):
        raise _DockerInterpreterPreconditionError(
            "docker.runtime-authority-malformed",
            "remote Docker authority endpoint is malformed",
        )
    if authorized_resolver is None and legacy_resolver is None:
        raise _DockerInterpreterPreconditionError(
            "docker.runtime-authority-secret-resolver-required",
            "remote Docker authority requires a configured secret resolver",
        )
    ca_certificate = _resolve_runtime_authority_secret(
        request,
        authorized_resolver,
        legacy_resolver,
        getattr(material, "ca_certificate", None),
        SecretUseIntent.DOCKER_REMOTE_TLS_CA_CERTIFICATE,
    )
    client_certificate = _resolve_runtime_authority_secret(
        request,
        authorized_resolver,
        legacy_resolver,
        getattr(material, "client_certificate", None),
        SecretUseIntent.DOCKER_REMOTE_TLS_CLIENT_CERTIFICATE,
    )
    client_key = _resolve_runtime_authority_secret(
        request,
        authorized_resolver,
        legacy_resolver,
        getattr(material, "client_key", None),
        SecretUseIntent.DOCKER_REMOTE_TLS_CLIENT_KEY,
    )
    config = DockerTlsClientConfig(endpoint=endpoint, ca_certificate=ca_certificate,
        client_certificate=client_certificate, client_key=client_key)
    return lambda: _RuntimeAuthorityClientBinding(
        DockerSdkClient.from_authority(config,
            docker_module=ambient_client.docker_module,
        ),
        close_after_execution=True,
    )


def _authority_delivery_material(
    request: RuntimeEffectRequest,
    client: DockerSdkClient,
) -> _AuthorityDeliveryMaterial:
    mounts = []
    supplementary_groups = []
    for delivery in request.authority_deliveries:
        if (
            delivery.delivery_kind
            is RuntimeAuthorityAccessDeliveryKind.LOCAL_DOCKER_SOCKET_MOUNT
        ):
            locality = getattr(client, "uses_local_socket", None)
            if not callable(locality) or not locality(_LOCAL_DOCKER_SOCKET_PATH):
                raise _DockerInterpreterUnsupportedAuthorityError(
                    "docker.runtime-authority-delivery-unsupported"
                )
            mounts.append(
                DockerSdkBindMount(
                    source_path=_LOCAL_DOCKER_SOCKET_PATH,
                    target_path=_LOCAL_DOCKER_SOCKET_PATH,
                    read_only=False,
                )
            )
            supplementary_groups.append(_local_docker_socket_group())
            continue
        raise _DockerInterpreterUnsupportedAuthorityError(
            "docker.runtime-authority-delivery-unsupported"
        )
    return _AuthorityDeliveryMaterial(
        mounts=tuple(mounts),
        supplementary_groups=tuple(supplementary_groups),
    )


def _local_docker_socket_group() -> str:
    try:
        return str(os.stat(_LOCAL_DOCKER_SOCKET_PATH).st_gid)
    except OSError as error:
        raise _DockerInterpreterPreconditionError(
            "docker.local-socket-delivery-unavailable",
            "local Docker socket delivery requires an accessible Docker socket",
        ) from error


def _resolve_runtime_authority_secret(
    request: RuntimeEffectRequest,
    authorized_resolver: AuthorizedSecretResolver | None,
    legacy_resolver: SecretResolver | None,
    reference: object,
    intent: SecretUseIntent,
):
    controls = (InvocationPortError, *control_errors(
        authorized_resolver.invocations if isinstance(authorized_resolver, _PreparedSecretResolver) else None))
    if not isinstance(reference, SecretReference):
        raise _DockerInterpreterPreconditionError(
            "docker.runtime-authority-secret-reference-malformed",
            "remote Docker authority secret reference is malformed",
        )
    try:
        if authorized_resolver is not None:
            grant = secret_resolution_grant_for(
                request.secret_resolution_grants,
                reference,
                intent,
            )
            return require_authorized_secret(authorized_resolver, grant)
        assert legacy_resolver is not None
        return require_resolved_secret(legacy_resolver, reference)
    except controls:
        raise
    except SecretResolutionError as error:
        code = getattr(error, "code", None)
        suffix = _authority_value(code) if code is not None else "malformed"
        raise _DockerInterpreterPreconditionError(
            f"docker.runtime-authority-secret-{suffix}",
            "remote Docker authority secret could not be resolved",
        ) from error


def _authority_value(value: object) -> object:
    return getattr(value, "value", value)


def _image_pull_auth_config(
    material: RuntimeProductMaterial,
    request: RuntimeEffectRequest,
    authorized_resolver: AuthorizedSecretResolver | None,
    legacy_resolver: ImagePullCredentialResolver | None,
) -> DockerRegistryAuthConfig | None:
    controls = (InvocationPortError, *control_errors(
        authorized_resolver.invocations if isinstance(authorized_resolver, _PreparedSecretResolver) else None))
    authority = material.pull_authority
    if authority is None:
        return None
    if not authority.permits(material.product.image):
        raise _DockerInterpreterPreconditionError(
            "docker.image-pull-authority-scope-mismatch",
            "image pull authority does not cover product image",
        )
    if authorized_resolver is not None:
        try:
            grant = secret_resolution_grant_for(
                request.secret_resolution_grants,
                authority.credential_reference,
                SecretUseIntent.OCI_PULL_CREDENTIAL,
            )
            credential = parse_image_pull_credential(
                require_authorized_secret(authorized_resolver, grant)
            )
        except controls:
            raise
        except SecretResolutionError as error:
            if error.code is SecretResolutionCode.MISSING:
                error_code = "docker.image-pull-credential-missing"
                message = "image pull credential could not be resolved"
            elif error.code is SecretResolutionCode.DENIED:
                error_code = "docker.image-pull-credential-denied"
                message = "image pull credential is outside interpreter authority"
            else:
                error_code = "docker.image-pull-credential-malformed"
                message = "image pull credential resolver returned malformed result"
            raise _DockerInterpreterPreconditionError(error_code, message) from error
        return DockerRegistryAuthConfig(
            username=credential.username,
            password=credential.password,
            identitytoken=credential.identitytoken,
        )
    if legacy_resolver is None:
        raise _DockerInterpreterPreconditionError(
            "docker.image-pull-authority-required",
            "image pull authority requires a configured credential resolver",
        )
    result = legacy_resolver.resolve(authority)
    match result:
        case ImagePullCredentialResolved(credential=credential):
            return DockerRegistryAuthConfig(
                username=credential.username,
                password=credential.password,
                identitytoken=credential.identitytoken,
            )
        case ImagePullCredentialMissing():
            raise _DockerInterpreterPreconditionError(
                "docker.image-pull-credential-missing",
                "image pull credential could not be resolved",
            )
        case ImagePullCredentialDenied():
            raise _DockerInterpreterPreconditionError(
                "docker.image-pull-credential-denied",
                "image pull credential is outside interpreter authority",
            )
        case _:
            raise _DockerInterpreterPreconditionError(
                "docker.image-pull-credential-malformed",
                "image pull credential resolver returned malformed result",
            )

def _runtime_target(operation: ActivityOperation) -> str:
    target = getattr(operation, "target", None)
    runtime_id = getattr(target, "runtime_id", None)
    if not isinstance(runtime_id, str) or not runtime_id:
        raise _DockerInterpreterPreconditionError(
            "docker.runtime-target-required",
            "Docker runtime activity requires a runtime target",
        )
    return runtime_id


def _resolve_product_secret_deliveries(
    material: RuntimeProductMaterial,
    request: RuntimeEffectRequest,
    authorized_resolver: AuthorizedSecretResolver | None,
    legacy_resolver: SecretResolver | None,
) -> ResolvedSecretDeliveries:
    deliveries = material.product.runtime_contract.secret_deliveries
    controls = (InvocationPortError, *control_errors(
        authorized_resolver.invocations if isinstance(authorized_resolver, _PreparedSecretResolver) else None))
    try:
        if material.secret_selections:
            return resolve_selected_secret_deliveries(deliveries,
                selections=material.secret_selections, grants=request.secret_resolution_grants,
                resolver=authorized_resolver)
        if authorized_resolver is not None:
            return resolve_authorized_secret_deliveries(
                deliveries,
                grants=request.secret_resolution_grants,
                resolver=authorized_resolver,
            )
        return resolve_secret_deliveries(deliveries, resolver=legacy_resolver)
    except controls:
        raise
    except SecretResolutionError as error:
        if authorized_resolver is None and legacy_resolver is None and deliveries:
            error_code = "docker.secret-resolution-required"
            message = "Docker runtime interpreter requires secret resolver"
        else:
            error_code = f"docker.secret-resolution-{error.code.value}"
            message = "secret delivery could not be resolved"
        raise _DockerInterpreterPreconditionError(
            error_code,
            message,
        ) from error
    except Exception as error:
        raise _DockerInterpreterPreconditionError(
            "docker.secret-resolution-malformed",
            "secret resolver returned malformed material",
        ) from error


def _has_selected_secrets(request):
    return (type(request.operation) in (StartNode, ReconcileNode)
        and len(request.products) == 1 and bool(request.products[0].secret_selections))


def _admit_selected_secrets(request, resolver):
    # Reconstruct through Core's public contract: intent descriptors deliberately
    # exclude grants and cannot validate their binding to this request.
    replace(request)
    try:
        validate_selected_secret_grants(request, resolver)
    except SecretResolutionError as error:
        code = ("required" if error.code is SecretResolutionCode.MISSING else error.code.value)
        raise _DockerInterpreterPreconditionError("docker.secret-resolution-" + code,
            "selected secret grant coverage is incomplete") from None
    if _has_selected_secrets(request):
        deliveries = request.products[0].product.runtime_contract.secret_deliveries
        if sum(type(value) is SecretFileDelivery for value in deliveries) > 32:
            raise _DockerInterpreterPreconditionError("docker.secret-result-capacity",
                "Selected secret file slots exceed the bounded adapter capacity")


def _optional_secret_resolution_grant(
    request: RuntimeEffectRequest,
    reference: SecretReference | None,
    intent: SecretUseIntent,
) -> SecretResolutionGrant | None:
    if reference is None or not isinstance(reference, SecretReference):
        return None
    try:
        return secret_resolution_grant_for(
            request.secret_resolution_grants,
            reference,
            intent,
        )
    except SecretResolutionError:
        return None


def _container_environment(
    *parts: Mapping[str, str],
) -> dict[str, str]:
    values: dict[str, str] = {}
    for part in parts:
        for name, value in part.items():
            previous = values.setdefault(name, value)
            if previous != value:
                raise _DockerInterpreterPreconditionError(
                    "docker.environment-binding-conflict",
                    "container environment bindings conflict",
                )
    return values


def _secret_volume_name(
    request: RuntimeEffectRequest,
    node_id: str,
    secret: SecretFileRuntimeMaterial | SecretFileDelivery,
    *, owner_uid=None,
) -> str:
    selection = getattr(secret, "selection", None)
    if type(secret) is SecretFileDelivery:
        material, = request.products
        matches = tuple(value for value in material.secret_selections
            if value.reference == secret.reference and value.intent is secret.intent)
        if len(matches) != 1:
            raise ValueError("secret file selection is incomplete")
        selection, = matches
    if selection is not None:
        return "cpk-sec-" + _selected_secret_identity(request, node_id, secret, selection, owner_uid)[:55]
    return _volume_name(
        request,
        node_id,
        "secret-" + _digest(
            secret.target_path,
            secret.reference.reference_id,
        )[:16],
    )


def _selected_secret_identity(request, node_id, secret, selection, owner_uid):
    if (type(selection) is not SecretVersionSelection or type(owner_uid) is not int
            or not 0 <= owner_uid <= 2147483647):
        raise ValueError("selected secret file identity is invalid")
    material, = request.products
    document = dict(profile="docker.selected-secret-file.v1",
        workspace_id=request.source.workspace_id, runtime_id=material.runtime_id, node_id=node_id,
        reference_id=selection.reference.reference_id, intent=selection.intent.value,
        version_id=selection.version_id, target_path=secret.target_path,
        file_mode=secret.file_mode.value, owner_uid=owner_uid)
    return hashlib.sha256(json.dumps(document, sort_keys=True,
        separators=(",", ":"), ensure_ascii=True).encode("ascii")).hexdigest()


def _require_selected_secret_identity(labels, request, node_id, secret, owner_uid):
    if secret.selection is not None and labels.get(f"{_LABEL_PREFIX}.secret.identity") != (
            _selected_secret_identity(request, node_id, secret, secret.selection, owner_uid)):
        raise _DockerInterpreterPreconditionError("docker.secret-identity-conflict",
            "Secret volume does not match the selected immutable identity")


def _secret_value_digest(secret: SecretFileRuntimeMaterial) -> str:
    return hashlib.sha256(secret.value.reveal().encode("utf-8")).hexdigest()


def _private_provider_ports(
    material: RuntimeProductMaterial,
) -> tuple[DockerSdkPortBinding, ...]:
    sockets = material.product.runtime_contract.sockets
    ports = []
    for port in material.product.runtime_contract.provider_ports:
        provider = sockets.provider(port.provider_socket)
        ports.append(
            DockerSdkPortBinding(
                provider.name,
                provider.protocol,
                port.container_port,
                "127.0.0.1",
                None,
            )
        )
    return tuple(ports)


def _private_host_for_runtime(
    request: RuntimeEffectRequest,
    material: RuntimeProductMaterial,
    inspection,
) -> str:
    network_name = _network_name(request, material.runtime_id)
    address = inspection.private_addresses.get(network_name)
    return material.node_id if address is None else address


def _runtime_labels(
    request: RuntimeEffectRequest,
    runtime_id: str,
) -> dict[str, str]:
    return {
        f"{_LABEL_PREFIX}.kind": "runtime-network",
        f"{_LABEL_PREFIX}.workspace": request.source.workspace_id,
        f"{_LABEL_PREFIX}.runtime": runtime_id,
        f"{_LABEL_PREFIX}.plan": request.source.plan_id,
        f"{_LABEL_PREFIX}.desired-graph": request.source.desired_graph_id,
        f"{_LABEL_PREFIX}.fingerprint": _digest(
            "runtime",
            request.source.workspace_id,
            request.source.desired_graph_id,
            runtime_id,
        ),
    }


def _node_labels(
    request: RuntimeEffectRequest,
    material: RuntimeProductMaterial,
) -> dict[str, str]:
    return {
        f"{_LABEL_PREFIX}.kind": "container",
        f"{_LABEL_PREFIX}.workspace": request.source.workspace_id,
        f"{_LABEL_PREFIX}.runtime": material.runtime_id,
        f"{_LABEL_PREFIX}.node": material.node_id,
        f"{_LABEL_PREFIX}.plan": request.source.plan_id,
        f"{_LABEL_PREFIX}.desired-graph": request.source.desired_graph_id,
        f"{_LABEL_PREFIX}.product": material.reference.identity.key,
        f"{_LABEL_PREFIX}.descriptor": material.reference.descriptor_sha256.value,
        f"{_LABEL_PREFIX}.image": material.product.image.digest,
        f"{_LABEL_PREFIX}.material-profile": _NODE_MATERIAL_PROFILE,
        f"{_LABEL_PREFIX}.fingerprint": _node_fingerprint(request, material),
    }


def _require_owned(
    observed: Mapping[str, str],
    expected: Mapping[str, str],
    resource: str,
) -> None:
    if not _fingerprint_matches(observed, expected):
        raise _DockerInterpreterPreconditionError(
            f"docker.{resource}-ownership-conflict",
            f"Docker {resource} is not owned by this runtime effect",
        )


def _require_node_container_authority(
    inspection: DockerSdkResourceInspection,
    delivery: _AuthorityDeliveryMaterial,
    client: DockerSdkClient,
    *,
    final: bool = False,
) -> None:
    conformance = docker_authority_conformance(
        inspection, expected_mounts=delivery.mounts,
        expected_groups=delivery.supplementary_groups, client=client,
    )
    if conformance is DockerAuthorityConformance.UNKNOWN:
        raise _DockerStartNodeUncertainError(
            _StartNodePhase.FINAL_INSPECT if final else _StartNodePhase.CONTAINER_CREATE
        )
    if conformance is DockerAuthorityConformance.CONFLICT:
        if not final:
            raise _DockerInterpreterUnsupportedAuthorityError(
                "docker.runtime-authority-delivery-conflict"
            )
        raise _DockerInterpreterPreconditionError(
            "docker.container-authority-conflict",
            "Docker container authority does not match the declared delivery",
        )


def _require_node_material_evidence(labels: Mapping[str, str]) -> None:
    fingerprint = labels.get(f"{_LABEL_PREFIX}.fingerprint")
    coordinates = tuple(labels.get(f"{_LABEL_PREFIX}.{key}") for key in ("plan", "desired-graph"))
    if (
        labels.get(f"{_LABEL_PREFIX}.material-profile") != _NODE_MATERIAL_PROFILE
        or type(fingerprint) is not str
        or re.fullmatch(r"[0-9a-f]{64}", fingerprint) is None
        or any(type(value) is not str or not value.strip() for value in coordinates)
    ):
        raise _DockerInterpreterPreconditionError(
            "docker.container-material-evidence-unsupported",
            "Docker container material evidence is unsupported",
        )


def _node_correlation_labels(
    labels: Mapping[str, str], *, allow_prior_plan: bool = False,
    allow_prior_graph: bool = False,
) -> dict[str, str]:
    expected = _cpk_ownership_labels(labels)
    if allow_prior_plan:
        plan_key = f"{_LABEL_PREFIX}.plan"
        if isinstance(expected.get(plan_key), str) and expected[plan_key]:
            expected[plan_key] = "<recorded-plan>"
    if allow_prior_graph:
        graph_key = f"{_LABEL_PREFIX}.desired-graph"
        if isinstance(expected.get(graph_key), str) and expected[graph_key]:
            expected[graph_key] = "<recorded-graph>"
    return expected


def _require_node_container_correlation(
    inspection: DockerSdkResourceInspection,
    labels: Mapping[str, str],
    network_name: str,
    *,
    allow_prior_plan: bool = False,
    allow_prior_graph: bool = False,
) -> None:
    if allow_prior_graph:
        # This allowance belongs only to newly executed Reconcile. Preserve
        # recognizable creation evidence on both initial and final inspection.
        _require_node_material_evidence(inspection.labels)
    if _node_correlation_labels(
        inspection.labels, allow_prior_plan=allow_prior_plan, allow_prior_graph=allow_prior_graph,
    ) != _node_correlation_labels(
        labels, allow_prior_plan=allow_prior_plan, allow_prior_graph=allow_prior_graph,
    ):
        raise _DockerInterpreterPreconditionError(
            "docker.container-ownership-conflict",
            "Docker container is not owned by this runtime effect",
        )
    _require_node_network(inspection, network_name)


def _require_first_binding_mounts(inspection, mounts):
    """Per-file checks prove the contents. Also rule out unaccounted mounts."""
    if inspection.volume_mounts is None:
        raise ConfigurationObservationUnknown()
    actual = sorted((item.volume_name, item.target_path, item.read_only) for item in inspection.volume_mounts)
    expected = sorted((mount.volume_name, mount.artifact.target_path, True) for mount in mounts)
    if actual != expected:
        raise ConfigurationMaterialConflict()


def _require_node_network(inspection: DockerSdkResourceInspection, network_name: str) -> None:
    if inspection.network_names != (network_name,):
        raise _DockerInterpreterPreconditionError(
            "docker.container-network-conflict",
            "Docker container network does not match the intended runtime",
        )


def _require_start_node_container(
    inspection: DockerSdkResourceInspection,
    *,
    labels: Mapping[str, str],
    admitted_image: DockerSdkImageInspection,
    network_name: str,
    require_running: bool,
    allow_prior_plan: bool = False,
    allow_prior_graph: bool = False,
) -> None:
    _require_node_container_correlation(
        inspection, labels, network_name, allow_prior_plan=allow_prior_plan,
        allow_prior_graph=allow_prior_graph,
    )
    if inspection.image_id != admitted_image.image_id:
        raise _DockerInterpreterPreconditionError(
            "docker.container-image-conflict",
            "Docker container image does not match the admitted image",
        )
    if require_running and not inspection.running:
        raise _DockerInterpreterPreconditionError(
            "docker.container-not-running",
            "Docker container is not running",
        )


def _cpk_ownership_labels(labels: Mapping[str, str]) -> dict[str, str]:
    label_prefix = f"{_LABEL_PREFIX}."
    return {
        key: value for key, value in labels.items() if key.startswith(label_prefix)
    }


def _fingerprint_matches(
    observed: Mapping[str, str],
    expected: Mapping[str, str],
) -> bool:
    return (
        observed.get(f"{_LABEL_PREFIX}.fingerprint")
        == expected[f"{_LABEL_PREFIX}.fingerprint"]
    )


def _require_runtime_owner(
    observed: Mapping[str, str],
    expected: Mapping[str, str],
    resource: str,
) -> None:
    _require_label_owner(
        observed,
        expected,
        resource,
        ("kind", "workspace", "runtime"),
    )


def _require_node_owner(
    observed: Mapping[str, str],
    expected: Mapping[str, str],
    resource: str,
) -> None:
    _require_label_owner(
        observed,
        expected,
        resource,
        ("kind", "workspace", "runtime", "node"),
    )


def _require_label_owner(
    observed: Mapping[str, str],
    expected: Mapping[str, str],
    resource: str,
    keys: tuple[str, ...],
) -> None:
    for key in keys:
        label = f"{_LABEL_PREFIX}.{key}"
        if observed.get(label) != expected.get(label):
            raise _DockerInterpreterPreconditionError(
                f"docker.{_segment(resource)}-ownership-conflict",
                f"Docker {resource} is not owned by this runtime effect",
            )


def _node_fingerprint(
    request: RuntimeEffectRequest,
    material: RuntimeProductMaterial,
) -> str:
    product = material.product
    contract = product.runtime_contract
    return _digest(
        _NODE_MATERIAL_PROFILE,
        request.source.workspace_id,
        material.node_id,
        material.runtime_id,
        material.reference.identity.key,
        material.reference.descriptor_sha256.value,
        product.image.execution_reference,
        repr(product.runtime_contract.descriptor()),
        _canonical_descriptors(material.public_environment),
        _canonical_descriptors(material.socket_environment),
        _canonical_descriptors(material.runtime_authority_deliveries),
        repr(tuple(artifact.content_digest for artifact in contract.configuration_artifacts)),
        repr(tuple(mount.resource_id for mount in contract.retained_data_mounts)),
        *((_canonical_descriptors(material.secret_selections),) if material.secret_selections else ()),
    )


def _canonical_descriptors(values: tuple[object, ...]) -> str:
    return json.dumps(
        [value.descriptor() for value in values],
        ensure_ascii=True,
        separators=(",", ":"),
        sort_keys=True,
    )


def _network_name(request: RuntimeEffectRequest, runtime_id: str) -> str:
    return _resource_name("net", request.source.workspace_id, runtime_id)


def _container_name(request: RuntimeEffectRequest, node_id: str) -> str:
    return _resource_name("node", request.source.workspace_id, node_id)


def _volume_name(
    request: RuntimeEffectRequest,
    node_id: str,
    material_id: str,
) -> str:
    return _resource_name("vol", request.source.workspace_id, node_id, material_id)


def _resource_name(kind: str, *parts: str) -> str:
    readable = "-".join(_segment(part) for part in (kind, *parts))
    suffix = _digest(kind, *parts)[:12]
    prefix = f"cpk-{readable}"[: 63 - len(suffix) - 1].rstrip("-.")
    return f"{prefix}-{suffix}"


def _segment(value: str) -> str:
    cleaned = _SEGMENT.sub("-", value).strip("-.").lower()
    return cleaned or "x"


def _digest(*parts: str) -> str:
    hasher = hashlib.sha256()
    for part in parts:
        hasher.update(part.encode("utf-8"))
        hasher.update(b"\0")
    return hasher.hexdigest()


def _bounded_error_message(error: Exception) -> str:
    return type(error).__name__[:512]
