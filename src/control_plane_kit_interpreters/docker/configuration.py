"""Exact configuration allocation interpretation; no lifecycle policy or cleanup."""
from dataclasses import dataclass, field
from hashlib import sha256
import json
import re

from control_plane_kit_core.configuration_instances import ConfigurationInstanceRefCodec
from control_plane_kit_core.configuration_installation import (
    ConfigurationInstallationDisposition, ConfigurationInstallationReceipt,
)
from control_plane_kit_core.configuration_invocation import (
    ConfigurationInvocationCompletion, configuration_invocation_correlation_for_request,
    configuration_invocation_selection_fingerprint,
)
from control_plane_kit_core.runtime_effect_observation import runtime_effect_result_fingerprint
from control_plane_kit_core.runtime_effects import (
    EffectResultKind, RuntimeEffectFailure, RuntimeEffectKind, RuntimeEffectRequest, RuntimeEffectResult,
)
from control_plane_kit_core.secret_installation import (
    SecretResolutionReceipt, SecretInstallationReceipt,
    secret_installation_correlation_for_request, secret_material_selection_fingerprint,
)
from control_plane_kit_interpreters.docker.sdk import DockerSdkConfigurationMount


_PREFIX = "org.openj92.cpk."


class ConfigurationMaterialConflict(ValueError):
    def __init__(self):
        super().__init__("selected configuration material does not match owned provider evidence")


class ConfigurationObservationUnknown(RuntimeError):
    def __init__(self):
        super().__init__("configuration provider observation is unknown")


def configuration_volume_name(reference):
    scope = (reference.workspace_id, reference.runtime_id, reference.node_id, reference.allocation_id)
    digest = sha256(json.dumps(scope, separators=(",", ":"), ensure_ascii=True).encode()).hexdigest()
    return "cpk-cfg-" + digest[:55]


def configuration_volume_labels(reference):
    digest = sha256(ConfigurationInstanceRefCodec().encode_canonical_bytes(reference)).hexdigest()
    return {_PREFIX + name: value for name, value in {
        "kind": "configuration-volume", "volume.kind": "configuration",
        "workspace": reference.workspace_id, "runtime": reference.runtime_id,
        "node": reference.node_id, "allocation": reference.allocation_id,
        "configuration.profile": "configuration-instance.v1", "configuration.reference": digest,
        "artifact": reference.artifact_id, "artifact.digest": reference.content_digest,
    }.items()}


def require_configuration_owner(inspection, reference):
    expected = configuration_volume_labels(reference)
    if inspection is None or any(inspection.labels.get(key) != value for key, value in expected.items()):
        raise ConfigurationMaterialConflict()


def require_configuration_file(observed, artifact):
    if (observed is None or not observed.regular_file
            or observed.content_digest != artifact.content_digest
            or observed.mode != int(artifact.file_mode.value, 8)):
        raise ConfigurationMaterialConflict()


@dataclass
class ConfigurationAttempt:
    """Bounded facts about this invocation, never an allocation registry."""
    request: RuntimeEffectRequest
    phase: str = "preflight"
    attempted_indices: list[int] = field(default_factory=list)
    staged_indices: list[int] = field(default_factory=list)
    old_container_id: str | None = None
    container_id: str | None = None
    old_removed: bool = False
    unknown_created_resource: bool = False
    action: str = "not-started"
    file_owner_uid: int | None = None
    secret_attempted_indices: list[int] = field(default_factory=list)
    secret_staged_indices: list[int] = field(default_factory=list)
    retained_mounts: list[str] = field(default_factory=list)
    unknown_materialization: bool = False
    authority_close_unknown: bool = False

    def __post_init__(self):
        self.correlation = (configuration_invocation_correlation_for_request(self.request)
            if self.request.kind is RuntimeEffectKind.CONFIGURATION_ACTIVITY_V1 else None)
        self.selection_fingerprint = (configuration_invocation_selection_fingerprint(self.correlation.selection)
            if self.correlation is not None else None)
        self.secret_correlation = (secret_installation_correlation_for_request(self.request)
            if self.request.products[0].secret_selections else None)
        self.secret_fingerprint = (secret_material_selection_fingerprint(self.request)
            if self.secret_correlation is not None else None)

    def evidence(self):
        result = {
            "action": self.action,
            "configuration_attempt": {
                "profile": "docker.configuration-attempt.v1", "phase": self.phase,
                "selection_fingerprint": self.selection_fingerprint,
                "attempted_indices": list(self.attempted_indices),
                "staged_indices": list(self.staged_indices),
                "old_container_id": self.old_container_id, "container_id": self.container_id,
                "old_removed": self.old_removed,
                "unknown_created_resource": self.unknown_created_resource,
                "configuration_volumes_removed": 0,
            },
        }
        if self.correlation is None:
            result.pop("configuration_attempt")
        if self.secret_correlation is not None:
            result["secret_attempt"] = {
                "profile": "docker.secret-attempt.v1", "phase": self.phase,
                "file_identity_profile": "docker.selected-secret-file.v1",
                "request_fingerprint": self.secret_correlation.request_fingerprint,
                "selection_fingerprint": self.secret_fingerprint,
                "file_owner_uid": self.file_owner_uid,
                "attempted_indices": list(self.secret_attempted_indices),
                "staged_indices": list(self.secret_staged_indices),
                "retained_mounts": list(self.retained_mounts),
                "old_container_id": self.old_container_id, "container_id": self.container_id,
                "old_removed": self.old_removed,
                "unknown_created_resource": self.unknown_created_resource,
                "unknown_materialization": self.unknown_materialization,
                "authority_close_unknown": self.authority_close_unknown,
                "secret_volumes_removed": 0,
            }
        return result

    def result(self, kind, *, failure=None, observations=(), extra=None):
        evidence = self.evidence()
        if extra is not None:
            evidence.update(extra)
        if self.correlation is not None and kind in (EffectResultKind.SUCCEEDED, EffectResultKind.FAILED):
            evidence["configuration_invocation_completion"] = ConfigurationInvocationCompletion(
                self.correlation.request_fingerprint, self.selection_fingerprint,
            ).descriptor()
        result = RuntimeEffectResult(self.request.effect_id, kind, evidence, failure, observations)
        runtime_effect_result_fingerprint(result)
        return result

    def uncertain(self):
        # Provider exception strings, config bodies and secret material never enter evidence.
        if self.correlation is None:
            return self.result(EffectResultKind.UNCERTAIN, failure=RuntimeEffectFailure(
                "docker.secret-effect-uncertain", "Docker selected secret effect is uncertain"))
        return self.result(EffectResultKind.UNCERTAIN, failure=RuntimeEffectFailure(
            "docker.configuration-effect-uncertain", "Docker configuration effect is uncertain"))


def stage_configuration(client, request, attempt, *, retained_mounts=()):
    artifacts = {item.artifact_id: item for item in request.products[0].product.runtime_contract.configuration_artifacts}
    retained = {mount.volume_name: mount for mount in retained_mounts}
    mounts = []
    attempt.phase = "configuration-staging"
    for index, reference in enumerate(request.configuration_instances.instances):
        artifact = artifacts[reference.artifact_id]
        name = configuration_volume_name(reference)
        if name in retained:
            mounts.append(retained[name])
            continue
        inspection = client.inspect_volume(name)
        if inspection is None:
            attempt.attempted_indices.append(index)
            client.create_volume(name=name, labels=configuration_volume_labels(reference))
            require_configuration_owner(client.inspect_volume(name), reference)
        else:
            require_configuration_owner(inspection, reference)
            attempt.attempted_indices.append(index)
        observed = client.inspect_configuration_file(name)
        if observed is None:
            client.materialize_configuration_artifact(name, artifact)
            observed = client.inspect_configuration_file(name)
        require_configuration_file(observed, artifact)
        require_configuration_owner(client.inspect_volume(name), reference)
        attempt.staged_indices.append(index)
        mounts.append(DockerSdkConfigurationMount(artifact, name))
    return tuple(mounts)


def retained_configuration_mounts(client, material, instances, identity):
    """Verify exactly the incumbent allocations without repairing a missing file."""
    artifacts = {item.artifact_id: item for item in material.product.runtime_contract.configuration_artifacts}
    mounts = []
    for reference in instances.instances:
        name = configuration_volume_name(reference)
        require_configuration_owner(client.inspect_volume(name), reference)
        mounts.append(DockerSdkConfigurationMount(artifacts[reference.artifact_id], name))
    installed_configuration_matches(client, identity, mounts)
    return tuple(mounts)


def installed_configuration_matches(client, identity, mounts):
    if identity is None:
        raise ConfigurationObservationUnknown()
    for mount in mounts:
        observed = client.inspect_configuration_mount(identity, mount)
        if observed is None or observed.container_id != identity:
            raise ConfigurationObservationUnknown()
        if (observed.volume_name != mount.volume_name or observed.target_path != mount.artifact.target_path
                or observed.subpath != "content" or observed.read_only is not True):
            raise ConfigurationMaterialConflict()
        require_configuration_file(observed.file, mount.artifact)
    return True


def _container_incarnation_fingerprint(identity):
    if type(identity) is not str or re.fullmatch(r"[0-9a-f]{64}", identity) is None:
        raise ConfigurationObservationUnknown()
    # This closed ASCII-string-only document has RFC8785 canonical bytes.
    # Request/runtime correlation remains in the receipt; this commitment alone
    # supplies neither daemon identity nor cross-authority adoption permission.
    document = {"profile": "docker-container-incarnation.v1", "provider": "docker",
                "resource_kind": "container", "container_id": identity}
    return sha256(json.dumps(document, sort_keys=True, separators=(",", ":")).encode("ascii")).hexdigest()


def _installation_receipt(attempt):
    """Build only at the runtime's final verified seam, never from a success flag."""
    disposition, prior, current = _incarnation_fields(attempt)
    return ConfigurationInstallationReceipt(attempt.correlation.request_fingerprint,
        attempt.selection_fingerprint, disposition, prior, current)


def secret_installation_evidence(attempt):
    if attempt.secret_correlation is None:
        return {}
    disposition, prior, current = _incarnation_fields(attempt)
    request_fingerprint = attempt.secret_correlation.request_fingerprint
    return {
        "secret_resolution_receipt": SecretResolutionReceipt(
            request_fingerprint, attempt.secret_fingerprint).descriptor(),
        "secret_installation_receipt": SecretInstallationReceipt(
            request_fingerprint, attempt.secret_fingerprint, disposition, prior, current).descriptor(),
    }


def _incarnation_fields(attempt):
    if attempt.unknown_created_resource:
        raise ConfigurationObservationUnknown()
    current = _container_incarnation_fingerprint(attempt.container_id)
    old = attempt.old_container_id
    prior = None if old is None else _container_incarnation_fingerprint(old)
    if old is None and not attempt.old_removed:
        disposition = ConfigurationInstallationDisposition.CREATED
    elif old == attempt.container_id and not attempt.old_removed:
        disposition = ConfigurationInstallationDisposition.REUSED
    elif old is not None and old != attempt.container_id and attempt.old_removed:
        disposition = ConfigurationInstallationDisposition.REPLACED
    else:
        raise ConfigurationObservationUnknown()
    return disposition, prior, current
