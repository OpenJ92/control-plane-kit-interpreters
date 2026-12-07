Source: [docker/runtime.py](../../src/control_plane_kit_interpreters/docker/runtime.py) and [docker/configuration.py](../../src/control_plane_kit_interpreters/docker/configuration.py).
Maintain this document alongside its source files. When source or relevant imported contracts change, verify and update this companion in the same change.

# Exact configuration replacement (I177-B2)

## Same-image replacement with a retained predecessor

For a request carrying `ConfigurationPredecessor`, the interpreter reads the old product and
allocation selection from the predecessor and the new ones from the request. It checks the
old container's recorded ID, running state, image digest, runtime access, files and expected
environment before staging. A rotated file needs two selection-specific authorizations.
An invoked worker prepares both resolutions before Docker dispatch. Unchanged selections
can use the same authorized material. Secret bytes stay within the interpreter.

Docker reuses verified old file volumes and stages the added file and new selected secret.
It checks the old container, mounts, and recipient again immediately before removing that exact
ID. The successor must pass readback of its environment, runtime access, selected
configuration and secret recipient before Docker reports success. An uncertain provider
response prevents a successful receipt. Operations owns permission decisions and Current.

The disposable same-image witness is an opt-in phase of `./test.sh` selected by
`CPK_INTERPRETERS_CONFIGURATION_REPLACEMENT=1`. It runs two sleep-only containers on its
internal network, each with the test daemon's local socket. It checks real container and
image identities, read-only mounts, the added public environment and file, and rotation of
a synthetic secret. The earlier volumes and the new volumes are removed by the witness
after verifying their ownership. This phase requires Core's configuration predecessor contract.

## Image-only replacement with retained runtime access

For a configured ReconcileNode carrying a retained-image predecessor, Docker
requires a running container whose ID matches the installation receipt and whose
product, descriptor, material fingerprint and image match the approved old node.
The local image must resolve to the digest and actual image ID of that container.
The existing network, effective socket mount and supplementary group checks also
apply. Docker performs these checks before staging new material. It re-inspects the
old container by ID immediately before removal and verifies the new installation
before issuing its receipt. A missing predecessor or replay against the successor
fails admission. Operations supplies the approved pair and the original receipt.

## Shared installation receipts (I186)

The final configured Start/Reconcile seam now emits Core's
`configuration-installation-receipt.v1` only after all existing actual
running/image/network/authority and selected mounted-file checks. Original
request/full-selection correlation is unchanged. Created has no prior; unchanged
or stopped/restarted compute is reused with equal prior/current commitments;
replacement requires distinct actual immutable IDs and verified old removal.

The private derivation hashes canonical ASCII JSON with fixed profile
`docker-container-incarnation.v1`, provider `docker`, resource kind `container`
and actual full64-hex `container_id`. Fixed sorted ASCII keys/strings yield
RFC8785 canonical bytes. No request, graph, plan, selection, address, logical
name, credential or secret value enters this preimage. This is a Docker
container-ID commitment, not standalone daemon identity or cross-authority
adoption proof; original request/runtime correlation remains essential.

The builder does not infer installed truth from success/phase/labels: its sole
returned-evidence call is after final installed verification. Existing failure
paths never add a receipt. Later owned-client close failure strips both receipt
and invocation completion. Capacity preflight includes a maximum valid replaced
receipt strictly as sizing data; synthetic sizing evidence is never returned.
Whole-result bounds remain enforced. No cleanup, retry or authority changes.

Reviewed targets at7f72226 produced six intended missing-receipt assertions,
zero errors, with all453 prior methods green in run38106190718. Original targets
remain unchanged. Final acceptance additionally requires one real configured
runtime created/reused/replaced witness; see [resource and evidence boundaries](configuration-mount-witness.md).

B2's replacement path admits Core's configuration activity kind for StartNode and ReconcileNode. The separate [C cleanup path](docker-configuration-cleanup.md) consumes exact cleanup requests. Core validates the complete original selection; Operations owns approval, reservation and history. No new registry or policy is introduced here.

Configuration names hash workspace/runtime/node/allocation ID into 63 characters. Ownership additionally compares exact scope, allocation, configuration kind/profile, artifact identity/digest and the canonical full reference digest. Conflicting material for the same allocation keeps the name and fails ownership. Graph/plan changes do not change allocation names. No populated volume is overwritten, adopted, relabelled or deleted. Exactly owned absent content may be filled and verified.

After existing ownership/material/network/authority and image/secret admission, the runtime stages every selected artifact with bounded actual regular-file, byte and mode readback. It prepares secret/retained mounts before old removal. Reconcile removes only a freshly checked old immutable ID, verifies absence, creates once, captures B1's returned ID, and starts/inspects that ID. Missing ID or ambiguous remove/create/start/helper cleanup is uncertainty, not absence or retry authority. No logical-name lookup follows creation.

I176's logical material fingerprint is unchanged. A separate selection label is only a reuse hint; actual installed mount/bytes/mode/read-only facts must still agree. Same bytes with a different allocation require physical replacement; the same selection on a new graph/plan can reuse it. Start keeps exact creation correlation. Nonempty authority deliveries still refuse changed-material replacement, and also refuse allocation-only replacement without a pinned prior authority declaration. CPK1911 comment6072312668 records the selected empty-delivery G example; U2 must admit its exact graph/product/material.

## Results and partial failure

RuntimeEffectResult carries configuration_attempt with profile, known phase, selection fingerprint, attempted/staged indices into the original canonical selection, old/created IDs, verified old removal, unknown-created-resource flag and zero configuration-volume removals. Original history supplies full references. This describes performed actions, not global absence or a fence against external changes. A missing helper identity remains unresolved under the phase/selection evidence.

Core completion is separate from installed evidence. Only terminal succeeded/failed results carry original request/full-selection correlation. A deterministic material/precondition failure after acknowledged helper completion may be terminal; malformed final readback, missing identity or unresolved provider operations stay uncertain without completion. Authority-client close uncertainty removes completion and preserves bounded attempt evidence. Capacity is checked before mutation using maximum attempt state and reserved failure/address space; every actual result is validated through Core's whole-result fingerprint bound.

No exception triggers rollback, retry, adoption or cleanup. Old configuration remains for separately authorized C cleanup. No database transaction spans Docker effects. Trusted-daemon observations are not remote attestation or protection against external administrator races.

## Validation scope

The original 12 target methods reached 14 intended unsupported-kind assertions, zero errors, with all 423 prior methods green in run37869918463. An additional opposing security test carries nonempty-delivery refusal into the new request kind; original targets remain unchanged. A fixture-cleanup test protects recording a returned reader ID before a subsequent read.

The first source run37871664983 collected 437 methods and exposed an implementation error before provider mutation: a single capacity-reserve string exceeded Core's per-field bound. The reserve now uses bounded 256-character chunks, preserving the conservative whole-result allowance. Behavioral assertions remain unchanged; a new ordinary gate is required.

The existing real configuration witness now uses actual SDK create, records its returned ID, starts by ID and inspects installed selected files on that ID. A temporary additive _container_create_kwargs override calls the real builder and preserves the existing read-only root, dropped capabilities, DAC override and no-new-privileges settings. It simulates no ID, create/start/readback or lifecycle logic. Network none preserves the disconnected reader; the override is restored immediately. Numeric 0444, read-only/EROFS, independent content checks and exact fixture cleanup remain.

This proves the real SDK creation-to-installed chain, not a complete real-engine runtime replacement or final G rollout. Runtime phase/fault semantics use the real interpreter and SDK over the fake provider. Readiness is a separate planned observation; installation is not readiness. Retrospective configuration observation remains unsupported. Full source acceptance requires the unchanged owning gate and independent review.

For an approved image-only successor, Docker reads the predecessor by immutable ID.
Its allocation-selection label and named configuration volumes must match the
request. Docker inspects each mounted file through the predecessor, including
its path, volume subpath, read-only mode, file mode and digest. Selected secrets
also require a private readback from that image and recipient. Docker repeats these
checks before removing the predecessor by ID. This path only reuses configuration
volumes. Missing or drifted material leaves the predecessor in place. Docker does
not provide a transaction across final inspection and removal.

The local-Core test image installs the selected Core source once. Package tests,
the clean import and the real Docker SDK controller consequently exercise the same
Core request type. Pinned package testing still uses the ordinary test target.

### Retained image evidence for #258

With Core `c15bb45c`, the corrected local-Core gate passed 26 integrity checks,
765 package tests and the Docker installation witnesses. The ordinary witness
uses one image and changes the selected configuration. A separately approved
two-image run used the same runtime with the Docker socket delivered to both
incarnations and the original synthetic configuration and selected secret.
The official Python workload changed from digest `aa943ce4…` to `cd89c30e…`.
Both installation receipts recorded the predecessor `8c5b3d1a…` and successor
`8bb79d6e…`. The successor verification read the retained files. The predecessor
was absent and the cleanup ledger confirmed two workload IDs, three volumes,
one network and thirteen helper IDs cleared. The outer controller was also absent.

The two-image witness is an explicit entry point in
[the existing installation witness](../../tests/live_docker_installation.py).
It requires an authorized local Docker engine, the selected helper image, and
two distinct immutable references to cached official Python images. Its fixed
workload sleeps with a read-only root, dropped capabilities and the actual
socket available. The package suite and disposable runs qualify this
interpreter and dependency combination. The integrated eight-node installation
has its own approval and verification boundary.

## Retained data during a protected-file rotation (#2168)

A configuration predecessor with retained-data mounts uses the same declared
resource IDs and destinations on both sides. Docker reads the complete effective
volume mount set by actual container ID; declared writable data and readonly
configuration/secret mounts must match exactly. Extra, missing, wrong-source,
wrong-destination or wrong-mode volumes refuse the transition.

Before staging and immediately before removing the incumbent, the interpreter
correlates each retained volume's name, creation time, complete ownership labels
and local driver/storage evidence. The shared preparation method is explicitly
forbidden from creating missing retained volumes for this replacement. After
successor creation, it checks the same evidence before starting that container,
and again before producing successful installation evidence. Late drift can
leave the old container removed and the new container created but unstarted;
that is uncertain/failed work, never permission to recreate data or auto-retry.

Docker has no immutable named-volume ID or atomic inspect-and-bind operation.
Name or creation time alone is not treated as identity. The joint witness detects
ordinary name reuse, including Docker auto-creation losing ownership, but a daemon
administrator able to recreate indistinguishable metadata can defeat it. This
is observable continuity under the selected Docker authority, not a data backup,
cryptographic disk identity or protection from a malicious daemon. No new holder,
cleanup or installed-service action is introduced.

Review additionally requires whole-volume root evidence: effective mounts are
correlated with exactly one matching `HostConfig.Binds` or `HostConfig.Mounts`
entry. A retained `VolumeOptions.Subpath`, conflicting source/mode, duplicate
configured target or absent configured evidence refuses before disruption.
Public configuration and secret files retain their legitimate `content`
subpaths. The volume metadata reader already requires the returned `Name` to
match the requested exact name; a different returned name is not adopted.
Post-create retained verification uses the existing installed-verification
phase, so lost continuity after removing the incumbent is reported uncertain.
