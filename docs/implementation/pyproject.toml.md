Source: [pyproject.toml](../../pyproject.toml). Maintain this companion with the source.

The standalone health observation release selects Core `89d3f33bb83c5b0c91c53cfb2f92e1061757cb05`. Its test extra installs Secrets `1ef39a97bf0a02f2fc77a5a15ac7caf75bd89156`, which selects that Core and SDK `8c4b2e946b763812cf373a7e074174757429c69d`. The runtime package requires only Core before extras are selected.

Historical dependency selection (#244): accepted Core
`976901c609d950a557ec1e9966f018e8ff6e16aa`, accepted Secrets #87 / PR #88 merge
`158b17ed10689360c4e1529a395b3ee2b47aecbc`, and its actual SDK
`d61b374cb2a23d773c31748f47f88169499298b7`. Secrets and SDK select this same Core.
This changes only metadata and existing exact provenance coordinates from the
reconciled #242 baseline. Runtime source, the #232 policy client and all 13 policy
tests, assertions, extras and owning runner are unchanged. The existing provider
fixtures adopt the accepted explicit seed, policy-store and exact-intent contracts;
see [the fixture handoff](https://github.com/OpenJ92/control-plane-kit-interpreters/pull/245#issuecomment-6691713844).
The normal pinned Docker gate owns resolver and package compatibility evidence;
[issue #244](https://github.com/OpenJ92/control-plane-kit-interpreters/issues/244)
records its result. No new signing/sample implementation, image/installation pin,
publication or live acceptance is implied. Earlier notes retain historical coordinates.

Interpreters #232 selects accepted Core
`c7b16007467085be997f8dc3025e90e78649b00a` and normal fixture Secrets
`cf2827a73c6b7b082aa5942904fd7b8f92da690d` / SDK
`3192360c36934feadc37bb9ae3733ce7da755c31`. Existing runner and fixture behavior
are preserved. See [the policy client contract](secret-provider-policy.md) for the separate
E wire mapping and bounded validation status. Older entries below are history.

Source: [pyproject.toml](../../pyproject.toml).

Maintain this document alongside its source and selected dependencies.

Interpreters #230 selects accepted Core
`fec0816281aeb83ede98616adcc4f96dfe5777a8` and actual Secrets #79 merge
`46e0718664c425d002f2420a6ad1f996be62b2c5` in the test extra. Secrets selects
actual SDK #73 merge `cd4722fbfb942e7c2467a39b3cd0e32ded4a90ac` and the same
Core archive. New Core product-directory HTTP/parity/projection read contracts do
not change consumed secret/delegation/receiver/effect contracts. Runtime code,
extras, normal pinned runner, historical Servers fixture and provider opt-in
remain unchanged. Exact gate and installed-owner expectations move with metadata;
the ordinary gate must prove compatibility before Servers #349 consumes the
actual accepted Interpreter merge. No image or live acceptance is implied.

Historical Interpreters #220 retains accepted Core
`955666898218e4f2956b6e9fcd33bdba97ffdb06`, advances the existing test extra
to accepted Secrets #66 merge `b73cfc183931c019c786885297d458a9a43c5039`,
and retains accepted SDK #67 merge
`cad5cc3dacbff1da79e6cc8b4c0c88526363e033`.
All three owners select the same Core archive. SDK and Secrets pin-only changes
passed their unchanged owning gates and independent final review before merge.
The Secrets pin supplies the surface-read provider family used by the existing
real-provider client witness; it does not authorize live provider activity.
Metadata, strict gate/provenance expectations and current notes move together.
The historical Servers9921911d test-only installation boundary, runner, extras
and provider opt-in remain unchanged. One full unchanged pinned gate follows
target review; missing semantic behavior must cause red, not dependency setup.

Historical Interpreters #211 selects accepted Core
`ec61e2b17c3a3f1bdea1dd6bc8fc64ac1b9528b0` and accepted Secrets #63 merge
`b30e62664da50cfdda347509a17fa70888cb169a` in the existing test extra.
Secrets selects accepted SDK #65 merge
`eff09090755eb21028695f0224eec7b81f2db535` and the identical Core archive.
Core adds declared configuration requirements while strict actual receiver
selection and resolved effect material remain the interpreter inputs.
Only metadata and exact provenance expectations change here; runtime source,
extras, assertions, runner and the historical Servers fixture remain unchanged.
The fixture's existing `--no-deps` installation does not create a dependency on
Servers #280. Ordinary pinned owning validation is pending at this checkpoint.
It must prove the full package and Docker witnesses, recorded container/reader
fixture image/record cleanup; the main package test image remains retained.
Only an actual accepted #211 merge feeds #280. Managed transport, image
adoption and live acceptance remain separate.

Historical Interpreters #207 selects accepted Core #2005 merge
`73d87e99bf711ff8a88112ca56c5eee8055ac5b7` and actual Secrets #61 merge
`7ff1e771874e5963ee840d7148d2d4052278baa1` in the existing test extra.
Secrets selects actual SDK #63 merge `1657cb91b143931bafcdb32108950d2bbbb66d95`
and the identical Core archive. Core's new private declaration-compatibility
relation serves controller selection/planning; consumed selection, grant,
request, receipt and receiver contracts are unchanged. SDK and Secrets runtime
source are unchanged. Exact gate and installed-owner expectations advance with
the metadata; runtime code, extras, test-only Servers fixture, gate and provider
opt-in remain unchanged. The ordinary pinned owning gate must prove compatibility
and its existing Docker witnesses through final cleanup. Only the actual
accepted Interpreters merge feeds Servers #254; no live acceptance follows here.

Historical Interpreters #205 selects accepted Core/Operations #1998
`9861e536e79314005499ae07379f627bfb1599a2` and actual Secrets #59 merge
`165a7dc7abd75e1ba50b9494d0f0aabf0aa3c33c` in the existing test extra.
Secrets selects SDK #61 merge `d4e7c4d91c054f139e2971774ae5e37fc741262d`
and the identical Core archive. Core changes only its managed-update compiler's
retained-declaration update relation from the prior selection; consumed request,
grant, receipt and receiver contracts
are unchanged. SDK/Secrets runtime source is unchanged. Existing exact gate and
installed-owner expectations move with these pins; no runtime source, extras,
test-only Servers fixture, gate or provider-opt-in change. The normal pinned
owner gate must establish compatibility and its existing Docker witnesses.
Only the actual accepted Interpreter merge can feed Servers #254; these pins do
not establish the later public Operations-to-provider or grandparent acceptance.

Historical Interpreters #190/#191 selects accepted Core/Operations #1988
`87e231c661879e44816ba71ff9320c040c868d60` and actual Secrets #53 merge
`b3e6d21f1f53c3ad2fe9ec33900ddde0611e2b5a`. Secrets selects actual SDK #55 merge
`ad0582937d7e41f1e7a41295fa1de58c2ce4cba2`, which requires the identical Core
archive. The prerequisite SDK/Secrets adoptions changed dependency metadata,
strict expectations and companions only; both passed their normal owning gates
and independent reviews before acceptance. This resolves the pre-package
dependency conflict recorded in the selected-secret installation checkpoint.
The existing installed-owner expectations move with the test-extra pin; extras,
runner, provider opt-in and test-only Servers fixture remain unchanged. The
Interpreter gate still needs to establish target behavior and eventual package
compatibility. Metadata/resolver implementation and Docker installation have
separate evidence in their implementation companions; no downstream deployment
or recipient success is inferred from this dependency adoption.

Historical Interpreters #198 / Servers #251 selects accepted Core
`05b5f28a624e6e03f1dadbe6ad77ece2bec09601` and actual Secrets #51 merge
`28c9045c5d0aecf7471c151cae90ebb9ac88a123`. Secrets selects accepted SDK #53 merge
`9aa01ef7b2df6106f6ad87c1625a7feb93394b88` and the identical Core archive.
Core adds the closed immutable-image transition to its managed-update compiler
against the prior `fe8d44fa` pin; receiver/signing/receipt contracts are unchanged.
SDK and Secrets production source are unchanged. Interpreters source, extras,
gate and existing test-only Servers fixture remain unchanged. Exact metadata
and installed-provenance assertions move together; normal pinned owning-gate
validation must establish compatibility. The provider opt-in remains off.
Acceptance supplies the Interpreters coordinate for Servers #251;
it does not prove joined #237 or grandparent/live behavior. Earlier checkpoint
coordinates and pending statements below describe their historical stages.

The production native observer still rejects retained runtimes and independently
requires a complete fresh-creation plan. This pin does not expand its supported
native topology. The normal pinned gate retains the existing local Docker
secret/configuration witness; the separately opted-in StartNode phase stays off.

Historical I186 selects accepted Core `ba0bd45e7fa7673b837366f7f5da5f9159b0dee8`
and Secrets `d8849bbfe12b9c613ace71ed86531baab2695236`, whose SDK
`23500b1445dc6a748bd92a441e781d7f9ed90299` selects the identical Core URL.
This makes the accepted shared installation receipt available to target tests.
Metadata and exact installed-provenance expectations advance together; no extra,
installer override, test-only Servers pin or gate change. I177 already implements
configuration Start/Reconcile and cleanup. I186's producer now consumes Core's
receipt at the final verified installation seam; required final package/provider
acceptance remains pending. Historical checkpoints follow.

Historical #180 selects accepted Core `da17efb1303ed2176374548dd998d19a655055bf`
and test-only Secrets `4242953b8e1d33a0901645fb47ebc1b18b53375f`, whose SDK
`447a3c4c5a20b5c56402c813f6cfde1685eefda0` selects the identical Core URL.
The existing metadata and installed Secrets/SDK provenance expectations advance
together. SDK and Secrets runtime source are unchanged across this adoption.
Core introduces configuration instance/invocation and cleanup contracts; legacy
runtime requests retain their absent selection and existing kind. Interpreter
dispatch and observer admission still refuse the new configuration effect kind.
I177-B/C own its future replacement/cleanup interpretation.

Existing Servers `9921911d3939855a4f7c1989acdf7683fc8961da` remains the test-only
fixture under its established installation boundary. No Operations dependency,
resolver bypass, source, gate, extra or provider-opt-in change is introduced.
The unchanged pinned Docker gate must prove compatibility and existing real
configuration/secret witnesses with final cleanup. This is separate from live
G or image publication. Earlier selections below are historical.

Historical #175 I-A selected accepted Core `250d65e19dc748ebe840f705be77eb732dab3cb3`
and test-only Secrets `edfb8c0ebfc0cfcf3a667fb60d52b4a83bda1634`, which selects
SDK `5dc93b92c27bb9bbe2af027f945a347e5e4131bc` and that identical Core URL.
Existing exact metadata and installed-owner expectations advance together.
The three health effect owners adopt receiver V2; this producer candidate is
explicitly unvalidated. Its old test-only Servers pin remains until an actual
reviewed S-B exists. Under the approved finite sequence, S-B resolves I-A as its
runtime dependency and passes the whole Servers gate; I-C then changes only the
test-only Servers coordinate to S-B and runs the unchanged whole Interpreter
gate. There is no mixed-closure execution or independent-green claim for I-A.
The existing test-only `--no-deps` witness does not prove Servers dependency
resolution; the S-B gate owns that proof. No gate, runner or runtime fallback
changes accompany these coordinates. Earlier selections below are historical.

Historical #173 adoption selected Core `6b2d173bccbab9f8cb4fa4c35fef60d2ca27aa0e`
and test-only Secrets `7a26fdc174ceb08657ed23062bf3323f62e48f4b`. That reviewed
Secrets #40 merge selects SDK `e19b7ed205d492bdae3abe7c2449732bcc4d53dc`
and the identical Core URL. Existing exact metadata/installed-provenance
expectations move together; functional source, provider opt-in and the ordinary
Docker gate are unchanged. The test-only Servers installation remains
`77deffd9b32698a1deb2fa173f6c958e6c441f9b` with `--no-deps`, as declared in
Dockerfile; earlier fixture and dependency coordinates below are historical.
Since #171, Core adds only the workload verifier read's operations route,
projection and parity declarations; SDK and Secrets runtime source is unchanged.
Existing explicit health signing and gateway verifier call sites
remain unchanged. This adoption preserves the existing health signing,
gateway/managed observation and native connection effects. Only the ordinary owning gate can establish package
compatibility. Servers must separately adopt this reviewed merge.

The early compatibility slice of #149 selects Core `b79a02d1ac8ef987dd34abeb2297a231b109f7a6`, replacing #150's coordinate below. This aligns the exact URL with accepted SDK2c5b588 and Secrets8273b7d for Servers #208's receiver-trust join. Operationsbc559a0 contains the identical Core subtree, but Servers must select its Operations archive independently and prove that installation in its own gate. This metadata change does not implement #149 signing or establish live health transport.

Issue #155 now adopts Secrets `8273b7de86dcaac254a8fcaca22b2769c5e16a4d` in the test extra to exercise both accepted health signing families. Its declared SDK `[fastapi]` dependency selects `2c5b588237fbe289c965029b4bc2f072715c42f3`, with the same Core coordinate. Existing provider fixtures supply the now-required synthetic public control configuration; their legacy readiness check and behavioral assertions remain intact.

The Docker test stage alone installs Servers `4d781b5b87464d522bd157bab491456e52449a9f` with `--no-deps` for the canonical gateway verifier. Its imported Core/crypto/FastAPI/uvicorn dependencies are supplied by the declared test composition. Tests assert exact owner `direct_url` metadata and local candidate Interpreter origin. This limited fixture installation deliberately does not claim complete Servers dependency compatibility: resolving its pinned Interpreter would replace the candidate under test. Servers and Operations are not runtime Interpreter dependencies. The ordinary Docker gate remains unchanged; actual selected-artifact mounting is held under #156 and is not proved by recording-client tests.
Maintain this document alongside its source file. When the source or relevant imported contracts change, verify and update this companion in the same change.

This is the package distribution and dependency-selection boundary. The base dependency is the exact Core archive selected here; runtime backends are optional extras. The Docker extra accepts a range rather than pinning Docker7.2.0, and the test extra also imports a selected Secrets test distribution. Check the actual installed environment before attributing version-specific SDK behavior.

Do not duplicate Core archive coordinates in the Dockerfile or gate. A dependency-pin or optional-extra change requires reviewing affected source companions even without editing their Python files. Keep the root package lightweight and the py.typed marker included. Package/version metadata and an installed dependency do not by themselves establish public compatibility or provider success.

Source and governing references: [Dockerfile](../../Dockerfile), [test_support/tests/test_gate_contract.py](../../test_support/tests/test_gate_contract.py), [src/control_plane_kit_interpreters/__init__.py](../../src/control_plane_kit_interpreters/__init__.py).

Issue #150 adopts reviewed Core merge `95452249d0340707a5cdffe737e34669e9d53165`, replacing issue #145's `e3e29995` coordinate. This aligns the exact Core URL with SDK `2b10d5a` for the subsequent Servers #193 dependency adoption; Interpreters itself gains no SDK dependency.

The inspected Core interval adds optional health reads, V2 declarations/results, dedicated health request/result/transit contracts, routes and key purposes. Legacy surfaces default to no health reads and retain V1 shape; health declarations require the explicit health-checkable capability. Operations source is unchanged across this interval, and Interpreters has no Operations dependency. Availability of new enum values is not implemented health transport, signing or issuer-selection authority. Existing gateway canonical signing, key/audience binding, denial before I/O, Docker uncertainty/cleanup classification and secret-delivery behavior remain owned by their existing interpreter tests.

Historically, #150/#154 retained Secrets `96e86dc3248d578780d64d5d7fc5d6359631d1d6`, whose base/test metadata introduced no conflicting Core requirement. #155's test-only adoption above supersedes that selection. Ordinary pinned-suite evidence includes the established local synthetic-secret witness and exact owning cleanup, with StartNode provider opt-in disabled. It does not establish external provider or published-product acceptance. Servers must separately adopt the accepted Interpreters commit through its coordinate generator; this change alone does not complete downstream consumption or authorize image publication.

Issue #164 resumed after the separately reviewed SDK #34 and Secrets #33
adoptions: the test extra then selected Secrets
`f781f59c2610c63be76716380f34e2d8c9fe8805`, which selects SDK
`d8b72e52c8ebca65bf21a2a2ae51df663b1c8a77` and the same Core
`e074bda49fa0c46f420d675e45a93f787b460c02` as this package. The existing
health-signing provenance test advances both installed-owner expectations.
The earlier #155/#149 coordinates above are historical. This corrects the
incompatible direct Core URLs that stopped package collection; the ordinary
owner gate must still establish genuine observer target-red. No installer,
fixture, functional source, unrelated pin or authority changes accompany it.
