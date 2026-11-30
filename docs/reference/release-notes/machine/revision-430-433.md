---
myst:
  html_meta:
    description: Charmed OpenSearch Revisions 430-433 release notes - OpenSearch 2.19.6, ARM64 support, GCS snapshots, SMTP and LDAP.
---

<!--
REVIEW NOTES (hidden; not part of the published page)

Scope and sources
- Product: Charmed OpenSearch (VM charm), track 2 (branch 2/edge). Previous documented release: revision 315.
- Components covered: Charmed OpenSearch, Charmed OpenSearch Dashboards.
- Source repositories (range: from-ref exclusive .. to-ref inclusive; SHAs resolved on 2026-11-30):
  - canonical/opensearch-operator: rev315 (40b31b7507) .. 2/edge HEAD 2f45948886. 77 commits. The latest VM tags opensearch/rev426-429 are on f7022bd006; the single later commit (PR #894) only changes the docs build.
  - canonical/opensearch-dashboards-operator: rev60 (5f8293bafa, documented in revision 315) .. 2/edge HEAD 29ed6bc3f5. 30 commits. The latest VM tags opensearch-dashboards/rev97-100 are on 68b8a1ddfd; the two later commits only change Terraform and the docs build.
  - canonical/opensearch-single-kernel-library: v0.0.5 (first version adopted by the charm, PR #819) .. 2/edge HEAD dc2b0a80b6. 74 commits. The charm pins v2.0.10; five later commits are included as requested.
  - canonical/opensearch-dashboards-single-kernel-library: v0.0.4 (first version adopted by the charm) .. 2/edge HEAD 741704cc48. 21 commits. The charm pins v2.0.2; two later commits are included as requested.
  - canonical/opensearch-artifacts: track 2 = branch 2/edge, repository root 7871e05 (Initial commit, empty) .. 2/edge HEAD 9035371559. 23 commits. Snap revision 98 documented in revision 315 predates this repository.
- Entry counts (raw = kept + omitted + duplicates removed):
  - opensearch-operator 77 = 72 + 5 + 0
  - opensearch-single-kernel-library 74 = 66 + 8 + 0
  - opensearch-artifacts 23 = 12 + 4 + 7 (7 repeated commits of PR #3; PR #15 is listed under both components, PR #10 once)
  - opensearch-dashboards-operator 30 = 28 + 2 + 0
  - opensearch-dashboards-single-kernel-library 21 = 19 + 2 + 0
- Entries specific to the Kubernetes charms were intentionally omitted at the release owner's request; they are tracked separately for the Kubernetes release notes. Rock-only snap-packaging entries were omitted for the same reason.
- Documentation and Renovate exclusion filters: not requested, not applied. The DA186 full list is therefore preserved, including documentation, CI and dependency entries.
- Template: templates/opensearch.md.j2 layout (revision 315 structure), with per-component sections added.

Auto-sort (enabled by request; ran per repository, no entry was edited or moved across components)
- Moved from Other improvements to Features: opensearch-operator PR #766 and PR #782 (evidence: feat: prefix).
- Moved from Other improvements to Bug fixes: opensearch-operator PR #781, PR #797 and PR #804 (fix: prefix); PR #799 (Bug-fix: prefix); PR #815 (title starts with Fix; it stops writing the GCS service account file to disk); opensearch-artifacts PR #41 (fix: prefix; listed under Charmed OpenSearch Dashboards).
- Kept in Other improvements despite a fix signal, because the fix targets CI, tests or the docs build: opensearch-operator PR #812, #854, #894, #672, #806; opensearch-dashboards-operator PR #297, #298, #314.
- No library entry moved: library titles use the neutral patch: prefix, which takes precedence over fix verbs later in the title.
- Likely misses, to review by hand (no signal in the text): opensearch-operator PR #789 (SMTP support) and PR #786 (rollback compatibility); opensearch-single-kernel-library PR #97 (LDAP integration), PR #164 (ARM support) and the unlabeled PRs titled "Fix ..." or "fix ...". PR #815 may also qualify as a security fix.

Edits made to entry text (spelling, formatting only): typos corrected (accommodating, exclusiveness, explicitly, flaky, Dependencies), acronyms capitalised (US, URL, PR, CA, TLS, GCS, SMTP, PyPI), code-like tokens put in backticks, empty "patch()" scope removed, Jira IDs recovered from lowercase scopes, missing PR links added to three library entries (PR #167, #169, #170) and a commit link kept for the one artifacts entry without a PR. Link texts are prefixed (Library PR, Artifacts PR) because PR numbers repeat across repositories.

TODOs for the release owner
- Verify the release revisions. The title uses the range 430-433 because the last four revisions were allocated in groups of four (426-429) and the next group would be 430-433; the page covers all four revisions. If the published numbers differ, update the title, the file name, the anchor, the description, the intro, the redirects in docs/redirects.txt and the Compatibility table.
- Set the release date on the line under the title.
- Verify the revision to platform mapping in the Compatibility table against Charmhub (charmcraft revisions opensearch and charmcraft revisions opensearch-dashboards) and link each revision to its git tag once the tags exist. Each charm gets four revisions (Ubuntu 22.04 and 24.04, AMD64 and ARM64). Charmed OpenSearch 430-433 follows the upload order seen in the last three releases (24.04 ARM64, 24.04 AMD64, 22.04 AMD64, 22.04 ARM64). Charmed OpenSearch Dashboards 101-104 is a best guess copied from the most recent release (97-100: 24.04 ARM64, 22.04 ARM64, 24.04 AMD64, 22.04 AMD64), because its upload order has differed in every release checked.
- Confirm the pinned library versions in both charms before publishing. The list includes library commits made after v2.0.10 (OpenSearch library) and v2.0.2 (OpenSearch Dashboards library); remove any that the released charm does not ship.
- Confirm the snap revisions. The libraries pin snap revisions 193 (AMD64) and 192 (ARM64) for OpenSearch and 155 (AMD64) and 156 (ARM64) for OpenSearch Dashboards. These are OpenSearch 2.19.6 builds; the artifacts list also contains the later 2.19.7 snap publication entries (Artifacts PR #51 and #55), which the charms do not pin. Remove them if 2.19.7 is not part of this release.
- Verify the entry for opensearch-operator PR #830 and the opensearch-dashboards-operator PRs #275 and #278: they change the repository layout that is shared with the Kubernetes charms; keep them only if they apply to the VM charm.
- Run the docs checks (make spelling, make linkcheck) again after any edit to this page.
-->

(reference-release-notes-revision-430-433)=

# Revisions 430-433

November 30, 2026

This release is published as Charmed OpenSearch revisions 430-433 and Charmed OpenSearch Dashboards revisions 101-104,
one for every combination of Ubuntu base and architecture. See the Compatibility section for the full mapping.

This release of Charmed OpenSearch upgrades OpenSearch and OpenSearch Dashboards to 2.19.6, adds support for the ARM64
architecture, and moves the charm logic into the OpenSearch and OpenSearch Dashboards single-kernel libraries.

It also adds support for Google Cloud Storage (GCS) snapshot repositories with automatic creation of missing buckets and
containers, SMTP support, LDAP integration and rollback compatibility, and includes a large number of fixes. The list of
changes covers the charm repositories, the single-kernel libraries and the snap packaging repository.

[Charmhub](https://charmhub.io/opensearch) | [Deploy guide](how-to-deploy-standard) |
[Upgrade instructions](how-to-minor-upgrade) | [System requirements](reference-system-requirements)

## Charmed OpenSearch

Changes to the Charmed OpenSearch charm, the OpenSearch single-kernel library and the OpenSearch snap packaging.

### Features

This release includes the following new features:

- feat: support GCS repository for snapshot operations
  ([PR #766](https://github.com/canonical/opensearch-operator/pull/766))
- feat: create buckets/containers if not available
  ([PR #782](https://github.com/canonical/opensearch-operator/pull/782))

### Bug fixes

This release includes the following bug fixes:

- fix: handle the situation that `opensearch_failover` does not exist
  ([PR #781](https://github.com/canonical/opensearch-operator/pull/781))
- fix: add missing `LIBID` to notifications manager
  ([PR #797](https://github.com/canonical/opensearch-operator/pull/797))
- Bug-fix: removing the hard-coded unit value + accommodating for the mutual exclusiveness of units and machines
  variables ([PR #799](https://github.com/canonical/opensearch-operator/pull/799))
- fix: set blocked status for invalid object-storage secrets
  ([PR #804](https://github.com/canonical/opensearch-operator/pull/804))
- Fix/temporary file service account GCS ([PR #815](https://github.com/canonical/opensearch-operator/pull/815))

### Other improvements

This release includes the following other improvements:

- Release notes for new release ([PR #761](https://github.com/canonical/opensearch-operator/pull/761))
- Pin Terraform Version ([PR #778](https://github.com/canonical/opensearch-operator/pull/778))
- chore: update rust toolchain ([PR #784](https://github.com/canonical/opensearch-operator/pull/784))
- docs: Home page remodeling ([PR #785](https://github.com/canonical/opensearch-operator/pull/785))
- \[[DPE-7579](https://warthogs.atlassian.net/browse/DPE-7579)\] Fix manual upgrades tests for large deployments
  ([PR #672](https://github.com/canonical/opensearch-operator/pull/672))
- [Docs] Fix the 404 error page ([PR #787](https://github.com/canonical/opensearch-operator/pull/787))
- docs: add Dashboards documentation link to the Nav Menu
  ([PR #776](https://github.com/canonical/opensearch-operator/pull/776))
- docs: Implement `rediraffe` redirects ([PR #788](https://github.com/canonical/opensearch-operator/pull/788))
- \[[DPE-9144](https://warthogs.atlassian.net/browse/DPE-9144)\] add SMTP support
  ([PR #789](https://github.com/canonical/opensearch-operator/pull/789))
- docs: Add GA and cookie consent ([PR #791](https://github.com/canonical/opensearch-operator/pull/791))
- docs: Add autogenerated metadata description ([PR #793](https://github.com/canonical/opensearch-operator/pull/793))
- chore: add `LIBID`, `LIBPATCH` to notifications ([PR #795](https://github.com/canonical/opensearch-operator/pull/795))
- \[[DPE-9280](https://warthogs.atlassian.net/browse/DPE-9280)\] docs: Restructure documentation content
  ([PR #790](https://github.com/canonical/opensearch-operator/pull/790))
- docs: Update the cookie banner ([PR #801](https://github.com/canonical/opensearch-operator/pull/801))
- \[[DPE-4727](https://warthogs.atlassian.net/browse/DPE-4727)\] docs: Add Dashboards mentions
  ([PR #798](https://github.com/canonical/opensearch-operator/pull/798))
- Fix charm Build ([PR #806](https://github.com/canonical/opensearch-operator/pull/806))
- Re-enable charmcraft build cache ([PR #807](https://github.com/canonical/opensearch-operator/pull/807))
- \[[DPE-9332](https://warthogs.atlassian.net/browse/DPE-9332)\] docs: Add Dashboard docs content as a submodule
  ([PR #803](https://github.com/canonical/opensearch-operator/pull/803))
- \[[DPE-9411](https://warthogs.atlassian.net/browse/DPE-9411)\] docs: Structure updates
  ([PR #808](https://github.com/canonical/opensearch-operator/pull/808))
- fix: Fix spread installation ([PR #812](https://github.com/canonical/opensearch-operator/pull/812))
- \[[DPE-9412](https://warthogs.atlassian.net/browse/DPE-9412)\] docs: US spelling update
  ([PR #810](https://github.com/canonical/opensearch-operator/pull/810))
- \[[DPE-9022](https://warthogs.atlassian.net/browse/DPE-9022)\] Add rollback docs
  ([PR #743](https://github.com/canonical/opensearch-operator/pull/743))
- \[[DPE-9134](https://warthogs.atlassian.net/browse/DPE-9134)\] add rollback compatibility
  ([PR #786](https://github.com/canonical/opensearch-operator/pull/786))
- patch: Remove unit tests, integration tests(except `test_charm.py`) and remove charm code leaving only `charm.py`
  ([PR #818](https://github.com/canonical/opensearch-operator/pull/818))
- patch: Bump opensearch-charms-single-kernel to v0.0.5
  ([PR #819](https://github.com/canonical/opensearch-operator/pull/819))
- docs: Homepage upgrade ([PR #823](https://github.com/canonical/opensearch-operator/pull/823))
- docs: Finalise URL migration ([PR #826](https://github.com/canonical/opensearch-operator/pull/826))
- docs: Upgrade Sphinx Stack ([PR #829](https://github.com/canonical/opensearch-operator/pull/829))
- docs: Add tutorial test ([PR #824](https://github.com/canonical/opensearch-operator/pull/824))
- \[[DPE-10677](https://warthogs.atlassian.net/browse/DPE-10677)\] patch: Grouping the kubernetes charm and VM charm in
  single repo ([PR #830](https://github.com/canonical/opensearch-operator/pull/830))
- patch: Remove tag job from release workflows ([PR #834](https://github.com/canonical/opensearch-operator/pull/834))
- chore: Update OpenSearch Dashboards docs submodule
  ([PR #838](https://github.com/canonical/opensearch-operator/pull/838))
- patch: Bump opensearch-charms-single-kernel to v0.0.9
  ([PR #839](https://github.com/canonical/opensearch-operator/pull/839))
- \[[DPE-10534](https://warthogs.atlassian.net/browse/DPE-10534)\] patch: Bump opensearch-charms-single-kernel to
  v0.0.10 ([PR #841](https://github.com/canonical/opensearch-operator/pull/841))
- \[[DPE-10850](https://warthogs.atlassian.net/browse/DPE-10850)\]\[[DPE-10867](https://warthogs.atlassian.net/browse/DPE-10867)\]
  patch: Bump opensearch-charms-single-kernel to v0.0.12
  ([PR #845](https://github.com/canonical/opensearch-operator/pull/845))
- patch: Fix charmcraft revision ([PR #848](https://github.com/canonical/opensearch-operator/pull/848))
- \[[DPE-10428](https://warthogs.atlassian.net/browse/DPE-10428)\] docs: Documentation revamp
  ([PR #827](https://github.com/canonical/opensearch-operator/pull/827))
- chore: Update OpenSearch Dashboards docs submodule
  ([PR #849](https://github.com/canonical/opensearch-operator/pull/849))
- \[[DPE-11035](https://warthogs.atlassian.net/browse/DPE-11035)\]\[[DPE-11026](https://warthogs.atlassian.net/browse/DPE-11026)\]\[[DPE-10922](https://warthogs.atlassian.net/browse/DPE-10922)\]\[[DPE-10876](https://warthogs.atlassian.net/browse/DPE-10876)\]
  patch: Bump opensearch-charms-single-kernel to v0.0.13
  ([PR #851](https://github.com/canonical/opensearch-operator/pull/851))
- fix: Fix tutorial test ([PR #854](https://github.com/canonical/opensearch-operator/pull/854))
- patch: Bump opensearch-charms-single-kernel to v0.0.14
  ([PR #855](https://github.com/canonical/opensearch-operator/pull/855))
- docs: Add GCS backup guide ([PR #852](https://github.com/canonical/opensearch-operator/pull/852))
- patch: Bump opensearch-charms-single-kernel to v0.0.15
  ([PR #859](https://github.com/canonical/opensearch-operator/pull/859))
- docs: Markdown formatter for documentation sources
  ([PR #867](https://github.com/canonical/opensearch-operator/pull/867))
- patch: Bump opensearch-charms-single-kernel to v2.0.1
  ([PR #870](https://github.com/canonical/opensearch-operator/pull/870))
- docs: Re-format all documentation Markdown with `mdformat`
  ([PR #868](https://github.com/canonical/opensearch-operator/pull/868))
- \[[DPE-10923](https://warthogs.atlassian.net/browse/DPE-10923)\] patch: Bump opensearch-charms-single-kernel to v2.0.2
  ([PR #873](https://github.com/canonical/opensearch-operator/pull/873))
- docs - Add contributor's guide and refactor contacts
  ([PR #853](https://github.com/canonical/opensearch-operator/pull/853))
- chore: Update OpenSearch Dashboards docs submodule
  ([PR #877](https://github.com/canonical/opensearch-operator/pull/877))
- \[[DPE-10925](https://warthogs.atlassian.net/browse/DPE-10925)\] patch: add LDAP docs
  ([PR #856](https://github.com/canonical/opensearch-operator/pull/856))
- \[[DPE-11398](https://warthogs.atlassian.net/browse/DPE-11398)\] patch: Bump opensearch-charms-single-kernel to v2.0.3
  ([PR #879](https://github.com/canonical/opensearch-operator/pull/879))
- docs: Add LDAP Authentik and fix references to certificates endpoint
  ([PR #878](https://github.com/canonical/opensearch-operator/pull/878))
- patch: refactor terraform modules ([PR #861](https://github.com/canonical/opensearch-operator/pull/861))
- patch: Fix metadata and documentation of OAuth ([PR #881](https://github.com/canonical/opensearch-operator/pull/881))
- patch: Bump opensearch-charms-single-kernel to v2.0.4
  ([PR #882](https://github.com/canonical/opensearch-operator/pull/882))
- patch: Bump opensearch-charms-single-kernel to v2.0.5
  ([PR #883](https://github.com/canonical/opensearch-operator/pull/883))
- patch: Bump opensearch-charms-single-kernel to v2.0.6
  ([PR #884](https://github.com/canonical/opensearch-operator/pull/884))
- \[[DPE-11268](https://warthogs.atlassian.net/browse/DPE-11268)\] patch: Bump opensearch-charms-single-kernel to v2.0.7
  ([PR #886](https://github.com/canonical/opensearch-operator/pull/886))
- chore: Update OpenSearch Dashboards docs submodule
  ([PR #885](https://github.com/canonical/opensearch-operator/pull/885))
- \[[DPE-11184](https://warthogs.atlassian.net/browse/DPE-11184)\] patch: Bump opensearch-charms-single-kernel to v2.0.8
  ([PR #887](https://github.com/canonical/opensearch-operator/pull/887))
- patch: Add `icon.svg` to the charmcraft definition
  ([PR #888](https://github.com/canonical/opensearch-operator/pull/888))
- patch: Bump opensearch-charms-single-kernel to v2.0.9
  ([PR #889](https://github.com/canonical/opensearch-operator/pull/889))
- patch: Bump juju provider to 2.2.1 ([PR #890](https://github.com/canonical/opensearch-operator/pull/890))
- \[[DPE-11950](https://warthogs.atlassian.net/browse/DPE-11950)\] patch: Bump opensearch-charms-single-kernel to
  v2.0.10 ([PR #891](https://github.com/canonical/opensearch-operator/pull/891))
- fix: Hotfix docs deployment by deleting `rst2html` dependency
  ([PR #894](https://github.com/canonical/opensearch-operator/pull/894))
- patch: Use single kernel package from PyPI to add single-kernel repository to CCC-hub
  ([Library PR #77](https://github.com/canonical/opensearch-single-kernel-library/pull/77))
- patch: Add the Jira sync config
  ([Library PR #78](https://github.com/canonical/opensearch-single-kernel-library/pull/78))
- patch: add concurrency rules to workflows
  ([Library PR #92](https://github.com/canonical/opensearch-single-kernel-library/pull/92))
- patch: Dependabot and permissions
  ([Library PR #102](https://github.com/canonical/opensearch-single-kernel-library/pull/102))
- \[[DPE-10300](https://warthogs.atlassian.net/browse/DPE-10300)\] patch: fix integration tests for LD
  ([Library PR #85](https://github.com/canonical/opensearch-single-kernel-library/pull/85))
- patch: Bump dependencies ([Library PR #96](https://github.com/canonical/opensearch-single-kernel-library/pull/96))
- patch: Bug fixes ([Library PR #82](https://github.com/canonical/opensearch-single-kernel-library/pull/82))
- patch: group Dependabot non-major pip updates into one PR
  ([Library PR #117](https://github.com/canonical/opensearch-single-kernel-library/pull/117))
- \[[DPE-10533](https://warthogs.atlassian.net/browse/DPE-10533)\] patch: fix security index init raced ahead of CM
  ([Library PR #113](https://github.com/canonical/opensearch-single-kernel-library/pull/113))
- \[[DPE-10749](https://warthogs.atlassian.net/browse/DPE-10749)\] patch: force `snapd` to use store version
  ([Library PR #135](https://github.com/canonical/opensearch-single-kernel-library/pull/135))
- patch: Addressing the high regressions
  ([Library PR #110](https://github.com/canonical/opensearch-single-kernel-library/pull/110))
- patch: Fix/bump dependencies
  ([Library PR #132](https://github.com/canonical/opensearch-single-kernel-library/pull/132))
- patch: Pass the secrets explicitly when doing releases
  ([Library PR #147](https://github.com/canonical/opensearch-single-kernel-library/pull/147))
- patch: fix Dependabot commit message
  ([Library PR #148](https://github.com/canonical/opensearch-single-kernel-library/pull/148))
- \[[DPE-10754](https://warthogs.atlassian.net/browse/DPE-10754)\] patch: fix flaky external relations test
  ([Library PR #136](https://github.com/canonical/opensearch-single-kernel-library/pull/136))
- \[[DPE-10534](https://warthogs.atlassian.net/browse/DPE-10534)\] patch: Statuses review
  ([Library PR #128](https://github.com/canonical/opensearch-single-kernel-library/pull/128))
- \[[DPE-10891](https://warthogs.atlassian.net/browse/DPE-10891)\] patch: use `juju ssh` for `lsof` PID checks
  ([Library PR #154](https://github.com/canonical/opensearch-single-kernel-library/pull/154))
- patch: Fix TICS Workflow running unit tests
  ([Library PR #160](https://github.com/canonical/opensearch-single-kernel-library/pull/160))
- \[[DPE-10893](https://warthogs.atlassian.net/browse/DPE-10893)\] patch: small fixes from JWT failure
  ([Library PR #159](https://github.com/canonical/opensearch-single-kernel-library/pull/159))
- \[[DPE-10867](https://warthogs.atlassian.net/browse/DPE-10867)\] patch: fix continuous writes not resuming after the
  hosts change ([Library PR #152](https://github.com/canonical/opensearch-single-kernel-library/pull/152))
- \[[DPE-10850](https://warthogs.atlassian.net/browse/DPE-10850)\] patch: fix backwards incompatibility in upgrades
  ([Library PR #151](https://github.com/canonical/opensearch-single-kernel-library/pull/151))
- \[[DPE-10876](https://warthogs.atlassian.net/browse/DPE-10876)\] patch: fix cluster formation check race + add re-join
  diagnostics ([Library PR #153](https://github.com/canonical/opensearch-single-kernel-library/pull/153))
- \[[DPE-10922](https://warthogs.atlassian.net/browse/DPE-10922)\] patch: fix flaky plugin tests
  ([Library PR #167](https://github.com/canonical/opensearch-single-kernel-library/pull/167))
- \[[DPE-11026](https://warthogs.atlassian.net/browse/DPE-11026)\] patch: try 3 times for proc down on cluster restart
  ([Library PR #169](https://github.com/canonical/opensearch-single-kernel-library/pull/169))
- \[[DPE-11035](https://warthogs.atlassian.net/browse/DPE-11035)\] patch: update/fix `zizmor` raised issues
  ([Library PR #170](https://github.com/canonical/opensearch-single-kernel-library/pull/170))
- patch: Release 2.19.6 ([Library PR #150](https://github.com/canonical/opensearch-single-kernel-library/pull/150))
- patch: Bump dependencies 2.19.6
  ([Library PR #156](https://github.com/canonical/opensearch-single-kernel-library/pull/156))
- patch: Azure connection pool fix
  ([Library PR #163](https://github.com/canonical/opensearch-single-kernel-library/pull/163))
- patch: Fix integration tests
  ([Library PR #143](https://github.com/canonical/opensearch-single-kernel-library/pull/143))
- patch: Fix issue with Peer cluster departing
  ([Library PR #171](https://github.com/canonical/opensearch-single-kernel-library/pull/171))
- patch: remove sensitive logging
  ([Library PR #190](https://github.com/canonical/opensearch-single-kernel-library/pull/190))
- patch: ARM Support ([Library PR #164](https://github.com/canonical/opensearch-single-kernel-library/pull/164))
- patch: Ignore `google.api_core` EOL warnings
  ([Library PR #200](https://github.com/canonical/opensearch-single-kernel-library/pull/200))
- \[[DPE-10923](https://warthogs.atlassian.net/browse/DPE-10923)\] patch: medium regressions
  ([Library PR #211](https://github.com/canonical/opensearch-single-kernel-library/pull/211))
- patch: fix deleting fields with empty values
  ([Library PR #209](https://github.com/canonical/opensearch-single-kernel-library/pull/209))
- patch: Increase `get_snapshot` timeout
  ([Library PR #206](https://github.com/canonical/opensearch-single-kernel-library/pull/206))
- patch: fix `is_service_started`
  ([Library PR #228](https://github.com/canonical/opensearch-single-kernel-library/pull/228))
- \[[DPE-11398](https://warthogs.atlassian.net/browse/DPE-11398)\] patch: custom CA removal
  ([Library PR #227](https://github.com/canonical/opensearch-single-kernel-library/pull/227))
- \[[DPE-11054](https://warthogs.atlassian.net/browse/DPE-11054)\] patch: fix TLS certificate renewal flow
  ([Library PR #173](https://github.com/canonical/opensearch-single-kernel-library/pull/173))
- \[[DPE-11207](https://warthogs.atlassian.net/browse/DPE-11207)\] patch: fix clean-ups on relation departed
  ([Library PR #193](https://github.com/canonical/opensearch-single-kernel-library/pull/193))
- patch: CA rotation fix for external clients
  ([Library PR #202](https://github.com/canonical/opensearch-single-kernel-library/pull/202))
- patch: Fix status Missing TLS relation when unit is dying
  ([Library PR #230](https://github.com/canonical/opensearch-single-kernel-library/pull/230))
- patch: Recover keystore credentials for SMTP and backups
  ([Library PR #207](https://github.com/canonical/opensearch-single-kernel-library/pull/207))
- \[[DPE-11190](https://warthogs.atlassian.net/browse/DPE-11190)\] patch: opensearch roles validation error is crashing
  the charm ([Library PR #229](https://github.com/canonical/opensearch-single-kernel-library/pull/229))
- patch: Fix linting error ([Library PR #234](https://github.com/canonical/opensearch-single-kernel-library/pull/234))
- patch: LDAP integration ([Library PR #97](https://github.com/canonical/opensearch-single-kernel-library/pull/97))
- patch: switch to `gh` runners
  ([Library PR #246](https://github.com/canonical/opensearch-single-kernel-library/pull/246))
- patch: fix failing integration tests
  ([Library PR #231](https://github.com/canonical/opensearch-single-kernel-library/pull/231))
- patch: backup credentials validation on recompute
  ([Library PR #226](https://github.com/canonical/opensearch-single-kernel-library/pull/226))
- patch: Fix deferred start event during unit removal
  ([Library PR #204](https://github.com/canonical/opensearch-single-kernel-library/pull/204))
- patch: fix large deployments races
  ([Library PR #236](https://github.com/canonical/opensearch-single-kernel-library/pull/236))
- patch: fix secrets related exception (`modelerror` / `secretnotfound`)
  ([Library PR #235](https://github.com/canonical/opensearch-single-kernel-library/pull/235))
- patch: Enable tests that were skipped for OpenSearch Dashboard
  ([Library PR #255](https://github.com/canonical/opensearch-single-kernel-library/pull/255))
- \[[DPE-11268](https://warthogs.atlassian.net/browse/DPE-11268)\] patch: fix rejected role-changing
  ([Library PR #272](https://github.com/canonical/opensearch-single-kernel-library/pull/272))
- patch: bug fixes ([Library PR #245](https://github.com/canonical/opensearch-single-kernel-library/pull/245))
- patch: Bump dependencies to address security issues - Prepare for 2.19.6 stable release
  ([Library PR #264](https://github.com/canonical/opensearch-single-kernel-library/pull/264))
- patch: Fixing issue of Certificate Expiry lost when Leader is changed
  ([Library PR #260](https://github.com/canonical/opensearch-single-kernel-library/pull/260))
- \[[DPE-11184](https://warthogs.atlassian.net/browse/DPE-11184)\] patch: fix index creation failed status
  ([Library PR #208](https://github.com/canonical/opensearch-single-kernel-library/pull/208))
- patch: Fix recovering object storage credentials after main is promoted after demotion
  ([Library PR #285](https://github.com/canonical/opensearch-single-kernel-library/pull/285))
- patch: Fix issue when profile config is changed
  ([Library PR #225](https://github.com/canonical/opensearch-single-kernel-library/pull/225))
- \[[DPE-11950](https://warthogs.atlassian.net/browse/DPE-11950)\] patch: lifecycle and statuses
  ([Library PR #284](https://github.com/canonical/opensearch-single-kernel-library/pull/284))
- \[[DPE-11346](https://warthogs.atlassian.net/browse/DPE-11346)\] patch: exclusions fixes
  ([Library PR #286](https://github.com/canonical/opensearch-single-kernel-library/pull/286))
- patch: Migrate to `charmlibs.snap`
  ([Library PR #291](https://github.com/canonical/opensearch-single-kernel-library/pull/291))
- patch: Integrate Flake0 to OpenSearch Single Kernel Library
  ([Library PR #296](https://github.com/canonical/opensearch-single-kernel-library/pull/296))
- patch: Add logs for peer-relation events and add python setup phase to the Integration Tests collection
  ([Library PR #294](https://github.com/canonical/opensearch-single-kernel-library/pull/294))
- patch: clear CA rotation flags
  ([Library PR #262](https://github.com/canonical/opensearch-single-kernel-library/pull/262))
- patch: Add Snap OpenSearch 2.19.5 ([Artifacts PR #10](https://github.com/canonical/opensearch-artifacts/pull/10))
- patch: Add OpenSearch Snap 2.19.5 ([Artifacts PR #3](https://github.com/canonical/opensearch-artifacts/pull/3))
- patch: `security.md`
  ([commit 8619125](https://github.com/canonical/opensearch-artifacts/commit/861912573911573a02bbd6d13a9c944e94a1dd05))
- Release/2.19.6 ([Artifacts PR #15](https://github.com/canonical/opensearch-artifacts/pull/15))
- Add OpenSearch 2.x Standard Rock, and add support for arm64 in snap
  ([Artifacts PR #31](https://github.com/canonical/opensearch-artifacts/pull/31))
- patch: Adding OpenSearch chiseled 2.x rock and snap
  ([Artifacts PR #24](https://github.com/canonical/opensearch-artifacts/pull/24))
- patch: publish OpenSearch 2.19.7 ([Artifacts PR #51](https://github.com/canonical/opensearch-artifacts/pull/51))
- patch: Backport OpenSearch standard snap from 3.x to 2.x
  ([Artifacts PR #52](https://github.com/canonical/opensearch-artifacts/pull/52))

## Charmed OpenSearch Dashboards

Changes to the Charmed OpenSearch Dashboards charm, the OpenSearch Dashboards single-kernel library and the OpenSearch
Dashboards snap packaging.

### Bug fixes

This release includes the following bug fixes:

- fix: Use only one Snap in OpenSearch Dashboards 2.x with prometheus exporter
  ([Artifacts PR #41](https://github.com/canonical/opensearch-artifacts/pull/41))

### Other improvements

This release includes the following other improvements:

- Documentation content migrated and published to RTD
  ([PR #225](https://github.com/canonical/opensearch-dashboards-operator/pull/225))
- docs: Update the Dashboards docs to fit into OpenSearch docs better
  ([PR #234](https://github.com/canonical/opensearch-dashboards-operator/pull/234))
- docs: Fix spell check errors in READMEs
  ([PR #237](https://github.com/canonical/opensearch-dashboards-operator/pull/237))
- docs: update `README.md` ([PR #239](https://github.com/canonical/opensearch-dashboards-operator/pull/239))
- \[[DPE-9414](https://warthogs.atlassian.net/browse/DPE-9414)\] docs: Build submodule automation
  ([PR #241](https://github.com/canonical/opensearch-dashboards-operator/pull/241))
- patch: fix spread installation ([PR #246](https://github.com/canonical/opensearch-dashboards-operator/pull/246))
- docs: Test PR automation ([PR #250](https://github.com/canonical/opensearch-dashboards-operator/pull/250))
- docs: Fix dashboards docs update workflow
  ([PR #252](https://github.com/canonical/opensearch-dashboards-operator/pull/252))
- \[[DPE-9763](https://warthogs.atlassian.net/browse/DPE-9763)\] patch: Migrate to single kernel
  ([PR #253](https://github.com/canonical/opensearch-dashboards-operator/pull/253))
- patch: Bump opensearch-dashboards-charms-single-kernel to v0.0.6
  ([PR #266](https://github.com/canonical/opensearch-dashboards-operator/pull/266))
- Update rust in charmcraft.yaml ([PR #268](https://github.com/canonical/opensearch-dashboards-operator/pull/268))
- docs: Documentation content revamp ([PR #273](https://github.com/canonical/opensearch-dashboards-operator/pull/273))
- \[[DPE-10681](https://warthogs.atlassian.net/browse/DPE-10681)\] patch: Merge dashboards k8s in dashboards-operator
  ([PR #275](https://github.com/canonical/opensearch-dashboards-operator/pull/275))
- \[[DPE-10681](https://warthogs.atlassian.net/browse/DPE-10681)\] patch: Fix release
  ([PR #278](https://github.com/canonical/opensearch-dashboards-operator/pull/278))
- docs: Fix a link ([PR #276](https://github.com/canonical/opensearch-dashboards-operator/pull/276))
- patch: Bump opensearch-dashboards-charms-single-kernel to v0.0.10
  ([PR #281](https://github.com/canonical/opensearch-dashboards-operator/pull/281))
- docs: docs revamp minor updates migration
  ([PR #282](https://github.com/canonical/opensearch-dashboards-operator/pull/282))
- patch: Bump opensearch-dashboards-charms-single-kernel to v0.0.11
  ([PR #283](https://github.com/canonical/opensearch-dashboards-operator/pull/283))
- patch: fix release workflow ([PR #287](https://github.com/canonical/opensearch-dashboards-operator/pull/287))
- patch: Improve integration tests ([PR #288](https://github.com/canonical/opensearch-dashboards-operator/pull/288))
- patch: Bump opensearch-dashboards-charms-single-kernel to v2.0.1
  ([PR #293](https://github.com/canonical/opensearch-dashboards-operator/pull/293))
- \[[DPE-11104](https://warthogs.atlassian.net/browse/DPE-11104)\] patch: refactor terraform modules
  ([PR #289](https://github.com/canonical/opensearch-dashboards-operator/pull/289))
- fix: Update for certificates interface integration in tutorial
  ([PR #297](https://github.com/canonical/opensearch-dashboards-operator/pull/297))
- fix: Integration tests fix for certificates explicit integration
  ([PR #298](https://github.com/canonical/opensearch-dashboards-operator/pull/298))
- patch: Bump opensearch-dashboards-charms-single-kernel to v2.0.2
  ([PR #310](https://github.com/canonical/opensearch-dashboards-operator/pull/310))
- patch: Add `icon.svg` to the charmcraft definition
  ([PR #309](https://github.com/canonical/opensearch-dashboards-operator/pull/309))
- patch: Bump provider to 2.2.1 ([PR #312](https://github.com/canonical/opensearch-dashboards-operator/pull/312))
- fix(docs): remove the unavailable `rst2html` dependency
  ([PR #314](https://github.com/canonical/opensearch-dashboards-operator/pull/314))
- \[[DPE-9763](https://warthogs.atlassian.net/browse/DPE-9763)\] patch: Fix charm classes naming
  ([Library PR #22](https://github.com/canonical/opensearch-dashboards-single-kernel-library/pull/22))
- \[[DPE-9763](https://warthogs.atlassian.net/browse/DPE-9763)\] patch: Bump dependent charms
  ([Library PR #23](https://github.com/canonical/opensearch-dashboards-single-kernel-library/pull/23))
- patch: Add README ([Library PR #24](https://github.com/canonical/opensearch-dashboards-single-kernel-library/pull/24))
- patch: Use single kernel package from PyPI to add single-kernel repository to CCC-hub
  ([Library PR #26](https://github.com/canonical/opensearch-dashboards-single-kernel-library/pull/26))
- \[[DPE-9664](https://warthogs.atlassian.net/browse/DPE-9664)\] patch: Fix release write permissions
  ([Library PR #50](https://github.com/canonical/opensearch-dashboards-single-kernel-library/pull/50))
- patch: Add workflow permission
  ([Library PR #55](https://github.com/canonical/opensearch-dashboards-single-kernel-library/pull/55))
- patch: Add permissions to PR bumping workflow
  ([Library PR #56](https://github.com/canonical/opensearch-dashboards-single-kernel-library/pull/56))
- patch: Bump dependencies
  ([Library PR #58](https://github.com/canonical/opensearch-dashboards-single-kernel-library/pull/58))
- patch: small patches
  ([Library PR #71](https://github.com/canonical/opensearch-dashboards-single-kernel-library/pull/71))
- patch: bump the python-dependencies group across 1 directory with 2 updates
  ([Library PR #74](https://github.com/canonical/opensearch-dashboards-single-kernel-library/pull/74))
- patch: Fix upgrade tests
  ([Library PR #80](https://github.com/canonical/opensearch-dashboards-single-kernel-library/pull/80))
- patch: change Dependabot commit messages
  ([Library PR #90](https://github.com/canonical/opensearch-dashboards-single-kernel-library/pull/90))
- patch: Improvements to integration tests
  ([Library PR #91](https://github.com/canonical/opensearch-dashboards-single-kernel-library/pull/91))
- patch: Bump dependencies versions
  ([Library PR #92](https://github.com/canonical/opensearch-dashboards-single-kernel-library/pull/92))
- patch: Adding ARM support to spread, CI and to integration tests
  ([Library PR #97](https://github.com/canonical/opensearch-dashboards-single-kernel-library/pull/97))
- patch: Bump Dependencies - Prepare for 2.19.6 stable release
  ([Library PR #114](https://github.com/canonical/opensearch-dashboards-single-kernel-library/pull/114))
- patch: Fix Status Message on Start after unit rebooted
  ([Library PR #116](https://github.com/canonical/opensearch-dashboards-single-kernel-library/pull/116))
- patch: Migrate to `charmlibs.snap`
  ([Library PR #121](https://github.com/canonical/opensearch-dashboards-single-kernel-library/pull/121))
- patch: Integrate Flake0 to OpenSearch Dashboards Single Kernel Library
  ([Library PR #122](https://github.com/canonical/opensearch-dashboards-single-kernel-library/pull/122))
- patch: Adding OpenSearch Dashboards 2/edge snap
  ([Artifacts PR #13](https://github.com/canonical/opensearch-artifacts/pull/13))
- Release/2.19.6 ([Artifacts PR #15](https://github.com/canonical/opensearch-artifacts/pull/15))
- patch: Add OpenSearch Dashboards 2.19.6 Charmed snap and rock
  ([Artifacts PR #26](https://github.com/canonical/opensearch-artifacts/pull/26))
- patch: publish OpenSearch Dashboards 2.19.7
  ([Artifacts PR #55](https://github.com/canonical/opensearch-artifacts/pull/55))

## Compatibility

The following table lists the charm revisions, supported Ubuntu bases and architectures, and the artifacts used by this
release. Each charm is published as four revisions, one for every combination of Ubuntu base and architecture.

| Charm                         | Revision | Ubuntu base | Hardware architecture | OpenSearch version                                                                         | Minimum Juju version | Artifacts                                                        |
| :---------------------------- | :------- | :---------- | :-------------------- | :----------------------------------------------------------------------------------------- | :------------------- | :--------------------------------------------------------------- |
| Charmed OpenSearch            | 430      | 24.04       | ARM64                 | [v2.19.6](https://github.com/opensearch-project/OpenSearch/releases/tag/2.19.6)            | 3.5+                 | Snap: [revision 192](https://snapcraft.io/opensearch)            |
| Charmed OpenSearch            | 431      | 24.04       | AMD64                 | [v2.19.6](https://github.com/opensearch-project/OpenSearch/releases/tag/2.19.6)            | 3.5+                 | Snap: [revision 193](https://snapcraft.io/opensearch)            |
| Charmed OpenSearch            | 432      | 22.04       | AMD64                 | [v2.19.6](https://github.com/opensearch-project/OpenSearch/releases/tag/2.19.6)            | 3.5+                 | Snap: [revision 193](https://snapcraft.io/opensearch)            |
| Charmed OpenSearch            | 433      | 22.04       | ARM64                 | [v2.19.6](https://github.com/opensearch-project/OpenSearch/releases/tag/2.19.6)            | 3.5+                 | Snap: [revision 192](https://snapcraft.io/opensearch)            |
| Charmed OpenSearch Dashboards | 101      | 24.04       | ARM64                 | [v2.19.6](https://github.com/opensearch-project/OpenSearch-Dashboards/releases/tag/2.19.6) | 3.5+                 | Snap: [revision 156](https://snapcraft.io/opensearch-dashboards) |
| Charmed OpenSearch Dashboards | 102      | 22.04       | ARM64                 | [v2.19.6](https://github.com/opensearch-project/OpenSearch-Dashboards/releases/tag/2.19.6) | 3.5+                 | Snap: [revision 156](https://snapcraft.io/opensearch-dashboards) |
| Charmed OpenSearch Dashboards | 103      | 24.04       | AMD64                 | [v2.19.6](https://github.com/opensearch-project/OpenSearch-Dashboards/releases/tag/2.19.6) | 3.5+                 | Snap: [revision 155](https://snapcraft.io/opensearch-dashboards) |
| Charmed OpenSearch Dashboards | 104      | 22.04       | AMD64                 | [v2.19.6](https://github.com/opensearch-project/OpenSearch-Dashboards/releases/tag/2.19.6) | 3.5+                 | Snap: [revision 155](https://snapcraft.io/opensearch-dashboards) |
