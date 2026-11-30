---
myst:
  html_meta:
    description: Charmed OpenSearch K8s Revisions 77-80 release notes - the first release of Charmed OpenSearch on Kubernetes with OpenSearch 2.19.6.
---

<!--
REVIEW NOTES (hidden; not part of the published page)

Scope and sources
- Product: Charmed OpenSearch (Kubernetes charms), track 2 (branch 2/edge). This is the first release-notes document for the Kubernetes substrate: the folder docs/reference/release-notes/k8s/ held no notes before, and the Kubernetes charms are published only in the 2/edge channel (opensearch-k8s revision 76 and opensearch-dashboards-k8s revision 23 on Charmhub, checked 2026-11-30).
- Components covered: Charmed OpenSearch (opensearch-k8s), Charmed OpenSearch Dashboards (opensearch-dashboards-k8s). Same five source repositories as the machine notes (revisions 430-433). Settings reused from the machine notes: single track, auto-sort on, no documentation or Renovate exclusion.
- Starting points (range: from-ref exclusive .. to-ref inclusive; SHAs resolved on 2026-11-30). As there are no previous Kubernetes notes, each range starts where Kubernetes-related work began in that repository:
  - canonical/opensearch-operator: 72b7a9a0c5^ (caaf43abf5, 2026-07-23) .. 2/edge HEAD 6dc6cee471. 42 commits. Starts before PR #830, which moved the Kubernetes charm into this repository. The latest Kubernetes tags opensearch-k8s/rev73-76 are on f7022bd006; the two later commits are PR #894 (docs build) and PR #893 (single-kernel library v2.0.11).
  - canonical/opensearch-dashboards-operator: 186da44^ (f1551b8907) .. 2/edge HEAD 29ed6bc3f5. 18 commits. Starts before PR #275, which merged the Kubernetes charm into this repository. The latest Kubernetes tags opensearch-dashboards-k8s/rev18, 19, 22 and 23 are on 68b8a1ddfd; the two later commits only change Terraform and the docs build.
  - canonical/opensearch-single-kernel-library: 820d5ce^ (c690f5d7a1, 2026-07-02, "Add K8s support" in PR #64) .. 2/edge HEAD dc2b0a80b6. 71 commits. The charm pins v2.0.11 (6988613533); three later commits are included, as in the machine notes.
  - canonical/opensearch-dashboards-single-kernel-library: 72c1f57^ (f3774109c1, 2026-07-01, PR #6 "K8s charm - Port all features") .. 2/edge HEAD 741704cc48. 17 commits. The charm pins v2.0.3 (14e5adc2d1); one later commit is included.
  - canonical/opensearch-artifacts: track 2 = branch 2/edge, repository root 7871e05 (Initial commit, empty) .. 2/edge HEAD 9035371559. 23 commits.
- Discovered, not included: canonical/opensearch-k8s-operator (archived 2026-09-01). It was the interim home of the Kubernetes charm: 29 commits without pull requests (bootstrap, CI and archiving), superseded by PR #830 in opensearch-operator. Add it if its history should be listed.
- Entry counts (raw = kept + omitted + duplicates removed; commits in range):
  - opensearch-operator 42 = 42 + 0 + 0
  - opensearch-single-kernel-library 71 = 68 + 3 + 0
  - opensearch-artifacts 23 = 13 + 10 + 0 (PR #15 is listed under both components; PR #3 had 7 commits and PR #10 had 2)
  - opensearch-dashboards-operator 18 = 18 + 0 + 0
  - opensearch-dashboards-single-kernel-library 17 = 16 + 1 + 0
- Selection rule: entries are kept when they change code, tests, CI or docs shared by the machine and Kubernetes charms, or are specific to Kubernetes. Entries specific to the machine charms were omitted (they are on the machine notes): library PR #135 (snapd store version) and PR #228 (`is_service_started` in the VM workload), library PR #291 and dashboards library PR #121 (migration to `charmlibs.snap`), and the snap-only artifacts PRs #3, #10 and #13. Rock entries that the machine notes omit were added: artifacts PR #4, #14, #34 and #36. Kubernetes entries that the machine notes omit were added (see below).
- Documentation and Renovate exclusion filters: not requested, not applied. The DA186 full list is therefore preserved, including documentation, CI and dependency entries.
- Template: templates/opensearch.md.j2 layout (revision 315 structure), with per-component sections as in the machine notes. The entry text of entries shared with the machine notes is reused verbatim from revisions 430-433 (spelling and formatting fixes included).

Auto-sort (enabled by request; ran per repository, no entry was edited or moved across components)
- Library titles use the neutral patch: prefix, which the strict prefix rule leaves in Other improvements, so on its own the rule moved nothing and left Features and Bug fixes empty. A second pass, based on the entry title and the files each PR changed, moved the entries below. This is a judgement call that goes beyond the strict rule used on the machine notes.
- Moved from Other improvements to Bug fixes (title has a fix signal, and the PR changes shipped code in opensearch_single_kernel, single_kernel_opensearch_dashboards, kubernetes or machine; no CI, test, docs or release wording in the title): Charmed OpenSearch: library PR #82, library PR #113, library PR #110, library PR #159, library PR #151, library PR #163, library PR #171, library PR #185, library PR #211, library PR #209, library PR #173, library PR #193, library PR #202, library PR #230, library PR #204, library PR #236, library PR #235, library PR #272, library PR #245, library PR #260, library PR #208, library PR #285, library PR #225, library PR #286; Charmed OpenSearch Dashboards: library PR #116.
- Moved from Other improvements to Features (judgement, no prefix signal): library PR #62 (K8s minor version upgrades), library PR #97 (LDAP integration), library PR #164 (ARM support), dashboards library PR #6 (K8s charm - port all features).
- Kept in Other improvements despite a fix signal, because the fix targets CI, tests, tooling, release plumbing or docs: operator PR #836, #848, #854, #878, #881, #894; library PR #85, #121, #132, #143, #148, #152, #153, #160, #167, #170, #231, #234; dashboards operator PR #276, #278, #287, #297, #298, #314; dashboards library PR #50, #61, #80; artifacts PR #34, #36. Review operator PR #881 (OAuth metadata and documentation) and library PR #152 and #153 (changes tests only, but fix real races) by hand.
- Kept in Bug fixes: artifacts PR #41 (fix: prefix; listed under Charmed OpenSearch Dashboards).
- Not moved, review by hand: library PR #64 (title says integration tests, but it carries the "Add K8s support" commit 820d5ce), operator PR #830 and dashboards operator PR #275 (K8s charm merged into the repositories), dashboards library PR #97 (ARM support in CI and tests only).
- Features present on the machine notes (GCS snapshots, SMTP, rollback compatibility: operator PR #766, #782, #789, #786) predate the start of the Kubernetes ranges and are not listed here. Extend the operator range if the release owner wants them in the Kubernetes Features section.

Edits made to entry text (spelling, formatting only): K8s capitalised, code-like tokens put in backticks. New entries (not on the machine notes): operator PR #836, #840, #857, #874, #875 and #893; library PR #62, #64, #93, #111, #121, #134, #185 and #201; dashboards operator PR #294 and #295; dashboards library PR #6 and #61; artifacts PR #4, #14, #34 and #36. Link texts are prefixed (Library PR, Artifacts PR) because PR numbers repeat across repositories.

TODOs for the release owner
- Verify the release revisions. The title uses the range 77-80 because the latest opensearch-k8s tags are rev73-76 (one group of four, one for every combination of Ubuntu base and architecture, all on the machine release commit f7022bd006) and the next group would be 77-80. The proposed Charmed OpenSearch Dashboards revisions are 24-27 (latest tags: rev22 and rev23; rev20 and rev21 have no tag). If the published numbers differ, update the title, the file name, the anchor, the description, the intro, the index pages and the Compatibility table.
- Set the release date on the line under the title.
- Verify the revision to platform mapping in the Compatibility table against Charmhub (charmcraft revisions opensearch-k8s and charmcraft revisions opensearch-dashboards-k8s) and link each revision to its git tag once the tags exist. The mapping is a best guess copied from the machine notes (OpenSearch: 24.04 ARM64, 24.04 AMD64, 22.04 AMD64, 22.04 ARM64; Dashboards: 24.04 ARM64, 22.04 ARM64, 24.04 AMD64, 22.04 AMD64).
- Verify that the Kubernetes charms are released to the 2/edge channel only; the intro says so. Update the intro when the release is promoted to another channel.
- Confirm the pinned library versions in both charms before publishing. The list includes library commits made after v2.0.11 (OpenSearch library, three commits) and v2.0.3 (OpenSearch Dashboards library, one commit); remove any that the released charm does not ship.
- Confirm the OCI images. The charms pin ghcr.io/canonical/opensearch-charmed@sha256:8071b53e8a25d578502313555eaa6caa5182a22b86b9005c9cc70504228bb39c and ghcr.io/canonical/opensearch-dashboards-charmed@sha256:48a158f7bd007ef52aee56df2e420b9270a967c1d898f954609f3480736a1ec0 (OpenSearch 2.19.6, checked in the Dashboards case). The artifacts list also contains the later 2.19.7 publication entries (Artifacts PR #51, #52 and #55), which the charms do not pin. Remove them if 2.19.7 is not part of this release.
- Verify the minimum Juju version for the Kubernetes charms; the table repeats the 3.5+ value of the machine notes.
- Verify the entries for opensearch-operator PR #830, #861 and #890 and opensearch-dashboards-operator PR #275 and #278: they change the repository layout and Terraform modules that are shared with the machine charms.
- Run the docs checks (make spelling, make linkcheck) again after any edit to this page.
-->

(reference-release-notes-revision-77-80)=

# Revisions 77-80

November 30, 2026

This is the first release of Charmed OpenSearch on Kubernetes. The `opensearch-k8s` and `opensearch-dashboards-k8s`
charms deploy OpenSearch and OpenSearch Dashboards 2.19.6 from OCI images and are published in the `2/edge` channel of
Charmhub. They are built on the OpenSearch and OpenSearch Dashboards single-kernel libraries that they share with the
machine charms.

The charms support TLS encryption, backups to S3, Azure and Google Cloud Storage (GCS), OAuth, JWT, LDAP and SMTP
integrations, COS observability, in-place minor version upgrades and the ARM64 architecture. The list of changes covers
the charm repositories, the single-kernel libraries and the rock packaging repository, including changes shared with the
machine charms.

[Charmhub](https://charmhub.io/opensearch-k8s) | [Deploy guide](how-to-deploy-standard) |
[Upgrade instructions](how-to-minor-upgrade) | [System requirements](reference-system-requirements)

## Charmed OpenSearch

Changes to the Charmed OpenSearch charm, the OpenSearch single-kernel library and the OpenSearch rock packaging.

### Features

This release includes the following new features:

- \[[DPE-9760](https://warthogs.atlassian.net/browse/DPE-9760)\] patch: K8s minor version upgrades (v2)
  ([Library PR #62](https://github.com/canonical/opensearch-single-kernel-library/pull/62))
- patch: ARM Support ([Library PR #164](https://github.com/canonical/opensearch-single-kernel-library/pull/164))
- patch: LDAP integration ([Library PR #97](https://github.com/canonical/opensearch-single-kernel-library/pull/97))

### Bug fixes

This release includes the following bug fixes:

- patch: Bug fixes ([Library PR #82](https://github.com/canonical/opensearch-single-kernel-library/pull/82))
- \[[DPE-10533](https://warthogs.atlassian.net/browse/DPE-10533)\] patch: fix security index init raced ahead of CM
  ([Library PR #113](https://github.com/canonical/opensearch-single-kernel-library/pull/113))
- patch: Addressing the high regressions
  ([Library PR #110](https://github.com/canonical/opensearch-single-kernel-library/pull/110))
- \[[DPE-10893](https://warthogs.atlassian.net/browse/DPE-10893)\] patch: small fixes from JWT failure
  ([Library PR #159](https://github.com/canonical/opensearch-single-kernel-library/pull/159))
- \[[DPE-10850](https://warthogs.atlassian.net/browse/DPE-10850)\] patch: fix backwards incompatibility in upgrades
  ([Library PR #151](https://github.com/canonical/opensearch-single-kernel-library/pull/151))
- patch: Azure connection pool fix
  ([Library PR #163](https://github.com/canonical/opensearch-single-kernel-library/pull/163))
- patch: Fix issue with Peer cluster departing
  ([Library PR #171](https://github.com/canonical/opensearch-single-kernel-library/pull/171))
- patch: fix lib log level setting
  ([Library PR #185](https://github.com/canonical/opensearch-single-kernel-library/pull/185))
- \[[DPE-10923](https://warthogs.atlassian.net/browse/DPE-10923)\] patch: medium regressions
  ([Library PR #211](https://github.com/canonical/opensearch-single-kernel-library/pull/211))
- patch: fix deleting fields with empty values
  ([Library PR #209](https://github.com/canonical/opensearch-single-kernel-library/pull/209))
- \[[DPE-11054](https://warthogs.atlassian.net/browse/DPE-11054)\] patch: fix TLS certificate renewal flow
  ([Library PR #173](https://github.com/canonical/opensearch-single-kernel-library/pull/173))
- \[[DPE-11207](https://warthogs.atlassian.net/browse/DPE-11207)\] patch: fix clean-ups on relation departed
  ([Library PR #193](https://github.com/canonical/opensearch-single-kernel-library/pull/193))
- patch: CA rotation fix for external clients
  ([Library PR #202](https://github.com/canonical/opensearch-single-kernel-library/pull/202))
- patch: Fix status Missing TLS relation when unit is dying
  ([Library PR #230](https://github.com/canonical/opensearch-single-kernel-library/pull/230))
- patch: Fix deferred start event during unit removal
  ([Library PR #204](https://github.com/canonical/opensearch-single-kernel-library/pull/204))
- patch: fix large deployments races
  ([Library PR #236](https://github.com/canonical/opensearch-single-kernel-library/pull/236))
- patch: fix secrets related exception (`modelerror` / `secretnotfound`)
  ([Library PR #235](https://github.com/canonical/opensearch-single-kernel-library/pull/235))
- \[[DPE-11268](https://warthogs.atlassian.net/browse/DPE-11268)\] patch: fix rejected role-changing
  ([Library PR #272](https://github.com/canonical/opensearch-single-kernel-library/pull/272))
- patch: bug fixes ([Library PR #245](https://github.com/canonical/opensearch-single-kernel-library/pull/245))
- patch: Fixing issue of Certificate Expiry lost when Leader is changed
  ([Library PR #260](https://github.com/canonical/opensearch-single-kernel-library/pull/260))
- \[[DPE-11184](https://warthogs.atlassian.net/browse/DPE-11184)\] patch: fix index creation failed status
  ([Library PR #208](https://github.com/canonical/opensearch-single-kernel-library/pull/208))
- patch: Fix recovering object storage credentials after main is promoted after demotion
  ([Library PR #285](https://github.com/canonical/opensearch-single-kernel-library/pull/285))
- patch: Fix issue when profile config is changed
  ([Library PR #225](https://github.com/canonical/opensearch-single-kernel-library/pull/225))
- \[[DPE-11346](https://warthogs.atlassian.net/browse/DPE-11346)\] patch: exclusions fixes
  ([Library PR #286](https://github.com/canonical/opensearch-single-kernel-library/pull/286))

### Other improvements

This release includes the following other improvements:

- \[[DPE-10677](https://warthogs.atlassian.net/browse/DPE-10677)\] patch: Grouping the kubernetes charm and VM charm in
  single repo ([PR #830](https://github.com/canonical/opensearch-operator/pull/830))
- patch: Remove tag job from release workflows ([PR #834](https://github.com/canonical/opensearch-operator/pull/834))
- patch: Fix tag in `metadata.yaml` ([PR #836](https://github.com/canonical/opensearch-operator/pull/836))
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
- \[[DPE-10924](https://warthogs.atlassian.net/browse/DPE-10924)\] patch: K8s upgrades docs
  ([PR #857](https://github.com/canonical/opensearch-operator/pull/857))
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
- Docs: Update deploy guide for K8s ([PR #840](https://github.com/canonical/opensearch-operator/pull/840))
- docs: add K8s COS monitoring guide ([PR #874](https://github.com/canonical/opensearch-operator/pull/874))
- chore: Update OpenSearch Dashboards docs submodule
  ([PR #877](https://github.com/canonical/opensearch-operator/pull/877))
- Update large deployment guide for K8s ([PR #875](https://github.com/canonical/opensearch-operator/pull/875))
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
- \[[DPE-11346](https://warthogs.atlassian.net/browse/DPE-11346)\] patch: Bump opensearch-charms-single-kernel to
  v2.0.11 ([PR #893](https://github.com/canonical/opensearch-operator/pull/893))
- \[[DPE-9755](https://warthogs.atlassian.net/browse/DPE-9755)\] patch: Add Integration tests for K8s
  ([Library PR #64](https://github.com/canonical/opensearch-single-kernel-library/pull/64))
- patch: Dependabot and permissions
  ([Library PR #102](https://github.com/canonical/opensearch-single-kernel-library/pull/102))
- \[[DPE-10638](https://warthogs.atlassian.net/browse/DPE-10638)\] patch: add K8s operator to bump charm dependency
  ([Library PR #111](https://github.com/canonical/opensearch-single-kernel-library/pull/111))
- \[[DPE-10300](https://warthogs.atlassian.net/browse/DPE-10300)\] patch: fix integration tests for LD
  ([Library PR #85](https://github.com/canonical/opensearch-single-kernel-library/pull/85))
- patch: Bump dependencies ([Library PR #96](https://github.com/canonical/opensearch-single-kernel-library/pull/96))
- patch: group Dependabot non-major pip updates into one PR
  ([Library PR #117](https://github.com/canonical/opensearch-single-kernel-library/pull/117))
- \[[DPE-10532](https://warthogs.atlassian.net/browse/DPE-10532)\] patch: move to Canonical K8s on CI
  ([Library PR #93](https://github.com/canonical/opensearch-single-kernel-library/pull/93))
- patch: Fix Integration Tests deploying Kubernetes Application without trust flag
  ([Library PR #121](https://github.com/canonical/opensearch-single-kernel-library/pull/121))
- \[[DPE-10748](https://warthogs.atlassian.net/browse/DPE-10748)\] patch: stabilize K8s network cuts
  ([Library PR #134](https://github.com/canonical/opensearch-single-kernel-library/pull/134))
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
- \[[DPE-10867](https://warthogs.atlassian.net/browse/DPE-10867)\] patch: fix continuous writes not resuming after the
  hosts change ([Library PR #152](https://github.com/canonical/opensearch-single-kernel-library/pull/152))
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
- patch: Fix integration tests
  ([Library PR #143](https://github.com/canonical/opensearch-single-kernel-library/pull/143))
- patch: remove sensitive logging
  ([Library PR #190](https://github.com/canonical/opensearch-single-kernel-library/pull/190))
- patch: Ignore `google.api_core` EOL warnings
  ([Library PR #200](https://github.com/canonical/opensearch-single-kernel-library/pull/200))
- patch: enable unit tests for K8s
  ([Library PR #201](https://github.com/canonical/opensearch-single-kernel-library/pull/201))
- patch: Increase `get_snapshot` timeout
  ([Library PR #206](https://github.com/canonical/opensearch-single-kernel-library/pull/206))
- \[[DPE-11398](https://warthogs.atlassian.net/browse/DPE-11398)\] patch: custom CA removal
  ([Library PR #227](https://github.com/canonical/opensearch-single-kernel-library/pull/227))
- patch: Recover keystore credentials for SMTP and backups
  ([Library PR #207](https://github.com/canonical/opensearch-single-kernel-library/pull/207))
- \[[DPE-11190](https://warthogs.atlassian.net/browse/DPE-11190)\] patch: opensearch roles validation error is crashing
  the charm ([Library PR #229](https://github.com/canonical/opensearch-single-kernel-library/pull/229))
- patch: Fix linting error ([Library PR #234](https://github.com/canonical/opensearch-single-kernel-library/pull/234))
- patch: switch to `gh` runners
  ([Library PR #246](https://github.com/canonical/opensearch-single-kernel-library/pull/246))
- patch: fix failing integration tests
  ([Library PR #231](https://github.com/canonical/opensearch-single-kernel-library/pull/231))
- patch: backup credentials validation on recompute
  ([Library PR #226](https://github.com/canonical/opensearch-single-kernel-library/pull/226))
- patch: Enable tests that were skipped for OpenSearch Dashboard
  ([Library PR #255](https://github.com/canonical/opensearch-single-kernel-library/pull/255))
- patch: Bump dependencies to address security issues - Prepare for 2.19.6 stable release
  ([Library PR #264](https://github.com/canonical/opensearch-single-kernel-library/pull/264))
- \[[DPE-11950](https://warthogs.atlassian.net/browse/DPE-11950)\] patch: lifecycle and statuses
  ([Library PR #284](https://github.com/canonical/opensearch-single-kernel-library/pull/284))
- patch: Integrate Flake0 to OpenSearch Single Kernel Library
  ([Library PR #296](https://github.com/canonical/opensearch-single-kernel-library/pull/296))
- patch: Add logs for peer-relation events and add python setup phase to the Integration Tests collection
  ([Library PR #294](https://github.com/canonical/opensearch-single-kernel-library/pull/294))
- patch: clear CA rotation flags
  ([Library PR #262](https://github.com/canonical/opensearch-single-kernel-library/pull/262))
- patch: `security.md`
  ([commit 8619125](https://github.com/canonical/opensearch-artifacts/commit/861912573911573a02bbd6d13a9c944e94a1dd05))
- patch: Add OpenSearch Rock 2.19.5 ([Artifacts PR #4](https://github.com/canonical/opensearch-artifacts/pull/4))
- Release/2.19.6 ([Artifacts PR #15](https://github.com/canonical/opensearch-artifacts/pull/15))
- Add OpenSearch 2.x Standard Rock, and add support for arm64 in snap
  ([Artifacts PR #31](https://github.com/canonical/opensearch-artifacts/pull/31))
- patch: Adding OpenSearch chiseled 2.x rock and snap
  ([Artifacts PR #24](https://github.com/canonical/opensearch-artifacts/pull/24))
- patch: fix rock lookup ([Artifacts PR #36](https://github.com/canonical/opensearch-artifacts/pull/36))
- patch: publish OpenSearch 2.19.7 ([Artifacts PR #51](https://github.com/canonical/opensearch-artifacts/pull/51))
- patch: Backport OpenSearch standard snap from 3.x to 2.x
  ([Artifacts PR #52](https://github.com/canonical/opensearch-artifacts/pull/52))

## Charmed OpenSearch Dashboards

Changes to the Charmed OpenSearch Dashboards charm, the OpenSearch Dashboards single-kernel library and the OpenSearch
Dashboards rock packaging.

### Features

This release includes the following new features:

- \[[DPE-9664](https://warthogs.atlassian.net/browse/DPE-9664)\] patch: K8s charm - Port all features
  ([Library PR #6](https://github.com/canonical/opensearch-dashboards-single-kernel-library/pull/6))

### Bug fixes

This release includes the following bug fixes:

- fix: Use only one Snap in OpenSearch Dashboards 2.x with prometheus exporter
  ([Artifacts PR #41](https://github.com/canonical/opensearch-artifacts/pull/41))
- patch: Fix Status Message on Start after unit rebooted
  ([Library PR #116](https://github.com/canonical/opensearch-dashboards-single-kernel-library/pull/116))

### Other improvements

This release includes the following other improvements:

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
- docs: add K8s COS monitoring guide ([PR #294](https://github.com/canonical/opensearch-dashboards-operator/pull/294))
- \[[DPE-11104](https://warthogs.atlassian.net/browse/DPE-11104)\] patch: refactor terraform modules
  ([PR #289](https://github.com/canonical/opensearch-dashboards-operator/pull/289))
- fix: Update for certificates interface integration in tutorial
  ([PR #297](https://github.com/canonical/opensearch-dashboards-operator/pull/297))
- fix: Integration tests fix for certificates explicit integration
  ([PR #298](https://github.com/canonical/opensearch-dashboards-operator/pull/298))
- patch: add K8s deploy how-to ([PR #295](https://github.com/canonical/opensearch-dashboards-operator/pull/295))
- patch: Bump opensearch-dashboards-charms-single-kernel to v2.0.2
  ([PR #310](https://github.com/canonical/opensearch-dashboards-operator/pull/310))
- patch: Add `icon.svg` to the charmcraft definition
  ([PR #309](https://github.com/canonical/opensearch-dashboards-operator/pull/309))
- patch: Bump provider to 2.2.1 ([PR #312](https://github.com/canonical/opensearch-dashboards-operator/pull/312))
- fix(docs): remove the unavailable `rst2html` dependency
  ([PR #314](https://github.com/canonical/opensearch-dashboards-operator/pull/314))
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
- \[[DPE-10679](https://warthogs.atlassian.net/browse/DPE-10679)\] patch: Fix upgrade tests after K8s release
  ([Library PR #61](https://github.com/canonical/opensearch-dashboards-single-kernel-library/pull/61))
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
- patch: Integrate Flake0 to OpenSearch Dashboards Single Kernel Library
  ([Library PR #122](https://github.com/canonical/opensearch-dashboards-single-kernel-library/pull/122))
- Add OpenSearch Dashboards 2 edge rock ([Artifacts PR #14](https://github.com/canonical/opensearch-artifacts/pull/14))
- Release/2.19.6 ([Artifacts PR #15](https://github.com/canonical/opensearch-artifacts/pull/15))
- patch: Add OpenSearch Dashboards 2.19.6 Charmed snap and rock
  ([Artifacts PR #26](https://github.com/canonical/opensearch-artifacts/pull/26))
- patch: fix charmed dashboards ([Artifacts PR #34](https://github.com/canonical/opensearch-artifacts/pull/34))
- patch: publish OpenSearch Dashboards 2.19.7
  ([Artifacts PR #55](https://github.com/canonical/opensearch-artifacts/pull/55))

## Compatibility

The following table lists the charm revisions, supported Ubuntu bases and architectures, and the artifacts used by this
release. Each charm is published as four revisions, one for every combination of Ubuntu base and architecture.

| Charm                         | Revision | Ubuntu base | Hardware architecture | OpenSearch version                                                                         | Minimum Juju version | Artifacts                                                    |
| :---------------------------- | :------- | :---------- | :-------------------- | :----------------------------------------------------------------------------------------- | :------------------- | :----------------------------------------------------------- |
| Charmed OpenSearch            | 77       | 24.04       | ARM64                 | [v2.19.6](https://github.com/opensearch-project/OpenSearch/releases/tag/2.19.6)            | 3.5+                 | OCI image: `ghcr.io/canonical/opensearch-charmed`            |
| Charmed OpenSearch            | 78       | 24.04       | AMD64                 | [v2.19.6](https://github.com/opensearch-project/OpenSearch/releases/tag/2.19.6)            | 3.5+                 | OCI image: `ghcr.io/canonical/opensearch-charmed`            |
| Charmed OpenSearch            | 79       | 22.04       | AMD64                 | [v2.19.6](https://github.com/opensearch-project/OpenSearch/releases/tag/2.19.6)            | 3.5+                 | OCI image: `ghcr.io/canonical/opensearch-charmed`            |
| Charmed OpenSearch            | 80       | 22.04       | ARM64                 | [v2.19.6](https://github.com/opensearch-project/OpenSearch/releases/tag/2.19.6)            | 3.5+                 | OCI image: `ghcr.io/canonical/opensearch-charmed`            |
| Charmed OpenSearch Dashboards | 24       | 24.04       | ARM64                 | [v2.19.6](https://github.com/opensearch-project/OpenSearch-Dashboards/releases/tag/2.19.6) | 3.5+                 | OCI image: `ghcr.io/canonical/opensearch-dashboards-charmed` |
| Charmed OpenSearch Dashboards | 25       | 22.04       | ARM64                 | [v2.19.6](https://github.com/opensearch-project/OpenSearch-Dashboards/releases/tag/2.19.6) | 3.5+                 | OCI image: `ghcr.io/canonical/opensearch-dashboards-charmed` |
| Charmed OpenSearch Dashboards | 26       | 24.04       | AMD64                 | [v2.19.6](https://github.com/opensearch-project/OpenSearch-Dashboards/releases/tag/2.19.6) | 3.5+                 | OCI image: `ghcr.io/canonical/opensearch-dashboards-charmed` |
| Charmed OpenSearch Dashboards | 27       | 22.04       | AMD64                 | [v2.19.6](https://github.com/opensearch-project/OpenSearch-Dashboards/releases/tag/2.19.6) | 3.5+                 | OCI image: `ghcr.io/canonical/opensearch-dashboards-charmed` |
