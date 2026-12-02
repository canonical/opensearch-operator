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

This is the first release of the OpenSearch Kubernetes Operator, and OpenSearch Dashboards Kubernetes Operator. It
releases OpenSearch and OpenSearch Dashboards version to 2.19.7, and introduces significant features including ARM64
support, LDAP Authentication and Authorization and full Terraform support.

[Charmhub](https://charmhub.io/opensearch-k8s) | [Deploy guide](how-to-deploy-standard) |
[Upgrade instructions](how-to-minor-upgrade) | [System requirements](reference-system-requirements)

## Charmed OpenSearch

Changes to the Charmed OpenSearch charm, the OpenSearch single-kernel library and the OpenSearch rock packaging.

### Features

This release includes the following new features:

- LDAP integration [PR #97](https://github.com/canonical/opensearch-single-kernel-library/pull/97)
- ARM64 support [PR #164](https://github.com/canonical/opensearch-single-kernel-library/pull/164)
- K8s support [PR #64](https://github.com/canonical/opensearch-single-kernel-library/pull/64)
- Large Deployments in K8s [PR #85](https://github.com/canonical/opensearch-single-kernel-library/pull/85)
- K8s upgrades [PR #62](https://github.com/canonical/opensearch-single-kernel-library/pull/62)
- Upgrade OpenSearch 2.19.7 [PR #289](https://github.com/canonical/opensearch-single-kernel-library/pull/289)

### Bug fixes

This release includes the following bug fixes:

- Clear CA rotation flags after a full rotation
  [PR #262](https://github.com/canonical/opensearch-single-kernel-library/pull/262)
- Fix OpenSearch Exclusions Management [PR #286](https://github.com/canonical/opensearch-single-kernel-library/pull/286)
- Fix OpenSearch Upgrades and Lifecycle statuses during upgrades
  [PR #284](https://github.com/canonical/opensearch-single-kernel-library/pull/284)
- Fix Recovering Object Storage after main demotion/promotion
  [PR #285](https://github.com/canonical/opensearch-single-kernel-library/pull/285)
- Fix OpenSearch profile when changed multiple times
  [PR #225](https://github.com/canonical/opensearch-single-kernel-library/pull/225)
- Fix Seed hosts writing [PR #245](https://github.com/canonical/opensearch-single-kernel-library/pull/245)
- Fix rejected roles changes [PR #272](https://github.com/canonical/opensearch-single-kernel-library/pull/272)
- Fix secrets exceptions [PR #235](https://github.com/canonical/opensearch-single-kernel-library/pull/235)
- Fix large deployment races [PR #236](https://github.com/canonical/opensearch-single-kernel-library/pull/236)
- Recover keystore credentials for SMTP and Backups
  [PR #207](https://github.com/canonical/opensearch-single-kernel-library/pull/207)
- CA rotation fix for external clients [PR #202](https://github.com/canonical/opensearch-single-kernel-library/pull/202)
- Fix Leader-change Certificate Expiry [PR #260](https://github.com/canonical/opensearch-single-kernel-library/pull/260)
- Fix TLS cert renewal flow [PR #173](https://github.com/canonical/opensearch-single-kernel-library/pull/173)
- Fix custom ca removal [PR #227](https://github.com/canonical/opensearch-single-kernel-library/pull/227)
- Fix Peer cluster departing [PR #171](https://github.com/canonical/opensearch-single-kernel-library/pull/171)
- Fix admin certificate not saved on relate TLS certificates
  [PR #82](https://github.com/canonical/opensearch-single-kernel-library/pull/82)
- Fix security index init [PR #113](https://github.com/canonical/opensearch-single-kernel-library/pull/113)
- Small fixes from JWT failure [PR #159](https://github.com/canonical/opensearch-single-kernel-library/pull/159)

<!-- - Fix backwards incompatibility in upgrades [PR #151](https://github.com/canonical/opensearch-single-kernel-library/pull/151)
- Fix deferred start event during unit removal [PR #204](https://github.com/canonical/opensearch-single-kernel-library/pull/204)
- Fix clean-ups on relation departed [PR #193](https://github.com/canonical/opensearch-single-kernel-library/pull/193)
- Fix "Missing TLS relation" status when unit is dying [PR #230](https://github.com/canonical/opensearch-single-kernel-library/pull/230)
- Fix index creation failed status [PR #208](https://github.com/canonical/opensearch-single-kernel-library/pull/208)
- Fix charm crash on OpenSearch roles validation error [PR #229](https://github.com/canonical/opensearch-single-kernel-library/pull/229)
- Fix backup credentials validation on recompute [PR #226](https://github.com/canonical/opensearch-single-kernel-library/pull/226)
- Fix deleting fields with empty values [PR #209](https://github.com/canonical/opensearch-single-kernel-library/pull/209)
- Fix library log level setting [PR #185](https://github.com/canonical/opensearch-single-kernel-library/pull/185)
- Increase `get_snapshot` timeout [PR #206](https://github.com/canonical/opensearch-single-kernel-library/pull/206)
- Remove sensitive logging [PR #190](https://github.com/canonical/opensearch-single-kernel-library/pull/190)
- Address high regressions [PR #110](https://github.com/canonical/opensearch-single-kernel-library/pull/110)
- Address medium regressions [PR #211](https://github.com/canonical/opensearch-single-kernel-library/pull/211)
- Review statuses [PR #128](https://github.com/canonical/opensearch-single-kernel-library/pull/128) -->

### Other improvements

This release includes the following other improvements:

- Single Kernel Refactoring
- New Terraform modules [PR #861](https://github.com/canonical/opensearch-operator/pull/861)
- Azure pool connection reload [PR #163](https://github.com/canonical/opensearch-single-kernel-library/pull/163)
- Bump all dependencies to latest for addressing High CVE
  [PR #264](https://github.com/canonical/opensearch-single-kernel-library/pull/264)
- Refactor the OpenSearch Documentation [PR #827](https://github.com/canonical/opensearch-operator/pull/827)

<!-- - Group the Kubernetes and machine charms in a single repository [PR #830](https://github.com/canonical/opensearch-operator/pull/830)
- Add OpenSearch 2.x standard rock [PR #31](https://github.com/canonical/opensearch-artifacts/pull/31)
- Add OpenSearch 2.x chiseled rock [PR #24](https://github.com/canonical/opensearch-artifacts/pull/24)
- Add K8s upgrades documentation [PR #857](https://github.com/canonical/opensearch-operator/pull/857)
- Update the deploy guide for K8s [PR #840](https://github.com/canonical/opensearch-operator/pull/840)
- Add the K8s COS monitoring guide [PR #874](https://github.com/canonical/opensearch-operator/pull/874)
- Update the large deployment guide for K8s [PR #875](https://github.com/canonical/opensearch-operator/pull/875)
- Add the GCS backup guide [PR #852](https://github.com/canonical/opensearch-operator/pull/852)
- Add LDAP documentation [PR #856](https://github.com/canonical/opensearch-operator/pull/856)
- Add the LDAP Authentik guide and fix references to the certificates endpoint [PR #878](https://github.com/canonical/opensearch-operator/pull/878)
- Fix OAuth metadata and documentation [PR #881](https://github.com/canonical/opensearch-operator/pull/881)
- Add the contributor's guide and refactor contacts [PR #853](https://github.com/canonical/opensearch-operator/pull/853) -->

## Charmed OpenSearch Dashboards

Changes to the Charmed OpenSearch Dashboards charm, the OpenSearch Dashboards single-kernel library and the OpenSearch
Dashboards rock packaging.

### Features

This release includes the following new features:

- K8s support with Traefik [PR #6](https://github.com/canonical/opensearch-dashboards-single-kernel-library/pull/6)
- ARM64 support [PR #97](https://github.com/canonical/opensearch-dashboards-single-kernel-library/pull/97)
- Upgrade OpenSearch Dashboards 2.19.7
  [PR #123](https://github.com/canonical/opensearch-dashboards-single-kernel-library/pull/123)

### Bug fixes

This release includes the following bug fixes:

- Fix status when unit is rebooted
  [PR #116](https://github.com/canonical/opensearch-dashboards-single-kernel-library/pull/116)

<!-- - Use only one snap in OpenSearch Dashboards 2.x with the Prometheus exporter [PR #41](https://github.com/canonical/opensearch-artifacts/pull/41) -->

### Other improvements

This release includes the following other improvements:

- Single Kernel Refactoring
- New Terraform Modules [PR #289](https://github.com/canonical/opensearch-dashboards-operator/pull/289)
- Bump all dependencies to the latest version for addressing high CVEs
  [PR #114](https://github.com/canonical/opensearch-dashboards-single-kernel-library/pull/114)

<!-- - Merge the Dashboards K8s charm into the `opensearch-dashboards-operator` repository [PR #275](https://github.com/canonical/opensearch-dashboards-operator/pull/275)
- Add OpenSearch Dashboards 2.19.6 charmed rock [PR #26](https://github.com/canonical/opensearch-artifacts/pull/26)
- Add the K8s deploy how-to [PR #295](https://github.com/canonical/opensearch-dashboards-operator/pull/295)
- Add the K8s COS monitoring guide [PR #294](https://github.com/canonical/opensearch-dashboards-operator/pull/294)
- Update the tutorial for the certificates interface integration [PR #297](https://github.com/canonical/opensearch-dashboards-operator/pull/297) -->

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
