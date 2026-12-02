---
myst:
  html_meta:
    description: Charmed OpenSearch K8s Revisions 81-85 release notes - the first release of Charmed OpenSearch on Kubernetes with OpenSearch 2.19.7, ARM64 support and LDAP integration.
---

<!--
REVIEW NOTES (remove before publishing)

Scope: first K8s release notes; track 2/edge; ranges start where K8s work began in each repository (the earlier opensearch-k8s/rev73-80 were never documented, so they are covered here). Ends: operator f217f0b2ed (opensearch-k8s/rev81-85), Dashboards operator bdccd64134 (2/edge HEAD, untagged), libraries v2.0.12 and v2.0.4, artifacts 8940e9fb5d. Archived canonical/opensearch-k8s-operator (29 commits without PRs) is not included.

Check before publishing
- Replace the predicted Dashboards K8s revisions 24-27 with the published ones and link them to their tags. The latest tags are rev22 and rev23 (2.19.6). The base and architecture order is assumed to match OpenSearch K8s.
- Verify the OpenSearch K8s revisions and platforms (81 22.04 ARM64, 83 24.04 ARM64, 84 22.04 AMD64, 85 24.04 AMD64) and that there is no revision 82.
- Verify the snap revision behind each rock (OpenSearch 412 AMD64 and 413 ARM64, Dashboards 287 AMD64 and 286 ARM64). The charmed rocks stage the snaps of the same name; the image digests are pinned in `kubernetes/metadata.yaml` of both charms.
- Verify the release date and the minimum Juju version (3.5+ is copied from the machine notes; the K8s charms declare only `k8s-api`).
- Library PR #85 is listed under Bug fixes (it changes TLS and CA rotation code, but its title says integration tests). Library PR #64 is listed as the K8s support feature because it carries the "Add K8s support" commit.
- The list is curated and not exhaustive. Auto-sort was on and moved entries by title and changed files; check the Features and Bug fixes sections. Review the border cases in the comments at the end of the Other improvements sections.
-->

(reference-release-notes-revision-81-85)=

# Revisions 81-85

December 2, 2026

This is the first release of Charmed OpenSearch and Charmed OpenSearch Dashboards on Kubernetes. It provides OpenSearch
and OpenSearch Dashboards 2.19.7 as rocks (OCI images) for AMD64 and ARM64, and includes K8s minor version upgrades,
LDAP integration and refactored Terraform modules. The K8s charms are published in the `2/edge` channel.

It also includes fixes for TLS certificate renewal, CA rotation, upgrades, large deployments, status reporting, secret
handling and object storage credentials.

[Charmhub](https://charmhub.io/opensearch-k8s) | [Deploy guide](how-to-deploy-standard) |
[Upgrade instructions](how-to-minor-upgrade) | [System requirements](reference-system-requirements)

## Charmed OpenSearch

Changes to the Charmed OpenSearch K8s charm, the OpenSearch single-kernel library and the OpenSearch rock packaging.

### Features

This release includes the following new features:

- Add K8s support ([PR #64](https://github.com/canonical/opensearch-single-kernel-library/pull/64))
- Add K8s minor version upgrades ([PR #62](https://github.com/canonical/opensearch-single-kernel-library/pull/62))
- Add LDAP integration ([PR #97](https://github.com/canonical/opensearch-single-kernel-library/pull/97))
- Add ARM64 support ([PR #164](https://github.com/canonical/opensearch-single-kernel-library/pull/164))
- Upgrade OpenSearch to 2.19.6 ([PR #150](https://github.com/canonical/opensearch-single-kernel-library/pull/150))
- Upgrade OpenSearch to 2.19.7 ([PR #289](https://github.com/canonical/opensearch-single-kernel-library/pull/289))
- Add the OpenSearch rock ([PR #4](https://github.com/canonical/opensearch-artifacts/pull/4))
- Release the OpenSearch and OpenSearch Dashboards 2.19.6 rocks
  ([PR #15](https://github.com/canonical/opensearch-artifacts/pull/15))
- Publish the OpenSearch 2.19.7 rock ([PR #51](https://github.com/canonical/opensearch-artifacts/pull/51))

### Security

This release includes the following security fixes:

- Remove logging that could leak passwords
  ([PR #190](https://github.com/canonical/opensearch-single-kernel-library/pull/190))

### Bug fixes

This release includes the following bug fixes:

- Fix the `set-password` action description and add the missing data-integrator step to the OAuth guide
  ([PR #881](https://github.com/canonical/opensearch-operator/pull/881))
- Include the charm icon in the charm package ([PR #888](https://github.com/canonical/opensearch-operator/pull/888))
- Fix a mismatch between old certificates and new private keys on units that receive certificates before the leader
  ([PR #82](https://github.com/canonical/opensearch-single-kernel-library/pull/82))
- Fix TLS keystore and truststore handling and CA rotation logic for large deployments
  ([PR #85](https://github.com/canonical/opensearch-single-kernel-library/pull/85))
- Fix start requests being dropped and security index initialization racing ahead of cluster managers in large
  deployments on K8s ([PR #113](https://github.com/canonical/opensearch-single-kernel-library/pull/113))
- \[[DPE-10850](https://warthogs.atlassian.net/browse/DPE-10850)\] Fix backward incompatibility in upgrades
  ([PR #151](https://github.com/canonical/opensearch-single-kernel-library/pull/151))
- \[[DPE-10876](https://warthogs.atlassian.net/browse/DPE-10876)\] Fix a race in the cluster formation check and add
  re-join diagnostics ([PR #153](https://github.com/canonical/opensearch-single-kernel-library/pull/153))
- \[[DPE-10893](https://warthogs.atlassian.net/browse/DPE-10893)\] Fix the node status check in `peer-relation-changed`
  and keep relation endpoints when the cluster is unreachable
  ([PR #159](https://github.com/canonical/opensearch-single-kernel-library/pull/159))
- Fix unusable partial snapshots caused by prematurely closed connections to Azure
  ([PR #163](https://github.com/canonical/opensearch-single-kernel-library/pull/163))
- Fix a crash when a peer cluster application is removed
  ([PR #171](https://github.com/canonical/opensearch-single-kernel-library/pull/171))
- Fix skipped TLS certificate renewals
  ([PR #173](https://github.com/canonical/opensearch-single-kernel-library/pull/173))
- Fix excessive HTTP request logging by the Kubernetes client at the debug log level
  ([PR #185](https://github.com/canonical/opensearch-single-kernel-library/pull/185))
- \[[DPE-11207](https://warthogs.atlassian.net/browse/DPE-11207)\] Fix clean-ups when a relation departs
  ([PR #193](https://github.com/canonical/opensearch-single-kernel-library/pull/193))
- Fix CA rotation propagation to external clients
  ([PR #202](https://github.com/canonical/opensearch-single-kernel-library/pull/202))
- Fix a deferred start event while a unit is being removed
  ([PR #204](https://github.com/canonical/opensearch-single-kernel-library/pull/204))
- Increase the snapshot status request timeout from 5 to 30 seconds
  ([PR #206](https://github.com/canonical/opensearch-single-kernel-library/pull/206))
- Fix lost keystore credentials for plugins and backups after a pod restart or refresh
  ([PR #207](https://github.com/canonical/opensearch-single-kernel-library/pull/207))
- \[[DPE-11184](https://warthogs.atlassian.net/browse/DPE-11184)\] Fix client index status being checked before the
  index is requested and clearing other clients' statuses
  ([PR #208](https://github.com/canonical/opensearch-single-kernel-library/pull/208))
- Fix deleting fields with empty values
  ([PR #209](https://github.com/canonical/opensearch-single-kernel-library/pull/209))
- Fix profile validation when the profile configuration changes
  ([PR #225](https://github.com/canonical/opensearch-single-kernel-library/pull/225))
- Stop showing transient backup configuration errors right after integrating a backup integrator
  ([PR #226](https://github.com/canonical/opensearch-single-kernel-library/pull/226))
- \[[DPE-11398](https://warthogs.atlassian.net/browse/DPE-11398)\] Fix removal of custom CA chains for S3 backups
  ([PR #227](https://github.com/canonical/opensearch-single-kernel-library/pull/227))
- \[[DPE-11190](https://warthogs.atlassian.net/browse/DPE-11190)\] Show a status instead of crashing the charm on an
  invalid OpenSearch role ([PR #229](https://github.com/canonical/opensearch-single-kernel-library/pull/229))
- Fix the "Missing TLS relation" status shown while a unit is being removed
  ([PR #230](https://github.com/canonical/opensearch-single-kernel-library/pull/230))
- Fix several issues found in integration tests, including missing S3 credentials, failing restores, readiness checks
  after start, mixed-version upgrades and stale secret references
  ([PR #231](https://github.com/canonical/opensearch-single-kernel-library/pull/231))
- Fix secret access failures: retry instead of crashing, keep credentials in sync and clear stale secret references
  ([PR #235](https://github.com/canonical/opensearch-single-kernel-library/pull/235))
- Fix large deployments confusing the main and failover applications
  ([PR #236](https://github.com/canonical/opensearch-single-kernel-library/pull/236))
- Fix several issues: a crash on missing relation data during removal, backup credentials on failover, client TLS CA
  updates and invalid JSON for GCS credentials
  ([PR #245](https://github.com/canonical/opensearch-single-kernel-library/pull/245))
- Fix lost certificate expiry events after a leader change
  ([PR #260](https://github.com/canonical/opensearch-single-kernel-library/pull/260))
- Fix CA rotation flags not being cleared, which skipped later certificate renewals
  ([PR #262](https://github.com/canonical/opensearch-single-kernel-library/pull/262))
- \[[DPE-11268](https://warthogs.atlassian.net/browse/DPE-11268)\] Fix rejected role changes being applied anyway and
  triggering an extra restart ([PR #272](https://github.com/canonical/opensearch-single-kernel-library/pull/272))
- \[[DPE-11950](https://warthogs.atlassian.net/browse/DPE-11950)\] Fix incomplete upgrades, hook crashes and inaccurate
  statuses during lifecycle operations
  ([PR #284](https://github.com/canonical/opensearch-single-kernel-library/pull/284))
- Fix recovering object storage credentials when the main application is promoted again after demotion
  ([PR #285](https://github.com/canonical/opensearch-single-kernel-library/pull/285))
- \[[DPE-11346](https://warthogs.atlassian.net/browse/DPE-11346)\] Fix voting exclusions handling when units leave or
  start ([PR #286](https://github.com/canonical/opensearch-single-kernel-library/pull/286))

### Other improvements

This release includes the following other improvements:

- \[[DPE-10677](https://warthogs.atlassian.net/browse/DPE-10677)\] Group the K8s and machine charms in a single
  repository ([PR #830](https://github.com/canonical/opensearch-operator/pull/830))
- Fix the OCI image tag in the K8s charm metadata and use the OpenSearch charmed rock
  ([PR #836](https://github.com/canonical/opensearch-operator/pull/836))
- \[[DPE-10534](https://warthogs.atlassian.net/browse/DPE-10534)\] Rework status handling so that statuses are derived
  from the current state and reasserted on every status update
  ([PR #128](https://github.com/canonical/opensearch-single-kernel-library/pull/128))
- Refactor the Terraform modules for the charm and product deployments
  ([PR #861](https://github.com/canonical/opensearch-operator/pull/861))
- Allow the Juju Terraform provider 2.2.1 and later in the Terraform modules
  ([PR #890](https://github.com/canonical/opensearch-operator/pull/890))
- \[[DPE-10428](https://warthogs.atlassian.net/browse/DPE-10428)\] Restructure, rewrite and update the OpenSearch
  documentation ([PR #827](https://github.com/canonical/opensearch-operator/pull/827))
- Update the deploy guide for K8s ([PR #840](https://github.com/canonical/opensearch-operator/pull/840))
- \[[DPE-10924](https://warthogs.atlassian.net/browse/DPE-10924)\] Add the K8s upgrades guide
  ([PR #857](https://github.com/canonical/opensearch-operator/pull/857))
- Add the K8s COS monitoring guide ([PR #874](https://github.com/canonical/opensearch-operator/pull/874))
- Update the large deployment guide for K8s ([PR #875](https://github.com/canonical/opensearch-operator/pull/875))
- Add the GCS backup guide ([PR #852](https://github.com/canonical/opensearch-operator/pull/852))
- \[[DPE-10925](https://warthogs.atlassian.net/browse/DPE-10925)\] Add the LDAP guide
  ([PR #856](https://github.com/canonical/opensearch-operator/pull/856))
- Add the LDAP Authentik guide and fix certificate endpoint references in the documentation
  ([PR #878](https://github.com/canonical/opensearch-operator/pull/878))
- Backport the OpenSearch and OpenSearch Dashboards charmed rock changes from 3.x: heap dump logs are written to a file
  instead of being lost, and OpenSearch Dashboards can load `node.options`
  ([PR #61](https://github.com/canonical/opensearch-artifacts/pull/61))

<!--
- Add the OpenSearch 2.x standard rock with ARM64 support ([PR #31](https://github.com/canonical/opensearch-artifacts/pull/31)) - the K8s charm uses the charmed rock, not the standard rock
- Add the OpenSearch chiseled 2.x rock and snap ([PR #24](https://github.com/canonical/opensearch-artifacts/pull/24)) - the K8s charm uses the charmed rock, not the chiseled rock
- Backport OpenSearch standard snap changes from 3.x ([PR #52](https://github.com/canonical/opensearch-artifacts/pull/52)) and chiseled snap and OpenSearch Dashboards changes ([PR #57](https://github.com/canonical/opensearch-artifacts/pull/57)) - snap changes; the charmed rocks stage the snaps, so the changes may reach the rock
- Fix rock lookup so that all rocks are published ([PR #36](https://github.com/canonical/opensearch-artifacts/pull/36)) - release tooling
- Add the contributor's guide and refactor contacts ([PR #853](https://github.com/canonical/opensearch-operator/pull/853)) - minor documentation change
- Fix high-priority regressions compared to the previous charm ([PR #110](https://github.com/canonical/opensearch-single-kernel-library/pull/110)) - no detail on what was fixed
- \[[DPE-10923](https://warthogs.atlassian.net/browse/DPE-10923)\] Fix medium-priority regressions compared to the previous charm ([PR #211](https://github.com/canonical/opensearch-single-kernel-library/pull/211)) - no detail on what was fixed
- Fix issues found in integration tests, including missing FQDN checks in TLS and password change handling ([PR #143](https://github.com/canonical/opensearch-single-kernel-library/pull/143)) - titled as an integration test fix but changes product code
- Enable integration tests skipped for OpenSearch Dashboards ([PR #255](https://github.com/canonical/opensearch-single-kernel-library/pull/255)) - touches many source files, but the description mentions only tests
- Bump dependencies that raise security vulnerabilities ([PR #96](https://github.com/canonical/opensearch-single-kernel-library/pull/96)), for the 2.19.6 release ([PR #156](https://github.com/canonical/opensearch-single-kernel-library/pull/156)) and for the 2.19.6 stable release ([PR #264](https://github.com/canonical/opensearch-single-kernel-library/pull/264)) - security-motivated dependency updates; no CVE listed
- Restore logs for peer-relation events during upgrades ([PR #294](https://github.com/canonical/opensearch-single-kernel-library/pull/294)) - minor user-visible logging change
- K8s integration tests, CI and unit tests (library PR #93, #111, #121, #134 and #201) - tests and CI only
-->

## Charmed OpenSearch Dashboards

Changes to the Charmed OpenSearch Dashboards K8s charm, the OpenSearch Dashboards single-kernel library and the
OpenSearch Dashboards rock packaging.

### Features

This release includes the following new features:

- Add K8s support with Traefik ingress
  ([PR #6](https://github.com/canonical/opensearch-dashboards-single-kernel-library/pull/6))
- Add ARM64 support ([PR #97](https://github.com/canonical/opensearch-dashboards-single-kernel-library/pull/97))
- Upgrade OpenSearch Dashboards to 2.19.7
  ([PR #123](https://github.com/canonical/opensearch-dashboards-single-kernel-library/pull/123))
- Add the OpenSearch Dashboards rock ([PR #14](https://github.com/canonical/opensearch-artifacts/pull/14))
- Add the OpenSearch Dashboards 2.19.6 charmed rock with ARM64 support
  ([PR #26](https://github.com/canonical/opensearch-artifacts/pull/26))
- Publish the OpenSearch Dashboards 2.19.7 rock ([PR #55](https://github.com/canonical/opensearch-artifacts/pull/55))

### Bug fixes

This release includes the following bug fixes:

- Include the charm icon in the charm package
  ([PR #309](https://github.com/canonical/opensearch-dashboards-operator/pull/309))
- Fix the status message after a unit reboots
  ([PR #116](https://github.com/canonical/opensearch-dashboards-single-kernel-library/pull/116))
- Stop the OpenSearch Dashboards charmed rock from overriding charm settings at service start
  ([PR #34](https://github.com/canonical/opensearch-artifacts/pull/34))

### Other improvements

This release includes the following other improvements:

- \[[DPE-10681](https://warthogs.atlassian.net/browse/DPE-10681)\] Merge the Dashboards K8s charm into the
  `opensearch-dashboards-operator` repository
  ([PR #275](https://github.com/canonical/opensearch-dashboards-operator/pull/275))
- \[[DPE-11104](https://warthogs.atlassian.net/browse/DPE-11104)\] Refactor the Terraform module
  ([PR #289](https://github.com/canonical/opensearch-dashboards-operator/pull/289))
- Allow the Juju Terraform provider 2.2.1 and later in the Terraform modules
  ([PR #312](https://github.com/canonical/opensearch-dashboards-operator/pull/312))
- Restructure and update the OpenSearch Dashboards documentation
  ([PR #273](https://github.com/canonical/opensearch-dashboards-operator/pull/273))
- Add the K8s deploy how-to ([PR #295](https://github.com/canonical/opensearch-dashboards-operator/pull/295))
- Add the K8s COS monitoring guide ([PR #294](https://github.com/canonical/opensearch-dashboards-operator/pull/294))

<!--
- Use only one OpenSearch Dashboards snap that includes the Prometheus exporter ([PR #41](https://github.com/canonical/opensearch-artifacts/pull/41)) - snap change; the charmed rock stages the snap
- \[[DPE-10679](https://warthogs.atlassian.net/browse/DPE-10679)\] Fix upgrade tests after the K8s release ([PR #61](https://github.com/canonical/opensearch-dashboards-single-kernel-library/pull/61)) - titled as a test fix, but also changes the restart and health check handling of the K8s workload and adds ingress status messages
- Bump dependencies to address CVEs ([PR #58](https://github.com/canonical/opensearch-dashboards-single-kernel-library/pull/58)) and for the 2.19.6 stable release ([PR #114](https://github.com/canonical/opensearch-dashboards-single-kernel-library/pull/114)) - security-motivated dependency updates; no CVE listed
- \[[DPE-10681](https://warthogs.atlassian.net/browse/DPE-10681)\] Fix the release workflow and the documentation reference after the charm split ([PR #278](https://github.com/canonical/opensearch-dashboards-operator/pull/278)) - release tooling
- Update the tutorial for the certificates interface integration ([PR #297](https://github.com/canonical/opensearch-dashboards-operator/pull/297)) - minor documentation change
-->

## Compatibility

The following table lists the charm revisions, supported Ubuntu bases and architectures, and the artifacts used by this
release. Each charm is published as four revisions, one for every combination of Ubuntu base and architecture.

| Charm                         | Revision                                                                         | Ubuntu base | Hardware architecture | OpenSearch version                                                                         | Minimum Juju version | Artifacts                                                                                                                                                                                                   |
| :---------------------------- | :------------------------------------------------------------------------------- | :---------- | :-------------------- | :----------------------------------------------------------------------------------------- | :------------------- | :---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Charmed OpenSearch            | [81](https://github.com/canonical/opensearch-operator/tree/opensearch-k8s/rev81) | 22.04       | ARM64                 | [v2.19.7](https://github.com/opensearch-project/OpenSearch/releases/tag/2.19.7)            | 3.5+                 | OCI image: [`opensearch-charmed`](https://github.com/canonical/opensearch-artifacts/pkgs/container/opensearch-charmed/1675362447?tag=2.19.7-24.04_edge), built from snap revision 413                       |
| Charmed OpenSearch            | [83](https://github.com/canonical/opensearch-operator/tree/opensearch-k8s/rev83) | 24.04       | ARM64                 | [v2.19.7](https://github.com/opensearch-project/OpenSearch/releases/tag/2.19.7)            | 3.5+                 | OCI image: [`opensearch-charmed`](https://github.com/canonical/opensearch-artifacts/pkgs/container/opensearch-charmed/1675362447?tag=2.19.7-24.04_edge), built from snap revision 413                       |
| Charmed OpenSearch            | [84](https://github.com/canonical/opensearch-operator/tree/opensearch-k8s/rev84) | 22.04       | AMD64                 | [v2.19.7](https://github.com/opensearch-project/OpenSearch/releases/tag/2.19.7)            | 3.5+                 | OCI image: [`opensearch-charmed`](https://github.com/canonical/opensearch-artifacts/pkgs/container/opensearch-charmed/1675362447?tag=2.19.7-24.04_edge), built from snap revision 412                       |
| Charmed OpenSearch            | [85](https://github.com/canonical/opensearch-operator/tree/opensearch-k8s/rev85) | 24.04       | AMD64                 | [v2.19.7](https://github.com/opensearch-project/OpenSearch/releases/tag/2.19.7)            | 3.5+                 | OCI image: [`opensearch-charmed`](https://github.com/canonical/opensearch-artifacts/pkgs/container/opensearch-charmed/1675362447?tag=2.19.7-24.04_edge), built from snap revision 412                       |
| Charmed OpenSearch Dashboards | 24                                                                               | 22.04       | ARM64                 | [v2.19.7](https://github.com/opensearch-project/OpenSearch-Dashboards/releases/tag/2.19.7) | 3.5+                 | OCI image: [`opensearch-dashboards-charmed`](https://github.com/canonical/opensearch-artifacts/pkgs/container/opensearch-dashboards-charmed/1675357151?tag=2.19.7-24.04_edge), built from snap revision 286 |
| Charmed OpenSearch Dashboards | 25                                                                               | 24.04       | ARM64                 | [v2.19.7](https://github.com/opensearch-project/OpenSearch-Dashboards/releases/tag/2.19.7) | 3.5+                 | OCI image: [`opensearch-dashboards-charmed`](https://github.com/canonical/opensearch-artifacts/pkgs/container/opensearch-dashboards-charmed/1675357151?tag=2.19.7-24.04_edge), built from snap revision 286 |
| Charmed OpenSearch Dashboards | 26                                                                               | 22.04       | AMD64                 | [v2.19.7](https://github.com/opensearch-project/OpenSearch-Dashboards/releases/tag/2.19.7) | 3.5+                 | OCI image: [`opensearch-dashboards-charmed`](https://github.com/canonical/opensearch-artifacts/pkgs/container/opensearch-dashboards-charmed/1675357151?tag=2.19.7-24.04_edge), built from snap revision 287 |
| Charmed OpenSearch Dashboards | 27                                                                               | 24.04       | AMD64                 | [v2.19.7](https://github.com/opensearch-project/OpenSearch-Dashboards/releases/tag/2.19.7) | 3.5+                 | OCI image: [`opensearch-dashboards-charmed`](https://github.com/canonical/opensearch-artifacts/pkgs/container/opensearch-dashboards-charmed/1675357151?tag=2.19.7-24.04_edge), built from snap revision 287 |

### OCI images

Each charm revision pins a multi-architecture OCI image (rock) by its digest. The rocks stage the OpenSearch and
OpenSearch Dashboards snaps of the revisions listed in the table above. This release uses the following images:

| Image                                                                                                                                                                                | Version | Digest                                                                    |
| :----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | :------ | :------------------------------------------------------------------------ |
| [`ghcr.io/canonical/opensearch-charmed`](https://github.com/canonical/opensearch-artifacts/pkgs/container/opensearch-charmed/1675362447?tag=2.19.7-24.04_edge)                       | 2.19.7  | `sha256:6284fa41db3aca67d232e2b06400b251132edd68675566afcb57891b66dd0da3` |
| [`ghcr.io/canonical/opensearch-dashboards-charmed`](https://github.com/canonical/opensearch-artifacts/pkgs/container/opensearch-dashboards-charmed/1675357151?tag=2.19.7-24.04_edge) | 2.19.7  | `sha256:a56d8f2001747de6a76d2202a59f3a4df1cebf1edcc5a54207799c07ae36022b` |
