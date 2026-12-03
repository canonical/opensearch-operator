---
myst:
  html_meta:
    description: Charmed OpenSearch K8s Revisions 81-85 release notes - the first release of Charmed OpenSearch on Kubernetes with OpenSearch 2.19.7, ARM64 support and LDAP integration.
---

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

### Bug fixes

This release includes the following bug fixes:

- Fix a mismatch between old certificates and new private keys on units that receive certificates before the leader
  ([PR #82](https://github.com/canonical/opensearch-single-kernel-library/pull/82))
- Fix TLS keystore and truststore handling and CA rotation logic for large deployments
  ([PR #85](https://github.com/canonical/opensearch-single-kernel-library/pull/85))
- Fix start requests being dropped and security index initialization racing ahead of cluster managers in large
  deployments on K8s ([PR #113](https://github.com/canonical/opensearch-single-kernel-library/pull/113))
- Fix large deployments confusing the main and failover applications
  ([PR #236](https://github.com/canonical/opensearch-single-kernel-library/pull/236))
- \[[DPE-10850](https://warthogs.atlassian.net/browse/DPE-10850)\] Fix backward incompatibility in upgrades
  ([PR #151](https://github.com/canonical/opensearch-single-kernel-library/pull/151))
- \[[DPE-11950](https://warthogs.atlassian.net/browse/DPE-11950)\] Fix incomplete upgrades, hook crashes and inaccurate
  statuses during lifecycle operations
  ([PR #284](https://github.com/canonical/opensearch-single-kernel-library/pull/284))
- \[[DPE-10876](https://warthogs.atlassian.net/browse/DPE-10876)\]\[[DPE-10893](https://warthogs.atlassian.net/browse/DPE-10893)\]
  Fix a race in the cluster formation check and the node status check in `peer-relation-changed`
  ([PR #153](https://github.com/canonical/opensearch-single-kernel-library/pull/153),
  [PR #159](https://github.com/canonical/opensearch-single-kernel-library/pull/159))
- \[[DPE-11346](https://warthogs.atlassian.net/browse/DPE-11346)\] Fix voting exclusions handling when units leave or
  start ([PR #286](https://github.com/canonical/opensearch-single-kernel-library/pull/286))
- \[[DPE-11268](https://warthogs.atlassian.net/browse/DPE-11268)\] Fix rejected role changes being applied anyway and
  triggering an extra restart ([PR #272](https://github.com/canonical/opensearch-single-kernel-library/pull/272))
- Fix TLS certificate renewal and CA rotation: skipped renewals, lost certificate expiry events after a leader change,
  CA rotation flags that were not cleared and CA rotation not reaching external clients
  ([PR #173](https://github.com/canonical/opensearch-single-kernel-library/pull/173),
  [PR #260](https://github.com/canonical/opensearch-single-kernel-library/pull/260),
  [PR #262](https://github.com/canonical/opensearch-single-kernel-library/pull/262),
  [PR #202](https://github.com/canonical/opensearch-single-kernel-library/pull/202))
- \[[DPE-11398](https://warthogs.atlassian.net/browse/DPE-11398)\] Fix removal of custom CA chains for S3 backups
  ([PR #227](https://github.com/canonical/opensearch-single-kernel-library/pull/227))
- Fix unusable partial snapshots caused by prematurely closed connections to Azure
  ([PR #163](https://github.com/canonical/opensearch-single-kernel-library/pull/163))
- Fix lost keystore credentials for plugins and backups after a pod restart or refresh
  ([PR #207](https://github.com/canonical/opensearch-single-kernel-library/pull/207))
- Fix recovering object storage credentials when the main application is promoted again after demotion
  ([PR #285](https://github.com/canonical/opensearch-single-kernel-library/pull/285))
- Fix secret access failures: retry instead of crashing, keep credentials in sync and clear stale secret references
  ([PR #235](https://github.com/canonical/opensearch-single-kernel-library/pull/235))
- Fix several issues: a crash on missing relation data during removal, backup credentials on failover, client TLS CA
  updates and invalid JSON for GCS credentials
  ([PR #245](https://github.com/canonical/opensearch-single-kernel-library/pull/245))
- \[[DPE-11207](https://warthogs.atlassian.net/browse/DPE-11207)\] Fix issues when units or relations are removed: a
  crash when a peer cluster application is removed, clean-ups when a relation departs, a deferred start event and a
  misleading "Missing TLS relation" status
  ([PR #171](https://github.com/canonical/opensearch-single-kernel-library/pull/171),
  [PR #193](https://github.com/canonical/opensearch-single-kernel-library/pull/193),
  [PR #204](https://github.com/canonical/opensearch-single-kernel-library/pull/204),
  [PR #230](https://github.com/canonical/opensearch-single-kernel-library/pull/230))
- \[[DPE-11184](https://warthogs.atlassian.net/browse/DPE-11184)\] Fix client index status being checked before the
  index is requested and clearing other clients' statuses
  ([PR #208](https://github.com/canonical/opensearch-single-kernel-library/pull/208))
- Fix profile validation when the profile configuration changes
  ([PR #225](https://github.com/canonical/opensearch-single-kernel-library/pull/225))
- \[[DPE-11190](https://warthogs.atlassian.net/browse/DPE-11190)\] Show a status instead of crashing the charm on an
  invalid OpenSearch role ([PR #229](https://github.com/canonical/opensearch-single-kernel-library/pull/229))

### Other improvements

This release includes the following other improvements:

- \[[DPE-10677](https://warthogs.atlassian.net/browse/DPE-10677)\] Group the K8s and machine charms in a single
  repository ([PR #830](https://github.com/canonical/opensearch-operator/pull/830))
- \[[DPE-10534](https://warthogs.atlassian.net/browse/DPE-10534)\] Rework status handling so that statuses are derived
  from the current state and reasserted on every status update
  ([PR #128](https://github.com/canonical/opensearch-single-kernel-library/pull/128))
- Refactor the Terraform modules for the charm and product deployments, and allow the Juju Terraform provider 2.2.1 and
  later ([PR #861](https://github.com/canonical/opensearch-operator/pull/861),
  [PR #890](https://github.com/canonical/opensearch-operator/pull/890))
- \[[DPE-10428](https://warthogs.atlassian.net/browse/DPE-10428)\] Restructure, rewrite and update the OpenSearch
  documentation ([PR #827](https://github.com/canonical/opensearch-operator/pull/827))
- Add and update the K8s guides: deployment, upgrades (\[[DPE-10924](https://warthogs.atlassian.net/browse/DPE-10924)\]
  [PR #857](https://github.com/canonical/opensearch-operator/pull/857)), large deployments and COS monitoring
  ([PR #840](https://github.com/canonical/opensearch-operator/pull/840),
  [PR #875](https://github.com/canonical/opensearch-operator/pull/875),
  [PR #874](https://github.com/canonical/opensearch-operator/pull/874))
- Add the GCS backup, LDAP (\[[DPE-10925](https://warthogs.atlassian.net/browse/DPE-10925)\]
  [PR #856](https://github.com/canonical/opensearch-operator/pull/856)) and LDAP Authentik guides
  ([PR #852](https://github.com/canonical/opensearch-operator/pull/852),
  [PR #878](https://github.com/canonical/opensearch-operator/pull/878))
- Backport the OpenSearch and OpenSearch Dashboards charmed rock changes from 3.x: heap dump logs are written to a file
  instead of being lost, and OpenSearch Dashboards can load `node.options`
  ([PR #61](https://github.com/canonical/opensearch-artifacts/pull/61))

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

## Compatibility

The following table lists the charm revisions in this release with their Ubuntu bases, hardware architectures and
artifacts. Each charm is published as four revisions, one for every combination of Ubuntu base and architecture.

| Charm                         | Revision                                                                                               | Ubuntu base | Hardware architecture | OpenSearch version                                                                         | Minimum Juju version | Artifacts                                                                                                                                                                                                   |
| :---------------------------- | :----------------------------------------------------------------------------------------------------- | :---------- | :-------------------- | :----------------------------------------------------------------------------------------- | :------------------- | :---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Charmed OpenSearch            | [81](https://github.com/canonical/opensearch-operator/tree/opensearch-k8s/rev81)                       | 22.04       | ARM64                 | [v2.19.7](https://github.com/opensearch-project/OpenSearch/releases/tag/2.19.7)            | 3.5+                 | OCI image: [`opensearch-charmed`](https://github.com/canonical/opensearch-artifacts/pkgs/container/opensearch-charmed/1675362447?tag=2.19.7-24.04_edge), built from snap revision 413                       |
| Charmed OpenSearch            | [83](https://github.com/canonical/opensearch-operator/tree/opensearch-k8s/rev83)                       | 24.04       | ARM64                 | [v2.19.7](https://github.com/opensearch-project/OpenSearch/releases/tag/2.19.7)            | 3.5+                 | OCI image: [`opensearch-charmed`](https://github.com/canonical/opensearch-artifacts/pkgs/container/opensearch-charmed/1675362447?tag=2.19.7-24.04_edge), built from snap revision 413                       |
| Charmed OpenSearch            | [84](https://github.com/canonical/opensearch-operator/tree/opensearch-k8s/rev84)                       | 22.04       | AMD64                 | [v2.19.7](https://github.com/opensearch-project/OpenSearch/releases/tag/2.19.7)            | 3.5+                 | OCI image: [`opensearch-charmed`](https://github.com/canonical/opensearch-artifacts/pkgs/container/opensearch-charmed/1675362447?tag=2.19.7-24.04_edge), built from snap revision 412                       |
| Charmed OpenSearch            | [85](https://github.com/canonical/opensearch-operator/tree/opensearch-k8s/rev85)                       | 24.04       | AMD64                 | [v2.19.7](https://github.com/opensearch-project/OpenSearch/releases/tag/2.19.7)            | 3.5+                 | OCI image: [`opensearch-charmed`](https://github.com/canonical/opensearch-artifacts/pkgs/container/opensearch-charmed/1675362447?tag=2.19.7-24.04_edge), built from snap revision 412                       |
| Charmed OpenSearch Dashboards | [24](https://github.com/canonical/opensearch-dashboards-operator/tree/opensearch-dashboards-k8s/rev24) | 24.04       | AMD64                 | [v2.19.7](https://github.com/opensearch-project/OpenSearch-Dashboards/releases/tag/2.19.7) | 3.5+                 | OCI image: [`opensearch-dashboards-charmed`](https://github.com/canonical/opensearch-artifacts/pkgs/container/opensearch-dashboards-charmed/1675357151?tag=2.19.7-24.04_edge), built from snap revision 287 |
| Charmed OpenSearch Dashboards | [25](https://github.com/canonical/opensearch-dashboards-operator/tree/opensearch-dashboards-k8s/rev25) | 22.04       | AMD64                 | [v2.19.7](https://github.com/opensearch-project/OpenSearch-Dashboards/releases/tag/2.19.7) | 3.5+                 | OCI image: [`opensearch-dashboards-charmed`](https://github.com/canonical/opensearch-artifacts/pkgs/container/opensearch-dashboards-charmed/1675357151?tag=2.19.7-24.04_edge), built from snap revision 287 |
| Charmed OpenSearch Dashboards | [26](https://github.com/canonical/opensearch-dashboards-operator/tree/opensearch-dashboards-k8s/rev26) | 24.04       | ARM64                 | [v2.19.7](https://github.com/opensearch-project/OpenSearch-Dashboards/releases/tag/2.19.7) | 3.5+                 | OCI image: [`opensearch-dashboards-charmed`](https://github.com/canonical/opensearch-artifacts/pkgs/container/opensearch-dashboards-charmed/1675357151?tag=2.19.7-24.04_edge), built from snap revision 286 |
| Charmed OpenSearch Dashboards | [27](https://github.com/canonical/opensearch-dashboards-operator/tree/opensearch-dashboards-k8s/rev27) | 22.04       | ARM64                 | [v2.19.7](https://github.com/opensearch-project/OpenSearch-Dashboards/releases/tag/2.19.7) | 3.5+                 | OCI image: [`opensearch-dashboards-charmed`](https://github.com/canonical/opensearch-artifacts/pkgs/container/opensearch-dashboards-charmed/1675357151?tag=2.19.7-24.04_edge), built from snap revision 286 |

### OCI images

Each charm revision pins a multi-architecture OCI image (rock) by its digest. The rocks stage the OpenSearch and
OpenSearch Dashboards snaps of the revisions listed in the table above. This release uses the following images:

| Image                                                                                                                                                                                | Version | Digest                                                                    |
| :----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | :------ | :------------------------------------------------------------------------ |
| [`ghcr.io/canonical/opensearch-charmed`](https://github.com/canonical/opensearch-artifacts/pkgs/container/opensearch-charmed/1675362447?tag=2.19.7-24.04_edge)                       | 2.19.7  | `sha256:6284fa41db3aca67d232e2b06400b251132edd68675566afcb57891b66dd0da3` |
| [`ghcr.io/canonical/opensearch-dashboards-charmed`](https://github.com/canonical/opensearch-artifacts/pkgs/container/opensearch-dashboards-charmed/1675357151?tag=2.19.7-24.04_edge) | 2.19.7  | `sha256:a56d8f2001747de6a76d2202a59f3a4df1cebf1edcc5a54207799c07ae36022b` |
