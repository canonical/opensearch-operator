---
myst:
  html_meta:
    description: Charmed OpenSearch Revisions 430-433 release notes - OpenSearch 2.19.6, ARM64 support, GCS snapshots, SMTP and LDAP.
---

(reference-release-notes-revision-430-433)=

# Revisions 430-433

December 1, 2026

This release of the OpenSearch Operator upgrades OpenSearch and OpenSearch Dashboards version to 2.19.7, and introduces
significant features including ARM64 support, LDAP Authentication and Authorization and new Terraform modules.

[Charmhub](https://charmhub.io/opensearch) | [Deploy guide](how-to-deploy-standard) |
[Upgrade instructions](how-to-minor-upgrade) | [System requirements](reference-system-requirements)

## Charmed OpenSearch

Changes to the Charmed OpenSearch charm, the OpenSearch single-kernel library and the OpenSearch snap packaging.

### Features

This release includes the following new features:

- LDAP integration [PR #97](https://github.com/canonical/opensearch-single-kernel-library/pull/97)
- ARM64 support https://github.com/canonical/opensearch-single-kernel-library/pull/164
- Upgrade OpenSearch 2.19.7 [PR #289](https://github.com/canonical/opensearch-single-kernel-library/pull/289)

<!-- - GCS repository support for snapshot operations [PR #766](https://github.com/canonical/opensearch-operator/pull/766)
- Create buckets and containers if not available [PR #782](https://github.com/canonical/opensearch-operator/pull/782)
- SMTP support [PR #789](https://github.com/canonical/opensearch-operator/pull/789)
- Rollback compatibility [PR #786](https://github.com/canonical/opensearch-operator/pull/786) -->

### Bug fixes

This release includes the following bug fixes:

- Clear CA rotation flags after a full rotation
  [PR #262](https://github.com/canonical/opensearch-single-kernel-library/pull/262)
- Fix OpenSearch Exclusions Management [PR #286](https://github.com/canonical/opensearch-single-kernel-library/pull/286)
- Fix OpenSearch Upgrades and Lifecycle statuses during upgrades
  [PR #284](https://github.com/canonical/opensearch-single-kernel-library/pull/284)
- Fix OpenSearch profile when changed multiple times
  [PR #225](https://github.com/canonical/opensearch-single-kernel-library/pull/225)
- Fix Seed hosts writing [PR #245](https://github.com/canonical/opensearch-single-kernel-library/pull/245)
- Fix rejected roles changes [PR #272](https://github.com/canonical/opensearch-single-kernel-library/pull/272)
- Fix secrets exceptions [PR #235](https://github.com/canonical/opensearch-single-kernel-library/pull/235)
- Fix large deployment races [PR #236](https://github.com/canonical/opensearch-single-kernel-library/pull/236)
- CA rotation fix for external clients [PR #202](https://github.com/canonical/opensearch-single-kernel-library/pull/202)
- Fix Leader-change Certificate Expiry [PR #260](https://github.com/canonical/opensearch-single-kernel-library/pull/260)
- Fix TLS cert renewal flow [PR #173](https://github.com/canonical/opensearch-single-kernel-library/pull/173)
- Fix custom ca removal [PR #227](https://github.com/canonical/opensearch-single-kernel-library/pull/227)
- Fix Peer cluster departing [PR #171](https://github.com/canonical/opensearch-single-kernel-library/pull/171)
- Fix admin certificate not saved on relate TLS certificates
  [PR #82](https://github.com/canonical/opensearch-single-kernel-library/pull/82)
- Fix security index init [PR #113](https://github.com/canonical/opensearch-single-kernel-library/pull/113)
- Small fixes from JWT failure [PR #159](https://github.com/canonical/opensearch-single-kernel-library/pull/159)

<!-- - Fix handling of a missing `opensearch_failover` [PR #781](https://github.com/canonical/opensearch-operator/pull/781)
- Fix Terraform hard-coded unit value and the mutual exclusiveness of the `units` and `machines` variables [PR #799](https://github.com/canonical/opensearch-operator/pull/799)
- Set blocked status for invalid object-storage secrets [PR #804](https://github.com/canonical/opensearch-operator/pull/804)
- Fix temporary file handling for the GCS service account [PR #815](https://github.com/canonical/opensearch-operator/pull/815)
- Fix backwards incompatibility in upgrades [PR #151](https://github.com/canonical/opensearch-single-kernel-library/pull/151)
- Fix recovering object storage credentials after main is promoted following a demotion [PR #285](https://github.com/canonical/opensearch-single-kernel-library/pull/285)
- Fix backup credentials validation on recompute [PR #226](https://github.com/canonical/opensearch-single-kernel-library/pull/226)
- Recover keystore credentials for SMTP and backups [PR #207](https://github.com/canonical/opensearch-single-kernel-library/pull/207)
- Fix charm crash on OpenSearch roles validation error [PR #229](https://github.com/canonical/opensearch-single-kernel-library/pull/229)
- Fix index creation failed status [PR #208](https://github.com/canonical/opensearch-single-kernel-library/pull/208)
- Fix continuous writes not resuming after the hosts change [PR #152](https://github.com/canonical/opensearch-single-kernel-library/pull/152)
- Fix cluster formation check race and add re-join diagnostics [PR #153](https://github.com/canonical/opensearch-single-kernel-library/pull/153)
- Retry process-down check three times on cluster restart [PR #169](https://github.com/canonical/opensearch-single-kernel-library/pull/169)
- Fix deferred start event during unit removal [PR #204](https://github.com/canonical/opensearch-single-kernel-library/pull/204)
- Fix clean-ups on relation departed [PR #193](https://github.com/canonical/opensearch-single-kernel-library/pull/193)
- Fix "Missing TLS relation" status when unit is dying [PR #230](https://github.com/canonical/opensearch-single-kernel-library/pull/230)
- Increase `get_snapshot` timeout [PR #206](https://github.com/canonical/opensearch-single-kernel-library/pull/206)
- Fix deleting fields with empty values [PR #209](https://github.com/canonical/opensearch-single-kernel-library/pull/209)
- Fix `is_service_started` [PR #228](https://github.com/canonical/opensearch-single-kernel-library/pull/228)
- Remove sensitive logging [PR #190](https://github.com/canonical/opensearch-single-kernel-library/pull/190)
- Address high regressions [PR #110](https://github.com/canonical/opensearch-single-kernel-library/pull/110)
- Address medium regressions [PR #211](https://github.com/canonical/opensearch-single-kernel-library/pull/211)
- Review statuses [PR #128](https://github.com/canonical/opensearch-single-kernel-library/pull/128) -->

### Other improvements

This release includes the following other improvements:

- Single Kernel Refactoring New Terraform modules [PR #861](https://github.com/canonical/opensearch-operator/pull/861)
- Migrate to Charmlib Snap v2 [PR #291](https://github.com/canonical/opensearch-single-kernel-library/pull/291)
- Azure pool connection reload [PR #163](https://github.com/canonical/opensearch-single-kernel-library/pull/163)
- Force snapd to use store version [PR #135](https://github.com/canonical/opensearch-single-kernel-library/pull/135)
- Bump all dependencies to latest for addressing High CVE
  [PR #264](https://github.com/canonical/opensearch-single-kernel-library/pull/264)
- Refactor the OpenSearch Documentation [PR #827](https://github.com/canonical/opensearch-operator/pull/827)

<!-- - Add OpenSearch 2.x standard rock and ARM64 support in the snap [PR #31](https://github.com/canonical/opensearch-artifacts/pull/31)
- Add OpenSearch 2.x chiseled rock and snap [PR #24](https://github.com/canonical/opensearch-artifacts/pull/24)
- Backport the OpenSearch standard snap from 3.x to 2.x [PR #52](https://github.com/canonical/opensearch-artifacts/pull/52)
- Add the GCS backup guide [PR #852](https://github.com/canonical/opensearch-operator/pull/852)
- Add LDAP documentation [PR #856](https://github.com/canonical/opensearch-operator/pull/856)
- Add the LDAP Authentik guide and fix references to the certificates endpoint [PR #878](https://github.com/canonical/opensearch-operator/pull/878)
- Add rollback documentation [PR #743](https://github.com/canonical/opensearch-operator/pull/743)
- Fix OAuth metadata and documentation [PR #881](https://github.com/canonical/opensearch-operator/pull/881)
- Add the contributor's guide and refactor contacts [PR #853](https://github.com/canonical/opensearch-operator/pull/853) -->

## Charmed OpenSearch Dashboards

Changes to the Charmed OpenSearch Dashboards charm, the OpenSearch Dashboards single-kernel library and the OpenSearch
Dashboards snap packaging.

### Features

- ARM64 support [PR #97](https://github.com/canonical/opensearch-dashboards-single-kernel-library/pull/97)
- Upgrade OpenSearch Dashboards 2.19.7
  [PR #123](https://github.com/canonical/opensearch-dashboards-single-kernel-library/pull/123)

### Bug fixes

This release includes the following bug fixes:

- Snap Install Retries [PR #71](https://github.com/canonical/opensearch-dashboards-single-kernel-library/pull/71)
- Fix status when unit is rebooted
  [PR #116](https://github.com/canonical/opensearch-dashboards-single-kernel-library/pull/116)

<!-- - Use only one snap in OpenSearch Dashboards 2.x with the Prometheus exporter [PR #41](https://github.com/canonical/opensearch-artifacts/pull/41) -->

### Other improvements

This release includes the following other improvements:

- New Terraform Modules [PR #289](https://github.com/canonical/opensearch-dashboards-operator/pull/289)
- Migrate to Charmlib Snap v2
  [PR #121](https://github.com/canonical/opensearch-dashboards-single-kernel-library/pull/121)
- Bump all dependencies to the latest version for addressing high CVEs
  [PR #114](https://github.com/canonical/opensearch-dashboards-single-kernel-library/pull/114)

<!-- - Migrate to the single-kernel library [PR #253](https://github.com/canonical/opensearch-dashboards-operator/pull/253)
- Merge the Dashboards K8s charm into the `opensearch-dashboards-operator` repository [PR #275](https://github.com/canonical/opensearch-dashboards-operator/pull/275)
- Add the OpenSearch Dashboards 2.19.6 charmed snap and rock [PR #26](https://github.com/canonical/opensearch-artifacts/pull/26)
- Migrate the Dashboards documentation to Read the Docs [PR #225](https://github.com/canonical/opensearch-dashboards-operator/pull/225)
- Update the tutorial for the certificates interface integration [PR #297](https://github.com/canonical/opensearch-dashboards-operator/pull/297) -->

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
