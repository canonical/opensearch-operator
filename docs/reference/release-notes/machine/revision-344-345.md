---
myst:
  html_meta:
    description: Charmed OpenSearch Revisions 344-345 release notes - SMTP notifications, GCS snapshot repositories, and rollback compatibility.
---

(reference-release-notes-revision-344-345)=

# Revisions 344-345

April 27, 2026

This release of the OpenSearch Operator adds support for sending notifications through an SMTP server, GCS repositories
for snapshot operations, automatic creation of missing buckets and containers for backups, and a compatibility check for
rollbacks together with a new `force-refresh-start` action. OpenSearch stays at version 2.19.4.

[Charmhub](https://charmhub.io/opensearch) | [Deploy guide](how-to-deploy-standard) |
[Upgrade instructions](how-to-minor-upgrade) | [System requirements](reference-system-requirements)

## Charmed OpenSearch

Changes to the Charmed OpenSearch charm.

### Features

This release includes the following new features:

- feat: support GCS repository for snapshot operations
  ([PR #766](https://github.com/canonical/opensearch-operator/pull/766))
- feat: create buckets/containers if not available
  ([PR #782](https://github.com/canonical/opensearch-operator/pull/782))
- \[[DPE-9144](https://warthogs.atlassian.net/browse/DPE-9144)\] add SMTP support
  ([PR #789](https://github.com/canonical/opensearch-operator/pull/789))
- \[[DPE-9134](https://warthogs.atlassian.net/browse/DPE-9134)\] add rollback compatibility
  ([PR #786](https://github.com/canonical/opensearch-operator/pull/786))

### Bug fixes

This release includes the following bug fixes:

- fix: handle the situation that `opensearch_failover` does not exist
  ([PR #781](https://github.com/canonical/opensearch-operator/pull/781))
- Bug-fix: removing the hard-coded unit value + accommodating for the mutual exclusiveness of units and machines
  variables ([PR #799](https://github.com/canonical/opensearch-operator/pull/799))
- fix: set blocked status for invalid object-storage secrets
  ([PR #804](https://github.com/canonical/opensearch-operator/pull/804))
- Fix/temporary file service account GCS ([PR #815](https://github.com/canonical/opensearch-operator/pull/815))

### Other improvements

This release includes the following other improvements:

- Pin Terraform Version ([PR #778](https://github.com/canonical/opensearch-operator/pull/778))
- \[[DPE-9022](https://warthogs.atlassian.net/browse/DPE-9022)\] Add rollback docs
  ([PR #743](https://github.com/canonical/opensearch-operator/pull/743))

## Charmed OpenSearch Dashboards

Changes to the Charmed OpenSearch Dashboards charm. This release contains documentation and CI changes only.

### Other improvements

This release includes the following other improvements:

- Documentation content migrated and published to RTD
  ([PR #225](https://github.com/canonical/opensearch-dashboards-operator/pull/225))

## Compatibility

The following table lists the charm revisions, supported Ubuntu bases and architectures, and the artifacts used by this
release. Each charm is published as two revisions, one for every supported Ubuntu base.

| Charm                         | Revision                                                                     | Ubuntu base | Hardware architecture | OpenSearch version                                                                         | Minimum Juju version | Artifacts                                                       |
| :---------------------------- | :--------------------------------------------------------------------------- | :---------- | :-------------------- | :----------------------------------------------------------------------------------------- | :------------------- | :-------------------------------------------------------------- |
| Charmed OpenSearch            | [344](https://github.com/canonical/opensearch-operator/tree/rev344)          | 24.04       | AMD64                 | [v2.19.4](https://github.com/opensearch-project/OpenSearch/releases/tag/2.19.4)            | 3.5+                 | Snap: [revision 98](https://snapcraft.io/opensearch)            |
| Charmed OpenSearch            | [345](https://github.com/canonical/opensearch-operator/tree/rev345)          | 22.04       | AMD64                 | [v2.19.4](https://github.com/opensearch-project/OpenSearch/releases/tag/2.19.4)            | 3.5+                 | Snap: [revision 98](https://snapcraft.io/opensearch)            |
| Charmed OpenSearch Dashboards | [65](https://github.com/canonical/opensearch-dashboards-operator/tree/rev65) | 24.04       | AMD64                 | [v2.19.4](https://github.com/opensearch-project/OpenSearch-Dashboards/releases/tag/2.19.4) | 3.5+                 | Snap: [revision 54](https://snapcraft.io/opensearch-dashboards) |
| Charmed OpenSearch Dashboards | [66](https://github.com/canonical/opensearch-dashboards-operator/tree/rev66) | 22.04       | AMD64                 | [v2.19.4](https://github.com/opensearch-project/OpenSearch-Dashboards/releases/tag/2.19.4) | 3.5+                 | Snap: [revision 54](https://snapcraft.io/opensearch-dashboards) |
