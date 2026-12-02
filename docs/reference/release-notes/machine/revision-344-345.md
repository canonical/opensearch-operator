---
myst:
  html_meta:
    description: Charmed OpenSearch Revisions 344-345 release notes - SMTP notifications, GCS snapshot repositories, and rollback compatibility.
---

<!--
REVIEW NOTES (remove before publishing)

Scope
- Charmed OpenSearch: `rev315..rev345` (30 PRs; `rev344` and `rev345` share commit b55ac3966f).
- Charmed OpenSearch Dashboards: `rev60..rev66` (8 PRs, all docs/CI, 7 of them filtered out; `rev65` and `rev66` verified against Charmhub).
- Date: promoted to `2/stable` on 2026-04-27 (the charms were built on 2026-04-13).

Auto-sort (on)
- Moved to Features: #766, #782 (`feat:`), and by hand #789 (SMTP) and #786 (rollback compatibility), which have no prefix.
- Moved to Bug fixes: #781, #797 (later removed as noise), #799, #804, #815.
- Only spelling and code formatting were changed in entry titles (for example, "acomodating" to "accommodating").

Filtering (requested by the user; departs from the DA186 full-list requirement)
- Removed 1 bug fix (#797) and 19 + 7 other improvements (docs, CI, build, test and lib metadata changes) as noise.
  Every removed entry is listed in a comment at the end of its category. The changelog is therefore not exhaustive.
- Kept in "Other improvements": #778 (Terraform pin), #743 (rollback docs) and Dashboards #225 (docs migrated to RTD).

TODOs
- Verify that the minimum Juju version (3.5+) still applies; it is carried over from the revision 315 notes.
- Verify that the Dashboards workload version is 2.19.4 (unchanged snap revision 54; no `workload_version` file in the charm).
- Confirm that #789 and #786 belong in Features.
-->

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

<!-- Removed as technical noise:
- fix: add missing `LIBID` to notifications manager ([PR #797](https://github.com/canonical/opensearch-operator/pull/797))
-->

### Other improvements

This release includes the following other improvements:

- Pin Terraform Version ([PR #778](https://github.com/canonical/opensearch-operator/pull/778))
- \[[DPE-9022](https://warthogs.atlassian.net/browse/DPE-9022)\] Add rollback docs
  ([PR #743](https://github.com/canonical/opensearch-operator/pull/743))

<!-- Removed as technical noise (documentation, CI, build and test changes):
- Release notes for new release ([PR #761](https://github.com/canonical/opensearch-operator/pull/761))
- chore: update rust toolchain ([PR #784](https://github.com/canonical/opensearch-operator/pull/784))
- docs: Home page remodeling ([PR #785](https://github.com/canonical/opensearch-operator/pull/785))
- \[[DPE-7579](https://warthogs.atlassian.net/browse/DPE-7579)\] Fix manual upgrades tests for large deployments ([PR #672](https://github.com/canonical/opensearch-operator/pull/672))
- [Docs] Fix the 404 error page ([PR #787](https://github.com/canonical/opensearch-operator/pull/787))
- docs: add Dashboards documentation link to the Nav Menu ([PR #776](https://github.com/canonical/opensearch-operator/pull/776))
- docs: Implement `rediraffe` redirects ([PR #788](https://github.com/canonical/opensearch-operator/pull/788))
- docs: Add GA and cookie consent ([PR #791](https://github.com/canonical/opensearch-operator/pull/791))
- docs: Add autogenerated metadata description ([PR #793](https://github.com/canonical/opensearch-operator/pull/793))
- chore: add `LIBID`, `LIBPATCH` to notifications ([PR #795](https://github.com/canonical/opensearch-operator/pull/795))
- \[[DPE-9280](https://warthogs.atlassian.net/browse/DPE-9280)\] docs: Restructure documentation content ([PR #790](https://github.com/canonical/opensearch-operator/pull/790))
- docs: Update the cookie banner ([PR #801](https://github.com/canonical/opensearch-operator/pull/801))
- \[[DPE-4727](https://warthogs.atlassian.net/browse/DPE-4727)\] docs: Add Dashboards mentions ([PR #798](https://github.com/canonical/opensearch-operator/pull/798))
- Fix charm Build ([PR #806](https://github.com/canonical/opensearch-operator/pull/806))
- Re-enable `charmcraft` build cache ([PR #807](https://github.com/canonical/opensearch-operator/pull/807))
- \[[DPE-9332](https://warthogs.atlassian.net/browse/DPE-9332)\] docs: Add Dashboard docs content as a submodule ([PR #803](https://github.com/canonical/opensearch-operator/pull/803))
- \[[DPE-9411](https://warthogs.atlassian.net/browse/DPE-9411)\] docs: Structure updates ([PR #808](https://github.com/canonical/opensearch-operator/pull/808))
- fix: Fix spread installation ([PR #812](https://github.com/canonical/opensearch-operator/pull/812))
- \[[DPE-9412](https://warthogs.atlassian.net/browse/DPE-9412)\] docs: Us spelling update ([PR #810](https://github.com/canonical/opensearch-operator/pull/810))
-->

## Charmed OpenSearch Dashboards

Changes to the Charmed OpenSearch Dashboards charm. This release contains documentation and CI changes only.

### Other improvements

This release includes the following other improvements:

- Documentation content migrated and published to RTD
  ([PR #225](https://github.com/canonical/opensearch-dashboards-operator/pull/225))

<!-- Removed as technical noise (documentation, CI and test changes):
- docs: Update the Dashboards docs to fit into OpenSearch docs better ([PR #234](https://github.com/canonical/opensearch-dashboards-operator/pull/234))
- docs: Fix spell check errors in `README` files ([PR #237](https://github.com/canonical/opensearch-dashboards-operator/pull/237))
- docs: update `README.md` ([PR #239](https://github.com/canonical/opensearch-dashboards-operator/pull/239))
- \[[DPE-9414](https://warthogs.atlassian.net/browse/DPE-9414)\] docs: Build submodule automation ([PR #241](https://github.com/canonical/opensearch-dashboards-operator/pull/241))
- patch: fix spread installation ([PR #246](https://github.com/canonical/opensearch-dashboards-operator/pull/246))
- docs: Test pr automation ([PR #250](https://github.com/canonical/opensearch-dashboards-operator/pull/250))
- docs: Fix dashboards docs update workflow ([PR #252](https://github.com/canonical/opensearch-dashboards-operator/pull/252))
-->

## Compatibility

The following table lists the charm revisions, supported Ubuntu bases and architectures, and the artifacts used by this
release. Each charm is published as two revisions, one for every supported Ubuntu base.

| Charm                         | Revision                                                                     | Ubuntu base | Hardware architecture | OpenSearch version                                                                         | Minimum Juju version | Artifacts                                                       |
| :---------------------------- | :--------------------------------------------------------------------------- | :---------- | :-------------------- | :----------------------------------------------------------------------------------------- | :------------------- | :-------------------------------------------------------------- |
| Charmed OpenSearch            | [344](https://github.com/canonical/opensearch-operator/tree/rev344)          | 24.04       | AMD64                 | [v2.19.4](https://github.com/opensearch-project/OpenSearch/releases/tag/2.19.4)            | 3.5+                 | Snap: [revision 98](https://snapcraft.io/opensearch)            |
| Charmed OpenSearch            | [345](https://github.com/canonical/opensearch-operator/tree/rev345)          | 22.04       | AMD64                 | [v2.19.4](https://github.com/opensearch-project/OpenSearch/releases/tag/2.19.4)            | 3.5+                 | Snap: [revision 98](https://snapcraft.io/opensearch)            |
| Charmed OpenSearch Dashboards | [65](https://github.com/canonical/opensearch-dashboards-operator/tree/rev65) | 24.04       | AMD64                 | [v2.19.4](https://github.com/opensearch-project/OpenSearch-Dashboards/releases/tag/2.19.4) | 3.5+                 | Snap: [revision 54](https://snapcraft.io/opensearch-dashboards) |
| Charmed OpenSearch Dashboards | [66](https://github.com/canonical/opensearch-dashboards-operator/tree/rev66) | 22.04       | AMD64                 | [v2.19.4](https://github.com/opensearch-project/OpenSearch-Dashboards/releases/tag/2.19.4) | 3.5+                 | Snap: [revision 54](https://snapcraft.io/opensearch-dashboards) |
