---
myst:
  html_meta:
    description: Charmed OpenSearch Revisions 434-437 release notes - OpenSearch 2.19.7, ARM64 support, LDAP integration and the single-kernel library.
---

<!--
REVIEW NOTES (remove before publishing)

Scope (single track 2/stable; VM only; from is exclusive, to is inclusive)
- OpenSearch charm, canonical/opensearch-operator: b55ac3966f145379e0aaa521432655b92df047cb (rev344/345) to f217f0b2eda64015648dca31cd18668eb9be96a7 (opensearch/rev434-437, 2/edge HEAD).
- OpenSearch Dashboards charm, canonical/opensearch-dashboards-operator: 4fad02fb75c76f7c30dbdea2e4df7aed0d408d9c (rev65/66) to bdccd641349b9ea5e88df618c35201147380caa4 (2/edge HEAD, not tagged yet).
- OpenSearch single-kernel library, canonical/opensearch-single-kernel-library: d7eb03aecab358e14557eb74a03c76fe4ff805fd (initial commit, whole history) to cfa836b4ab0bd88841a762300ad478903fa399be (v2.0.12, pinned by the charm).
- OpenSearch Dashboards single-kernel library, canonical/opensearch-dashboards-single-kernel-library: e213055eb7eb1e0295e2dc1b3d3ba287d8c0421f (initial commit, whole history) to 2e8ec6bf1ebfaf9284f32b88f20b91a4cf403cb5 (v2.0.4, pinned by the charm).
- Snap packaging, canonical/opensearch-artifacts: 7871e052066a0cbe093b3f787037c40e33b73583 (initial commit, whole history) to 8940e9fb5defb26147ddec55464e29f07e741d89 (tags opensearch/rev412-413, opensearch-dashboards/rev286-287, opensearch-chiseled/rev252-253).
- The charm ranges start at the previous documented release, so revisions 346-433 are included. The libraries are included from their first commit because neither charm used them at the previous release.

Double-check
- Verify the Dashboards charm revisions 105-108 (supplied, not tagged yet) and the architecture-to-revision pairing for all charm revisions. Add links to the Dashboards revision tags when they exist.
- Verify the release date and that the minimum Juju version (3.5+) still applies.
- The list is curated: K8s-only changes, routine `opensearch-*-charms-single-kernel` bump PRs, CI, test, release-tooling and minor documentation changes were left out, and duplicate commit entries were merged. The list is therefore not exhaustive.
- Entries were moved to Features, Security and Bug fixes, and reworded, based on PR descriptions. Check the claims in the Bug fixes and Features sections.
- Review the border cases in the comments at the end of the Bug fixes and Other improvements sections of each component, and decide whether to include them.
- Snap packaging entries shared by both products (OpenSearch and Dashboards 2.19.6 release, chiseled snap backport) are listed under Charmed OpenSearch. Rock-only changes (K8s) are left out. The previous snaps (OpenSearch rev98, Dashboards rev54) have no tags, so check that no earlier snap change slipped in.
- The Jira link DPE-762 on library PR #69 was removed because it does not resolve; it is probably a typo of DPE-9762.
- An unpublished "Revisions 430-433" draft exists on branch release-notes-11.26; delete or supersede it.
-->

(reference-release-notes-revision-434-437)=

# Revisions 434-437

December 2, 2026

This release of the OpenSearch Operator updates OpenSearch and OpenSearch Dashboards to version 2.19.7. It adds ARM64
support for both charms, LDAP integration and a chiseled OpenSearch snap, and moves both charms to the single-kernel
libraries for OpenSearch and OpenSearch Dashboards.

It also includes fixes for TLS certificate renewal, CA rotation, upgrades, large deployments, status reporting, snap
installation and object storage credentials, and refactored Terraform modules.

[Charmhub](https://charmhub.io/opensearch) | [Deploy guide](how-to-deploy-standard) |
[Upgrade instructions](how-to-minor-upgrade) | [System requirements](reference-system-requirements)

## Charmed OpenSearch

Changes to the Charmed OpenSearch charm, the OpenSearch single-kernel library and the OpenSearch snap packaging.

### Features

This release includes the following new features:

- Add LDAP integration ([PR #97](https://github.com/canonical/opensearch-single-kernel-library/pull/97))
- Add ARM64 support ([PR #164](https://github.com/canonical/opensearch-single-kernel-library/pull/164))
- Upgrade OpenSearch to 2.19.6 ([PR #150](https://github.com/canonical/opensearch-single-kernel-library/pull/150))
- Upgrade OpenSearch to 2.19.7 ([PR #289](https://github.com/canonical/opensearch-single-kernel-library/pull/289))
- Add ARM64 support to the OpenSearch snap ([PR #31](https://github.com/canonical/opensearch-artifacts/pull/31))
- Add the OpenSearch chiseled snap ([PR #24](https://github.com/canonical/opensearch-artifacts/pull/24))
- Release the OpenSearch and OpenSearch Dashboards 2.19.6 snaps
  ([PR #15](https://github.com/canonical/opensearch-artifacts/pull/15))
- Publish the OpenSearch 2.19.7 snap ([PR #51](https://github.com/canonical/opensearch-artifacts/pull/51))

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
- Fix snap installation and upgrade failures caused by an outdated `snapd`
  ([PR #135](https://github.com/canonical/opensearch-single-kernel-library/pull/135))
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
- \[[DPE-11207](https://warthogs.atlassian.net/browse/DPE-11207)\] Fix clean-ups when a relation departs
  ([PR #193](https://github.com/canonical/opensearch-single-kernel-library/pull/193))
- Fix CA rotation propagation to external clients
  ([PR #202](https://github.com/canonical/opensearch-single-kernel-library/pull/202))
- Fix a deferred start event while a unit is being removed
  ([PR #204](https://github.com/canonical/opensearch-single-kernel-library/pull/204))
- Increase the snapshot status request timeout from 5 to 30 seconds
  ([PR #206](https://github.com/canonical/opensearch-single-kernel-library/pull/206))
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
- Fix OpenSearch being reported as stopped when several processes use port 9200
  ([PR #228](https://github.com/canonical/opensearch-single-kernel-library/pull/228))
- Show a status instead of crashing the charm on an invalid OpenSearch role
  ([PR #229](https://github.com/canonical/opensearch-single-kernel-library/pull/229))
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
- Switch to `charmlibs.snap` to avoid snap installation failures
  ([PR #291](https://github.com/canonical/opensearch-single-kernel-library/pull/291))

<!-- Border cases left out of the list:
- \[[DPE-10533](https://warthogs.atlassian.net/browse/DPE-10533)\] Fix start requests being dropped and security index initialization racing ahead of cluster managers in large deployments ([PR #113](https://github.com/canonical/opensearch-single-kernel-library/pull/113)) - the description says it targets the K8s substrate, although most of the code is shared
-->

### Other improvements

This release includes the following other improvements:

- Replace the charm code with the single-kernel library package
  ([PR #818](https://github.com/canonical/opensearch-operator/pull/818))
- \[[DPE-8938](https://warthogs.atlassian.net/browse/DPE-8938)\]\[[DPE-9132](https://warthogs.atlassian.net/browse/DPE-9132)\]\[[DPE-8512](https://warthogs.atlassian.net/browse/DPE-8512)\]\[[DPE-9415](https://warthogs.atlassian.net/browse/DPE-9415)\]\[[DPE-8939](https://warthogs.atlassian.net/browse/DPE-8939)\]\[[DPE-9185](https://warthogs.atlassian.net/browse/DPE-9185)\]\[[DPE-9402](https://warthogs.atlassian.net/browse/DPE-9402)\]\[[DPE-9258](https://warthogs.atlassian.net/browse/DPE-9258)\]\[[DPE-9177](https://warthogs.atlassian.net/browse/DPE-9177)\]\[[DPE-9176](https://warthogs.atlassian.net/browse/DPE-9176)\]\[[DPE-9175](https://warthogs.atlassian.net/browse/DPE-9175)\]\[[DPE-9485](https://warthogs.atlassian.net/browse/DPE-9485)\]\[[DPE-9488](https://warthogs.atlassian.net/browse/DPE-9488)\]\[[DPE-9606](https://warthogs.atlassian.net/browse/DPE-9606)\]\[[DPE-9180](https://warthogs.atlassian.net/browse/DPE-9180)\]\[[DPE-9181](https://warthogs.atlassian.net/browse/DPE-9181)\]\[[DPE-9762](https://warthogs.atlassian.net/browse/DPE-9762)\]
  Refactor the OpenSearch charm into the single-kernel library
  ([PR #69](https://github.com/canonical/opensearch-single-kernel-library/pull/69))
- \[[DPE-10534](https://warthogs.atlassian.net/browse/DPE-10534)\] Rework status handling so that statuses are derived
  from the current state and reasserted on every status update
  ([PR #128](https://github.com/canonical/opensearch-single-kernel-library/pull/128))
- Refactor the Terraform modules for the charm and product deployments
  ([PR #861](https://github.com/canonical/opensearch-operator/pull/861))
- Allow the Juju Terraform provider 2.2.1 and later in the Terraform modules
  ([PR #890](https://github.com/canonical/opensearch-operator/pull/890))
- \[[DPE-10428](https://warthogs.atlassian.net/browse/DPE-10428)\] Restructure, rewrite and update the OpenSearch
  documentation ([PR #827](https://github.com/canonical/opensearch-operator/pull/827))
- Add the GCS backup guide ([PR #852](https://github.com/canonical/opensearch-operator/pull/852))
- \[[DPE-10925](https://warthogs.atlassian.net/browse/DPE-10925)\] Add the LDAP guide
  ([PR #856](https://github.com/canonical/opensearch-operator/pull/856))
- Add the LDAP Authentik guide and fix certificate endpoint references in the documentation
  ([PR #878](https://github.com/canonical/opensearch-operator/pull/878))
- Backport OpenSearch standard snap improvements from 3.x: two ways to configure `opensearch.yml`, a plugin
  compatibility check on refresh, persistence of user-added CA certificates on refresh, and fixes for the heap dump
  argument and the temporary keystore ([PR #52](https://github.com/canonical/opensearch-artifacts/pull/52))
- Backport OpenSearch chiseled snap and OpenSearch Dashboards snap changes from 3.x
  ([PR #57](https://github.com/canonical/opensearch-artifacts/pull/57))

<!-- Border cases left out of the list:
- \[[DPE-10677](https://warthogs.atlassian.net/browse/DPE-10677)\] Group the Kubernetes and VM charms in a single repository ([PR #830](https://github.com/canonical/opensearch-operator/pull/830)) - repository restructuring; unclear if it is relevant for VM users
- Finalise the documentation URL migration ([PR #826](https://github.com/canonical/opensearch-operator/pull/826)) - the documentation moved to a new URL; may be worth a mention
- \[[DPE-10300](https://warthogs.atlassian.net/browse/DPE-10300)\] Fix TLS keystore and truststore handling and CA rotation logic ([PR #85](https://github.com/canonical/opensearch-single-kernel-library/pull/85)) - titled as an integration test fix but changes product code
- Fix high-priority regressions compared to the previous charm ([PR #110](https://github.com/canonical/opensearch-single-kernel-library/pull/110)) - no detail on what was fixed; the regressions were fixed before this release shipped the new code
- \[[DPE-10923](https://warthogs.atlassian.net/browse/DPE-10923)\] Fix medium-priority regressions compared to the previous charm ([PR #211](https://github.com/canonical/opensearch-single-kernel-library/pull/211)) - no detail on what was fixed
- Fix issues found in integration tests, including missing FQDN checks in TLS and password change handling ([PR #143](https://github.com/canonical/opensearch-single-kernel-library/pull/143)) - titled as an integration test fix but changes product code, partly K8s-specific
- Enable integration tests skipped for OpenSearch Dashboards ([PR #255](https://github.com/canonical/opensearch-single-kernel-library/pull/255)) - touches many source files, but the description mentions only tests
- Bump dependencies that raise security vulnerabilities ([PR #96](https://github.com/canonical/opensearch-single-kernel-library/pull/96)) - security-motivated dependency update; no CVE listed
- Bump dependencies for 2.19.6 and fix security alerts ([PR #156](https://github.com/canonical/opensearch-single-kernel-library/pull/156)) - security-motivated dependency update; no CVE listed
- Bump dependencies to address security issues for the 2.19.6 stable release ([PR #264](https://github.com/canonical/opensearch-single-kernel-library/pull/264)) - security-motivated dependency update; no CVE listed
- Restore logs for peer-relation events during upgrades ([PR #294](https://github.com/canonical/opensearch-single-kernel-library/pull/294)) - minor user-visible logging change
-->

## Charmed OpenSearch Dashboards

Changes to the Charmed OpenSearch Dashboards charm, the OpenSearch Dashboards single-kernel library and the OpenSearch
Dashboards snap packaging.

### Features

This release includes the following new features:

- Add ARM64 support ([PR #97](https://github.com/canonical/opensearch-dashboards-single-kernel-library/pull/97))
- Upgrade OpenSearch Dashboards to 2.19.7
  ([PR #123](https://github.com/canonical/opensearch-dashboards-single-kernel-library/pull/123))
- Add ARM64 support to the OpenSearch Dashboards snap
  ([PR #26](https://github.com/canonical/opensearch-artifacts/pull/26))
- Publish the OpenSearch Dashboards 2.19.7 snap ([PR #55](https://github.com/canonical/opensearch-artifacts/pull/55))

### Bug fixes

This release includes the following bug fixes:

- Include the charm icon in the charm package
  ([PR #309](https://github.com/canonical/opensearch-dashboards-operator/pull/309))
- Retry snap installation on failure
  ([PR #71](https://github.com/canonical/opensearch-dashboards-single-kernel-library/pull/71))
- Fix the status message after a unit reboots
  ([PR #116](https://github.com/canonical/opensearch-dashboards-single-kernel-library/pull/116))
- Switch to `charmlibs.snap` to avoid snap installation failures
  ([PR #121](https://github.com/canonical/opensearch-dashboards-single-kernel-library/pull/121))
- Use a single OpenSearch Dashboards snap that includes the Prometheus exporter
  ([PR #41](https://github.com/canonical/opensearch-artifacts/pull/41))

### Other improvements

This release includes the following other improvements:

- \[[DPE-9763](https://warthogs.atlassian.net/browse/DPE-9763)\] Migrate the charm to the single-kernel library
  ([PR #253](https://github.com/canonical/opensearch-dashboards-operator/pull/253))
- \[[DPE-9388](https://warthogs.atlassian.net/browse/DPE-9388)\]\[[DPE-9574](https://warthogs.atlassian.net/browse/DPE-9574)\]
  Refactor the OpenSearch Dashboards charm into the single-kernel library with advanced status handling
  ([PR #8](https://github.com/canonical/opensearch-dashboards-single-kernel-library/pull/8))
- \[[DPE-11104](https://warthogs.atlassian.net/browse/DPE-11104)\] Refactor the Terraform module
  ([PR #289](https://github.com/canonical/opensearch-dashboards-operator/pull/289))
- Allow the Juju Terraform provider 2.2.1 and later in the Terraform modules
  ([PR #312](https://github.com/canonical/opensearch-dashboards-operator/pull/312))
- Restructure and update the OpenSearch Dashboards documentation
  ([PR #273](https://github.com/canonical/opensearch-dashboards-operator/pull/273))

<!-- Border cases left out of the list:
- Bump dependencies to address CVEs ([PR #58](https://github.com/canonical/opensearch-dashboards-single-kernel-library/pull/58)) - security-motivated dependency update; no CVE listed
- Bump dependencies for the 2.19.6 stable release ([PR #114](https://github.com/canonical/opensearch-dashboards-single-kernel-library/pull/114)) - dependency update for the stable release; no CVE listed
-->

## Compatibility

The following table lists the charm revisions, supported Ubuntu bases and architectures, and the artifacts used by this
release. Each charm is published as four revisions, one for every combination of Ubuntu base and architecture.

| Charm                         | Revision                                                                       | Ubuntu base | Hardware architecture | OpenSearch version                                                                         | Minimum Juju version | Artifacts                                                        |
| :---------------------------- | :----------------------------------------------------------------------------- | :---------- | :-------------------- | :----------------------------------------------------------------------------------------- | :------------------- | :--------------------------------------------------------------- |
| Charmed OpenSearch            | [434](https://github.com/canonical/opensearch-operator/tree/opensearch/rev434) | 24.04       | ARM64                 | [v2.19.7](https://github.com/opensearch-project/OpenSearch/releases/tag/2.19.7)            | 3.5+                 | Snap: [revision 413](https://snapcraft.io/opensearch)            |
| Charmed OpenSearch            | [435](https://github.com/canonical/opensearch-operator/tree/opensearch/rev435) | 24.04       | AMD64                 | [v2.19.7](https://github.com/opensearch-project/OpenSearch/releases/tag/2.19.7)            | 3.5+                 | Snap: [revision 412](https://snapcraft.io/opensearch)            |
| Charmed OpenSearch            | [436](https://github.com/canonical/opensearch-operator/tree/opensearch/rev436) | 22.04       | AMD64                 | [v2.19.7](https://github.com/opensearch-project/OpenSearch/releases/tag/2.19.7)            | 3.5+                 | Snap: [revision 412](https://snapcraft.io/opensearch)            |
| Charmed OpenSearch            | [437](https://github.com/canonical/opensearch-operator/tree/opensearch/rev437) | 22.04       | ARM64                 | [v2.19.7](https://github.com/opensearch-project/OpenSearch/releases/tag/2.19.7)            | 3.5+                 | Snap: [revision 413](https://snapcraft.io/opensearch)            |
| Charmed OpenSearch Dashboards | 105                                                                            | 24.04       | ARM64                 | [v2.19.7](https://github.com/opensearch-project/OpenSearch-Dashboards/releases/tag/2.19.7) | 3.5+                 | Snap: [revision 286](https://snapcraft.io/opensearch-dashboards) |
| Charmed OpenSearch Dashboards | 106                                                                            | 24.04       | AMD64                 | [v2.19.7](https://github.com/opensearch-project/OpenSearch-Dashboards/releases/tag/2.19.7) | 3.5+                 | Snap: [revision 287](https://snapcraft.io/opensearch-dashboards) |
| Charmed OpenSearch Dashboards | 107                                                                            | 22.04       | ARM64                 | [v2.19.7](https://github.com/opensearch-project/OpenSearch-Dashboards/releases/tag/2.19.7) | 3.5+                 | Snap: [revision 286](https://snapcraft.io/opensearch-dashboards) |
| Charmed OpenSearch Dashboards | 108                                                                            | 22.04       | AMD64                 | [v2.19.7](https://github.com/opensearch-project/OpenSearch-Dashboards/releases/tag/2.19.7) | 3.5+                 | Snap: [revision 287](https://snapcraft.io/opensearch-dashboards) |

### Chiseled snap

This release also provides the OpenSearch chiseled snap with the following revisions:

| Snap                                                            | Revision | Hardware architecture | OpenSearch version                                                              |
| :-------------------------------------------------------------- | :------- | :-------------------- | :------------------------------------------------------------------------------ |
| [OpenSearch chiseled](https://snapcraft.io/opensearch-chiseled) | 253      | AMD64                 | [v2.19.7](https://github.com/opensearch-project/OpenSearch/releases/tag/2.19.7) |
| [OpenSearch chiseled](https://snapcraft.io/opensearch-chiseled) | 252      | ARM64                 | [v2.19.7](https://github.com/opensearch-project/OpenSearch/releases/tag/2.19.7) |
