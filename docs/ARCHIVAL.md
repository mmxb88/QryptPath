# QryptPath — research software archival preparation

Founder: Maher Daoud-Brikci  
License: MIT  
Official repository: https://github.com/mmxb88/QryptPath

## Proposed archival candidate (not a release)

The R5.12 attribution candidate is pinned to commit 198b2b13d3c4e32eebc39143c607ea876618d8d4 (tree 169bd82680c5f91292aaf075c8e42d70b1e3b51f). Its branch documentation reports 291 passing local tests. The default branch is an earlier research baseline; do not attach advanced-candidate test results to that baseline.

Proposed tag: v0.1.0-alpha.12 (not created). The version label is a proposal, not an existing package version. Before tagging, reconcile version metadata, review dependencies and third-party notices, review archive contents for sensitive data, verify the exact archived tree, and rerun appropriate qualification tests. Preserve the MIT license, author attribution, citation metadata and experimental scope. Do not publish a release before completing these checks.

## Zenodo

1. Authenticate on https://zenodo.org/ with the authorized GitHub account.
2. Enable only mmxb88/QryptPath in Zenodo's GitHub integration.
3. Ensure the exact release tree contains the reviewed .zenodo.json and CITATION.cff.
4. Publish the reviewed experimental GitHub release, explicitly marked pre-release if appropriate; verify the integration supports ingesting it, otherwise use Zenodo's manual software archival workflow.
5. Verify the archived source, creator, license, version and DOI on the actual Zenodo record before adding the DOI to repository and website metadata.

Official guide: https://help.zenodo.org/docs/github/

No DOI, tag, Zenodo account, upload, external index entry or release has been created by this preparation. No production security certification is implied.
