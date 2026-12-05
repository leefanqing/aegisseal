# AegisSeal Privacy Policy

Effective December 5, 2026. AegisSeal is operated by makefun, an independent developer using the GitHub account `leefanqing`.

## 1. Scope

AegisSeal is a Jira Cloud and Rovo application built on Atlassian Forge. This policy covers the AegisSeal evaluation release. The app uses Atlassian-hosted compute and storage. It has no developer-operated backend, database, advertising, or third-party analytics, and the app manifest declares no external network egress.

## 2. Data the app handles

- **Jira user identifiers and activity.** The app stores Atlassian account IDs and labels derived from those IDs to attribute evidence submissions, reviewer decisions, challenges, and governance events. This applies in LIVE and when users act under their own identity in DEMO. Simulated DEMO reviewers use persona identifiers. The app does not request Jira user profiles or store names, email addresses, or avatars as separate profile fields.
- **Governance content.** The app stores evidence claims, source titles and URLs, review and challenge rationales, policy settings, timestamps, and cryptographic proof data. User-entered content can contain personal information. Use fictional data for evaluations and avoid entering confidential or personal details.
- **Jira context.** The app uses Jira issue and project identifiers, visible issue details such as summary and status, and LIVE or DEMO lane identifiers. Evidence preserves the issue key at sealing. When a user requests a governance digest, the app checks existing Jira comments to avoid duplicates, posts under that user's Jira permissions, and stores the comment reference and digest status. DEMO uses separate app storage and clearly labels any digest posted to Jira.

## 3. Why the app uses this data

AegisSeal uses these records to attribute governance actions, prevent self-review and duplicate voting, calculate change readiness, and verify evidence seals and Merkle proofs.

## 4. Storage, access, and exports

App records are stored in the Atlassian Forge Custom Entity Store for each installation. AegisSeal checks the requesting user's Jira access before returning records. Authorized users can view results in Jira or Rovo and can export proof data for offline verification. If a site administrator enables external MCP access, an authorized user's client can receive results from the enabled tools. Depending on the tool, results can include evidence text, source URLs, audit details, and user identifiers. Handle exported copies and results received in an external client according to your organization's policies.

The developer does not sell Jira data or receive it on a developer-operated server. Jira comments posted by the app are stored in Jira and follow Jira's access controls and retention.

## 5. Retention and deletion

The app stores governance records beyond 24 hours so the audit trail remains available. Forge storage after uninstall follows [Atlassian's hosted storage lifecycle](https://developer.atlassian.com/platform/forge/storage-reference/hosted-storage-data-lifecycle/). Uninstalling the app does not remove digest comments already posted in Jira or copies previously exported by a user.

This evaluation release lacks automated Atlassian personal-data reporting and in-app per-user deletion. Evaluate with fictional DEMO records and avoid using this release for workflows that require those capabilities.

## 6. Contact

For support or to request a private channel for an access, correction, or deletion question, open an issue at [AegisSeal support](https://github.com/leefanqing/aegisseal/issues). GitHub issues are public. Keep personal data, confidential Jira content, and credentials out of the issue.

## 7. Updates

The effective date above identifies the current version of this policy.
