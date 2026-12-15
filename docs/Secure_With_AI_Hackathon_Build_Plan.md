# Secure with AI hackathon build plan

Build an isolated, resettable lab where engineers can investigate the same scenario across the [workshop schedule](Organisational_AI_Cybersecurity_Workshop_Proposal_v1.1.md#5-proposed-workshop--hackathon). Participants work from realistic evidence to answer three questions. **What happened? Which running systems are affected? Who owns the response?** Later exercises have teams build automation to answer those questions and verify a fix.

## What the organisers need to provide

See the [lab setup and preflight checklist](Hackathon_Lab_Setup_and_Preflight.md) for the hosting choice, participant pack, access checks and organiser rehearsal.

- **A modern service and a legacy application.** Give each team an isolated containerised service with a working CI pipeline and preview environment. Represent a second division with a manually released application and realistic deployment manifests, package or vendor build exports, syslog or CSV, and a change ticket. Give each application separate owners and access permissions.
- **A replayable incident and advisory pack.** Seed synthetic application, identity and deployment events with known expected outcomes, inside the production workload described below. Include an affected release, a fixed build that is still undeployed, a similar package name from another ecosystem, a vendor backport, an unknown legacy version, a no-patch advisory, repeated alerts and a telemetry outage. Package advisory snapshots so the results are repeatable and the lab works without fetching live data.
- **A common evidence format and thin adapters.** Supply starter code for imports, deployment events, findings and ticket updates. An asset record should carry a stable service ID, division, owner, environment, exposure, criticality, running package version or build/digest, evidence timestamp and source. Missing or stale fields should remain visible as unknown.
- **A working path and a reset.** Provide a preflight check, seeded data, a one-command reset, sandbox ticketing and a CI runner per team. Supply a model gateway with redacted inputs and a canned response mode. Give facilitators expected outputs, replay commands and a reference implementation so a broken integration does not consume a session.

## Production workload for every scenario

Generate ordinary work first, then inject the incident or advisory into that workload. Derive log and metric events from shared request, job, identity and release activity where possible. A retry should carry the relevant request or job identifier, a rollout should change the running replica mix over time, and a service slowdown should have consistent effects across latency, retries and queues. Keep all identities, services and records synthetic.

| Workload layer | Background activity to include |
|---|---|
| **Application and traffic** | Reads and writes, uneven traffic across services, steady traffic between peaks, bursty customer activity, health checks, bot traffic, scheduled jobs and a read-heavy dependency. Include ordinary timeouts, retries, rate limits and transient errors with realistic clustering. |
| **Identity and operations** | Routine login failures followed by successful logins, service-account token refreshes, batch accounts, approved admin changes, maintenance, failover and unrelated alerts during the same window. |
| **Builds, deploys and advisories** | Parallel deployments, multiple versions during a rolling release, a completed build awaiting deployment, a normal rollback, duplicate advisory updates and an unrelated advisory with a similar component name. Keep CI, registry and runtime evidence available for comparison. |
| **Legacy and telemetry** | Batch exports that arrive late, overlapping events, inconsistent field names, clock skew and some records without correlation IDs. Include gaps in an unrelated source as well as any scenario-specific telemetry loss. Preserve event time and ingestion time so participants can reason about both. |

Use a fixed seed per run and vary the background seed across teams or repeat runs. Keep scenario evidence and benign lookalikes in the same schemas, naming conventions and severity ranges. Keep labels and expected evidence out of participant data. Include a background-only replay and at least one plausible benign lookalike per scored scenario so the exercise tests judgement as well as search.

Use these as initial sizing targets. Record observed throughput, query latency and dropped events during a rehearsal, and tune the profile to the lab hardware.

| Profile | Event volume | Use |
|---|---|---|
| **Preflight** | 25,000 preloaded events | Validate access, search and reset on a laptop. |
| **Workshop** | 1 million preloaded events across several services and both divisions, plus a live peak of 500 events per second for 10 minutes | Run the scored exercise while traffic continues. |
| **Enterprise stress** | 10 million preloaded events plus a live peak of 2,000 events per second for 10 minutes | Rehearse ingestion lag, query performance and isolation on shared infrastructure. |

The event rates are telemetry rates, measured separately from application requests per second. Preload historical partitions so workshop time goes to investigation. During rehearsal, require each scored scenario to have an independently verifiable evidence trail available during the live peak. Aim for representative first-pass queries to return within five seconds at p95 on the workshop profile. Where the exercise intentionally degrades a source, require the coverage gap to remain visible. Score false escalations on the background-only run and confirm that changing the background seed leaves the intended incident findings intact.

## What engineers build on the day

| Workshop slot | Build | What the team demonstrates |
|---|---|---|
| **08:30–10:45 · Secure engineering and visibility** | Configure an AI coding workflow with repo instructions, scoped permissions and independent review. Join CI artifact and deployment records to owners, and import the legacy division’s release export. Let AI suggest CSV or field mappings for owner review. | Given one service, show its owner, running build, software bill of materials (SBOM) or version evidence, and collection timestamp. Show the legacy record with a missing version as unknown. |
| **11:00–12:00 · Vulnerability response** | Match fixture advisories to deployed components using package identity, ecosystem and affected versions or vendor build information. Enrich with known exploitation, exposure and business criticality. Have AI draft an evidence-linked ticket and candidate patch or mitigation. | The running affected build is flagged even though CI already built a fix. The vendor backport is handled using the vendor advisory. The unknown legacy version is routed for verification. The no-patch finding has a mitigation owner, review date and verification step. |
| **12:00–13:00 · Repeatable security validation** | Run fixed, reviewed checks for authentication, access control, configuration and dependency policy against the isolated preview. Use AI to turn requirements into proposed test cases, explain failures and draft regression coverage. Keep hands-on penetration testing as a separate human-led activity. | A reviewed security regression fails before a configuration or code correction and passes after it. CI records the check, result and tested build. |
| **13:45–15:30 · CI/CD and continuous coverage** | Run deterministic dependency, secret and infrastructure checks on change. Scan the built artifact, attach its SBOM and provenance, then verify the deployed digest. Recheck deployed versions when advisories change and on a schedule. Use a read-only, division-scoped interface for AI evidence lookup. | A policy violation blocks a new release. A newly published advisory opens a finding for an unchanged deployed release. A cross-division tool request is denied. |
| **15:45–17:00 · Log triage, remediation and recovery** | Group duplicate alerts and correlate identity, application and deploy events using timestamps and stable IDs. Have AI draft a timeline, link evidence, show gaps and suggest a next query or action from an approved runbook. Use a human-approved change, verify the running build and replay the investigation after rollback. | The analyst can distinguish an affected component from evidence of possible compromise. A telemetry outage appears as a coverage gap. The team can show when the fix reached the running service and what a rollback would reopen. |

Use vendor advisories and ecosystem-aware matching to decide whether a version is affected. Use CISA’s Known Exploited Vulnerabilities catalogue to help prioritise the result. Keep an advisory finding and an investigation into possible compromise as separate work items. [OSV package and version queries](https://github.com/google/osv.dev/blob/master/docs/api/post-v1-query.md) · [CISA KEV guidance](https://content.govdelivery.com/accounts/USDHSCISA/bulletins/425854d)

## How the same approach fits different organisations

| Environment | Start here | Keep ownership clear |
|---|---|---|
| **Mid-size organisation** | Start with one significant application, an existing CI runner, central logs and the current ticket queue. Run a scheduled advisory check and route results to a named owner and backup. | One team can own the workflow. The application owner approves application changes and evidence-based closures. |
| **Siloed enterprise** | Pilot in two divisions. Reuse local scanners, SIEMs and change tooling. Share a minimal inventory and findings format. Keep raw logs in each division and publish permitted summaries and evidence references. | Central security owns the schema, baseline policy and coverage view. Divisions own local access, investigations, exceptions and change approval. Route unowned assets to the division lead with an escalation date. |
| **Legacy or vendor-managed estate** | Start with scheduled read-only inventory exports, package or vendor build records, existing syslog and release tickets. Use the existing change window and verify the actual running version afterwards. | Mark unsupported systems and unknown versions explicitly. Record the owner, compensating control, expiry date and verification evidence for exceptions. |

Use existing log collectors where available. Normalise the fields needed for correlation, such as event time, service, environment, identity reference and trace or request ID where present. Allow the analyst to follow an evidence reference back to the originating system under their own permissions. [OpenTelemetry log data model](https://opentelemetry.io/docs/specs/otel/logs/data-model/)

## Scenario 5 · Detect, contain and notify

During the workshop traffic peak, replay synthetic network and endpoint telemetry showing unusual outbound activity from one replica of an internet-facing service. The evidence should support suspected compromise without requiring a published CVE. Include an approved batch job that produces a similar traffic spike.

Participants correlate the evidence, use AI to draft an incident summary, and trigger a pre-approved, time-limited control in the lab, such as blocking the specific outbound connection or isolating the affected replica. The lab checks the requested action against policy before applying it. Changes affecting a shared listener or an entire service require operator approval.

Send a notification to the lab security queue with evidence, action status, expiry and rollback instructions. Verify that the suspicious traffic stops, legitimate traffic and the batch job keep running, and the action can be reversed. Run a second replay with a telemetry gap or actuator failure and check that the notification reports the uncertainty or failed action. Record time to detect, contain and notify, plus any disruption to legitimate traffic.

## Where AI earns its place

Prioritise tasks where engineers spend time collecting and interpreting evidence. Let AI draft adapters for old formats, summarise correlated events, explain why an advisory matters, draft owner-ready tickets, propose patch PRs and turn review feedback into regression tests. Keep package matching, release gates, scope checks, action authorisation and deployment verification in code. Limit the agent to validated, redacted evidence and enforce permissions in the tool or gateway. The workflow should still produce a basic finding and route it to an owner when the model is unavailable. [OWASP AI Agent Security](https://cheatsheetseries.owasp.org/cheatsheets/AI_Agent_Security_Cheat_Sheet.html)

## Build order for this repo and how to score it

1. **Build the triage lab first.** Provide a modern service on a local container stack, a mock legacy division, a repeatable evidence replay, and a searchable view or CLI for logs and release records. Include a short incident brief, an inventory export, a CI build record, a deployed-version record, a vendor advisory and a place to record findings. Make the scenario launch and reset from a clean checkout. Keep expected findings and the incident timeline in the facilitator pack.
2. **Prove that a team can triage it by hand.** Seed a scenario where CI has built a fixed artifact but the deployed workload still runs the affected version. Run it at workshop load with benign lookalikes, a missing legacy version and a short telemetry gap. Have a pilot team identify the affected service and owner, cite the evidence, note uncertainty and propose a next step using only participant materials. Repeat with the background-only replay and verify that teams can explain why the lookalikes do not warrant escalation.
3. **Add the automation exercises and starter interfaces.** Give participants the data schemas, fixture access and a ticket sink. They build the advisory matcher, log triage and AI-assisted drafting during the workshop. Provide the working reference solutions to facilitators so they can validate outcomes and unblock teams.

Treat 10× as a measurement target. Run the same unseen fixture pack manually and with the tooling. Compare active engineer minutes per correctly routed finding, median and slow-case time to identify affected assets and owners, time to build the incident timeline, and time to verify the deployed fix. Score missed affected assets, false positives, duplicate tickets and unverified closures alongside speed. Report the share of deployments with current version evidence, with separate results for modern and legacy assets. Award a speed improvement only when the evidence and detection quality hold up.
