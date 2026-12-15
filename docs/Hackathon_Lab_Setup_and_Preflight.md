# Hackathon lab setup and preflight

Use a **browser-first lab with one isolated environment per team**. For the proposed 25–40 participants in teams of three or four, plan for 7–14 environments and at least one spare. Launch all environments from the same versioned template. Keep the [exercise requirements](Secure_With_AI_Hackathon_Build_Plan.md) as the acceptance criteria for that template.

## AWS setup

| Option | When to use it | What to provision |
|---|---|---|
| **One AWS sandbox account per team** | Use this if the organisers already have a non-production AWS organisation and can provision accounts and participant access ahead of time. Use it when changing AWS controls is itself a learning objective. | One team VPC and a small compute stack running the lab containers, one workspace, a team-scoped CI runner and one isolated copy of scenario state. Use individual federated logins, team-scoped roles, and a separate facilitator role. |
| **One AWS lab account with one isolated VM per team** | Use this for the first event if account setup would take longer than building the exercises. Participants can do the full exercise through the workspace and lab APIs. | Separate each team's VM, network access, CI credentials and data. Keep AWS control-plane access with organisers. Use a simulated firewall and notification service so exercise actions stay within the team's environment. |

AWS accounts provide an identity and resource isolation boundary, and IAM Identity Center can assign team access with permission sets. Keep all lab workloads away from corporate production networks and data. Use one organiser-approved region, pre-pulled images, resource tags, a teardown time and cost alerts. Enforce resource limits as well because billing alerts can arrive after costs are incurred. [AWS multi-account guidance](https://docs.aws.amazon.com/whitepapers/latest/organizing-your-aws-environment/) · [IAM Identity Center permission sets](https://docs.aws.amazon.com/singlesignon/latest/userguide/permissionsetsconcept.html) · [AWS Budgets best practices](https://docs.aws.amazon.com/cost-management/latest/userguide/budgets-best-practices.html)

## Pivoting to Google Cloud or Azure

Ship one Linux container stack, one set of fixtures and one set of lab APIs. Use the same browser workspace, traffic replay, log search, ticket sink and simulated containment on each provider. Put infrastructure provisioning behind a small provider-specific template for VM, disk, network, authenticated HTTPS access and team identities. Parameterise the model endpoint and keep canned responses available. Participants should follow the same exercise instructions whichever host is selected.

| Provider | Organiser-controlled hosting |
|---|---|
| **AWS** | One sandbox account with separate team VMs and networks. Use one sandbox account per team if learners need cloud control-plane access. |
| **Google Cloud** | One lab Cloud Billing account with a project per team if project provisioning and quotas are ready. Otherwise use one lab project with separate Compute Engine VMs and networks; participants access the lab through the workspace. [Google Cloud resource hierarchy](https://docs.cloud.google.com/resource-manager/docs/cloud-platform-resource-hierarchy) · [Cloud Billing organisation](https://docs.cloud.google.com/billing/docs/onboarding-checklist) |
| **Azure** | One dedicated lab subscription with a resource group and separate VM and network per team. Keep cloud control-plane access with organisers in the shared subscription. Use separate team subscriptions if learners need broader Azure access. [Azure subscription boundaries](https://learn.microsoft.com/en-us/azure/cloud-adoption-framework/ready/landing-zone/design-area/resource-org-subscriptions) |

Pick one provider for the event based on confirmed funding, working participant access and sufficient regional quota. Test a clean deployment on the backup provider. Switch before participant preflight so teams get the correct sign-in links and network allowlist. Reserve the downloadable fixture pack for manual triage during a connectivity failure.

## Credits and funding

1. **Assign a billing owner and ask in parallel.** Use existing cloud account managers, local developer-relations contacts or sponsoring partners. Ask for credits on an organiser-controlled account or for provisioned sandboxes with equivalent controls. Do not rely on participant trials for the core lab.
2. **Size the request from a rehearsal.** Estimate up to 14 team environments and one spare, plus facilitator and shared services. Include setup, full-load rehearsal, event runtime and teardown. Price compute hours, disk capacity and snapshots, logging and retention, registry storage, network egress, CI minutes and model usage separately. Add contingency after a metered pilot. Estimate in the selected region and record noncredit costs. [AWS Pricing Calculator](https://calculator.aws/) · [Google Cloud Pricing Calculator](https://cloud.google.com/products/calculator) · [Azure Pricing Calculator](https://azure.microsoft.com/pricing/calculator/)
3. **Get eligibility and limits in writing.** Confirm amount and currency, the billing account or subscription that receives it, start date, expiry, eligible regions and services, model and marketplace exclusions, whether the balance covers rehearsal time, required payment method and who pays for overage. Check compute and model quotas separately. Ask how the billing owner can verify the balance and that it applies to lab usage. [AWS promotional credit terms](https://aws.amazon.com/awscredits/) · [Google Cloud free trial terms](https://cloud.google.com/terms/free-trial) · [Azure credit applicability](https://learn.microsoft.com/en-us/azure/cost-management-billing/benefits/credits/mca-check-azure-credits-balance)
4. **Set a decision date and a paid fallback.** Aim to have funding confirmed and verified two weeks before the event, if the schedule permits. Before sending preflight links, choose a provider with verified credits or an approved spend limit. Enforce allowed resource sizes, per-team limits, automatic teardown and budget alerts. Retain exercise outputs before teardown and check for retained disks, snapshots, logs and other chargeable resources.

**Sponsor brief to send once dates and the estimate are known**

> The SA AI Association cybersecurity task team is planning a one-day engineering hackathon in South Africa for 25–40 participants. We are seeking cloud credits or provisioned sandboxes covering up to 14 team environments, a spare, and a full-load rehearsal. The lab uses synthetic data and short-lived Linux workloads for defensive triage, CI/CD and incident response exercises. Could you confirm the available amount, redemption terms, eligible services and regions, regional compute quota and whether credits can be applied to a single organiser-controlled billing setup? Event date, rehearsal window, region and estimated consumption will be supplied with the request.

### Team environment

- **Workspace and repo.** An authenticated browser IDE or terminal over HTTPS, a team copy of the starter repo, and a working CI pipeline. Put private service endpoints behind authenticated lab access. Participants can also use a local editor if they prefer.
- **Simulated estate.** One already-deployed modern service and a mock legacy division, with separate ownership and permission boundaries. Include an internal preview environment, a registry or artifact store, running version evidence and an inventory export. Simulate internet exposure with lab metadata and ingress records.
- **Evidence and traffic.** A searchable per-team log store with preloaded history, advisory snapshots and seeded identity, application, release and network events. Reproduce the high-load and background-only traces on demand. Keep each team's replay and reset independent.
- **Safe places to act.** A test ticket queue and notification inbox, a policy-checked simulator for time-limited containment, and a way to verify effects and roll back. Provide a scoped model endpoint with a canned mode so a provider outage or rate limit does not stop the exercise.

Keep images and fixture downloads shared and read-only where convenient. Keep mutable state, logs, credentials, notifications and CI jobs scoped to a single team. Give facilitators a way to reset or replace an environment and let teams export their findings before a reset.

## What participants begin with

The first task is to triage an incoming incident in a running environment. A short brief tells them what triggered the alert, the environment in scope and what evidence to hand back. It does not tell them which deployment is affected. Their task is to identify the service and owner, show the running build with supporting evidence, and describe the next action and any uncertainty. Later they add checks, log triage, and AI-assisted automation using the starter repo.

### Participant pack

- **One-page quick start** with team assignment, sign-in and workspace links, MFA steps, time zone, schedule, support channel and access-test deadline.
- **Network access sheet** with the exact hostnames, protocols and ports for sign-in, workspace, Git, logs and ticketing, plus any additional domains required by the chosen browser IDE. State whether WebSockets or a VPN are required, how to request allowlisting from corporate IT, and how to use the fallback workspace.
- **Lab map and scope** with service names, ownership, permitted actions, read-only areas, and a reminder to use synthetic data and the credentials issued for the lab.
- **Starter repo and exercises** with the modern service, legacy exports, log query examples, incident brief, advisory snapshots, schemas, test pipeline and sample ticket. Provide a harmless, labelled preflight fixture separate from the scored scenarios.
- **Recovery and submission instructions** covering how to save results, request a reset, rotate an expired login, switch to canned AI responses and hand in incident evidence.

## Before the hackathon

| When | Who | Check and pass condition |
|---|---|---|
| **A week before** | Organisers | Invite each participant individually and publish the network access sheet. Test on the venue network and from a managed corporate laptop. Confirm the spare environment, remote access path, expected Git and model quotas, and a named support contact. |
| **Two business days before** | Every participant | From the laptop, browser and network they intend to use, sign in with MFA. Reach the team workspace, Git, log viewer and ticket inbox. If using the browser terminal, run the preflight command there to confirm the connection stays usable. Open a known test log event, fetch the starter repo, run the harmless smoke workflow, and confirm a test notification arrives. Submit a pass or the failing step and error to the support channel. |
| **Two business days before** | Organisers | Check every team has successful access and resolve blocks. Use a test identity to verify cross-team resources are denied. Rehearse an expired login, a workspace reset, a model outage and a spare-environment swap. |
| **At full rehearsal** | Organisers | Start all expected teams together, run peak telemetry replay and CI smoke jobs while people search logs, and measure ingestion lag, dropped events, query latency and model throttling. At 14 teams, the workshop profile means up to 14 million preloaded events and 7,000 live telemetry events per second in aggregate. Use the results to size hosts and replay rates. |
| **On the day** | Facilitators | Confirm sign-in and service health before releasing the scored incident. Keep a spare environment and browser fallback ready, plus a downloadable fixture pack for manual triage if connectivity fails. |

Consider the environment ready once a participant outside the organiser network can complete preflight, two test teams cannot see or change each other's state, the replay can run at the rehearsed load, and a facilitator can restore a clean team environment without losing other teams' work.
