SA AI ASSOCIATION  /  CYBERSECURITY RESPONSE TASK TEAM

DISCUSSION DRAFT  •  VERSION 1.1  •  FOR TASK TEAM REVIEW

# Cybersecurity adequacy in the age of AI

Organisational guidance and proposed engineering workshop / hackathon

## 1. The case for action

AI is reducing the time and human effort required to coordinate attacks. Microsoft has documented misuse of ARTEX, an agentic penetration-testing framework, by criminal and state-linked actors. In one reported incident, automated activity progressed from discovery of exposed repository secrets to cloud data theft within five minutes [1,2]. This is a documented example, not a universal attack timeline.

Organisations should assume adversaries can use multiple agents continuously, adapt to defensive responses and exploit legitimate identities and business processes. AI also introduces new risks within the organisation: coding agents, connected assistants, model endpoints, MCP servers and defensive automation.

### Proposed definition

Cybersecurity adequacy is the demonstrable ability to continuously identify exposure, prevent and contain threats at a speed proportionate to their risk, maintain the integrity of defensive infrastructure and restore trusted operations following compromise.

### Relationship to existing governance

This guidance complements ISO/IEC 27001 and existing sector requirements. POPIA section 19 requires appropriate, reasonable safeguards and ongoing verification and updating of those safeguards. Sections 21 and 22 address operator and notification obligations where applicable [3]. The proposals below are engineering practices, not new legal requirements or a certification scheme.

### Three engineering objectives

- Secure with AI: accelerate visibility, triage, testing and remediation.
- Secure the AI: enforce independent permissions and trust boundaries.
- Defend against AI: detect and contain automated attacks while preserving operational continuity.

## 2. Minimum engineering baseline

### Know and protect the estate

- Maintain authoritative inventories of applications, cloud resources, exposed endpoints, identities, AI agents, suppliers and deployed versions; link each to an accountable owner.
- Enforce least privilege, phishing-resistant MFA where feasible, short-lived workload credentials, network segmentation, secret management and tested backups.
- Apply dependency and infrastructure scanning, generate a software bill of materials (SBOM) for releases, and retain signed artifact provenance and deployment records.

### Build security into every change

- Define version-controlled security instructions and skills for AI coding agents: secure design, coding, review, dependency checks, secrets, infrastructure and regression testing.
- Use managed hooks, sandboxing, restricted network access and independent review. Do not allow repository-provided instructions to override organisation policy.
- Require deterministic security gates for code, infrastructure, configuration, prompt, model and tool changes. Run appropriate dynamic and authorisation tests in isolated preview environments.

### Operationalise vulnerability intelligence

- Continuously ingest vendor advisories, OSV, NVD and CISA KEV; match to runtime versions and SBOMs. Use exposure, exploitability, criticality and EPSS as prioritisation inputs, not automatic proof of compromise.
- Create validated remediation changes or temporary mitigations when no patch exists. Investigate historic exposure and potential compromise separately; a patch alone does not remove persistent access.

### Protect continuity

Independently monitor security control health, preserve protected audit records, isolate compromised suppliers and maintain tested recovery paths that do not depend solely on the affected platform.

## 3. Secure deployment of agents

The model is not an authorisation boundary. All tool calls must pass through an independent policy enforcement layer that checks the identity, target, action, data scope and applicable approval.

### Reference control flow

Telemetry / advisories / inventory → read-only analysis agent → proposed action → independent policy and approval gateway → scoped executor → verification and protected audit log.

### Design requirements

- Separate agent identities and environments; grant narrowly scoped tools and temporary credentials. No implicit transfer of privileges between agents.
- Treat prompts, retrieved content, code repositories and tool outputs as untrusted. Enforce tenant isolation, data minimisation and outbound network restrictions outside the model.
- Use signed or approved skills, plugins and MCP integrations; restrict filesystem and shell access. Protect policy, logging and approval services from the agents they govern.
- Apply rate, cost, time and recursion limits; monitor tool calls and failures. Provide a kill switch, credential revocation and rollback. Test the loss or compromise of the security agent itself.

### Human decision boundaries

Automate read-only discovery, advisory matching, scanning, test generation and triage. Allow pre-authorised reversible containment only within explicit scope and confidence limits. Require approval for high-impact production changes, critical service isolation and sensitive identity revocation unless a tightly governed emergency policy explicitly permits them. Humans retain accountability for risk acceptance, testing authorisation, legal notifications and business continuity.

Bind approvals to exact action parameters and expiry; log policy decisions independently. Security agents must not approve their own escalation or modify their own controls. [4]

## 4. Tooling and continuous defence

### Candidate tools, not mandatory products

- Coding agents: Claude Code or Codex; managed security instructions, skills, hooks and permissions. Review generated changes using an independent reviewer and deterministic tests.
- Inventory and supply chain: cloud-native APIs, Syft/CycloneDX (SBOM), Trivy or Grype (dependencies/images), Gitleaks (secrets), Checkov (infrastructure).
- Application validation: Semgrep, Bandit, OWASP ZAP, Pytest and Playwright; use approved test scope, synthetic data and regression cases.
- AI security: Promptfoo or Garak for model/agent evaluations; enforce real tool permissions independently, not merely prompt compliance.
- Orchestration and response: lightweight Python or LangGraph, Open Policy Agent, OpenTelemetry, Wazuh or cloud-native SIEM/SOAR, Cosign/Sigstore for artifact verification.

### ARTEX and comparable frameworks

ARTEX illustrates how agentic planning and coordinated testing can accelerate existing security techniques [1]. It is a dual-use framework with documented abuse, not a default production deployment recommendation. The workshop will examine its architecture and implement a constrained defensive testing harness using approved scanners and test cases. Any active testing requires written authorisation, explicit target allowlists, isolation, rate limits and an emergency stop.

### CVE response pipeline

Advisory ingestion → deterministic affected-version matching → AI-assisted impact analysis → mitigation or remediation proposal → security and regression testing → policy approval → deployment verification. In parallel, review historical telemetry for signs of exploitation, revoke affected credentials where required and confirm trusted recovery before incident closure.

For small organisations, begin with existing cloud logs, a scheduled dependency scan, a documented inventory and a gated CI pipeline. Add autonomous actions only after controls and rollback are tested.

External incident coordination: maintain the DCDT National Cybersecurity Hub in incident response runbooks, including for sole proprietors and SMEs. Report via <https://www.cybersecurityhub.gov.za/report-incident> or <cshubcsirt@cybersecurityhub.gov.za>. Coordinate with sector CSIRTs where applicable. This does not replace SAPS reporting, bank notification or applicable POPIA and sector obligations. [5]

## 5. Proposed workshop / hackathon

Audience: software, AI, cloud, DevOps and cybersecurity engineers. One day of guided build exercises using a pre-provisioned containerised application, synthetic records, a sample MCP integration and CI/CD. Teams of three to four; proposed 25–40 participants and four to five facilitators.

### 08:30–10:45 | Secure engineering and visibility

08:30 Threat landscape and defensive design. 09:00 Build secure coding skills, hooks, independent review and sandbox restrictions. 10:00 Link deployed artifacts, SBOMs, identities and exposure to an inventory.

### 11:00–13:00 | Vulnerability response and testing

11:00 Build advisory ingestion, exposure matching and remediation workflow; handle a no-patch scenario and retrospective investigation. 12:00 Study ARTEX architecture and implement bounded agent-assisted security validation against the lab.

### 13:45–15:30 | Secure releases and agents

13:45 Add mandatory security checks, artifact verification, security regression tests and rollback to CI/CD. Simulate compromised supplier notification. 14:45 Enforce MCP tool permissions and test tenant isolation, untrusted content and business-logic abuse.

### 15:45–17:00 | Containment, recovery and demonstration

15:45 Build policy-constrained response and test false positives, loss of defensive telemetry and clean recovery. 16:30 Teams demonstrate an integrated advisory-to-remediation workflow and agree on controls to take home.

### Hackathon success criteria

- Demonstrate a blocked unsafe release, a correctly identified affected deployment, a validated mitigation, a denied unauthorised agent action and successful recovery from a simulated incident.
- Score evidence quality, time to detection and containment, false positives, bounded privileges and repeatability; do not reward unrestricted exploitation or speed alone.

Breaks: 10:45–11:00, 13:00–13:45 and 15:30–15:45. Starter repositories and environment verification are prerequisites; no production credentials or live third-party targets.

## 6. Adoption and task team deliverables

### A proposed 90-day adoption path

- Days 1–14: secure coding agent configuration, accountable asset inventory and baseline exposure assessment.
- Days 15–30: advisory monitoring, affected-asset mapping, remediation workflow and emergency supplier isolation process.
- Days 31–60: secure release gates, authorised continuous testing and agent permission controls.
- Days 61–90: bounded containment, defensive integrity monitoring, recovery exercises and evidence-based assessment.

### Measures of effectiveness

Track inventory and release-test coverage; time to identify exposure, detect and contain; duration of unmitigated vulnerabilities; verified remediation and retrospective investigation coverage; security-control uptime; false containment rates; agent blast radius; provenance coverage and tested recovery. Set thresholds by system criticality and validate them through exercises rather than adopting arbitrary universal deadlines.

### Proposed task team outputs

Publish a reviewed minimum engineering baseline and reusable reference toolkit (security skills, policies, CI/CD templates, inventory and CVE workflow, test suites, runbooks and assessment checklist). Seek contributions from government, industry, SMEs and academic engineers. Agree licensing, maintenance ownership, responsible disclosure, funding and a review cadence before publication.

### References and consultation

[1] Microsoft, ARTEX threat intelligence, 25 Nov 2026: <https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/>  
[2] Microsoft, Agentic tooling and exposed secrets, 5 Nov 2026: <https://www.microsoft.com/en-us/security/blog/2026/11/05/threat-actors-use-agentic-ai-tooling-to-find-and-abuse-exposed-secrets/>  
[3] Information Regulator, security compromises: <https://inforegulator.org.za/2025/08/19/fact-sheet-handling-of-security-compromises/>  
[4] OWASP, AI Agent Security: <https://cheatsheetseries.owasp.org/cheatsheets/AI_Agent_Security_Cheat_Sheet.html>

[5] DCDT National Cybersecurity Hub: <https://www.cybersecurityhub.gov.za/report-incident>

Proposed engagement: invite DCDT Cybersecurity Hub participation in the workshop, validate incident escalation runbooks and explore anonymised threat intelligence sharing and dissemination of the toolkit through existing government channels.

Review requested: confirm baseline scope, sector tailoring, workshop facilitators, tooling and governance of the shared toolkit. The proposal does not imply government or Association endorsement.

Consultation draft  |  11 December 2026
