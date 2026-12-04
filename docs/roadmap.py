"""Generates ROADMAP.md: every capability on the target list, the phase that builds it, and its
status. Edit PHASES / STATUS here and rerun: python docs/roadmap.py"""

from pathlib import Path

ITEMS = """
Git repository hosting|Git repository importing|Git repository mirroring|Branch management|Branch protection rules|Pull request management|Pull request reviews|Merge strategies|Merge queues|Commit history|Commit signing and verification|Git LFS|SSH authentication|Webhook management|Repository permissions|Code owners|Required reviewers|Repository backups|Git synchronization|Code review automation
Pipeline creation|Visual pipeline editor|YAML pipeline configuration|Pipeline templates|Reusable pipeline stages|Pipeline chaining|Pipeline triggers|Git-based triggers|Webhook-based triggers|Scheduled triggers|Manual triggers|Conditional execution|Parallel execution|Matrix execution|Dynamic pipelines|Build runners|Self-hosted runners|Distributed runners|Autoscaling runners|Runner registration|Runner management|Docker builds|Docker layer caching|Build caching|Build artifacts|Artifact passing between stages|Build logs|Build debugging|Test execution|Test result reporting|Build retries|Pipeline cancellation|Pipeline timeouts|Pipeline approvals|Build notifications|Build analytics|Build history|Build resource management|Build infrastructure management|Build provenance
Deployment pipelines|Deployment orchestration|Kubernetes deployments|Docker deployments|SSH deployments|Cloud deployments|Helm deployments|Blue-green deployments|Canary deployments|Rolling deployments|Basic deployments|Progressive delivery|Deployment approvals|Deployment verification|Deployment health checks|Automated rollback|Manual rollback|Deployment history|Deployment tracking|Environment management|Environment groups|Environment configuration|Infrastructure provisioning|GitOps workflows|GitOps repository synchronization|Drift detection|Continuous reconciliation|Deployment freeze windows|Deployment templates|Release orchestration|Multi-environment deployments|Multi-cluster deployments|Deployment notifications|Deployment analytics
Docker registry|OCI artifact registry|Helm chart registry|Helm repository management|npm registry|PyPI registry|Maven registry|NuGet registry|Go modules|Generic artifact storage|Artifact versioning|Artifact tagging|Artifact access control|Artifact retention policies|Artifact cleanup policies|Artifact replication|Multi-region replication|Upstream proxying|Artifact caching|Artifact promotion|Artifact metadata|Artifact audit trails|Artifact vulnerability scanning|Artifact signing|Artifact verification
Helm chart packaging|Helm chart publishing|Helm chart versioning|Helm chart dependency management|Helm chart validation|Helm chart linting|Helm chart installation|Helm chart upgrades|Helm release management|Helm release rollback|Helm values management|Environment-specific Helm values|Kubernetes CRD packaging|CRD publishing|CRD versioning|CRD schema validation|CRD lifecycle management|CRD installation and upgrades|CRD dependency management|Custom Resource deployment|Kubernetes manifest management|Kubernetes manifest validation|Kubernetes manifest remediation|Kubernetes cluster management|Kubernetes deployment verification
Cloud development workspaces|Browser-based IDE|VS Code integration|Container-based workspaces|Workspace templates|Workspace creation from Git repositories|Workspace provisioning|Workspace persistence|Workspace snapshots|Workspace suspension|Workspace resumption|Workspace deletion|Workspace resource allocation|CPU and memory limits|Persistent storage|Environment variable management|Workspace secrets|Port forwarding|SSH workspace access|Workspace lifecycle automation|Workspace access control|Workspace monitoring
Static Application Security Testing (SAST)|Dynamic Application Security Testing (DAST)|Software Composition Analysis (SCA)|Dependency vulnerability scanning|Container vulnerability scanning|Infrastructure security scanning|Kubernetes security scanning|Secret leak detection|License compliance scanning|Software Bill of Materials (SBOM)|SBOM generation|SBOM tracking|SBOM attestation|Software supply chain security|SLSA provenance|Artifact signing|Artifact verification|Security scan orchestration (STO-style)|Security policy enforcement|Security scan orchestration|Security findings management|Vulnerability prioritization|Vulnerability remediation|Security dashboards|Security audit trails|Security compliance reporting|Runtime application protection|API security testing|API posture management|AI security posture management|AI firewall|Prompt injection detection|Runtime threat detection
Secret storage|Encrypted secret management|Secret versioning|Secret rotation|Runtime secret injection|External secret integrations|HashiCorp Vault integration|AWS Secrets Manager integration|Azure Key Vault integration|Secret access policies|Secret masking in logs|API key management|SSH key management|Role-Based Access Control (RBAC)|Custom roles|Resource groups|User groups|Organization-level permissions|Project-level permissions|Resource-level permissions|SSO|SAML authentication|OAuth authentication|OIDC authentication|LDAP integration|Two-factor authentication|Audit logging|Immutable audit trails|Session management|API token management
Terraform integration|OpenTofu integration|Terragrunt integration|AWS CDK integration|Infrastructure provisioning|Infrastructure planning|Infrastructure execution|Infrastructure workspaces|Infrastructure templates|Infrastructure modules|Infrastructure versioning|Infrastructure drift detection|Infrastructure drift remediation|Infrastructure approval workflows|Infrastructure policy enforcement|Infrastructure cost estimation|Infrastructure change management|Infrastructure rollback workflows|Ansible integration|Infrastructure resource tracking|Multi-cloud infrastructure management
Database schema versioning|Database migration management|Database migration automation|Database deployment pipelines|Database change approvals|Database change validation|Database rollback workflows|Database drift detection|Database change tracking|Database deployment auditing|Database testing|Database environment management|Database release orchestration
Feature flag creation|Feature flag management|Feature flag targeting|User segmentation|Environment-specific flags|Percentage-based rollouts|Progressive feature rollouts|Feature flag scheduling|Feature flag approval workflows|Feature flag rollback|Feature flag analytics|A/B testing|Experiment management|Experiment metrics|Experiment comparisons|Feature flag SDKs|Feature flag API|Feature flag lifecycle management|Feature flag cleanup
Automated test execution|AI-powered test generation|Browser automation|End-to-end testing|UI testing|API testing|Test orchestration|Test result aggregation|Test reporting|Test history|Test failure analysis|Test retries|Test parallelization|Test environment provisioning|Test coverage reporting|Test flakiness detection|Test failure identification|Automated test maintenance
Chaos experiment creation|Chaos experiment execution|Kubernetes chaos experiments|Infrastructure fault injection|Network fault injection|CPU stress testing|Memory stress testing|Service failure simulation|Resilience testing|Steady-state hypothesis validation|Chaos experiment scheduling|Experiment monitoring|Experiment rollback|Resilience reporting|Blast-radius control
Centralized logging|Application monitoring|Infrastructure monitoring|Deployment monitoring|Pipeline monitoring|Distributed tracing integrations|Error tracking|Continuous error tracking|Service health monitoring|Service reliability management|Incident detection|Incident management integrations|Alert management|Notification management|Service-level objectives (SLOs)|Service-level indicators (SLIs)|Service-level agreements (SLAs)|Reliability dashboards|Deployment verification metrics|Failure rate monitoring|Mean Time to Recovery (MTTR) tracking|Incident correlation|Root cause analysis
Developer portal|Software catalog|Service catalog|Service ownership management|Service dependency mapping|Service discovery|Service templates|Golden path templates|Self-service infrastructure provisioning|Self-service deployment workflows|Developer onboarding|Developer documentation|Service scorecards|Engineering standards enforcement|Developer productivity metrics|Developer experience analytics|Platform engineering workflows
Cloud cost monitoring|Cloud cost allocation|Cloud cost attribution|Cloud cost optimization|Kubernetes cost monitoring|Container cost allocation|AWS cost management|Azure cost management|GCP cost management|Multi-cloud cost reporting|Cost anomaly detection|Budget management|Budget alerts|Cost forecasting|Resource utilization analysis|Idle resource detection|Automated resource shutdown|Cloud resource optimization|Cost chargeback|Cost showback|AI infrastructure cost monitoring|LLM token cost tracking|AI model cost attribution|Engineering cost analytics
DORA metrics|Deployment frequency tracking|Lead time for changes|Change failure rate|Mean time to recovery|Developer productivity analytics|Engineering efficiency metrics|Pipeline performance analytics|Build duration analytics|Deployment frequency analytics|Failure trend analysis|Repository activity analytics|Team performance dashboards|Engineering KPI tracking|Custom reporting|Cross-platform engineering insights|AI-generated analytics|Bottleneck identification
Built-in AI assistant|AI pipeline generation|AI pipeline optimization|AI-powered code review|AI build failure analysis|AI root cause analysis|AI deployment recommendations|AI rollback automation|AI infrastructure remediation|AI security remediation|AI Kubernetes manifest remediation|AI code coverage agents|AI feature flag cleanup|AI SRE agents|AI incident investigation|AI test generation|AI test maintenance|AI cost optimization|AI-powered service discovery|AI agent orchestration|Autonomous software delivery workflows|Human-in-the-loop approvals|Agent permission boundaries|Agent execution policies|Agent activity auditing|Agent marketplace|Custom AI agent integration|Model Context Protocol (MCP) integration|SDLC knowledge graph|Cross-module context retrieval|AI engineering recommendations
REST API|GraphQL/API integrations where supported|Command-line client|Terraform provider|GitHub integration|GitLab integration|Bitbucket integration|Jenkins integration|Jira integration|Slack integration|Microsoft Teams integration|Cloud provider integrations|Container registry integrations|Monitoring platform integrations|Security scanner integrations|Incident management integrations|Webhook integrations|Custom connectors|Integration authentication management|Integration health monitoring|Event-driven automation|External service orchestration
High availability|Horizontal scaling|Distributed execution|Multi-region support|Disaster recovery|Backup and restoration|Data retention policies|Resource quotas|Usage metering|Concurrent execution limits|Resource isolation|Organization-level configuration|Project-level configuration|Environment-level configuration|Enterprise administration|Compliance reporting|System health monitoring|Platform upgrade management|On-premises deployment|Private cloud deployment|Kubernetes-based installation|Remote execution agents
Release creation|Release tracking|Release orchestration|Release calendars|Release approvals|Release notes generation|Release versioning|Release artifact association|Release status tracking|Release rollback|Deployment freeze management|Change management integrations|Change impact analysis
"""

AREAS = [
    "Source code management", "Continuous integration", "Continuous delivery and GitOps",
    "Artifact registry", "Helm and Kubernetes package management", "Workspaces (cloud development environments)",
    "Security and DevSecOps", "Secrets and access management", "Infrastructure as code",
    "Database DevOps", "Feature flags and experimentation", "Testing and quality engineering",
    "Chaos engineering and resilience", "Monitoring, observability and reliability",
    "Internal developer portal", "Cloud and AI cost management", "Engineering insights and analytics",
    "AI and autonomous DevOps", "Integrations and automation", "Enterprise infrastructure and reliability",
    "Release management",
]

def rng(a, b):
    return list(range(a, b + 1))

# Phases in build order. Each later phase may rely on everything before it.
PHASES = [
    (1, "Foundation", [1, 10, 15, 211, 218, 228, 229]),
    (2, "Pull requests", [4, 6, 7]),
    (3, "CI", [21, 23, 27, 28, 31, 36, 37, 40, 41, 42, 47, 52, 53, 57, 200, 201, 204, 210]),
    (4, "Registry", [95, 96, 105, 106, 107]),
    (5, "Workspaces", [145, 146, 147, 148, 150, 151, 152, 154, 155, 156, 157, 158, 159, 164, 165]),
    (6, "Merge governance", [5, 8, 17]),
    (7, "Git access and sources", [2, 3, 12, 13, 19, 212]),
    (8, "Code review and events", [9, 11, 14, 16, 29, 445, 449]),
    (9, "Pipeline model", [24, 25, 26, 30, 32, 33, 34, 35, 51, 54]),
    (10, "Build execution", [22, 38, 39, 43, 44, 45, 46, 48, 49, 50, 55, 58, 59, 283, 289, 290, 291, 292, 294, 295]),
    (11, "Identity and access", [213, 214, 215, 216, 217, 219, 220, 221, 222, 223, 224, 225, 226, 227, 462, 463]),
    (12, "Secrets and connectors", [202, 203, 205, 206, 207, 208, 209, 447]),
    (13, "Workspaces II", [149, 153, 160, 161, 162, 163, 166]),
    (14, "Platform operations", [18, 456, 457, 458, 459, 460, 461, 465, 467, 468, 469, 470, 471, 472]),
    (15, "Continuous delivery", [61, 62, 71, 73, 77, 78, 79, 80, 81, 82, 88, 89, 91, 93, 464, 483]),
    (16, "Deployment targets", [63, 64, 65, 66, 67, 92, 126, 127, 128, 129, 130, 131, 140, 141, 143]),
    (17, "Progressive delivery", [68, 69, 70, 72, 74, 75, 76, 144, 334]),
    (18, "GitOps and Kubernetes resources", [84, 85, 86, 87, 132, 133, 134, 135, 136, 137, 138, 139, 142]),
    (19, "Registry formats", [97, 98, 99, 100, 101, 102, 103, 104, 120, 121, 122, 123, 124, 125, 441]),
    (20, "Registry operations", [108, 109, 110, 111, 112, 113, 114, 115, 116]),
    (21, "Supply chain", [60, 117, 118, 119, 176, 177, 178, 179, 180, 181, 182, 183]),
    (22, "Security scanning and findings", [167, 169, 170, 171, 172, 173, 174, 175, 184, 185, 186, 187, 188, 189, 190, 191, 192, 443]),
    (23, "Infrastructure as code", rng(230, 250) + [83]),
    (24, "Database DevOps", rng(251, 263)),
    (25, "Feature flags and experiments", rng(264, 282)),
    (26, "Testing and quality", [285, 286, 287, 288, 293, 296, 297, 298, 299]),
    (27, "Chaos engineering", rng(301, 315)),
    (28, "Observability and reliability", [i for i in rng(316, 338) if i != 334] + [442, 444]),
    (29, "Developer portal", rng(339, 355)),
    (30, "Cost management", rng(356, 379)),
    (31, "Engineering insights", [56, 94] + rng(380, 395) + [397]),
    (32, "Release management", rng(473, 482) + [90, 484, 485]),
    (33, "Integrations", [429, 430, 431, 432, 433, 434, 435, 436, 437, 438, 439, 440, 446, 448, 450]),
    (34, "Application and AI security", [168, 193, 194, 195, 196, 197, 198, 199]),
    (35, "AI and autonomous delivery", rng(398, 428) + [20, 284, 300, 396]),
    (36, "Scale and resilience", [451, 452, 453, 454, 455, 466]),
]

# Phases that have shipped.
DONE_THROUGH = 10
# Items shipped in part, with what is missing.
PARTIAL = {
    213: "fixed roles (reader, writer, admin, site admin); custom roles in phase 11",
    204: "pipeline secrets; workspace secrets in phase 13",
    36: "Docker-based runners only",
    39: "queue report and one-job (ephemeral) runners for an external scaler; no built-in scaler",
    43: "step images stay cached on each runner and build caches can be kept with cache:, but there is no layer cache shared between runners",
    12: "LFS over HTTP and SSH (batch API, basic transfer); file locking not yet",
}


def main():
    areas = [line.split("|") for line in ITEMS.strip().splitlines()]
    assert len(areas) == len(AREAS) == 21
    names = {}
    area_of = {}
    n = 0
    for a, items in enumerate(areas):
        for name in items:
            n += 1
            names[n] = name
            area_of[n] = a
    assert n == 485, n

    phase_of = {}
    for num, _, items in PHASES:
        for i in items:
            assert i not in phase_of, f"item {i} in phases {phase_of[i]} and {num}"
            phase_of[i] = num
    missing = sorted(set(names) - set(phase_of))
    assert not missing, f"items with no phase: {missing}"

    def status(i):
        if phase_of[i] > DONE_THROUGH:
            return "planned"
        return "partial" if i in PARTIAL else "done"

    done = sum(status(i) == "done" for i in names)
    partial = sum(status(i) == "partial" for i in names)
    out = [
        "# Bytewharf roadmap",
        "",
        "<!-- Generated by docs/roadmap.py; edit that and rerun. -->",
        "",
        "Every capability on Bytewharf's target list, the phase that builds it, and where it stands.",
        "Phases are built one after another; each ships with end-to-end tests before the next starts.",
        f"Status: {done} done, {partial} partly done, {485 - done - partial} planned, of 485.",
        "",
        "Bytewharf is an independent implementation. Capabilities named after another product's",
        "features are built from their general description, under Bytewharf's own names.",
        "Capabilities that connect to outside services (clouds, Vault, Jira, Slack, ...) are built",
        "against those services' public APIs and tested against local stand-ins; checking them",
        "against the real services needs accounts there.",
        "",
        "## Phases",
        "",
        "| Phase | Name | Items | Status |",
        "| --- | --- | --- | --- |",
    ]
    for num, name, items in PHASES:
        st = "done" if num <= DONE_THROUGH else "planned"
        out.append(f"| {num} | {name} | {', '.join(str(i) for i in sorted(items))} | {st} |")
    out += ["", "## Capabilities by area", ""]
    for a, area in enumerate(AREAS):
        out += [f"### {a + 1}. {area}", "", "| # | Capability | Phase | Status |", "| --- | --- | --- | --- |"]
        for i in sorted(k for k in names if area_of[k] == a):
            st = status(i)
            note = f" ({PARTIAL[i]})" if i in PARTIAL else ""
            out.append(f"| {i} | {names[i]} | {phase_of[i]} | {st}{note} |")
        out.append("")
    Path(__file__).with_name("ROADMAP.md").write_text("\n".join(out), encoding="utf-8")
    print(f"wrote ROADMAP.md: {done} done, {partial} partial")


if __name__ == "__main__":
    main()
