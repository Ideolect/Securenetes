"""MITRE ATT&CK techniques that work against Kubernetes, and how Securenetes closes each.

Every technique lists the rules whose findings are its *precondition*: if none
of them fire, the attacker has no foothold for that technique in this infra.
Healing = fixing those findings (auto-fix where the rule has one). `detect`
says where the attempt would be seen when prevention fails.

Technique ids follow MITRE ATT&CK (Enterprise + Containers matrix).
"""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Technique:
    id: str
    name: str
    tactic: str
    blocked_by: tuple[str, ...]          # rules whose findings enable it
    approach: str                        # how an attacker uses it against Kubernetes
    detect: str = "API audit log (SN023 keeps it on)"
    gap: str = ""                        # what is not covered yet, if anything
    hops: tuple[str, ...] = field(default=())   # attack-graph edge labels that realise it
    domain: str = "kubernetes"                  # kubernetes | windows-ad | hosts | email-people | physical | cloud | iot


TECHNIQUES: list[Technique] = [
    # Reconnaissance
    Technique("T1595", "Active Scanning", "Reconnaissance", ("SN014", "SN027", "SN021"),
              "Scans the internet for LoadBalancer/NodePort services, open API servers and dashboards.",
              "ingress logs, WAF", hops=("LoadBalancer", "NodePort", "Ingress")),
    Technique("T1593", "Search Open Websites/Domains (leaked config)", "Reconnaissance",
              ("SN028", "SN029", "SN026", "SN010", "SN037"),
              "Searches public git history for kubeconfigs, Secrets and API keys."),
    Technique("T1584.001", "Compromise Infrastructure: Domains (subdomain takeover)", "Resource Development",
              ("SN035",), "Claims a dangling DNS name that an Ingress host or ExternalName still points to.",
              "DNS monitoring"),
    # Initial access
    Technique("T1190", "Exploit Public-Facing Application", "Initial Access", ("SN014", "SN019", "SN006"),
              "Exploits a known CVE in an internet-exposed pod.", "WAF, Falco (Phase 3)",
              hops=("LoadBalancer", "NodePort", "Ingress")),
    Technique("T1133", "External Remote Services", "Initial Access",
              ("SN014", "SN021", "SN025", "SN031", "SN038", "SN039"),
              "Uses an exposed API server, kubelet (10250/10255) or dashboard directly."),
    Technique("T1078", "Valid Accounts", "Initial Access", ("SN025", "SN026", "SN028", "SN010"),
              "Logs in with a leaked token, static token file entry or kubeconfig."),
    Technique("T1110", "Brute Force / Password Spraying", "Credential Access", ("SN025", "SN021"),
              "Sprays tokens or passwords against static-file or anonymous API auth."),
    # Execution
    Technique("T1609", "Container Administration Command", "Execution", ("SN020", "SN031"),
              "Runs commands in pods through pods/exec or the kubelet API."),
    Technique("T1610", "Deploy Container", "Execution", ("SN020", "SN021", "SN022"),
              "Creates a new (often privileged) pod with stolen permissions."),
    Technique("T1053.007", "Scheduled Task/Job: Container Orchestration Job", "Persistence", ("SN020", "SN022", "SN021"),
              "Plants a CronJob that keeps re-running the attacker's code."),
    Technique("T1204.003", "User Execution: Malicious Image", "Execution", ("SN006", "SN019", "SN036"),
              "Gets a backdoored or vulnerable image pulled through an unpinned tag."),
    Technique("T1525", "Implant Internal Image", "Persistence", ("SN006", "SN019", "SN036", "SN038"),
              "Pushes a backdoored image under a trusted tag in the registry."),
    # Privilege escalation
    Technique("T1611", "Escape to Host", "Privilege Escalation",
              ("SN001", "SN002", "SN003", "SN004", "SN005", "SN009", "SN016", "SN018", "SN022"),
              "Breaks out of the container to the node via privileged mode, hostPath, host namespaces or capabilities.",
              "Falco (Phase 3)", hops=("can escape to",)),
    Technique("T1068", "Exploitation for Privilege Escalation", "Privilege Escalation", ("SN019", "SN034", "SN016"),
              "Uses a kernel or Kubernetes CVE that an old version or missing seccomp leaves open."),
    Technique("T1098.006", "Account Manipulation: Additional Container Cluster Roles", "Persistence",
              ("SN020", "SN012", "SN013"),
              "Binds itself a stronger role (bind/escalate) to keep and grow access.", hops=("is granted",)),
    # Defense evasion
    Technique("T1562.001", "Impair Defenses", "Defense Evasion", ("SN023", "SN024", "SN020"),
              "Turns off or blinds audit logging and security agents."),
    Technique("T1070", "Indicator Removal", "Defense Evasion", ("SN023", "SN024", "SN008"),
              "Wipes logs on a writable filesystem or where logs never leave the node."),
    # Credential access
    Technique("T1552.001", "Unsecured Credentials: Credentials in Files", "Credential Access",
              ("SN010", "SN028", "SN029", "SN026", "SN037"),
              "Reads secrets from env vars, ConfigMaps, git-committed Secrets, kubeconfigs and image layers.",
              hops=("reads",)),
    Technique("T1552.007", "Unsecured Credentials: Container API", "Credential Access", ("SN011", "SN031", "SN021", "SN025"),
              "Reads the mounted service account token or queries the kubelet/API for secrets.",
              hops=("holds token of",)),
    Technique("T1552.005", "Unsecured Credentials: Cloud Instance Metadata API", "Credential Access", ("SN027", "SN015"),
              "Calls 169.254.169.254 from a pod to steal the node's cloud credentials.", "egress flow logs",
              gap="cloud IAM blast radius (Phase 4)"),
    Technique("T1528", "Steal Application Access Token", "Credential Access", ("SN011", "SN020", "SN026"),
              "Mints or steals service account tokens to act as the workload."),
    Technique("T1040", "Network Sniffing", "Credential Access", ("SN005", "SN009"),
              "Sniffs node traffic from a hostNetwork pod or one with NET_RAW.", "Falco (Phase 3)"),
    # Discovery
    Technique("T1613", "Container and Resource Discovery", "Discovery", ("SN011", "SN021", "SN031", "SN012"),
              "Lists pods, secrets and roles through the API or the kubelet read-only port."),
    Technique("T1046", "Network Service Discovery", "Discovery", ("SN015", "SN027"),
              "Scans the pod network for other services when nothing is segmented.", "network flow logs"),
    # Lateral movement
    Technique("T1550.001", "Use Alternate Authentication Material: Application Access Token", "Lateral Movement",
              ("SN011", "SN026"), "Reuses a stolen service account token from another pod.",
              hops=("holds token of", "is granted")),
    Technique("T1210", "Exploitation of Remote Services", "Lateral Movement", ("SN015", "SN027", "SN019"),
              "Moves pod to pod by exploiting unpatched internal services.", "Falco (Phase 3)", hops=("routes to",)),
    # Collection
    Technique("T1530", "Data from Cloud Storage", "Collection", ("SN027",),
              "Uses stolen node or pod cloud credentials to read buckets.", "cloud audit logs (CloudTrail etc.)",
              gap="cloud collectors (Phase 4)"),
    Technique("T1213", "Data from Information Repositories (databases)", "Collection", ("SN039", "SN040", "SN041"),
              "Connects to a database that is exposed, password-less or reachable from any pod, and dumps it.",
              "database audit / slow-query logs", hops=("stores", "can connect to")),
    # Command and control / exfiltration
    Technique("T1071", "Application Layer Protocol (C2)", "Command and Control", ("SN015", "SN027"),
              "Calls home over HTTPS/DNS because egress is open.", "egress flow logs, Falco (Phase 3)"),
    Technique("T1572", "Protocol Tunneling", "Command and Control", ("SN015", "SN027"),
              "Tunnels into the cluster network through an outbound connection.", "egress flow logs"),
    Technique("T1048", "Exfiltration Over Alternative Protocol", "Exfiltration", ("SN015", "SN027"),
              "Leaks data over DNS or other protocols when egress is not limited.", "DNS and egress flow logs"),
    # Impact
    Technique("T1496", "Resource Hijacking (cryptomining)", "Impact", ("SN007", "SN019", "SN020"),
              "Runs miners in pods with no CPU limits.", "CPU usage alerts, Falco (Phase 3)"),
    Technique("T1499", "Endpoint Denial of Service", "Impact", ("SN007", "SN014"),
              "Exhausts an exposed service or the node (slow-request floods).", "load balancer / latency metrics"),
    Technique("T1485", "Data Destruction / Encryption for Impact", "Impact", ("SN012", "SN013", "SN020", "SN030", "SN032"),
              "Deletes or encrypts workloads and etcd data with admin-level access."),
]

from .techniques_world import WORLD_TECHNIQUES  # noqa: E402  (Windows/AD, people, physical, cloud, hosts, IoT)

TECHNIQUES.extend(WORLD_TECHNIQUES)
BY_ID = {t.id: t for t in TECHNIQUES}
assert len(BY_ID) == len(TECHNIQUES), "duplicate technique id"
