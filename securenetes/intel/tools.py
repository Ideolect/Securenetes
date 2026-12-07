"""Red-team tool knowledge: what each tool would do against a Kubernetes company.

Source list: github.com/A-poc/RedTeam-Tools (tool names and their ATT&CK tactic
as listed there; 134 tools). Only names and mappings are kept here; no tool
code is included or run. Securenetes uses this to answer "if an attacker
brings tool X, which of our findings does it need, and what heals it?".

scope:
  k8s        works against the cluster/workloads; mapped to techniques.py
  cloud      cloud accounts/storage; Phase 4 cloud collectors
  windows-ad Windows hosts / Active Directory; outside a Kubernetes cluster
  human      phishing, social engineering, password guessing of people
  physical   needs hands on hardware
Tools in the non-k8s scopes still get techniques where a cluster-side
precondition exists (e.g. a C2 framework needs open egress).
"""
from __future__ import annotations

SOURCE = "https://github.com/A-poc/RedTeam-Tools"

# name -> (tactic in the source list, scope, technique ids)
TOOLS: dict[str, tuple[str, str, tuple[str, ...]]] = {
    # Reconnaissance (24)
    "spiderfoot": ("Reconnaissance", "k8s", ("T1595", "T1593")),
    "reconftw": ("Reconnaissance", "k8s", ("T1595", "T1584.001")),
    "subzy": ("Reconnaissance", "k8s", ("T1584.001",)),
    "smtp-user-enum": ("Reconnaissance", "human", ()),
    "crt.sh -> httprobe -> EyeWitness": ("Reconnaissance", "k8s", ("T1595",)),
    "jsendpoints": ("Reconnaissance", "k8s", ("T1595",)),
    "nuclei": ("Reconnaissance", "k8s", ("T1595", "T1190", "T1133")),
    "certSniff": ("Reconnaissance", "k8s", ("T1595",)),
    "gobuster": ("Reconnaissance", "k8s", ("T1595",)),
    "feroxbuster": ("Reconnaissance", "k8s", ("T1595",)),
    "CloudBrute": ("Reconnaissance", "cloud", ("T1530",)),
    "dnsrecon": ("Reconnaissance", "k8s", ("T1595", "T1584.001")),
    "Shodan.io": ("Reconnaissance", "k8s", ("T1595", "T1133")),
    "AORT (All in One Recon Tool)": ("Reconnaissance", "k8s", ("T1595",)),
    "spoofcheck": ("Reconnaissance", "human", ()),
    "AWSBucketDump": ("Reconnaissance", "cloud", ("T1530",)),
    "GitHarvester": ("Reconnaissance", "k8s", ("T1593", "T1552.001")),
    "truffleHog": ("Reconnaissance", "k8s", ("T1593", "T1552.001")),
    "Dismap": ("Reconnaissance", "k8s", ("T1595",)),
    "enum4linux": ("Reconnaissance", "windows-ad", ()),
    "skanuvaty": ("Reconnaissance", "k8s", ("T1595",)),
    "Metabigor": ("Reconnaissance", "k8s", ("T1595",)),
    "Gitrob": ("Reconnaissance", "k8s", ("T1593", "T1552.001")),
    "gowitness": ("Reconnaissance", "k8s", ("T1595",)),
    # Resource Development (12): payload builders -> reach a cluster through images
    "remoteinjector": ("Resource Development", "windows-ad", ()),
    "Chimera": ("Resource Development", "windows-ad", ()),
    "msfvenom": ("Resource Development", "k8s", ("T1204.003", "T1525")),
    "Shellter": ("Resource Development", "windows-ad", ()),
    "Freeze": ("Resource Development", "windows-ad", ()),
    "WordSteal": ("Resource Development", "human", ()),
    "NTAPI Undocumented Functions": ("Resource Development", "windows-ad", ()),
    "Kernel Callback Functions": ("Resource Development", "windows-ad", ()),
    "OffensiveVBA": ("Resource Development", "human", ()),
    "WSH": ("Resource Development", "human", ()),
    "HTA": ("Resource Development", "human", ()),
    "VBA": ("Resource Development", "human", ()),
    # Initial Access (10)
    "CredMaster": ("Initial Access", "k8s", ("T1110", "T1078")),
    "TREVORspray": ("Initial Access", "k8s", ("T1110", "T1078")),
    "evilqr": ("Initial Access", "human", ()),
    "CUPP": ("Initial Access", "k8s", ("T1110",)),
    "Bash Bunny": ("Initial Access", "physical", ()),
    "EvilGoPhish": ("Initial Access", "human", ("T1078",)),
    "The Social-Engineer Toolkit": ("Initial Access", "human", ("T1078",)),
    "Hydra": ("Initial Access", "k8s", ("T1110", "T1133")),
    "SquarePhish": ("Initial Access", "human", ("T1078",)),
    "King Phisher": ("Initial Access", "human", ("T1078",)),
    # Execution (13)
    "Responder": ("Execution", "windows-ad", ()),
    "secretsdump": ("Execution", "windows-ad", ()),
    "evil-winrm": ("Execution", "windows-ad", ()),
    "Donut": ("Execution", "windows-ad", ()),
    "Macro_pack": ("Execution", "human", ()),
    "PowerSploit": ("Execution", "windows-ad", ()),
    "Rubeus": ("Execution", "windows-ad", ()),
    "SharpUp": ("Execution", "windows-ad", ()),
    "SQLRecon": ("Execution", "windows-ad", ()),
    "UltimateAppLockerByPassList": ("Execution", "windows-ad", ()),
    "StarFighters": ("Execution", "windows-ad", ()),
    "demiguise": ("Execution", "human", ()),
    "PowerZure": ("Execution", "cloud", ("T1078", "T1530")),
    # Persistence (4)
    "Impacket": ("Persistence", "windows-ad", ()),
    "Empire": ("Persistence", "windows-ad", ("T1071",)),
    "SharPersist": ("Persistence", "windows-ad", ()),
    "ligolo-ng": ("Persistence", "k8s", ("T1572", "T1046")),
    # Privilege Escalation (11)
    "Crassus": ("Privilege Escalation", "windows-ad", ()),
    "LinPEAS": ("Privilege Escalation", "k8s", ("T1611", "T1068", "T1552.007", "T1613")),
    "WinPEAS": ("Privilege Escalation", "windows-ad", ()),
    "linux-smart-enumeration": ("Privilege Escalation", "k8s", ("T1611", "T1068")),
    "Certify": ("Privilege Escalation", "windows-ad", ()),
    "Get-GPPPassword": ("Privilege Escalation", "windows-ad", ()),
    "Sherlock": ("Privilege Escalation", "windows-ad", ()),
    "Watson": ("Privilege Escalation", "windows-ad", ()),
    "ImpulsiveDLLHijack": ("Privilege Escalation", "windows-ad", ()),
    "ADFSDump": ("Privilege Escalation", "windows-ad", ()),
    "BeRoot": ("Privilege Escalation", "k8s", ("T1611", "T1068")),
    # Defense Evasion (8)
    "Invoke-Obfuscation": ("Defense Evasion", "windows-ad", ()),
    "Veil": ("Defense Evasion", "windows-ad", ()),
    "SharpBlock": ("Defense Evasion", "windows-ad", ()),
    "Alcatraz": ("Defense Evasion", "windows-ad", ()),
    "Mangle": ("Defense Evasion", "windows-ad", ()),
    "AMSI Fail": ("Defense Evasion", "windows-ad", ()),
    "ScareCrow": ("Defense Evasion", "windows-ad", ()),
    "moonwalk": ("Defense Evasion", "k8s", ("T1070", "T1562.001")),
    # Credential Access (11)
    "Mimikatz": ("Credential Access", "windows-ad", ()),
    "LaZagne": ("Credential Access", "k8s", ("T1552.001",)),
    "hashcat": ("Credential Access", "k8s", ("T1110",)),
    "John the Ripper": ("Credential Access", "k8s", ("T1110",)),
    "SCOMDecrypt": ("Credential Access", "windows-ad", ()),
    "nanodump": ("Credential Access", "windows-ad", ()),
    "eviltree": ("Credential Access", "k8s", ("T1552.001",)),
    "SeeYouCM-Thief": ("Credential Access", "windows-ad", ()),
    "MailSniper": ("Credential Access", "human", ()),
    "SharpChromium": ("Credential Access", "windows-ad", ()),
    "dploot": ("Credential Access", "windows-ad", ()),
    # Discovery (6)
    "PCredz": ("Discovery", "k8s", ("T1040",)),
    "PingCastle": ("Discovery", "windows-ad", ()),
    "Seatbelt": ("Discovery", "windows-ad", ()),
    "ADRecon": ("Discovery", "windows-ad", ()),
    "adidnsdump": ("Discovery", "windows-ad", ()),
    "scavenger": ("Discovery", "k8s", ("T1552.001", "T1046")),
    # Lateral Movement (13; WMIOps is listed twice in the source)
    "crackmapexec": ("Lateral Movement", "windows-ad", ()),
    "WMIOps": ("Lateral Movement", "windows-ad", ()),
    "PowerLessShell": ("Lateral Movement", "windows-ad", ()),
    "PsExec": ("Lateral Movement", "windows-ad", ()),
    "LiquidSnake": ("Lateral Movement", "windows-ad", ()),
    "Enabling RDP": ("Lateral Movement", "windows-ad", ()),
    "Upgrading shell to meterpreter": ("Lateral Movement", "k8s", ("T1071", "T1609")),
    "Forwarding Ports": ("Lateral Movement", "k8s", ("T1572", "T1210")),
    "Jenkins reverse shell": ("Lateral Movement", "k8s", ("T1609", "T1071", "T1552.007")),
    "ADFSpoof": ("Lateral Movement", "windows-ad", ()),
    "kerbrute": ("Lateral Movement", "windows-ad", ()),
    "Coercer": ("Lateral Movement", "windows-ad", ()),
    # Collection (3)
    "BloodHound": ("Collection", "windows-ad", ("T1613",)),
    "Snaffler": ("Collection", "windows-ad", ()),
    "linWinPwn": ("Collection", "windows-ad", ()),
    # Command and Control (9): every C2 needs egress from the pod
    "Living Off Trusted Sites Project": ("Command and Control", "k8s", ("T1071", "T1048")),
    "Havoc": ("Command and Control", "k8s", ("T1071",)),
    "Covenant": ("Command and Control", "k8s", ("T1071",)),
    "Merlin": ("Command and Control", "k8s", ("T1071", "T1572")),
    "Metasploit Framework": ("Command and Control", "k8s", ("T1071", "T1190", "T1210")),
    "Pupy": ("Command and Control", "k8s", ("T1071",)),
    "Brute Ratel": ("Command and Control", "k8s", ("T1071",)),
    "NimPlant": ("Command and Control", "k8s", ("T1071",)),
    "Hoaxshell": ("Command and Control", "k8s", ("T1071",)),
    # Exfiltration (6)
    "Dnscat2": ("Exfiltration", "k8s", ("T1048", "T1071", "T1572")),
    "Cloakify": ("Exfiltration", "k8s", ("T1048",)),
    "PyExfil": ("Exfiltration", "k8s", ("T1048",)),
    "Powershell RAT": ("Exfiltration", "windows-ad", ()),
    "GD-Thief": ("Exfiltration", "cloud", ("T1530",)),
    "goshs": ("Exfiltration", "k8s", ("T1048", "T1071")),
    # Impact (4)
    "Conti Pentester Guide Leak": ("Impact", "windows-ad", ("T1485",)),
    "SlowLoris": ("Impact", "k8s", ("T1499",)),
    "usbkill": ("Impact", "physical", ()),
    "Keytap": ("Impact", "physical", ()),
}

# Entries in the source list (WMIOps appears twice there).
SOURCE_ENTRIES = 134
