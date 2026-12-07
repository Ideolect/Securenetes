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
    "smtp-user-enum": ("Reconnaissance", "human", ("T1589",)),
    "crt.sh -> httprobe -> EyeWitness": ("Reconnaissance", "k8s", ("T1595",)),
    "jsendpoints": ("Reconnaissance", "k8s", ("T1595",)),
    "nuclei": ("Reconnaissance", "k8s", ("T1595", "T1190", "T1133")),
    "certSniff": ("Reconnaissance", "k8s", ("T1595",)),
    "gobuster": ("Reconnaissance", "k8s", ("T1595",)),
    "feroxbuster": ("Reconnaissance", "k8s", ("T1595",)),
    "CloudBrute": ("Reconnaissance", "cloud", ("T1530", "T1078.004")),
    "dnsrecon": ("Reconnaissance", "k8s", ("T1595", "T1584.001")),
    "Shodan.io": ("Reconnaissance", "k8s", ("T1595", "T1133", "T1078.001")),
    "AORT (All in One Recon Tool)": ("Reconnaissance", "k8s", ("T1595",)),
    "spoofcheck": ("Reconnaissance", "human", ("T1589", "T1566")),
    "AWSBucketDump": ("Reconnaissance", "cloud", ("T1530",)),
    "GitHarvester": ("Reconnaissance", "k8s", ("T1593", "T1552.001")),
    "truffleHog": ("Reconnaissance", "k8s", ("T1593", "T1552.001")),
    "Dismap": ("Reconnaissance", "k8s", ("T1595",)),
    "enum4linux": ("Reconnaissance", "windows-ad", ("T1087.002", "T1135")),
    "skanuvaty": ("Reconnaissance", "k8s", ("T1595",)),
    "Metabigor": ("Reconnaissance", "k8s", ("T1595",)),
    "Gitrob": ("Reconnaissance", "k8s", ("T1593", "T1552.001")),
    "gowitness": ("Reconnaissance", "k8s", ("T1595",)),
    # Resource Development (12): payload builders -> reach a cluster through images
    "remoteinjector": ("Resource Development", "windows-ad", ("T1566", "T1204.002")),
    "Chimera": ("Resource Development", "windows-ad", ("T1027", "T1059.001")),
    "msfvenom": ("Resource Development", "k8s", ("T1204.003", "T1525")),
    "Shellter": ("Resource Development", "windows-ad", ("T1027", "T1204.002")),
    "Freeze": ("Resource Development", "windows-ad", ("T1027", "T1055")),
    "WordSteal": ("Resource Development", "human", ("T1566", "T1187")),
    "NTAPI Undocumented Functions": ("Resource Development", "windows-ad", ("T1055",)),
    "Kernel Callback Functions": ("Resource Development", "windows-ad", ("T1055", "T1562.001")),
    "OffensiveVBA": ("Resource Development", "human", ("T1566", "T1204.002")),
    "WSH": ("Resource Development", "human", ("T1204.002", "T1218")),
    "HTA": ("Resource Development", "human", ("T1204.002", "T1218")),
    "VBA": ("Resource Development", "human", ("T1566", "T1204.002")),
    # Initial Access (10)
    "CredMaster": ("Initial Access", "k8s", ("T1110", "T1078")),
    "TREVORspray": ("Initial Access", "k8s", ("T1110", "T1078")),
    "evilqr": ("Initial Access", "human", ("T1566",)),
    "CUPP": ("Initial Access", "k8s", ("T1110",)),
    "Bash Bunny": ("Initial Access", "physical", ("T1200",)),
    "EvilGoPhish": ("Initial Access", "human", ("T1566", "T1078")),
    "The Social-Engineer Toolkit": ("Initial Access", "human", ("T1566", "T1078")),
    "Hydra": ("Initial Access", "k8s", ("T1110", "T1133", "T1078.001")),
    "SquarePhish": ("Initial Access", "human", ("T1566", "T1078")),
    "King Phisher": ("Initial Access", "human", ("T1566", "T1078")),
    # Execution (13)
    "Responder": ("Execution", "windows-ad", ("T1557.001",)),
    "secretsdump": ("Execution", "windows-ad", ("T1003.006", "T1003.001")),
    "evil-winrm": ("Execution", "windows-ad", ("T1021.006", "T1550.002")),
    "Donut": ("Execution", "windows-ad", ("T1055", "T1027")),
    "Macro_pack": ("Execution", "human", ("T1566", "T1204.002")),
    "PowerSploit": ("Execution", "windows-ad", ("T1059.001", "T1068")),
    "Rubeus": ("Execution", "windows-ad", ("T1558.003", "T1550.002")),
    "SharpUp": ("Execution", "windows-ad", ("T1068", "T1574.001")),
    "SQLRecon": ("Execution", "windows-ad", ("T1213", "T1059.001")),
    "UltimateAppLockerByPassList": ("Execution", "windows-ad", ("T1218",)),
    "StarFighters": ("Execution", "windows-ad", ("T1218", "T1059.001")),
    "demiguise": ("Execution", "human", ("T1566", "T1027")),
    "PowerZure": ("Execution", "cloud", ("T1078.004", "T1530")),
    # Persistence (4)
    "Impacket": ("Persistence", "windows-ad", ("T1021.002", "T1550.002", "T1003.006")),
    "Empire": ("Persistence", "windows-ad", ("T1071", "T1059.001", "T1547.001")),
    "SharPersist": ("Persistence", "windows-ad", ("T1547.001",)),
    "ligolo-ng": ("Persistence", "k8s", ("T1572", "T1046")),
    # Privilege Escalation (11)
    "Crassus": ("Privilege Escalation", "windows-ad", ("T1574.001", "T1068")),
    "LinPEAS": ("Privilege Escalation", "k8s", ("T1611", "T1068", "T1552.007", "T1613")),
    "WinPEAS": ("Privilege Escalation", "windows-ad", ("T1068", "T1574.001")),
    "linux-smart-enumeration": ("Privilege Escalation", "k8s", ("T1611", "T1068")),
    "Certify": ("Privilege Escalation", "windows-ad", ("T1649",)),
    "Get-GPPPassword": ("Privilege Escalation", "windows-ad", ("T1552.006",)),
    "Sherlock": ("Privilege Escalation", "windows-ad", ("T1068",)),
    "Watson": ("Privilege Escalation", "windows-ad", ("T1068",)),
    "ImpulsiveDLLHijack": ("Privilege Escalation", "windows-ad", ("T1574.001",)),
    "ADFSDump": ("Privilege Escalation", "windows-ad", ("T1606.002",)),
    "BeRoot": ("Privilege Escalation", "k8s", ("T1611", "T1068")),
    # Defense Evasion (8)
    "Invoke-Obfuscation": ("Defense Evasion", "windows-ad", ("T1027", "T1059.001")),
    "Veil": ("Defense Evasion", "windows-ad", ("T1027",)),
    "SharpBlock": ("Defense Evasion", "windows-ad", ("T1562.001",)),
    "Alcatraz": ("Defense Evasion", "windows-ad", ("T1027",)),
    "Mangle": ("Defense Evasion", "windows-ad", ("T1027",)),
    "AMSI Fail": ("Defense Evasion", "windows-ad", ("T1562.001",)),
    "ScareCrow": ("Defense Evasion", "windows-ad", ("T1027", "T1562.001")),
    "moonwalk": ("Defense Evasion", "k8s", ("T1070", "T1562.001")),
    # Credential Access (11)
    "Mimikatz": ("Credential Access", "windows-ad", ("T1003.001", "T1003.006", "T1550.002")),
    "LaZagne": ("Credential Access", "k8s", ("T1552.001",)),
    "hashcat": ("Credential Access", "k8s", ("T1110", "T1110.002")),
    "John the Ripper": ("Credential Access", "k8s", ("T1110", "T1110.002")),
    "SCOMDecrypt": ("Credential Access", "windows-ad", ("T1552.001",)),
    "nanodump": ("Credential Access", "windows-ad", ("T1003.001",)),
    "eviltree": ("Credential Access", "k8s", ("T1552.001",)),
    "SeeYouCM-Thief": ("Credential Access", "windows-ad", ("T1552.001",)),
    "MailSniper": ("Credential Access", "human", ("T1114.002", "T1110")),
    "SharpChromium": ("Credential Access", "windows-ad", ("T1555.003",)),
    "dploot": ("Credential Access", "windows-ad", ("T1555.003",)),
    # Discovery (6)
    "PCredz": ("Discovery", "k8s", ("T1040",)),
    "PingCastle": ("Discovery", "windows-ad", ("T1087.002",)),
    "Seatbelt": ("Discovery", "windows-ad", ("T1087.002", "T1555.003")),
    "ADRecon": ("Discovery", "windows-ad", ("T1087.002",)),
    "adidnsdump": ("Discovery", "windows-ad", ("T1087.002",)),
    "scavenger": ("Discovery", "k8s", ("T1552.001", "T1046")),
    # Lateral Movement (13; WMIOps is listed twice in the source)
    "crackmapexec": ("Lateral Movement", "windows-ad", ("T1021.002", "T1550.002", "T1110")),
    "WMIOps": ("Lateral Movement", "windows-ad", ("T1047",)),
    "PowerLessShell": ("Lateral Movement", "windows-ad", ("T1059.001", "T1218")),
    "PsExec": ("Lateral Movement", "windows-ad", ("T1021.002",)),
    "LiquidSnake": ("Lateral Movement", "windows-ad", ("T1047", "T1055")),
    "Enabling RDP": ("Lateral Movement", "windows-ad", ("T1021.001",)),
    "Upgrading shell to meterpreter": ("Lateral Movement", "k8s", ("T1071", "T1609")),
    "Forwarding Ports": ("Lateral Movement", "k8s", ("T1572", "T1210")),
    "Jenkins reverse shell": ("Lateral Movement", "k8s", ("T1609", "T1071", "T1552.007")),
    "ADFSpoof": ("Lateral Movement", "windows-ad", ("T1606.002",)),
    "kerbrute": ("Lateral Movement", "windows-ad", ("T1110", "T1087.002")),
    "Coercer": ("Lateral Movement", "windows-ad", ("T1187",)),
    # Collection (3)
    "BloodHound": ("Collection", "windows-ad", ("T1087.002", "T1613")),
    "Snaffler": ("Collection", "windows-ad", ("T1135", "T1552.001")),
    "linWinPwn": ("Collection", "windows-ad", ("T1087.002", "T1558.003")),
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
    "Powershell RAT": ("Exfiltration", "windows-ad", ("T1059.001", "T1048")),
    "GD-Thief": ("Exfiltration", "cloud", ("T1530",)),
    "goshs": ("Exfiltration", "k8s", ("T1048", "T1071")),
    # Impact (4)
    "Conti Pentester Guide Leak": ("Impact", "windows-ad", ("T1485", "T1003.001", "T1021.002")),
    "SlowLoris": ("Impact", "k8s", ("T1499",)),
    "usbkill": ("Impact", "physical", ("T1200",)),
    "Keytap": ("Impact", "physical", ("T1056.001",)),
}

# Entries in the source list (WMIOps appears twice there).
SOURCE_ENTRIES = 134
