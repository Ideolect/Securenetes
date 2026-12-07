"""ATT&CK techniques beyond Kubernetes: Windows / Active Directory, people, physical, cloud, Linux hosts, IoT.

Same core as the Kubernetes pack: a technique says how attackers use it and
what heals it (intel/heal.py). These domains have no Securenetes detection
rules yet, so each states the collector that will feed them (status "gap"
until it exists). The heal layers are usable today as a hardening plan.
"""
from __future__ import annotations

from dataclasses import replace

from .techniques import Technique

AD = "needs the Windows/AD collector (PingCastle / ADRecon / BloodHound export import)"
HOST = "needs the host collector (osquery / Wazuh agent inventory)"
MAIL = "needs the email-domain collector (SPF/DKIM/DMARC and mail settings)"
CLOUD = "needs the cloud collector (Cartography: AWS/GCP/Azure IAM and storage)"
IOT = "needs the network/IoT collector (asset inventory and default-credential checks)"
PHYS = "physical controls are outside software scans; covered by policy and device control"

WORLD_TECHNIQUES: list[Technique] = [
    # ----- Windows / Active Directory -----
    Technique("T1003.001", "OS Credential Dumping: LSASS Memory", "Credential Access", (),
              "Reads password hashes and tickets from LSASS memory on a Windows host.", "Sysmon / EDR", AD),
    Technique("T1003.006", "OS Credential Dumping: DCSync", "Credential Access", (),
              "Asks a domain controller to replicate every password hash, posing as another DC.",
              "DC event 4662 / Wazuh", AD),
    Technique("T1558.003", "Steal or Forge Kerberos Tickets: Kerberoasting", "Credential Access", (),
              "Requests service tickets and cracks service-account passwords offline.", "DC event 4769", AD),
    Technique("T1557.001", "LLMNR/NBT-NS Poisoning and SMB Relay", "Credential Access", (),
              "Answers broadcast name lookups to capture or relay Windows logins.", "network IDS", AD),
    Technique("T1187", "Forced Authentication (coercion)", "Credential Access", (),
              "Forces a server or DC to authenticate to the attacker, then relays it.", "DC/server logs", AD),
    Technique("T1550.002", "Use Alternate Authentication Material: Pass the Hash", "Lateral Movement", (),
              "Logs in with a stolen NTLM hash instead of the password.", "event 4624 logon type 9/3", AD),
    Technique("T1021.002", "Remote Services: SMB/Windows Admin Shares", "Lateral Movement", (),
              "Runs commands on other hosts through admin shares (PsExec-style).", "Sysmon / EDR", AD),
    Technique("T1047", "Windows Management Instrumentation", "Execution", (),
              "Runs remote commands and persistence through WMI.", "Sysmon WMI events", AD),
    Technique("T1021.006", "Remote Services: Windows Remote Management", "Lateral Movement", (),
              "Opens a remote shell over WinRM with stolen credentials.", "WinRM logs", AD),
    Technique("T1021.001", "Remote Services: Remote Desktop Protocol", "Lateral Movement", (),
              "Moves between hosts over RDP, often after enabling it.", "RDP logon events", AD),
    Technique("T1059.001", "Command and Scripting Interpreter: PowerShell", "Execution", (),
              "Runs attack frameworks and loaders in PowerShell.", "Script Block Logging", AD),
    Technique("T1027", "Obfuscated Files or Information", "Defense Evasion", (),
              "Packs, encrypts or obfuscates payloads to slip past antivirus.", "EDR behaviour", AD),
    Technique("T1055", "Process Injection", "Defense Evasion", (),
              "Hides code inside legitimate processes.", "Sysmon / EDR", AD),
    Technique("T1218", "System Binary Proxy Execution", "Defense Evasion", (),
              "Uses signed Windows binaries (mshta, rundll32, regsvr32) to run code and bypass allow-lists.",
              "Sysmon / EDR", AD),
    Technique("T1574.001", "Hijack Execution Flow: DLL Search Order Hijacking", "Privilege Escalation", (),
              "Plants a DLL that a privileged program loads.", "Sysmon image loads", AD),
    Technique("T1649", "Steal or Forge Authentication Certificates (AD CS)", "Credential Access", (),
              "Abuses misconfigured AD Certificate Services templates to get a certificate for any user.",
              "AD CS audit logs", AD),
    Technique("T1552.006", "Unsecured Credentials: Group Policy Preferences", "Credential Access", (),
              "Reads passwords left in old Group Policy Preferences files on SYSVOL.", "SYSVOL access logs", AD),
    Technique("T1087.002", "Account Discovery: Domain Account", "Discovery", (),
              "Maps users, groups, admins and attack paths in Active Directory.", "LDAP query volume", AD),
    Technique("T1135", "Network Share Discovery", "Discovery", (),
              "Crawls file shares for passwords and sensitive files.", "file server audit", AD),
    Technique("T1555.003", "Credentials from Web Browsers", "Credential Access", (),
              "Extracts saved passwords and cookies from browsers and DPAPI.", "EDR", HOST),
    Technique("T1606.002", "Forge Web Credentials: SAML Tokens", "Credential Access", (),
              "Steals the AD FS signing key to forge logins to any connected app.", "AD FS / IdP logs", AD),
    Technique("T1547.001", "Boot or Logon Autostart: Registry Run Keys / Startup Folder", "Persistence", (),
              "Survives reboots through run keys, scheduled tasks or services.", "Sysmon registry events", AD),
    Technique("T1110.002", "Brute Force: Password Cracking", "Credential Access", (),
              "Cracks captured hashes offline (hashcat, John).", "none: happens offline", AD),
    Technique("T1114.002", "Email Collection: Remote Email Collection", "Collection", (),
              "Searches mailboxes for passwords and sensitive data with stolen credentials.", "mail audit logs", MAIL),
    # ----- people -----
    Technique("T1566", "Phishing (attachment, link, QR)", "Initial Access", (),
              "Sends lures that steal logins or run a macro, HTA or script.", "mail gateway", MAIL),
    Technique("T1204.002", "User Execution: Malicious File", "Execution", (),
              "Gets a user to open a document or script that runs the payload.", "EDR / ASR rules", HOST),
    Technique("T1589", "Gather Victim Identity Information", "Reconnaissance", (),
              "Finds valid users and emails and checks if the domain can be spoofed.", "mail logs", MAIL),
    # ----- physical -----
    Technique("T1200", "Hardware Additions", "Initial Access", (),
              "Plugs in a keystroke-injection or network implant device.", "device control logs", PHYS),
    Technique("T1056.001", "Input Capture: Keylogging", "Collection", (),
              "Captures what users type (including acoustic keylogging).", "EDR", PHYS),
    # ----- cloud -----
    Technique("T1078.004", "Valid Accounts: Cloud Accounts", "Initial Access", (),
              "Uses stolen cloud credentials or app tokens to reach storage and services.", "cloud audit logs", CLOUD),
    # ----- Linux hosts -----
    Technique("T1098.004", "Account Manipulation: SSH Authorized Keys", "Persistence", (),
              "Adds an SSH key to keep access to a server.", "file integrity monitoring", HOST),
    Technique("T1053.003", "Scheduled Task/Job: Cron", "Persistence", (),
              "Adds a cron job that re-runs the attacker's code.", "file integrity monitoring", HOST),
    # ----- IoT / network devices -----
    Technique("T1078.001", "Valid Accounts: Default Accounts", "Initial Access", (),
              "Logs in to routers, cameras and IoT devices with factory passwords.", "device logs", IOT),
]

DOMAIN = {AD: "windows-ad", HOST: "hosts", MAIL: "email-people", CLOUD: "cloud", IOT: "iot", PHYS: "physical"}
WORLD_TECHNIQUES = [replace(t, domain=DOMAIN[t.gap]) for t in WORLD_TECHNIQUES]
