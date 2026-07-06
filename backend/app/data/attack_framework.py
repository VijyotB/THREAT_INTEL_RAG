"""
A subset of the public MITRE ATT&CK Enterprise matrix used to power
attack mapping and technique lookups. Technique IDs, names, and tactic
groupings mirror the real published framework (attack.mitre.org);
descriptions are paraphrased summaries for this demo, not verbatim
reproductions of MITRE's text.
"""

TACTICS = [
    {"id": "TA0001", "name": "Initial Access"},
    {"id": "TA0002", "name": "Execution"},
    {"id": "TA0003", "name": "Persistence"},
    {"id": "TA0004", "name": "Privilege Escalation"},
    {"id": "TA0005", "name": "Defense Evasion"},
    {"id": "TA0006", "name": "Credential Access"},
    {"id": "TA0007", "name": "Discovery"},
    {"id": "TA0008", "name": "Lateral Movement"},
    {"id": "TA0009", "name": "Collection"},
    {"id": "TA0010", "name": "Exfiltration"},
    {"id": "TA0011", "name": "Command and Control"},
    {"id": "TA0040", "name": "Impact"},
]

TECHNIQUES = [
    {
        "id": "T1566",
        "name": "Phishing",
        "tactic_ids": ["TA0001"],
        "description": "Adversaries send phishing messages to gain access to victim systems, often via malicious attachments or links to obtain credentials.",
        "detection_hint": "Email gateway logs showing attachments with macro-enabled documents or link redirects to newly registered domains.",
    },
    {
        "id": "T1059",
        "name": "Command and Scripting Interpreter",
        "tactic_ids": ["TA0002"],
        "description": "Adversaries abuse command and script interpreters (PowerShell, cmd, bash, Python) to execute commands, scripts, or binaries.",
        "detection_hint": "Unusual parent-child process trees, e.g. Office application spawning powershell.exe with encoded commands.",
    },
    {
        "id": "T1053",
        "name": "Scheduled Task/Job",
        "tactic_ids": ["TA0003", "TA0004"],
        "description": "Adversaries abuse task scheduling functionality to facilitate initial or recurring execution of malicious code.",
        "detection_hint": "New scheduled tasks created outside change-management windows, especially those referencing scripts in temp directories.",
    },
    {
        "id": "T1055",
        "name": "Process Injection",
        "tactic_ids": ["TA0004", "TA0005"],
        "description": "Adversaries inject code into processes to evade process-based defenses and elevate privileges.",
        "detection_hint": "API calls such as CreateRemoteThread/WriteProcessMemory targeting unrelated legitimate processes.",
    },
    {
        "id": "T1027",
        "name": "Obfuscated Files or Information",
        "tactic_ids": ["TA0005"],
        "description": "Adversaries encode, encrypt, or otherwise obfuscate payloads and scripts to evade detection.",
        "detection_hint": "High-entropy strings in scripts, base64-encoded PowerShell command lines.",
    },
    {
        "id": "T1003",
        "name": "OS Credential Dumping",
        "tactic_ids": ["TA0006"],
        "description": "Adversaries dump credentials from operating system memory or storage (e.g. LSASS) to obtain account credentials.",
        "detection_hint": "Access to lsass.exe process memory by unusual processes; use of known dumping tool signatures.",
    },
    {
        "id": "T1018",
        "name": "Remote System Discovery",
        "tactic_ids": ["TA0007"],
        "description": "Adversaries enumerate remote systems on a network to plan lateral movement.",
        "detection_hint": "Bursts of ARP/ICMP/SMB enumeration traffic from a single host to many internal hosts in a short window.",
    },
    {
        "id": "T1021",
        "name": "Remote Services",
        "tactic_ids": ["TA0008"],
        "description": "Adversaries use valid accounts to log into services (RDP, SMB, SSH) accessible from other systems for lateral movement.",
        "detection_hint": "Authenticated sessions from a workstation to multiple servers atypical for the account's normal behavior baseline.",
    },
    {
        "id": "T1560",
        "name": "Archive Collected Data",
        "tactic_ids": ["TA0009"],
        "description": "Adversaries compress or encrypt collected data prior to exfiltration to reduce size and evade detection.",
        "detection_hint": "Creation of large password-protected archive files in staging directories shortly before outbound transfers.",
    },
    {
        "id": "T1041",
        "name": "Exfiltration Over C2 Channel",
        "tactic_ids": ["TA0010"],
        "description": "Adversaries steal data by exfiltrating it over an existing command and control channel.",
        "detection_hint": "Sustained outbound data volume to a C2 beacon endpoint inconsistent with normal application traffic.",
    },
    {
        "id": "T1071",
        "name": "Application Layer Protocol",
        "tactic_ids": ["TA0011"],
        "description": "Adversaries use application layer protocols (HTTP/S, DNS) to blend C2 traffic with legitimate network traffic.",
        "detection_hint": "Periodic beaconing patterns to external hosts with regular jitter, low-and-slow request intervals.",
    },
    {
        "id": "T1486",
        "name": "Data Encrypted for Impact",
        "tactic_ids": ["TA0040"],
        "description": "Adversaries encrypt data on target systems to disrupt availability, typically as part of a ransomware operation.",
        "detection_hint": "Mass file rename/modify events with new extensions across shares in a short time window; shadow copy deletion commands.",
    },
]
