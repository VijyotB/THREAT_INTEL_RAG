"""
Sample vulnerability records used to seed both the graph store and the
vector index. Modeled on real CVE record structure but the specific
records here are synthetic composites for demo purposes -- in
production this would be replaced by a feed from the NVD API.
"""

CVES = [
    {
        "id": "CVE-2024-30112",
        "title": "Remote Code Execution in Apache Struts via OGNL Injection",
        "description": (
            "A vulnerability in the Jakarta Multipart parser of Apache Struts allows a "
            "remote attacker to execute arbitrary code via a crafted Content-Type header "
            "that triggers OGNL expression evaluation during file upload handling. "
            "Exploitation does not require authentication."
        ),
        "cvss_score": 9.8,
        "severity": "Critical",
        "affected_products": ["Apache Struts 2.3.x", "Apache Struts 2.5.x < 2.5.33"],
        "published": "2024-03-11",
        "cwe": "CWE-917 (Expression Language Injection)",
    },
    {
        "id": "CVE-2024-41110",
        "title": "Authentication Bypass in Docker Engine API",
        "description": (
            "An authorization plugin bypass in Docker Engine allows a specially crafted "
            "API request with a Content-Length of 0 to bypass authorization checks, "
            "potentially allowing privilege escalation and unauthorized container operations."
        ),
        "cvss_score": 8.1,
        "severity": "High",
        "affected_products": ["Docker Engine < 23.0.15", "Docker Engine 24.x < 24.0.9"],
        "published": "2024-07-23",
        "cwe": "CWE-863 (Incorrect Authorization)",
    },
    {
        "id": "CVE-2023-34362",
        "title": "SQL Injection in MOVEit Transfer Web Application",
        "description": (
            "A SQL injection vulnerability in the MOVEit Transfer web application could "
            "allow an unauthenticated attacker to gain unauthorized access to the MOVEit "
            "Transfer database and execute SQL statements that alter or disclose database "
            "content, including installation of a web shell for persistent access."
        ),
        "cvss_score": 9.8,
        "severity": "Critical",
        "affected_products": ["Progress MOVEit Transfer (all versions before 2023.0.1)"],
        "published": "2023-06-02",
        "cwe": "CWE-89 (SQL Injection)",
    },
    {
        "id": "CVE-2023-4966",
        "title": "Sensitive Information Disclosure in Citrix NetScaler ADC/Gateway",
        "description": (
            "A buffer-related vulnerability in NetScaler ADC and Gateway, when configured "
            "as a Gateway or AAA virtual server, can lead to disclosure of sensitive "
            "session token information, enabling session hijacking that bypasses "
            "multi-factor authentication (dubbed 'Citrix Bleed')."
        ),
        "cvss_score": 9.4,
        "severity": "Critical",
        "affected_products": ["Citrix NetScaler ADC 14.1 < 14.1-8.50", "NetScaler Gateway 13.1 < 13.1-49.15"],
        "published": "2023-10-10",
        "cwe": "CWE-119 (Buffer Overflow)",
    },
    {
        "id": "CVE-2021-44228",
        "title": "Remote Code Execution in Apache Log4j2 (Log4Shell)",
        "description": (
            "Apache Log4j2 JNDI features used in configuration, log messages, and "
            "parameters do not protect against attacker-controlled LDAP and other "
            "JNDI-related endpoints, allowing a remote attacker to execute arbitrary "
            "code when message lookup substitution is enabled."
        ),
        "cvss_score": 10.0,
        "severity": "Critical",
        "affected_products": ["Apache Log4j2 2.0-beta9 through 2.15.0"],
        "published": "2021-12-10",
        "cwe": "CWE-502 (Deserialization of Untrusted Data)",
    },
    {
        "id": "CVE-2022-30190",
        "title": "Remote Code Execution via Microsoft Support Diagnostic Tool (Follina)",
        "description": (
            "A remote code execution vulnerability exists when MSDT is called using the "
            "URL protocol from a calling application such as Word. An attacker who "
            "exploits this vulnerability can run arbitrary code with the privileges of "
            "the calling application via a crafted document, without macros."
        ),
        "cvss_score": 7.8,
        "severity": "High",
        "affected_products": ["Microsoft Windows (multiple versions)", "Microsoft Office (multiple versions)"],
        "published": "2022-05-30",
        "cwe": "CWE-20 (Improper Input Validation)",
    },
]
