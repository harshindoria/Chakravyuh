"""Small static map: classifier categories / behaviours → MITRE ATT&CK techniques."""
from ..models import TacticItem

T = {
    "T1595": "Active Scanning",
    "T1190": "Exploit Public-Facing Application",
    "T1110": "Brute Force",
    "T1083": "File and Directory Discovery",
    "T1059": "Command and Scripting Interpreter",
    "T1189": "Drive-by Compromise",  # approximate mapping for XSS
    "T1005": "Data from Local System",
    "T1552": "Unsecured Credentials",
}

CATEGORY_MAP: dict[str, list[str]] = {
    "recon_paths": ["T1595"],
    "recon_burst": ["T1595"],
    "scanner_ua": ["T1595"],
    "sqli": ["T1190"],
    "bruteforce": ["T1110"],
    "path_traversal": ["T1083", "T1190"],
    "cmd_injection": ["T1059"],
    "xss": ["T1189"],
}

# kill-chain-ish ordering for display
ORDER = ["T1595", "T1110", "T1190", "T1059", "T1189", "T1083", "T1005", "T1552"]


def tactics_for(categories: list[str], downloaded_files: bool = False, credential_access: bool = False) -> list[TacticItem]:
    ids: set[str] = set()
    for c in categories:
        ids.update(CATEGORY_MAP.get(c, []))
    if downloaded_files:
        ids.add("T1005")
    if credential_access:
        ids.add("T1552")
    return [TacticItem(mitre_id=i, name=T[i]) for i in ORDER if i in ids]


def order_key(mitre_id: str) -> int:
    base = mitre_id.split(".")[0]
    return ORDER.index(base) if base in ORDER else len(ORDER)
