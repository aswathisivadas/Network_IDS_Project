"""Rule-based mitigation recommendations for detected incidents.

The engine only *recommends* actions (it never changes the network).
Recommendations are stored in dbo.Mitigations so the dashboard can show
them next to the alert, the SHAP explanation and the digital-twin impact.
"""

# Each action: (priority, action, detail, target) where target is
# "source" (the attacker), "destination" (the victim) or "network".
PLAYBOOK = {
    "DDoS": [
        (1, "Rate-limit / null-route the attacking source",
         "Apply an ACL or rate limit for the source on the edge switch or firewall.", "source"),
        (2, "Enable SYN-flood protection on the victim",
         "Turn on SYN cookies and cap half-open connections on the target.", "destination"),
        (3, "Scale or fail over the targeted service",
         "Move traffic to a standby node while the attack is active.", "destination"),
    ],
    "DoS": [
        (1, "Block the attacking source",
         "Add a deny rule for the source IP on the firewall.", "source"),
        (2, "Limit connections per IP on the victim",
         "Set per-client connection and request caps on the targeted service.", "destination"),
        (3, "Monitor resource usage on the victim",
         "Watch CPU, memory and connection tables until traffic normalises.", "destination"),
    ],
    "Port Scan": [
        (1, "Block the scanning host",
         "Deny the source at the firewall; it is mapping open ports.", "source"),
        (2, "Close unused ports and services",
         "Review the scanned host and disable anything not required.", "destination"),
        (3, "Add scan detection alerting",
         "Alert when one source touches many ports in a short window.", "network"),
    ],
    "Brute Force": [
        (1, "Block the source and lock targeted accounts",
         "Deny the source IP and force a password reset for accounts under attack.", "source"),
        (2, "Enable account lockout and MFA",
         "Limit login attempts and require a second factor on exposed services.", "destination"),
        (3, "Restrict the service to trusted networks",
         "Allow SSH/RDP/FTP only from management subnets or via VPN.", "destination"),
    ],
    "Web Attack": [
        (1, "Block the source at the WAF / firewall",
         "Deny the attacking IP and review recent requests from it.", "source"),
        (2, "Patch and harden the web application",
         "Validate input, use parameterised queries and update the web stack.", "destination"),
        (3, "Review web server logs for compromise",
         "Check for injected content, new files and unusual queries.", "destination"),
    ],
    "Botnet": [
        (1, "Isolate the infected host",
         "Quarantine the host showing command-and-control traffic.", "source"),
        (2, "Block outbound traffic to the C2 destination",
         "Add the destination to the egress deny list / DNS sinkhole.", "destination"),
        (3, "Scan and re-image the host",
         "Run malware scans and rebuild the machine from a clean image.", "source"),
    ],
    "Infiltration": [
        (1, "Isolate the compromised host",
         "Disconnect it from the network to stop lateral movement.", "source"),
        (2, "Reset credentials used on affected machines",
         "Rotate passwords and keys reachable from the host.", "network"),
        (3, "Start an incident investigation",
         "Preserve logs and memory, and search for persistence.", "network"),
    ],
}

DEFAULT_PLAYBOOK = [
    (1, "Investigate the flagged traffic",
     "Review the source, destination and SHAP drivers before acting.", "network"),
    (2, "Restrict the source until reviewed",
     "Apply a temporary firewall rule for the source IP.", "source"),
]

# Behavioural detections use free-text labels such as
# "Suspicious internal lateral movement"; match them loosely.
_ALIASES = {"lateral": "Infiltration", "internal": "Infiltration"}


def _resolve(attack_type):
    if attack_type in PLAYBOOK:
        return attack_type
    lowered = str(attack_type).lower()
    for key in PLAYBOOK:
        if key.lower() in lowered:
            return key
    for word, key in _ALIASES.items():
        if word in lowered:
            return key
    return None


class MitigationEngine:

    def __init__(self, memory):
        self.memory = memory
        self._done = set()  # incidents already handled (avoids a DB hit per packet)

    def recommend(self, attack_type, source_ip, destination_ip):
        """Return a list of action dicts for the given attack."""
        key = _resolve(attack_type)
        actions = PLAYBOOK.get(key, DEFAULT_PLAYBOOK)
        targets = {
            "source": source_ip,
            "destination": destination_ip,
            "network": "Network",
        }
        return [
            {
                "priority": priority,
                "action": action,
                "detail": detail,
                "target": targets[target],
            }
            for priority, action, detail, target in actions
        ]

    def apply(self, incident_id, attack_type, source_ip, destination_ip):
        """Store recommendations once per incident and return them."""
        if not incident_id:
            return []
        actions = self.recommend(attack_type, source_ip, destination_ip)
        if incident_id in self._done:
            return actions
        self._done.add(incident_id)
        conn = cursor = None
        try:
            conn = self.memory.connect()
            cursor = conn.cursor()
            cursor.execute(
                "SELECT TOP 1 1 FROM Mitigations WHERE IncidentID = ?",
                incident_id,
            )
            if cursor.fetchone() is None:
                for item in actions:
                    cursor.execute(
                        "INSERT INTO Mitigations "
                        "(IncidentID, AttackType, Priority, Action, Detail, Target) "
                        "VALUES (?, ?, ?, ?, ?, ?)",
                        incident_id, attack_type, item["priority"],
                        item["action"], item["detail"], item["target"],
                    )
                conn.commit()
                print(f"[MITIGATION] {len(actions)} actions stored for incident {incident_id}")
        except Exception as error:
            print("[MITIGATION] storage warning:", error)
        finally:
            if cursor is not None:
                cursor.close()
            if conn is not None:
                conn.close()
        return actions
