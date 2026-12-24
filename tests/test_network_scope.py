import os

from mitigation.network_scope import NetworkScope


# Test configuration (only for this process)
os.environ["AI_MITIGATION_ENABLED"] = "true"
os.environ["AI_ALLOWED_NETWORKS"] = (
    "192.168.10.0/24,192.168.20.0/24"
)

scope = NetworkScope()

# Current GNS3 network
assert scope.is_allowed(
    "192.168.10.10", "192.168.10.12"
)
print("PASS: Current network")

# Future WAN topology
assert scope.is_allowed(
    "192.168.10.10", "192.168.20.12"
)
print("PASS: Multiple networks")

# Unauthorized external network
assert not scope.is_allowed(
    "192.168.10.10", "8.8.8.8"
)
print("PASS: External network rejected")

# Invalid IP address
assert not scope.is_allowed(
    "invalid", "192.168.10.12"
)
print("PASS: Invalid IP rejected")

# Disabled AI processing
os.environ["AI_MITIGATION_ENABLED"] = "false"

scope = NetworkScope()

assert not scope.is_allowed(
    "192.168.10.10", "192.168.10.12"
)
print("PASS: Disabled AI processing")

print("\nAll network scope tests passed!")