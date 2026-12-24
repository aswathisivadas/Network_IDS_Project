import os
import ipaddress

from pathlib import Path
from dotenv import load_dotenv


load_dotenv(
    Path(__file__).resolve().parent.parent / ".env"
)


class NetworkScope:

    def __init__(self):

        self.enabled = (
            os.getenv(
                "AI_MITIGATION_ENABLED", "false"
            ).strip().lower() == "true"
        )

        self.allowed_networks = []

        configured_networks = os.getenv(
            "AI_ALLOWED_NETWORKS", ""
        )

        try:

            for network in configured_networks.split(","):

                network = network.strip()

                if network:
                    self.allowed_networks.append(
                        ipaddress.ip_network(
                            network,
                            strict=True
                        )
                    )

        except ValueError:

            self.enabled = False
            self.allowed_networks = []

            print("[NETWORK SCOPE] Invalid configuration")

    def is_allowed(self, source_ip, destination_ip):

        if not self.enabled or not self.allowed_networks:
            return False

        try:

            source = ipaddress.ip_address(source_ip)
            destination = ipaddress.ip_address(destination_ip)

            source_allowed = any(
                source in network
                for network in self.allowed_networks
            )

            destination_allowed = any(
                destination in network
                for network in self.allowed_networks
            )

            return source_allowed and destination_allowed

        except ValueError:
            return False