from collections import defaultdict, deque


class NetworkTwin:

    def __init__(
        self,
        memory,
        lookback_packets=500
    ):

        self.memory = memory
        self.lookback_packets = lookback_packets

        self.nodes = {}
        self.edges = []

    # ============================================================
    # BUILD DIGITAL TWIN
    # ============================================================

    def build_from_packets(self):

        self.nodes = {}
        self.edges = []

        try:

            packets = self._get_recent_packets()

            for packet in packets:

                source_ip = packet[0]
                destination_ip = packet[1]
                protocol = packet[2]
                source_port = packet[3]
                destination_port = packet[4]
                packet_length = packet[5]

                if not source_ip or not destination_ip:

                    continue

                # ------------------------------------------------
                # Source node
                # ------------------------------------------------

                self._add_node(
                    source_ip,
                    port=source_port,
                    packet_length=packet_length
                )

                # ------------------------------------------------
                # Destination node
                # ------------------------------------------------

                self._add_node(
                    destination_ip,
                    port=destination_port,
                    packet_length=packet_length
                )

                # ------------------------------------------------
                # Network relationship
                # ------------------------------------------------

                self.edges.append(
                    {
                        "source": source_ip,
                        "destination": destination_ip,
                        "protocol": protocol,
                        "source_port": source_port,
                        "destination_port": destination_port,
                        "packet_length": packet_length
                    }
                )

            return self.nodes, self.edges

        except Exception as e:

            print(
                "[DIGITAL TWIN] "
                f"Network construction error: {e}"
            )

            return self.nodes, self.edges

    # ============================================================
    # ADD NODE
    # ============================================================

    def _add_node(
        self,
        ip,
        port=None,
        packet_length=0
    ):

        if ip not in self.nodes:

            self.nodes[ip] = {
                "ip": ip,
                "packet_count": 0,
                "bytes": 0,
                "ports": set()
            }

        self.nodes[ip]["packet_count"] += 1

        try:

            self.nodes[ip]["bytes"] += int(
                packet_length or 0
            )

        except Exception:

            pass

        if port not in (None, 0):

            self.nodes[ip]["ports"].add(
                port
            )

    # ============================================================
    # GET RECENT PACKETS
    # ============================================================

    def _get_recent_packets(self):

        conn = None
        cursor = None

        try:

            conn = self.memory.connect()
            cursor = conn.cursor()

            # lookback_packets is an internal integer,
            # validated before being placed in TOP.
            limit = int(
                self.lookback_packets
            )

            if limit < 1:

                limit = 500

            query = f"""
                SELECT TOP {limit}
                    SourceIP,
                    DestinationIP,
                    Protocol,
                    SourcePort,
                    DestinationPort,
                    PacketLength
                FROM Packets
                ORDER BY CaptureTime DESC
            """

            cursor.execute(
                query
            )

            rows = cursor.fetchall()

            return rows

        finally:

            if cursor is not None:

                cursor.close()

            if conn is not None:

                conn.close()

    # ============================================================
    # BUILD ADJACENCY GRAPH
    # ============================================================

    def build_adjacency(self):

        adjacency = defaultdict(set)

        for edge in self.edges:

            source = edge["source"]
            destination = edge["destination"]

            adjacency[source].add(
                destination
            )

            # The virtual representation treats an observed
            # relationship as reachable for impact analysis.
            adjacency[destination].add(
                source
            )

        return adjacency

    # ============================================================
    # FIND PATH
    # ============================================================

    def find_path(
        self,
        source_ip,
        destination_ip
    ):

        adjacency = self.build_adjacency()

        if source_ip == destination_ip:

            return [source_ip]

        if source_ip not in adjacency:

            return []

        queue = deque(
            [
                (
                    source_ip,
                    [source_ip]
                )
            ]
        )

        visited = {
            source_ip
        }

        while queue:

            current, path = queue.popleft()

            for neighbour in adjacency[current]:

                if neighbour in visited:

                    continue

                new_path = (
                    path + [neighbour]
                )

                if neighbour == destination_ip:

                    return new_path

                visited.add(
                    neighbour
                )

                queue.append(
                    (
                        neighbour,
                        new_path
                    )
                )

        return []

    # ============================================================
    # NODE DEGREE
    # ============================================================

    def get_node_degree(
        self,
        ip
    ):

        adjacency = self.build_adjacency()

        return len(
            adjacency.get(
                ip,
                set()
            )
        )

    # ============================================================
    # NODE SUMMARY
    # ============================================================

    def get_node_summary(self):

        summary = []

        for ip, data in self.nodes.items():

            summary.append(
                {
                    "ip": ip,
                    "packet_count": data[
                        "packet_count"
                    ],
                    "bytes": data[
                        "bytes"
                    ],
                    "observed_ports": len(
                        data["ports"]
                    ),
                    "connectivity": (
                        self.get_node_degree(
                            ip
                        )
                    )
                }
            )

        return summary

    # ============================================================
    # DISPLAY DIGITAL TWIN
    # ============================================================

    def display(self):

        print()
        print(
            "=============================================="
        )
        print(
            "             DIGITAL TWIN NETWORK"
        )
        print(
            "=============================================="
        )

        print(
            f"Virtual Nodes : {len(self.nodes)}"
        )

        print(
            f"Virtual Links : {len(self.edges)}"
        )

        for node in self.get_node_summary():

            print(
                f"Node: {node['ip']} | "
                f"Packets: {node['packet_count']} | "
                f"Bytes: {node['bytes']} | "
                f"Ports: {node['observed_ports']} | "
                f"Connectivity: {node['connectivity']}"
            )

        print(
            "=============================================="
        )

        print()