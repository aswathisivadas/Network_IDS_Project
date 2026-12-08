import json
from datetime import datetime


class ImpactSimulator:

    def __init__(self, memory):

        self.memory = memory

    # ============================================================
    # GET EXISTING DIGITAL TWIN RESULT
    # ============================================================

    def get_stored_result(self, incident_id):

        conn = None
        cursor = None

        try:

            conn = self.memory.connect()
            cursor = conn.cursor()

            cursor.execute(
                """
                SELECT TOP 1
                    TwinResultID,
                    IncidentID,
                    AttackType,
                    SourceIP,
                    DestinationIP,
                    ImpactScore,
                    ImpactLevel,
                    AffectedNodes,
                    ImpactPath,
                    SimulationDescription,
                    SimulationTime
                FROM DigitalTwinResults
                WHERE IncidentID = ?
                ORDER BY TwinResultID DESC
                """,
                incident_id
            )

            row = cursor.fetchone()

            if row is None:

                return None

            try:

                affected_nodes = json.loads(
                    row[7]
                )

            except Exception:

                affected_nodes = []

            try:

                impact_path = json.loads(
                    row[8]
                )

            except Exception:

                impact_path = []

            return {
                "twin_result_id": row[0],
                "incident_id": row[1],
                "attack_type": row[2],
                "source_ip": row[3],
                "destination_ip": row[4],
                "impact_score": float(row[5]),
                "impact_level": row[6],
                "affected_nodes": affected_nodes,
                "impact_path": impact_path,
                "simulation_description": row[9],
                "simulation_time": row[10]
            }

        except Exception as e:

            print(
                "[DIGITAL TWIN] "
                f"Stored result retrieval error: {e}"
            )

            return None

        finally:

            if cursor is not None:

                cursor.close()

            if conn is not None:

                conn.close()

    # ============================================================
    # SIMULATE ATTACK IMPACT
    # ============================================================

    def simulate(
        self,
        twin,
        incident_id,
        attack_type,
        source_ip,
        destination_ip
    ):

        nodes = twin.nodes

        # --------------------------------------------------------
        # Make sure important nodes exist
        # --------------------------------------------------------

        if source_ip not in nodes:

            nodes[source_ip] = {
                "ip": source_ip,
                "packet_count": 0,
                "bytes": 0,
                "ports": set()
            }

        if destination_ip not in nodes:

            nodes[destination_ip] = {
                "ip": destination_ip,
                "packet_count": 0,
                "bytes": 0,
                "ports": set()
            }

        # --------------------------------------------------------
        # Find observed network path
        # --------------------------------------------------------

        path = twin.find_path(
            source_ip,
            destination_ip
        )

        # --------------------------------------------------------
        # Calculate node impact
        # --------------------------------------------------------

        affected_nodes = []

        for ip in nodes:

            degree = twin.get_node_degree(
                ip
            )

            packet_count = nodes[ip].get(
                "packet_count",
                0
            )

            score = 20.0

            # Target receives highest direct impact
            if ip == destination_ip:

                score += 50.0

            # Source also receives some impact
            if ip == source_ip:

                score += 20.0

            # More connected nodes may have wider influence
            score += min(
                degree * 5.0,
                20.0
            )

            # Traffic significance
            if packet_count > 50:

                score += 10.0

            if packet_count > 200:

                score += 10.0

            score = min(
                score,
                100.0
            )

            if score >= 25.0:

                affected_nodes.append(
                    {
                        "ip": ip,
                        "impact_score": round(
                            score,
                            2
                        ),
                        "connectivity": degree,
                        "packet_count": packet_count
                    }
                )

        # --------------------------------------------------------
        # Highest impact first
        # --------------------------------------------------------

        affected_nodes.sort(
            key=lambda x: x["impact_score"],
            reverse=True
        )

        # --------------------------------------------------------
        # Overall impact
        # --------------------------------------------------------

        if affected_nodes:

            impact_score = max(
                item["impact_score"]
                for item in affected_nodes
            )

        else:

            impact_score = 0.0

        # --------------------------------------------------------
        # Impact level
        # --------------------------------------------------------

        if impact_score >= 80:

            impact_level = "HIGH"

        elif impact_score >= 60:

            impact_level = "MEDIUM"

        elif impact_score >= 40:

            impact_level = "LOW"

        else:

            impact_level = "MINIMAL"

        # --------------------------------------------------------
        # Simulation description
        # --------------------------------------------------------

        simulation_description = (
            f"Digital Twin simulated the potential impact "
            f"of a {attack_type} involving "
            f"{source_ip} and {destination_ip}. "
            f"The simulation analyzed the observed network "
            f"connectivity and identified potentially "
            f"affected nodes. The impact score is a relative "
            f"simulation score and is not a probability."
        )

        # --------------------------------------------------------
        # Result
        # --------------------------------------------------------

        result = {
            "incident_id": incident_id,
            "attack_type": attack_type,
            "source_ip": source_ip,
            "destination_ip": destination_ip,
            "impact_score": round(
                impact_score,
                2
            ),
            "impact_level": impact_level,
            "affected_nodes": affected_nodes,
            "impact_path": path,
            "simulation_description": (
                simulation_description
            ),
            "simulation_time": (
                datetime.now().isoformat()
            )
        }

        # --------------------------------------------------------
        # Store
        # --------------------------------------------------------

        self._store_result(
            result
        )

        return result

    # ============================================================
    # STORE RESULT
    # ============================================================

    def _store_result(
        self,
        result
    ):

        conn = None
        cursor = None

        try:

            conn = self.memory.connect()
            cursor = conn.cursor()

            affected_json = json.dumps(
                result["affected_nodes"]
            )

            path_json = json.dumps(
                result["impact_path"]
            )

            cursor.execute(
                """
                INSERT INTO DigitalTwinResults
                (
                    IncidentID,
                    AttackType,
                    SourceIP,
                    DestinationIP,
                    ImpactScore,
                    ImpactLevel,
                    AffectedNodes,
                    ImpactPath,
                    SimulationDescription
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                result["incident_id"],
                result["attack_type"],
                result["source_ip"],
                result["destination_ip"],
                result["impact_score"],
                result["impact_level"],
                affected_json,
                path_json,
                result["simulation_description"]
            )

            conn.commit()

            print(
                "[DIGITAL TWIN] "
                "Simulation result stored in SQL."
            )

        except Exception as e:

            print(
                "[DIGITAL TWIN] "
                f"Database storage error: {e}"
            )

        finally:

            if cursor is not None:

                cursor.close()

            if conn is not None:

                conn.close()

    # ============================================================
    # DISPLAY RESULT
    # ============================================================

    def display_result(
        self,
        result
    ):

        if not result:

            print(
                "[DIGITAL TWIN] No simulation result available."
            )

            return

        print()
        print(
            "=============================================="
        )
        print(
            "          DIGITAL TWIN SIMULATION"
        )
        print(
            "=============================================="
        )

        print(
            f"Incident ID       : "
            f"{result['incident_id']}"
        )

        print(
            f"Attack Type       : "
            f"{result['attack_type']}"
        )

        print(
            f"Source IP         : "
            f"{result['source_ip']}"
        )

        print(
            f"Destination IP    : "
            f"{result['destination_ip']}"
        )

        print(
            f"Impact Score      : "
            f"{result['impact_score']}"
        )

        print(
            f"Impact Level      : "
            f"{result['impact_level']}"
        )

        print()

        print(
            "Potential Impact Path:"
        )

        if result["impact_path"]:

            print(
                "  "
                + " -> ".join(
                    result["impact_path"]
                )
            )

        else:

            print(
                "  No directly observed path"
            )

        print()

        print(
            "Potentially Affected Nodes:"
        )

        if result["affected_nodes"]:

            for node in result["affected_nodes"]:

                print(
                    f"  {node['ip']} | "
                    f"Impact: {node['impact_score']} | "
                    f"Connectivity: "
                    f"{node['connectivity']} | "
                    f"Packets: "
                    f"{node['packet_count']}"
                )

        else:

            print(
                "  No nodes crossed the impact threshold."
            )

        print()

        print(
            result[
                "simulation_description"
            ]
        )

        if result.get("twin_result_id"):

            print()

            print(
                "SQL TwinResultID :",
                result["twin_result_id"]
            )

        print(
            "=============================================="
        )

        print()