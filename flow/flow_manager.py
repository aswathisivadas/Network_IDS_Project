from datetime import datetime, timedelta
from collections import defaultdict
import json
import uuid

from flow.flow import Flow
from flow.flow_key import FlowKey
from features.feature_extractor import FeatureExtractor
from detection.detector import Detector

from digital_twin.network_twin import NetworkTwin
from digital_twin.impact_simulator import ImpactSimulator
from mitigation.mitigation import MitigationEngine

from firewall.enforcer import FirewallEnforcer
from firewall.rollback import FirewallRollback
from firewall.verifier import FirewallVerifier

class FlowManager:

    def __init__(self):

        self.flows = {}

        self.feature_extractor = FeatureExtractor()
        self.detector = Detector()

        self.digital_twin = NetworkTwin(
            self.detector.memory
        )

        self.impact_simulator = ImpactSimulator(
            self.detector.memory
        )

        self.mitigation_engine = MitigationEngine(
            self.detector.memory
        )

        # ---------------------------------------------------------
        # FIREWALL ENFORCEMENT (SIMULATION MODE)
        # ---------------------------------------------------------

        self.firewall = FirewallEnforcer(
            mode="simulation",
            rule_duration_seconds=300
        )

        self.firewall_rollback = FirewallRollback(
            self.firewall
        )

        self.firewall_verifier = FirewallVerifier(
            self.firewall
        )
        # ---------------------------------------------------------
        # DIGITAL TWIN RUNTIME CACHE
        # ---------------------------------------------------------

        self.simulated_incidents = set()

        # ---------------------------------------------------------
        # ML THROTTLING
        # ---------------------------------------------------------
        #
        # Feature extraction and LightGBM are expensive because
        # flow statistics operate on growing packet/IAT lists.
        #
        # Behavioural analysis still runs on EVERY packet.
        #
        # ML is executed:
        #   - on the first packet of a flow
        #   - every 10 packets afterwards
        #
        # State is maintained PER FLOW.
        # ---------------------------------------------------------

        self.ml_packet_interval = 10

        self.ml_state = {}

        # ---------------------------------------------------------
        # BEHAVIOURAL WINDOW
        # ---------------------------------------------------------

        self.behaviour_window = 10

        # ---------------------------------------------------------
        # PORT SCAN
        # ---------------------------------------------------------

        self.port_scan_threshold = 10

        self.port_scan_tracker = (
            defaultdict(list)
        )

        # ---------------------------------------------------------
        # CONNECTIONS
        # ---------------------------------------------------------

        self.connection_tracker = (
            defaultdict(list)
        )

        # ---------------------------------------------------------
        # DDOS
        # ---------------------------------------------------------

        self.ddos_tracker = (
            defaultdict(list)
        )

        # ---------------------------------------------------------
        # BRUTE FORCE
        # ---------------------------------------------------------

        self.service_tracker = (
            defaultdict(list)
        )

        # ---------------------------------------------------------
        # WEB ATTACK
        # ---------------------------------------------------------

        self.web_tracker = (
            defaultdict(list)
        )

        # ---------------------------------------------------------
        # BOTNET
        # ---------------------------------------------------------

        self.outbound_tracker = (
            defaultdict(list)
        )

        # ---------------------------------------------------------
        # INTERNAL
        # ---------------------------------------------------------

        self.internal_tracker = (
            defaultdict(list)
        )

        # ---------------------------------------------------------
        # BEHAVIOURAL INCIDENT CACHE
        # ---------------------------------------------------------

        self.behaviour_incidents = {}

        # ---------------------------------------------------------
        # SPECIAL DESTINATIONS
        # ---------------------------------------------------------

        self.special_destinations = {

            "224.0.0.251",
            "224.0.0.22",
            "224.0.0.252",
            "239.255.255.250",
            "255.255.255.255"
        }

    # =============================================================
    # IP HELPERS
    # =============================================================

    def _is_special_destination(self, ip):

        return (
            ip in self.special_destinations
        )

    def _is_private_ip(self, ip):

        try:

            parts = ip.split(".")

            if len(parts) != 4:
                return False

            first = int(parts[0])
            second = int(parts[1])

            return (
                first == 10
                or
                (
                    first == 172
                    and
                    16 <= second <= 31
                )
                or
                (
                    first == 192
                    and
                    second == 168
                )
            )

        except Exception:

            return False

    # =============================================================
    # TRACKER CLEANUP
    # =============================================================

    def _cleanup_tracker(
        self,
        tracker,
        key,
        now
    ):

        cutoff = (
            now -
            timedelta(
                seconds=self.behaviour_window
            )
        )

        tracker[key] = [

            item
            for item in tracker[key]

            if item["time"] >= cutoff
        ]

    # =============================================================
    # UPSERT FLOW RECORD
    # =============================================================

    def _upsert_flow_record(
        self,
        tracker,
        key,
        flow
    ):

        flow_id = str(
            flow.flow_key
        )

        # ---------------------------------------------------------
        # Existing flow
        # ---------------------------------------------------------

        for record in tracker[key]:

            if record.get("flow_id") == flow_id:

                record["time"] = datetime.now()

                record["packets"] = (
                    flow.packet_count
                )

                record["bytes"] = (
                    flow.total_bytes
                )

                record["syn"] = (
                    flow.syn_count
                )

                record["ack"] = (
                    flow.ack_count
                )

                record["rst"] = (
                    flow.rst_count
                )

                record["fin"] = (
                    flow.fin_count
                )

                return

        # ---------------------------------------------------------
        # New flow
        # ---------------------------------------------------------

        tracker[key].append({

            "time": datetime.now(),

            "flow_id": flow_id,

            "source": flow.forward_ip,

            "destination": flow.backward_ip,

            "port": flow.backward_port,

            "packets": flow.packet_count,

            "bytes": flow.total_bytes,

            "syn": flow.syn_count,

            "ack": flow.ack_count,

            "rst": flow.rst_count,

            "fin": flow.fin_count
        })

    # =============================================================
    # BEHAVIOURAL ANALYSIS
    # =============================================================

    def behavioural_analysis(
        self,
        flow,
        ml_prediction
    ):

        if getattr(flow, "is_reply", False):
            return ml_prediction, []

        now = datetime.now()

        source_ip = flow.forward_ip
        destination_ip = flow.backward_ip
        destination_port = flow.backward_port

        final_prediction = ml_prediction

        evidence = []

        # ---------------------------------------------------------
        # CONNECTION TRACKING
        # ---------------------------------------------------------

        connection_key = (
            source_ip,
            destination_ip
        )

        self._upsert_flow_record(
            self.connection_tracker,
            connection_key,
            flow
        )

        self._cleanup_tracker(
            self.connection_tracker,
            connection_key,
            now
        )

        connection_records = (
            self.connection_tracker[
                connection_key
            ]
        )

        connection_count = len(
            connection_records
        )

        # ---------------------------------------------------------
        # PORT SCAN
        # ---------------------------------------------------------

        port_scan_key = source_ip

        self._upsert_flow_record(
            self.port_scan_tracker,
            port_scan_key,
            flow
        )

        self._cleanup_tracker(
            self.port_scan_tracker,
            port_scan_key,
            now
        )

        port_records = (
            self.port_scan_tracker[
                port_scan_key
            ]
        )

        unique_ports = {

            record["port"]

            for record in port_records

            if record["port"] is not None
        }

        unique_targets = {

            record["destination"]

            for record in port_records
        }

        # ---------------------------------------------------------
        # SERVICE / BRUTE FORCE
        # ---------------------------------------------------------

        service_ports = {

            21,
            22,
            23,
            25,
            110,
            143,
            445,
            3389,
            5900
        }

        service_key = (
            source_ip,
            destination_ip,
            destination_port
        )

        if destination_port in service_ports:

            self._upsert_flow_record(
                self.service_tracker,
                service_key,
                flow
            )

            self._cleanup_tracker(
                self.service_tracker,
                service_key,
                now
            )

        service_records = (
            self.service_tracker[
                service_key
            ]
        )

        # ---------------------------------------------------------
        # WEB
        # ---------------------------------------------------------

        web_ports = {

            80,
            443,
            8080,
            8000,
            8443
        }

        web_key = (
            source_ip,
            destination_ip
        )

        if destination_port in web_ports:

            self._upsert_flow_record(
                self.web_tracker,
                web_key,
                flow
            )

            self._cleanup_tracker(
                self.web_tracker,
                web_key,
                now
            )

        web_records = (
            self.web_tracker[
                web_key
            ]
        )

        # ---------------------------------------------------------
        # BOTNET
        # ---------------------------------------------------------

        outbound_key = source_ip

        if (
            not self._is_special_destination(
                destination_ip
            )
            and
            not self._is_private_ip(
                destination_ip
            )
        ):

            self._upsert_flow_record(
                self.outbound_tracker,
                outbound_key,
                flow
            )

            self._cleanup_tracker(
                self.outbound_tracker,
                outbound_key,
                now
            )

        outbound_records = (
            self.outbound_tracker[
                outbound_key
            ]
        )

        unique_outbound_destinations = {

            record["destination"]

            for record in outbound_records
        }

        # ---------------------------------------------------------
        # INTERNAL
        # ---------------------------------------------------------

        internal_key = (
            source_ip,
            destination_ip
        )

        if (
            self._is_private_ip(source_ip)
            and
            self._is_private_ip(destination_ip)
            and
            source_ip != destination_ip
        ):

            self._upsert_flow_record(
                self.internal_tracker,
                internal_key,
                flow
            )

            self._cleanup_tracker(
                self.internal_tracker,
                internal_key,
                now
            )

        internal_records = (
            self.internal_tracker[
                internal_key
            ]
        )

        # ---------------------------------------------------------
        # DDOS
        # ---------------------------------------------------------

        ddos_key = destination_ip

        self._upsert_flow_record(
            self.ddos_tracker,
            ddos_key,
            flow
        )

        self._cleanup_tracker(
            self.ddos_tracker,
            ddos_key,
            now
        )

        ddos_records = (
            self.ddos_tracker[
                ddos_key
            ]
        )

        unique_sources = {

            record["source"]

            for record in ddos_records

            if record.get("source") is not None
        }

        aggregate_packets = sum(

            record.get(
                "packets",
                0
            )

            for record in ddos_records
        )

        # ---------------------------------------------------------
        # CURRENT FLOW RATE
        # ---------------------------------------------------------

        if flow.packet_count > 1:

            packet_rate = (
                flow.get_flow_packets_per_second()
            )

            byte_rate = (
                flow.get_flow_bytes_per_second()
            )

        else:

            packet_rate = 0.0
            byte_rate = 0.0

        # =========================================================
        # BEHAVIOURAL RULES
        # =========================================================

        # SYN-only flows from this source to this destination in the window
        # (a flood opens many flows that never complete a handshake)
        syn_only_flows = sum(
            1
            for record in connection_records
            if record.get("syn", 0) > 0 and record.get("ack", 0) == 0
        )

        if ml_prediction == "Normal":

            # -----------------------------------------------------
            # PORT SCAN
            # -----------------------------------------------------

            if (
                len(unique_ports) >= 10
                and
                len(unique_targets) >= 1
            ):

                final_prediction = "Port Scan"

                evidence.extend([

                    "Multiple destination ports observed",

                    (
                        f"{len(unique_ports)} unique ports "
                        "contacted within behavioural window"
                    ),

                    (
                        f"Targets contacted: "
                        f"{len(unique_targets)}"
                    )
                ])

            # -----------------------------------------------------
            # DOS
            # -----------------------------------------------------

            elif (
                packet_rate >= 100
                and
                (
                    connection_count >= 10
                    or
                    flow.packet_count >= 100
                )
            ):

                final_prediction = "DoS"

                evidence.extend([

                    "Very high packet transmission rate observed",

                    (
                        f"Packet rate: "
                        f"{packet_rate:.2f} packets/s"
                    ),

                    (
                        f"Packets in current flow: "
                        f"{flow.packet_count}"
                    ),

                    (
                        f"Active connections: "
                        f"{connection_count}"
                    )
                ])

            # -----------------------------------------------------
            # DDOS
            # -----------------------------------------------------

            elif (
                len(unique_sources) >= 3
                and
                aggregate_packets >= 30
            ):

                final_prediction = "DDoS"

                evidence.extend([

                    "Multiple source hosts targeting one destination",

                    (
                        f"Unique sources: "
                        f"{len(unique_sources)}"
                    ),

                    (
                        f"Aggregate packets: "
                        f"{aggregate_packets}"
                    )
                ])

            # -----------------------------------------------------
# SYN FLOOD (reported as DoS)
            # -----------------------------------------------------
            elif (
                syn_only_flows >= 30
                and
                len(unique_ports) <= 3
            ):
                final_prediction = "DoS"
                evidence.extend([
                    "SYN flood pattern: many half-open connections",
                    f"SYN-only flows in window: {syn_only_flows}",
                    f"Destination port: {destination_port}"
                ])
            # -----------------------------------------------------
            # BRUTE FORCE
            # -----------------------------------------------------
            elif (
                destination_port in service_ports
                and
                len(service_records) >= 8
            ):

                syn_attempts = sum(

                    1
                    for record in service_records

                    if record.get(
                        "syn",
                        0
                    ) > 0
                )

                rst_attempts = sum(

                    1
                    for record in service_records

                    if record.get(
                        "rst",
                        0
                    ) > 0
                )

                if (
                    syn_attempts >= 5
                    or
                    rst_attempts >= 5
                ):

                    final_prediction = "Brute Force"

                    evidence.extend([

                        (
                            "Repeated remote-service "
                            "connection attempts observed"
                        ),

                        (
                            f"Service port: "
                            f"{destination_port}"
                        ),

                        (
                            f"Connection attempts: "
                            f"{len(service_records)}"
                        ),

                        (
                            f"SYN attempts: "
                            f"{syn_attempts}"
                        ),

                        (
                            f"RST attempts: "
                            f"{rst_attempts}"
                        )
                    ])

            # -----------------------------------------------------
            # WEB ATTACK
            # -----------------------------------------------------

            elif (
                destination_port in web_ports
                and
                len(web_records) >= 10
            ):

                final_prediction = "Web Attack"

                evidence.extend([

                    "Repeated web-service requests observed",

                    (
                        f"Web flows: "
                        f"{len(web_records)}"
                    ),

                    (
                        f"Destination port: "
                        f"{destination_port}"
                    )
                ])

            # -----------------------------------------------------
            # BOTNET
            # -----------------------------------------------------

            elif (
                len(outbound_records) >= 10
                and
                len(
                    unique_outbound_destinations
                ) >= 3
            ):

                final_prediction = "Botnet"

                evidence.extend([

                    "Repeated outbound communication observed",

                    (
                        f"Outbound flows: "
                        f"{len(outbound_records)}"
                    ),

                    (
                        f"Unique external destinations: "
                        f"{len(unique_outbound_destinations)}"
                    )
                ])

            # -----------------------------------------------------
            # INFILTRATION
            # -----------------------------------------------------

            elif (
                self._is_private_ip(
                    source_ip
                )
                and
                self._is_private_ip(
                    destination_ip
                )
                and
                source_ip != destination_ip
                and
                len(internal_records) >= 3
            ):

                internal_ports = {

                    record["port"]

                    for record in internal_records

                    if record["port"] is not None
                }

                internal_syn = sum(

                    record.get(
                        "syn",
                        0
                    )

                    for record in internal_records
                )

                internal_rst = sum(

                    record.get(
                        "rst",
                        0
                    )

                    for record in internal_records
                )

                suspicious_service_access = (

                    len(internal_ports) >= 3
                    and
                    internal_syn >= 12
                )

                repeated_connection_failures = (
                    internal_rst >= 5
                )

                if (
                    suspicious_service_access
                    or
                    repeated_connection_failures
                ):

                    final_prediction = "Infiltration"

                    evidence.extend([

                        (
                            "Suspicious internal lateral "
                            "communication observed"
                        ),

                        (
                            f"Internal flows: "
                            f"{len(internal_records)}"
                        ),

                        (
                            f"Internal destination ports: "
                            f"{len(internal_ports)}"
                        ),

                        (
                            f"SYN activity: "
                            f"{internal_syn}"
                        ),

                        (
                            f"RST activity: "
                            f"{internal_rst}"
                        )
                    ])

        else:

            evidence.append(
                f"ML model classified traffic as "
                f"{ml_prediction}"
            )

        # =========================================================
        # DISPLAY
        # =========================================================

        print()
        print(
            "=============================================="
        )
        print(
            "          BEHAVIOURAL ANALYSIS"
        )
        print(
            "=============================================="
        )

        print(
            "ML Prediction :",
            ml_prediction
        )

        print(
            "Final Prediction:",
            final_prediction
        )

        print(
            "Source IP     :",
            source_ip
        )

        print(
            "Destination   :",
            destination_ip
        )

        print(
            "Source Port   :",
            flow.forward_port
        )

        print(
            "Destination Port:",
            flow.backward_port
        )

        print(
            "Current Flow Packets:",
            flow.packet_count
        )

        print(
            "Current Flow Bytes:",
            flow.total_bytes
        )

        if flow.packet_count > 1:

            print(
                "Packet Rate   :",
                round(
                    packet_rate,
                    2
                )
            )

            print(
                "Byte Rate     :",
                round(
                    byte_rate,
                    2
                )
            )

        else:

            print(
                "Packet Rate   : Not meaningful"
            )

            print(
                "Byte Rate     : Not meaningful"
            )

        print()
        print("Evidence:")

        if evidence:

            for item in evidence:

                print(
                    " -",
                    item
                )

        else:

            print(
                " - No additional behavioural evidence"
            )

        print(
            "=============================================="
        )

        return final_prediction, evidence

    # =============================================================
    # BEHAVIOURAL INCIDENT
    # =============================================================

    def _create_behavioural_incident(
        self,
        flow,
        attack_type,
        evidence
    ):

        incident_key = (
            flow.forward_ip,
            flow.backward_ip,
            attack_type
        )

        # ---------------------------------------------------------
        # RUNTIME CACHE
        # ---------------------------------------------------------

        if incident_key in self.behaviour_incidents:

            incident_id = (
                self.behaviour_incidents[
                    incident_key
                ]
            )

            self.detector.last_incident_id = (
                incident_id
            )
            self.detector.memory.touch_incident(incident_id)

            print(
                "[BEHAVIOUR] Existing incident reused:",
                incident_id
            )

            return incident_id

        # ---------------------------------------------------------
        # SQL CACHE
        # ---------------------------------------------------------

        try:

            existing = (
                self.detector.memory.get_existing_incident(
                    attack_type,
                    flow.forward_ip,
                    flow.backward_ip
                )
            )

            if existing is not None:

                self.behaviour_incidents[
                    incident_key
                ] = existing

                self.detector.last_incident_id = (
                    existing
                )
                self.detector.memory.touch_incident(existing)

                print(
                    "[BEHAVIOUR] "
                    "Existing SQL IncidentID reused:",
                    existing
                )

                return existing

        except Exception as e:

            print(
                "[MEMORY] "
                "Existing incident lookup warning:",
                e
            )

        # ---------------------------------------------------------
        # CREATE
        # ---------------------------------------------------------

        description = (
            f"{attack_type} detected by "
            "behavioural analysis"
        )

        if evidence:

            description += (
                ". " +
                " ".join(evidence)
            )

        try:

            incident_id = (
                self.detector.memory.store_incident(
                    attack_type=attack_type,
                    source_ip=flow.forward_ip,
                    destination_ip=flow.backward_ip,
                    severity="High",
                    confidence=0.95,  # rule-based detection (fixed value)
                    description=description
                )
            )

            self.behaviour_incidents[
                incident_key
            ] = incident_id

            self.detector.last_incident_id = (
                incident_id
            )

            print(
                "[BEHAVIOUR] IncidentID:",
                incident_id
            )

            return incident_id

        except Exception as e:

            print(
                "[MEMORY] "
                "Incident storage error:",
                e
            )

            # Generate a temporary incident ID
            # when SQL Server is unavailable.
            incident_id = f"RUNTIME-{uuid.uuid4().hex[:12]}"

            self.behaviour_incidents[
                incident_key
            ] = incident_id

            self.detector.last_incident_id = incident_id

            print(
                "[BEHAVIOUR] Runtime IncidentID:",
                incident_id
            )

            return incident_id

            return None

    # =============================================================
    # DIGITAL TWIN
    # =============================================================

    def run_digital_twin(
        self,
        incident_id,
        attack_type,
        source_ip,
        destination_ip
    ):

        if not incident_id:

            print(
                "[DIGITAL TWIN] "
                "No incident ID available."
            )

            return None

        # ---------------------------------------------------------
        # RUNTIME DUPLICATE CHECK
        # ---------------------------------------------------------

        if incident_id in self.simulated_incidents:

            print(
                "[DIGITAL TWIN] "
                f"Incident {incident_id} already simulated."
            )

            stored_result = (
                self.impact_simulator.get_stored_result(
                    incident_id
                )
            )

            if stored_result:

                self.impact_simulator.display_result(
                    stored_result
                )

            return stored_result

        # ---------------------------------------------------------
        # SQL DUPLICATE CHECK
        # ---------------------------------------------------------

        stored_result = (
            self.impact_simulator.get_stored_result(
                incident_id
            )
        )

        if stored_result:

            self.simulated_incidents.add(
                incident_id
            )

            print(
                "[DIGITAL TWIN] "
                "Existing SQL simulation reused."
            )

            self.impact_simulator.display_result(
                stored_result
            )

            return stored_result

        # ---------------------------------------------------------
        # NEW SIMULATION
        # ---------------------------------------------------------

        try:

            print()
            print(
                "================================================"
            )
            print(
                "             DIGITAL TWIN ACTIVATED"
            )
            print(
                "================================================"
            )

            print(
                "Incident ID :",
                incident_id
            )

            print(
                "Attack Type :",
                attack_type
            )

            print(
                "Source      :",
                source_ip
            )

            print(
                "Destination :",
                destination_ip
            )

            # -----------------------------------------------------
            # BUILD TWIN
            # -----------------------------------------------------

            nodes, edges = (
                self.digital_twin.build_from_packets()
            )

            print()
            print(
                "[DIGITAL TWIN] "
                "Network model constructed."
            )

            print(
                "[DIGITAL TWIN] Nodes :",
                len(nodes)
            )

            print(
                "[DIGITAL TWIN] Edges :",
                len(edges)
            )

            self.digital_twin.display()

            # -----------------------------------------------------
            # IMPACT SIMULATION
            # -----------------------------------------------------

            result = (
                self.impact_simulator.simulate(
                    self.digital_twin,
                    incident_id,
                    attack_type,
                    source_ip,
                    destination_ip
                )
            )

            self.impact_simulator.display_result(
                result
            )

            self.simulated_incidents.add(
                incident_id
            )

            print(
                "[DIGITAL TWIN] "
                "Impact simulation completed successfully."
            )

            return result

        except Exception as e:

            print(
                "[DIGITAL TWIN ERROR]",
                e
            )

            return None

    # =============================================================
    # PROCESS PACKET
    # =============================================================

    def process_packet(
        self,
        src_ip,
        dst_ip,
        protocol,
        src_port,
        dst_port,
        packet
    ):

        try:
            try:
                packet_length = int(packet.length)
            except Exception:
                packet_length = 0

            self.detector.memory.log_packet(
                src_ip,
                dst_ip,
                protocol,
                src_port,
                dst_port,
                packet_length
            )

            # -----------------------------------------------------
            # FLOW KEY
            # -----------------------------------------------------

            flow_key = FlowKey(
                src_ip,
                dst_ip,
                protocol,
                src_port,
                dst_port
            )

            # -----------------------------------------------------
            # NEW FLOW
            # -----------------------------------------------------

            is_new_flow = (
                flow_key not in self.flows
            )

            if is_new_flow:

                flow = Flow(
                    flow_key,
                    src_ip,
                    dst_ip,
                    packet
                )

                # A flow whose reverse direction already exists is a
                # RESPONSE (SYN-ACK, RST, echo reply...). Responses must
                # not be treated as the attacker's behaviour.
                flow.is_reply = FlowKey(
                    dst_ip,
                    src_ip,
                    protocol,
                    dst_port,
                    src_port
                ) in self.flows

                self.flows[
                    flow_key
                ] = flow

            else:

                flow = self.flows[
                    flow_key
                ]

                # -------------------------------------------------
                # Existing flows are updated.
                #
                # New flows are NOT updated again.
                #
                # This prevents first-packet double counting.
                # -------------------------------------------------

                flow.update(
                    src_ip,
                    packet
                )

            # =====================================================
            # ML STATE FOR THIS FLOW
            # =====================================================

            if flow_key not in self.ml_state:

                self.ml_state[
                    flow_key
                ] = {

                    "prediction": None,

                    "last_ml_packet": 0,

                    "confidence": 0.0,

                    "features": None
                }

            ml_state = self.ml_state[
                flow_key
            ]

            # =====================================================
            # DECIDE WHETHER ML SHOULD RUN
            # =====================================================

            run_ml = (

                is_new_flow

                or

                ml_state["prediction"] is None

                or

                (
                    flow.packet_count -
                    ml_state["last_ml_packet"]
                ) >= self.ml_packet_interval
            )

            # =====================================================
            # FEATURE EXTRACTION + ML
            # =====================================================

            if run_ml:

                # -------------------------------------------------
                # IMPORTANT:
                #
                # Feature extraction is now performed ONLY when
                # ML is actually scheduled.
                #
                # This prevents statistics.mean() and other
                # expensive operations from running for every
                # captured packet.
                # -------------------------------------------------

                features = (
                    self.feature_extractor.extract(
                        flow
                    )
                )

                # -------------------------------------------------
                # Detector.predict() receives the FLOW.
                #
                # The detector itself constructs the 26 model
                # features from the flow.
                # -------------------------------------------------

                prediction = (
                    self.detector.predict(
                        flow
                    )
                )

                ml_state["prediction"] = (
                    prediction
                )

                ml_state["last_ml_packet"] = (
                    flow.packet_count
                )

                ml_state["confidence"] = (
                    self.detector.last_confidence
                )

                ml_state["features"] = (
                    self.detector.last_features
                )

            else:

                # -------------------------------------------------
                # Reuse this flow's previous prediction.
                #
                # Do NOT use detector.last_prediction here because
                # another active flow may have updated it.
                # -------------------------------------------------

                prediction = (
                    ml_state["prediction"]
                )

                # Restore detector state for this flow so the
                # downstream XAI / incident / Digital Twin logic
                # uses the correct flow's ML state.

                self.detector.last_prediction = (
                    prediction
                )

                self.detector.last_confidence = (
                    ml_state["confidence"]
                )

                self.detector.last_features = (
                    ml_state["features"]
                )

                self.detector.last_xai = None
                self.detector.last_incident_id = None

            # =====================================================
            # BEHAVIOURAL ANALYSIS
            # =====================================================

            final_prediction, evidence = (
                self.behavioural_analysis(
                    flow,
                    prediction
                )
            )

            # =====================================================
            # BEHAVIOURAL OVERRIDE
            # =====================================================

            if (
                final_prediction != prediction
                and
                prediction == "Normal"
            ):

                print()
                print(
                    "[BEHAVIOUR] "
                    "ML classification overridden."
                )

                # -------------------------------------------------
                # XAI
                # -------------------------------------------------
                #
                # If behaviour detects an attack between ML
                # intervals, extract the CURRENT flow features once
                # so that XAI represents the current flow state.
                # -------------------------------------------------

                try:

                    current_features = (
                        self.detector.build_features(flow)
                    )

                    self.detector.last_features = (
                        current_features
                    )

                    self.detector.last_xai = (
                        self.detector.xai.explain(
                            current_features,
                            prediction=final_prediction
                        )
                    )

                except Exception as e:

                    print(
                        "[XAI ERROR]",
                        e
                    )

                    self.detector.last_xai = None

                # -------------------------------------------------
                # INCIDENT
                # -------------------------------------------------

                incident_id = (
                    self._create_behavioural_incident(
                        flow,
                        final_prediction,
                        evidence
                    )
                )

                # -------------------------------------------------
                # DETECTION RESULT
                # -------------------------------------------------

                if incident_id is not None:

                    shap_json = None

                    if (
                        self.detector.last_xai
                        is not None
                    ):

                        shap_json = json.dumps(
                            self.detector.last_xai
                        )

                    try:

                        self.detector.memory.store_detection_result(

                            incident_id=incident_id,

                            model_name=(
                                "Behavioural + LightGBM"
                            ),

                            prediction=final_prediction,

                            confidence=(
                                self.detector.last_confidence
                            ),

                            shap_explanation=shap_json
                        )

                        print(
                            "[DETECTION RESULTS] "
                            "Result stored/reused."
                        )

                    except Exception as e:

                        print(
                            "[MEMORY] "
                            "Detection result error:",
                            e
                        )

            # =====================================================
            # NORMAL
            # =====================================================

            if final_prediction == "Normal":

                print()
                print(
                    "========== FINAL AI RESULT =========="
                )

                print(
                    "Source IP       :",
                    flow.forward_ip
                )

                print(
                    "Destination IP  :",
                    flow.backward_ip
                )

                print(
                    "Prediction      :",
                    final_prediction
                )

                print(
                    "Detection Type  : ML"
                )

                print(
                    "====================================="
                )

                return final_prediction

            # =====================================================
            # SECURITY INCIDENT
            # =====================================================

            print()
            print(
                "================================================"
            )
            print(
                "             SECURITY INCIDENT"
            )
            print(
                "================================================"
            )

            print(
                "Attack Type :",
                final_prediction
            )

            print(
                "Source      :",
                flow.forward_ip
            )

            print(
                "Destination :",
                flow.backward_ip
            )

            print(
                "Source Port :",
                flow.forward_port
            )

            print(
                "Destination Port:",
                flow.backward_port
            )

            print(
                "Confidence  :",
                round(
                    self.detector.last_confidence,
                    4
                )
            )

            # -----------------------------------------------------
            # BEHAVIOURAL EVIDENCE
            # -----------------------------------------------------

            if evidence:

                print()
                print(
                    "---------- BEHAVIOURAL RESULT ----------"
                )

                for item in evidence:

                    print(
                        "•",
                        item
                    )

                print(
                    "----------------------------------------"
                )

            # -----------------------------------------------------
            # XAI
            # -----------------------------------------------------

            if self.detector.last_xai:

                print()
                print(
                    "---------- XAI AVAILABLE ----------"
                )

                xai_result = (
                    self.detector.last_xai
                )

                if isinstance(
                    xai_result,
                    dict
                ):

                    print(
                        "Prediction:",
                        xai_result.get(
                            "prediction",
                            final_prediction
                        )
                    )

                    contributions = (
                        xai_result.get(
                            "contributions",
                            []
                        )
                    )

                    for item in contributions[:5]:

                        print(
                            f'{item["feature"]}: '
                            f'{item["shap_value"]:.4f}'
                        )

                print(
                    "-----------------------------------"
                )

            # -----------------------------------------------------
            # COLLECTIVE MEMORY
            # -----------------------------------------------------

            try:

                memory = (
                    self.detector.memory.retrieve_memory(
                        final_prediction
                    )
                )

                print()
                print(
                    "---------- COLLECTIVE MEMORY ----------"
                )

                print(
                    "Related historical incidents:",
                    len(memory)
                )

                for item in memory:

                    print(item)

                print(
                    "---------------------------------------"
                )

            except Exception as e:

                print(
                    "[MEMORY] Retrieval error:",
                    e
                )

            # -----------------------------------------------------
            # DIGITAL TWIN
            # -----------------------------------------------------

            incident_id = (
                self.detector.last_incident_id
            )

            simulation_result = (
                self.run_digital_twin(
                    incident_id,
                    final_prediction,
                    flow.forward_ip,
                    flow.backward_ip
                )
            )

            # -----------------------------------------------------
            # STORE MITIGATION RECOMMENDATIONS
            # -----------------------------------------------------

            if incident_id and final_prediction != "Normal":

                self.mitigation_engine.apply(
                    incident_id,
                    final_prediction,
                    flow.forward_ip,
                    flow.backward_ip
                )

            # -----------------------------------------------------
            # FIREWALL ENFORCEMENT (SIMULATION MODE)
            # -----------------------------------------------------
            # This creates an in-memory simulated rule only.
            # It does not block real traffic on Windows, Kali, or GNS3.
            # Response flows are excluded from enforcement.
            # -----------------------------------------------------

            if (
                incident_id
                and final_prediction != "Normal"
                and not getattr(flow, "is_reply", False)
            ):

                try:

                    firewall_rule = self.firewall.apply_block(
                        source_ip=flow.forward_ip,
                        incident_id=incident_id,
                        reason=final_prediction
                    )

                    print()
                    print(
                        "---------- FIREWALL ENFORCEMENT ----------"
                    )
                    print("Mode       :", firewall_rule["mode"])
                    print("Action     :", firewall_rule["action"])
                    print("Source IP  :", firewall_rule["source_ip"])
                    print("Incident ID:", firewall_rule["incident_id"])
                    print("Status     :", firewall_rule["status"])

                    is_blocked = self.firewall_verifier.is_blocked(
                        flow.forward_ip
                    )

                    print(
                        "Verification:",
                        "PASSED" if is_blocked else "FAILED"
                    )
                    print(
                        "-------------------------------------------"
                    )

                except Exception as firewall_error:

                    print(
                        "[FIREWALL ERROR]",
                        type(firewall_error).__name__,
                        firewall_error
                    )

            elif getattr(flow, "is_reply", False):

                print(
                    "[FIREWALL] Response traffic excluded from blocking."
                )

            # =====================================================
            # FINAL RESULT
            # =====================================================

            print()
            print(
                "================================================"
            )
            print(
                "              FINAL AI RESULT"
            )
            print(
                "================================================"
            )

            print(
                "Source IP       :",
                flow.forward_ip
            )

            print(
                "Destination IP  :",
                flow.backward_ip
            )

            print(
                "Prediction      :",
                final_prediction
            )

            print(
                "Confidence      :",
                round(
                    self.detector.last_confidence,
                    4
                )
            )

            print(
                "IncidentID      :",
                incident_id
            )

            if prediction == final_prediction:

                print(
                    "Detection Type  : ML"
                )

            else:

                print(
                    "Detection Type  : "
                    "ML + Behavioural"
                )

            print(
                "Digital Twin    :",
                (
                    "Completed"
                    if simulation_result is not None
                    else "Not completed"
                )
            )

            print(
                "================================================"
            )

            return final_prediction

        except Exception as e:

            print()
            print(
                "========== FLOW MANAGER ERROR =========="
            )

            print(
                "Error Type :",
                type(e).__name__
            )

            print(
                "Error      :",
                e
            )

            print(
                "========================================"
            )

            return None