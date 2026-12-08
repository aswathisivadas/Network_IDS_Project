import time

import pyodbc

import config


class CollectiveMemory:

    def __init__(self):

        self.connection_string = config.connection_string()
        self._last_touch = {}      # incident_id -> time of last update
        self._touch_warned = False
        self._packet_buffer = []
        self._last_flush = time.monotonic()

    # =============================================================
    # DATABASE CONNECTION
    # =============================================================

    def connect(self):

        return pyodbc.connect(
            self.connection_string,
            timeout=config.DB_TIMEOUT
        )

    # =============================================================
    # STORE PACKET
    # =============================================================

    def store_packet(
        self,
        source_ip,
        destination_ip,
        protocol,
        source_port,
        destination_port,
        packet_length
    ):

        conn = None
        cursor = None

        try:

            conn = self.connect()
            cursor = conn.cursor()

            cursor.execute(
                """
                INSERT INTO Packets
                (
                    SourceIP,
                    DestinationIP,
                    Protocol,
                    SourcePort,
                    DestinationPort,
                    PacketLength
                )
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                source_ip,
                destination_ip,
                protocol,
                source_port,
                destination_port,
                packet_length
            )

            conn.commit()

        finally:

            if cursor is not None:
                cursor.close()

            if conn is not None:
                conn.close()

    # =============================================================
    # FIND EXISTING INCIDENT
    # =============================================================

    def get_existing_incident(
        self,
        attack_type,
        source_ip,
        destination_ip
    ):

        conn = None
        cursor = None

        try:

            conn = self.connect()
            cursor = conn.cursor()

            cursor.execute(
                """
                SELECT TOP 1 IncidentID
                FROM Incidents
                WHERE AttackType = ?
                  AND SourceIP = ?
                  AND DestinationIP = ?
                ORDER BY Timestamp DESC
                """,
                attack_type,
                source_ip,
                destination_ip
            )

            row = cursor.fetchone()

            if row is None:
                return None

            return row[0]

        except Exception as e:

            print(
                "[MEMORY] Existing incident lookup error:",
                e
            )

            return None

        finally:

            if cursor is not None:
                cursor.close()

            if conn is not None:
                conn.close()

    # =============================================================
    # STORE INCIDENT
    # =============================================================

    def store_incident(
        self,
        attack_type,
        source_ip,
        destination_ip,
        severity,
        confidence,
        description
    ):

        # ---------------------------------------------------------
        # FIRST CHECK SQL
        # ---------------------------------------------------------

        existing = self.get_existing_incident(
            attack_type,
            source_ip,
            destination_ip
        )

        if existing is not None:

            print(
                "[COLLECTIVE MEMORY] "
                f"Existing IncidentID reused: {existing}"
            )

            return existing

        conn = None
        cursor = None

        try:

            conn = self.connect()
            cursor = conn.cursor()

            cursor.execute(
                """
                INSERT INTO Incidents
                (
                    AttackType,
                    SourceIP,
                    DestinationIP,
                    Severity,
                    Confidence,
                    Description
                )
                OUTPUT INSERTED.IncidentID
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                attack_type,
                source_ip,
                destination_ip,
                severity,
                confidence,
                description
            )

            incident_id = cursor.fetchone()[0]

            conn.commit()

            return incident_id

        finally:

            if cursor is not None:
                cursor.close()

            if conn is not None:
                conn.close()

        def log_packet(self, source_ip, destination_ip, protocol,
                      source_port, destination_port, packet_length):
            """Buffer a packet and write to SQL in batches (not one call per packet)."""
            self._packet_buffer.append((
               source_ip, destination_ip, protocol,
               source_port, destination_port, packet_length
            ))

            if (len(self._packet_buffer) >= 50
                    or time.monotonic() - self._last_flush >= 2.0):
                self.flush_packets()

        def flush_packets(self):
            if not self._packet_buffer:
                return
        
            rows, self._packet_buffer = self._packet_buffer, []
            self._last_flush = time.monotonic()
        
            conn = None
            cursor = None
        
            try:
                conn = self.connect()
                cursor = conn.cursor()
                cursor.fast_executemany = True
                cursor.executemany(
                    "INSERT INTO Packets "
                    "(SourceIP, DestinationIP, Protocol, SourcePort, "
                    "DestinationPort, PacketLength) VALUES (?, ?, ?, ?, ?, ?)",
                        rows
                )
                conn.commit()
            except Exception as e:
                print("[MEMORY] packet log warning:", e)
            finally:
                if cursor is not None:
                    cursor.close()
                if conn is not None:
                    conn.close()

    # =============================================================
    # TOUCH INCIDENT (mark an existing incident as seen again)
    # =============================================================

    def touch_incident(self, incident_id, min_interval=3.0):
        """Update LastSeen/HitCount so the dashboard shows ongoing attacks.

        Throttled (once per 3 s per incident) so it never adds a database
        call per packet. Needs the columns added by db/schema.sql; if they
        are missing it warns once and carries on.
        """
        if not incident_id:
            return

        now = time.monotonic()

        if now - self._last_touch.get(incident_id, -1e9) < min_interval:
            return

        self._last_touch[incident_id] = now

        conn = None
        cursor = None

        try:

            conn = self.connect()
            cursor = conn.cursor()

            cursor.execute(
                "UPDATE Incidents "
                "SET LastSeen = SYSDATETIME(), "
                "    HitCount = ISNULL(HitCount, 1) + 1 "
                "WHERE IncidentID = ?",
                incident_id
            )

            conn.commit()

        except Exception as e:

            if not self._touch_warned:
                self._touch_warned = True
                print(
                    "[MEMORY] LastSeen/HitCount update failed "
                    "(run db/schema.sql):",
                    e
                )

        finally:

            if cursor is not None:
                cursor.close()

            if conn is not None:
                conn.close()

    # =============================================================
    # STORE DETECTION RESULT
    # =============================================================

    def store_detection_result(
        self,
        incident_id,
        model_name,
        prediction,
        confidence,
        shap_explanation=None
    ):

        conn = None
        cursor = None

        try:

            conn = self.connect()
            cursor = conn.cursor()

            # -----------------------------------------------------
            # Avoid duplicate detection results
            # -----------------------------------------------------

            cursor.execute(
                """
                SELECT TOP 1 1
                FROM DetectionResults
                WHERE IncidentID = ?
                  AND Prediction = ?
                """,
                incident_id,
                prediction
            )

            existing = cursor.fetchone()

            if existing is not None:

                return

            cursor.execute(
                """
                INSERT INTO DetectionResults
                (
                    IncidentID,
                    ModelName,
                    Prediction,
                    Confidence,
                    ShapExplanation
                )
                VALUES (?, ?, ?, ?, ?)
                """,
                incident_id,
                model_name,
                prediction,
                confidence,
                shap_explanation
            )

            conn.commit()

        finally:

            if cursor is not None:
                cursor.close()

            if conn is not None:
                conn.close()

    # =============================================================
    # UPDATE SHAP
    # =============================================================

    def update_shap_explanation(
        self,
        incident_id,
        shap_explanation
    ):

        conn = None
        cursor = None

        try:

            conn = self.connect()
            cursor = conn.cursor()

            cursor.execute(
                """
                UPDATE DetectionResults
                SET ShapExplanation = ?
                WHERE IncidentID = ?
                """,
                shap_explanation,
                incident_id
            )

            conn.commit()

        finally:

            if cursor is not None:
                cursor.close()

            if conn is not None:
                conn.close()

    # =============================================================
    # RETRIEVE COLLECTIVE MEMORY
    # =============================================================

    def retrieve_memory(
        self,
        attack_type
    ):

        conn = None
        cursor = None

        try:

            conn = self.connect()
            cursor = conn.cursor()

            cursor.execute(
                """
                SELECT TOP 5
                    i.AttackType,
                    i.Severity,
                    i.Confidence,
                    i.Description,
                    p.PatternDescription,
                    p.KeyFeatures,
                    p.OccurrenceCount
                FROM Incidents i
                LEFT JOIN AttackPatterns p
                    ON i.AttackType = p.AttackType
                WHERE i.AttackType = ?
                ORDER BY i.Timestamp DESC
                """,
                attack_type
            )

            return cursor.fetchall()

        finally:

            if cursor is not None:
                cursor.close()

            if conn is not None:
                conn.close()

    # =============================================================
    # RETRIEVE DIGITAL TWIN RESULTS
    # =============================================================

    def retrieve_digital_twin(
        self,
        incident_id
    ):

        conn = None
        cursor = None

        try:

            conn = self.connect()
            cursor = conn.cursor()

            cursor.execute(
                """
                SELECT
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
                ORDER BY SimulationTime DESC
                """,
                incident_id
            )

            return cursor.fetchall()

        finally:

            if cursor is not None:
                cursor.close()

            if conn is not None:
                conn.close()


# =============================================================
# TEST
# =============================================================

if __name__ == "__main__":

    memory = CollectiveMemory()

    print(
        "Testing Collective Memory..."
    )

    results = memory.retrieve_memory(
        "DDoS"
    )

    for row in results:

        print(
            "\nAttack Type:",
            row.AttackType
        )

        print(
            "Severity:",
            row.Severity
        )

        print(
            "Confidence:",
            row.Confidence
        )

        print(
            "Description:",
            row.Description
        )

        print(
            "Past Pattern:",
            row.PatternDescription
        )

        print(
            "Key Features:",
            row.KeyFeatures
        )

        print(
            "Previous Occurrences:",
            row.OccurrenceCount
        )
    # ---------------- live packet logging (batched) ----------------
def _log_packet(self, source_ip, destination_ip, protocol,
                source_port, destination_port, packet_length):
    buffer = self.__dict__.setdefault("_packet_buffer", [])
    buffer.append((source_ip, destination_ip, protocol,
                   source_port, destination_port, packet_length))
    last = self.__dict__.setdefault("_last_flush", time.monotonic())

    if len(buffer) >= 50 or time.monotonic() - last >= 2.0:
        self.flush_packets()


def _flush_packets(self):
    rows = self.__dict__.get("_packet_buffer") or []
    if not rows:
        return

    self._packet_buffer = []
    self._last_flush = time.monotonic()

    conn = None
    cursor = None

    try:
        conn = self.connect()
        cursor = conn.cursor()
        cursor.fast_executemany = True
        cursor.executemany(
            "INSERT INTO Packets "
            "(SourceIP, DestinationIP, Protocol, SourcePort, "
            "DestinationPort, PacketLength) VALUES (?, ?, ?, ?, ?, ?)",
            rows
        )
        conn.commit()
    except Exception as e:
        print("[MEMORY] packet log warning:", e)
    finally:
        if cursor is not None:
            cursor.close()
        if conn is not None:
            conn.close()


CollectiveMemory.log_packet = _log_packet
CollectiveMemory.flush_packets = _flush_packets