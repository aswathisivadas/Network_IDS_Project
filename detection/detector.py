import json
import joblib

import config
import pandas as pd

from memory.memory import CollectiveMemory
from explainable_ai.xai import ExplainableAI


class Detector:

    def __init__(self):

        # ---------------------------------------------------------
        # MODEL
        # ---------------------------------------------------------

        self.model = joblib.load(
            config.MODEL_PATH
        )

        self.label_encoder = joblib.load(
            config.LABEL_ENCODER_PATH
        )

        self.feature_columns = joblib.load(
            config.FEATURE_COLUMNS_PATH
        )

        if len(self.feature_columns) != 26:

            raise ValueError(
                "Expected 26 model features, but found "
                f"{len(self.feature_columns)}"
            )

        expected_features = [

            "Flow Duration",
            "Tot Fwd Pkts",
            "Tot Bwd Pkts",
            "TotLen Fwd Pkts",
            "TotLen Bwd Pkts",
            "Flow Pkts/s",
            "Flow Byts/s",
            "Pkt Size Avg",
            "Pkt Len Mean",
            "Pkt Len Std",
            "Pkt Len Var",
            "Pkt Len Max",
            "Pkt Len Min",
            "SYN Flag Cnt",
            "ACK Flag Cnt",
            "FIN Flag Cnt",
            "RST Flag Cnt",
            "PSH Flag Cnt",
            "URG Flag Cnt",
            "Fwd Pkt Len Mean",
            "Bwd Pkt Len Mean",
            "Flow IAT Mean",
            "Flow IAT Std",
            "Flow IAT Max",
            "Flow IAT Min",
            "Fwd IAT Mean"
        ]

        if self.feature_columns != expected_features:

            raise ValueError(
                "Model feature columns do not match expected order."
            )

        # ---------------------------------------------------------
        # MEMORY + XAI
        # ---------------------------------------------------------

        self.memory = CollectiveMemory()

        self.xai = ExplainableAI()

        # ---------------------------------------------------------
        # CURRENT RESULT STATE
        # ---------------------------------------------------------

        self.last_memory = []
        self.last_features = None
        self.last_xai = None
        self.last_incident_id = None
        self.last_confidence = 0.0
        self.last_prediction = "Normal"

        # Runtime cache
        self.incident_ids = {}

    # =============================================================
    # FEATURES
    # =============================================================

    def build_features(self, flow):
        """Return the 26 model features for a flow, in model order."""

        feature_values = {

            "Flow Duration":
                flow.get_duration(),

            "Tot Fwd Pkts":
                flow.forward_packets,

            "Tot Bwd Pkts":
                flow.backward_packets,

            "TotLen Fwd Pkts":
                flow.forward_bytes,

            "TotLen Bwd Pkts":
                flow.backward_bytes,

            "Flow Pkts/s":
                flow.get_flow_packets_per_second(),

            "Flow Byts/s":
                flow.get_flow_bytes_per_second(),

            "Pkt Size Avg":
                flow.get_packet_size_average(),

            "Pkt Len Mean":
                flow.get_packet_length_mean(),

            "Pkt Len Std":
                flow.get_packet_length_std(),

            "Pkt Len Var":
                flow.get_packet_length_variance(),

            "Pkt Len Max":
                flow.get_packet_length_max(),

            "Pkt Len Min":
                flow.get_packet_length_min(),

            "SYN Flag Cnt":
                flow.syn_count,

            "ACK Flag Cnt":
                flow.ack_count,

            "FIN Flag Cnt":
                flow.fin_count,

            "RST Flag Cnt":
                flow.rst_count,

            "PSH Flag Cnt":
                flow.psh_count,

            "URG Flag Cnt":
                flow.urg_count,

            "Fwd Pkt Len Mean":
                flow.get_forward_packet_length_mean(),

            "Bwd Pkt Len Mean":
                flow.get_backward_packet_length_mean(),

            "Flow IAT Mean":
                flow.get_flow_iat_mean(),

            "Flow IAT Std":
                flow.get_flow_iat_std(),

            "Flow IAT Max":
                flow.get_flow_iat_max(),

            "Flow IAT Min":
                flow.get_flow_iat_min(),

            "Fwd IAT Mean":
                flow.get_forward_iat_mean()
        }

        features = [
            feature_values[column]
            for column in self.feature_columns
        ]

        return features

    # =============================================================
    # PREDICTION
    # =============================================================

    def predict(self, flow):

        self.last_incident_id = None
        self.last_xai = None
        self.last_memory = []
        self.last_confidence = 0.0

        # ---------------------------------------------------------
        # FEATURE VALUES
        # ---------------------------------------------------------

        features = self.build_features(flow)

        self.last_features = features

        X = pd.DataFrame(
            [features],
            columns=self.feature_columns
        )

        if X.shape[1] != 26:

            raise ValueError(
                "Detector generated "
                f"{X.shape[1]} features. Expected 26."
            )

        # ---------------------------------------------------------
        # MODEL
        #
        # IMPORTANT:
        # Use ONE LightGBM call instead of calling both
        # predict() and predict_proba().
        # ---------------------------------------------------------

        probabilities = self.model.predict_proba(X)[0]

        prediction_index = int(
            probabilities.argmax()
        )

        attack_type = str(
            self.label_encoder.inverse_transform(
                [prediction_index]
            )[0]
        )

        confidence = float(
            probabilities[prediction_index]
        )

        self.last_confidence = confidence
        self.last_prediction = attack_type

        # ---------------------------------------------------------
        # MEMORY
        # ---------------------------------------------------------

        try:

            self.last_memory = (
                self.memory.retrieve_memory(
                    attack_type
                )
            )

        except Exception as e:

            print(
                "[MEMORY] Retrieval warning:",
                e
            )

            self.last_memory = []

        # ---------------------------------------------------------
        # XAI
        # ---------------------------------------------------------

        if attack_type != "Normal":

            try:

                self.last_xai = (
                    self.xai.explain(
                        self.last_features,
                        prediction=attack_type
                    )
                )

                print(
                    "[XAI] Explanation generated for:",
                    attack_type
                )

            except Exception as e:

                print(
                    "[XAI ERROR]",
                    e
                )

                self.last_xai = None

        # ---------------------------------------------------------
        # INCIDENT
        # ---------------------------------------------------------

        if attack_type != "Normal":

            incident_key = (
                flow.forward_ip,
                flow.backward_ip,
                attack_type
            )

            # Runtime cache first
            if incident_key in self.incident_ids:

                incident_id = (
                    self.incident_ids[
                        incident_key
                    ]
                )

                self.last_incident_id = incident_id
                self.memory.touch_incident(incident_id)

                print(
                    "[COLLECTIVE MEMORY] "
                    "Reusing IncidentID:",
                    incident_id
                )

            else:

                try:

                    incident_id = (
                        self.memory.store_incident(
                            attack_type=attack_type,
                            source_ip=flow.forward_ip,
                            destination_ip=flow.backward_ip,
                            severity="High",
                            confidence=confidence,
                            description=(
                                f"{attack_type} detected "
                                "by LightGBM"
                            )
                        )
                    )

                    self.incident_ids[
                        incident_key
                    ] = incident_id

                    self.last_incident_id = (
                        incident_id
                    )

                    shap_json = None

                    if self.last_xai is not None:

                        shap_json = json.dumps(
                            self.last_xai
                        )

                    self.memory.store_detection_result(
                        incident_id=incident_id,
                        model_name="LightGBM",
                        prediction=attack_type,
                        confidence=confidence,
                        shap_explanation=shap_json
                    )

                    print(
                        "[COLLECTIVE MEMORY] "
                        "Incident stored/reused."
                    )

                except Exception as e:

                    print(
                        "[MEMORY] "
                        "Incident storage error:",
                        e
                    )

        # ---------------------------------------------------------
        # OUTPUT
        # ---------------------------------------------------------

        print(
            f"[DETECTOR] Prediction: "
            f"{attack_type}"
        )

        print(
            f"[DETECTOR] Confidence: "
            f"{confidence:.4f}"
        )

        return attack_type