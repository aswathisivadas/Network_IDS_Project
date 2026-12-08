import csv

import config


class FeatureExtractor:

    def __init__(
        self,
        output_file=config.FEATURE_EXPORT_FILE
    ):
        self.output_file = output_file

    def extract(self, flow):

        row = [
            flow.protocol,
            flow.get_duration(),
            flow.forward_packets,
            flow.backward_packets,
            flow.forward_bytes,
            flow.backward_bytes,
            flow.packets_per_second(),
            flow.bytes_per_second(),
            flow.avg_packet_size(),
            flow.avg_packet_size(),
            flow.std_packet_size(),
            flow.variance_packet_size(),
            flow.max_packet_size(),
            flow.min_packet_size(),
            flow.syn_count,
            flow.ack_count,
            flow.fin_count,
            flow.rst_count,
            flow.psh_count,
            flow.urg_count,
            flow.avg_forward_packet_size(),
            flow.avg_backward_packet_size(),
            flow.mean_iat(),
            flow.std_iat(),
            flow.max_iat(),
            flow.min_iat(),
            flow.fwd_iat_total(),
            flow.fwd_iat_mean(),
            flow.fwd_iat_std(),
            flow.fwd_iat_max(),
            flow.fwd_iat_min()
        ]

        with open(
            self.output_file,
            "a",
            newline=""
        ) as f:

            csv.writer(f).writerow(row)

        print(
            "Flow exported to flow_features.csv"
        )

        # Detector.predict() expects the Flow object.
        return flow