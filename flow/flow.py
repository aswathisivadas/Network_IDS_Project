from datetime import datetime

def _packet_time(packet):
    """Time the packet was captured on the wire (falls back to now)."""
    try:
        return packet.sniff_time
    except Exception:
        return datetime.now()
import statistics


class Flow:

    def __init__(self, flow_key, src_ip, dst_ip, packet):

        self.flow_key = flow_key

        # ---------------------------------------------------------
        # FLOW ENDPOINTS
        # ---------------------------------------------------------

        self.forward_ip = src_ip
        self.backward_ip = dst_ip

        self.forward_port = flow_key.src_port
        self.backward_port = flow_key.dst_port

        self.protocol = flow_key.protocol

        # ---------------------------------------------------------
        # TIME
        # ---------------------------------------------------------

        self.start_time = _packet_time(packet)
        self.last_seen = self.start_time

        # ---------------------------------------------------------
        # PACKETS
        # ---------------------------------------------------------

        self.packet_count = 1

        self.forward_packets = 1
        self.backward_packets = 0

        # ---------------------------------------------------------
        # BYTES
        # ---------------------------------------------------------

        packet_length = len(packet)

        self.forward_bytes = packet_length
        self.backward_bytes = 0
        self.total_bytes = packet_length

        # ---------------------------------------------------------
        # PACKET SIZE
        # ---------------------------------------------------------

        self.packet_sizes = [
            packet_length
        ]

        # ---------------------------------------------------------
        # IAT
        # ---------------------------------------------------------

        self.iat = []
        self.fwd_iat = []

        self.last_forward_time = self.start_time

        # ---------------------------------------------------------
        # TCP FLAGS
        # ---------------------------------------------------------

        self.syn_count = 0
        self.ack_count = 0
        self.fin_count = 0
        self.rst_count = 0
        self.psh_count = 0
        self.urg_count = 0

        self.update_flags(packet)

    # =============================================================
    # UPDATE FLOW
    # =============================================================

    def update(self, src_ip, packet):

        now = _packet_time(packet)

        # ---------------------------------------------------------
        # INTER-ARRIVAL TIME
        # ---------------------------------------------------------

        self.iat.append(
            max(
                (now - self.last_seen).total_seconds(),
                0.0
            )
        )

        self.last_seen = now

        # ---------------------------------------------------------
        # PACKET SIZE
        # ---------------------------------------------------------

        size = len(packet)

        self.packet_count += 1
        self.total_bytes += size

        self.packet_sizes.append(size)

        # ---------------------------------------------------------
        # DIRECTION
        # ---------------------------------------------------------

        if src_ip == self.forward_ip:

            self.forward_packets += 1
            self.forward_bytes += size

            self.fwd_iat.append(
                max(
                    (
                        now -
                        self.last_forward_time
                    ).total_seconds(),
                    0.0
                )
            )

            self.last_forward_time = now

        else:

            self.backward_packets += 1
            self.backward_bytes += size

        # ---------------------------------------------------------
        # FLAGS
        # ---------------------------------------------------------

        self.update_flags(packet)

    # =============================================================
    # TCP FLAGS
    # =============================================================

    def update_flags(self, packet):

        try:

            if not hasattr(packet, "tcp"):
                return

            flags = int(
                packet.tcp.flags,
                16
            )

            self.fin_count += int(bool(flags & 0x01))
            self.syn_count += int(bool(flags & 0x02))
            self.rst_count += int(bool(flags & 0x04))
            self.psh_count += int(bool(flags & 0x08))
            self.ack_count += int(bool(flags & 0x10))
            self.urg_count += int(bool(flags & 0x20))

        except Exception:
            pass

    # =============================================================
    # DISPLAY
    # =============================================================

    def display(self):

        print()
        print("================ FLOW =================")

        print(
            f"Source IP           : {self.forward_ip}"
        )

        print(
            f"Source Port         : {self.forward_port}"
        )

        print(
            f"Destination IP      : {self.backward_ip}"
        )

        print(
            f"Destination Port    : {self.backward_port}"
        )

        print(
            f"Protocol            : {self.protocol}"
        )

        print(
            f"Flow Duration       : "
            f"{self.get_duration():.2f} sec"
        )

        print(
            f"Packets             : "
            f"{self.packet_count}"
        )

        print(
            f"Forward Packets     : "
            f"{self.forward_packets}"
        )

        print(
            f"Backward Packets    : "
            f"{self.backward_packets}"
        )

        print(
            f"Total Bytes         : "
            f"{self.total_bytes}"
        )

        print(
            f"Forward Bytes       : "
            f"{self.forward_bytes}"
        )

        print(
            f"Backward Bytes      : "
            f"{self.backward_bytes}"
        )

        print(
            f"Average Packet Size : "
            f"{self.avg_packet_size():.2f}"
        )

        print(
            f"SYN Flags           : "
            f"{self.syn_count}"
        )

        print(
            f"ACK Flags           : "
            f"{self.ack_count}"
        )

        print("=======================================\n")

    # =============================================================
    # BASIC FEATURES
    # =============================================================

    def get_duration(self):

        return max(
            (
                self.last_seen -
                self.start_time
            ).total_seconds(),
            0.001
        )

    def packets_per_second(self):

        return (
            self.packet_count /
            self.get_duration()
        )

    def bytes_per_second(self):

        return (
            self.total_bytes /
            self.get_duration()
        )

    def get_flow_packets_per_second(self):

        return self.packets_per_second()

    def get_flow_bytes_per_second(self):

        return self.bytes_per_second()

    # =============================================================
    # PACKET SIZE FEATURES
    # =============================================================

    def avg_packet_size(self):

        if not self.packet_sizes:
            return 0.0

        return (
            self.total_bytes /
            self.packet_count
        )

    def get_packet_size_average(self):

        return self.avg_packet_size()

    def max_packet_size(self):

        return (
            max(self.packet_sizes)
            if self.packet_sizes
            else 0.0
        )

    def get_packet_length_max(self):

        return self.max_packet_size()

    def min_packet_size(self):

        return (
            min(self.packet_sizes)
            if self.packet_sizes
            else 0.0
        )

    def get_packet_length_min(self):

        return self.min_packet_size()

    def std_packet_size(self):

        if len(self.packet_sizes) < 2:
            return 0.0

        try:

            return statistics.stdev(
                self.packet_sizes
            )

        except Exception:

            return 0.0

    def get_packet_length_std(self):

        return self.std_packet_size()

    def variance_packet_size(self):

        if len(self.packet_sizes) < 2:
            return 0.0

        try:

            return statistics.variance(
                self.packet_sizes
            )

        except Exception:

            return 0.0

    def get_packet_length_variance(self):

        return self.variance_packet_size()

    def get_packet_length_mean(self):

        return self.avg_packet_size()

    # =============================================================
    # FORWARD / BACKWARD
    # =============================================================

    def avg_forward_packet_size(self):

        if self.forward_packets <= 0:
            return 0.0

        return (
            self.forward_bytes /
            self.forward_packets
        )

    def get_forward_packet_length_mean(self):

        return self.avg_forward_packet_size()

    def avg_backward_packet_size(self):

        if self.backward_packets <= 0:
            return 0.0

        return (
            self.backward_bytes /
            self.backward_packets
        )

    def get_backward_packet_length_mean(self):

        return self.avg_backward_packet_size()

    # =============================================================
    # STATISTICS HELPERS
    # =============================================================

    def _mean(self, values):

        if not values:
            return 0.0

        try:
            return statistics.mean(values)
        except Exception:
            return 0.0

    def _std(self, values):

        if len(values) < 2:
            return 0.0

        try:
            return statistics.stdev(values)
        except Exception:
            return 0.0

    def _max(self, values):

        return (
            max(values)
            if values
            else 0.0
        )

    def _min(self, values):

        return (
            min(values)
            if values
            else 0.0
        )

    # =============================================================
    # FLOW IAT
    # =============================================================

    def mean_iat(self):

        return self._mean(self.iat)

    def get_flow_iat_mean(self):

        return self.mean_iat()

    def std_iat(self):

        return self._std(self.iat)

    def get_flow_iat_std(self):

        return self.std_iat()

    def max_iat(self):

        return self._max(self.iat)

    def get_flow_iat_max(self):

        return self.max_iat()

    def min_iat(self):

        return self._min(self.iat)

    def get_flow_iat_min(self):

        return self.min_iat()

    # =============================================================
    # FORWARD IAT
    # =============================================================

    def fwd_iat_total(self):

        return sum(self.fwd_iat)

    def fwd_iat_mean(self):

        return self._mean(self.fwd_iat)

    def get_forward_iat_mean(self):

        return self.fwd_iat_mean()

    def fwd_iat_std(self):

        return self._std(self.fwd_iat)

    def fwd_iat_max(self):

        return self._max(self.fwd_iat)

    def fwd_iat_min(self):

        return self._min(self.fwd_iat)