class FlowKey:

    def __init__(self, src_ip, dst_ip, protocol, src_port, dst_port):

        self.src_ip = src_ip
        self.dst_ip = dst_ip
        self.protocol = protocol
        self.src_port = src_port
        self.dst_port = dst_port

    def __hash__(self):
        return hash((
            self.src_ip,
            self.dst_ip,
            self.protocol,
            self.src_port,
            self.dst_port
        ))

    def __eq__(self, other):

        return (
            self.src_ip == other.src_ip and
            self.dst_ip == other.dst_ip and
            self.protocol == other.protocol and
            self.src_port == other.src_port and
            self.dst_port == other.dst_port
        )

    def __str__(self):

        return (
            f"{self.src_ip}:{self.src_port} -> "
            f"{self.dst_ip}:{self.dst_port} "
            f"({self.protocol})"
        )