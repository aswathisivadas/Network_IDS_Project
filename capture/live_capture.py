from capture.packet_reader import PacketReader
from flow.flow_manager import FlowManager


def main():

    print("=" * 60)
    print("      AI-NwIDS - Live Network Traffic Analyzer")
    print("=" * 60)

    reader = PacketReader()
    flow_manager = FlowManager()

    import pyshark

    interfaces = pyshark.LiveCapture().interfaces

    print("\nAvailable Interfaces:\n")

    for i, iface in enumerate(interfaces):
        print(f"{i}. {iface}")

    choice = int(input("\nSelect Interface Number : "))

    capture = reader.start_capture(interfaces[choice])

    print("\nWaiting for packets...\n")

    for packet in capture.sniff_continuously():

        try:

            if not hasattr(packet, "ip"):
                continue

            src_ip = packet.ip.src
            dst_ip = packet.ip.dst

            if hasattr(packet, "tcp"):
                protocol = 6

            elif hasattr(packet, "udp"):
                protocol = 17

            elif hasattr(packet, "icmp"):
                protocol = 1

            else:
                protocol = 0

            print(
                f"Protocol = {protocol} "
                f"({type(protocol).__name__})"
            )

            src_port = 0
            dst_port = 0

            if hasattr(packet, "tcp"):
                src_port = int(packet.tcp.srcport)
                dst_port = int(packet.tcp.dstport)

            elif hasattr(packet, "udp"):
                src_port = int(packet.udp.srcport)
                dst_port = int(packet.udp.dstport)

            flow_manager.process_packet(
                src_ip,
                dst_ip,
                protocol,
                src_port,
                dst_port,
                packet
            )

        except AttributeError as e:

            print("\n========== PACKET ATTRIBUTE ERROR ==========")
            print("Error:", e)
            print("============================================\n")

            continue

        except Exception as e:

            print("\n========== LIVE CAPTURE ERROR ==========")
            print("Error Type :", type(e).__name__)
            print("Error      :", e)
            print("========================================\n")

            continue


if __name__ == "__main__":
    main()