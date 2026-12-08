import pyshark

import config


class PacketReader:
    def __init__(self):
        self.capture = None

    def start_capture(self, interface):
        """
        Start live packet capture using TShark.
        """

        self.capture = pyshark.LiveCapture(
            interface=interface,
            tshark_path=config.TSHARK_PATH
        )

        print(f"\nListening on interface: {interface}\n")

        return self.capture