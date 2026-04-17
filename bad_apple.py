import socket
import sys
import struct
import os
from pathlib import Path

IP_TRANSPARENT = 19
IP_RECVORIGDSTADDR = 20
IP_PKTINFO = 8

SOL_IP = socket.SOL_IP

HOST = '127.0.0.1'
PORT = 9678

PATH_TO_FRAMES = "bad-apple-ascii/frames-ascii/"
FRAME_NAME_FORMAT = "out{:04d}.jpg.txt"

def read_frame(frame):
    root_dir = Path(__file__).parent.resolve()
    ipath = os.path.join(root_dir, PATH_TO_FRAMES, FRAME_NAME_FORMAT.format(frame))
    with open(ipath, "rb") as fd:
        frame = fd.read()
        fl = len(frame)
        print(f"{ipath} {fl}")
        return frame


try:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        # Required for TPROXY
        s.setsockopt(SOL_IP, IP_TRANSPARENT, 1)

        # Receive original destination
        s.setsockopt(SOL_IP, IP_RECVORIGDSTADDR, 1)

        # Receive packet info (interface + local addr)
        s.setsockopt(SOL_IP, IP_PKTINFO, 1)

        s.bind((HOST, PORT))
        print(f"UDP server listening on {HOST}:{PORT}...")

        while True:
            data, ancdata, flags, addr = s.recvmsg(4096, 1024)

            if not data:
                continue

            original_dst = None
            pktinfo = None

            # Parse ancillary data
            for cmsg_level, cmsg_type, cmsg_data in ancdata:
                if cmsg_level == SOL_IP and cmsg_type == IP_RECVORIGDSTADDR:
                    family, port, ip = struct.unpack("!HH4s", cmsg_data[:8])
                    original_dst = (socket.inet_ntoa(ip), port)

                elif cmsg_level == SOL_IP and cmsg_type == IP_PKTINFO:
                    ifindex, spec_dst, addr_ip = struct.unpack("I4s4s", cmsg_data)
                    pktinfo = (ifindex, spec_dst, addr_ip)

            try:
                decoded = data.decode('utf-8')
            except UnicodeDecodeError:
                decoded = data.hex()

            print(f"Received from {addr}, original dst={original_dst}, data={decoded}")

            if not original_dst or not pktinfo:
                print("Missing control info, cannot reply correctly")
                continue

            ifindex, spec_dst, addr_ip = pktinfo

            # Build IP_PKTINFO for reply
            cmsg = [
                (
                    SOL_IP,
                    IP_PKTINFO,
                    struct.pack("I4s4s", ifindex, addr_ip, addr_ip)
                )
            ]

            try:
                requested_frame = int(original_dst[1])
                frame = read_frame(requested_frame)
            except Exception as e:
                print("Failed to retrieve frame.", e)
                continue

            #print(addr)
            # Send reply
#            s.sendmsg(
#                [b"Message received by server!"],
#                [frame],
#                cmsg,
#                0,
#                addr
#            )
            # Create a temporary socket bound to original destination
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as reply_sock:
                reply_sock.setsockopt(SOL_IP, IP_TRANSPARENT, 1)

                # Bind to original destination (IP + PORT)
                reply_sock.bind(original_dst)

                reply_sock.sendto(
                    #b"Message received by transparent server!",
                    frame,
                    addr
                )

except socket.error as e:
    print(f"Socket error: {e}")
    sys.exit(1)
except KeyboardInterrupt:
    print("Server stopped by user.")
