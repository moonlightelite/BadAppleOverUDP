import os
import socket
import struct
import asyncio
from pathlib import Path

IP_TRANSPARENT = 19
IP_RECVORIGDSTADDR = 20
IP_PKTINFO = 8

SOL_IP = socket.SOL_IP

HOST = "127.0.0.1"
PORT = 9678

PATH_TO_FRAMES = "bad-apple-ascii/frames-ascii/"
FRAME_NAME_FORMAT = "out{:04d}.jpg.txt"

# Reply socket cache
reply_sockets = {}
frames_cache = {}

def get_reply_socket(original_dst):
    """Return a reusable socket bound to original_dst (IP, port)"""
#    if original_dst in reply_sockets:
#        return reply_sockets[original_dst]

    ip, port = original_dst
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(SOL_IP, IP_TRANSPARENT, 1)
    s.bind((ip, port))
    s.setblocking(False)

#    reply_sockets[original_dst] = s
    print(f"[+] Created reply socket for {ip}:{port}", flush=True)
    return s

def read_frame(frame):
    if frame in frames_cache:
        return frames_cache[frame]

    frame_data = None
    root_dir = Path(__file__).parent.resolve()
    ipath = os.path.join(root_dir, PATH_TO_FRAMES, FRAME_NAME_FORMAT.format(frame))
    with open(ipath, "rb") as fd:
        frame_data = fd.read()
    frames_cache[frame] = frame_data
    fl = len(frame_data)
    print(f"{ipath} {fl}")

    return frame_data

def safe_print(addr, original_dst, data):
    try:
        decoded_data = data.decode("utf-8")
    except UnicodeDecodeError:
        decoded_data = data.hex()

    decoded_data = decoded_data.replace("\x00", "\\x00")

    try:
        print(
            f"Received from {addr}, original dst={original_dst}, data={decoded_data}",
            flush=True,
        )
    except Exception:
        try:
            print(
                f"Received from {addr}, original dst={original_dst}, data={data.hex()}",
                flush=True,
            )
        except Exception:
            pass


async def send_reply(original_dst, addr):
    frame = None
    try:
        requested_frame = int(original_dst[1])
        frame = read_frame(requested_frame)
    except Exception as e:
        print("Failed to retrieve frame.", e)
        return

    reply_sock = get_reply_socket(original_dst)
    try:
        await asyncio.get_running_loop().sock_sendto(
            reply_sock, frame, addr)
    except Exception:
        pass


def handle_packet(sock, loop):
    try:
        data, ancdata, flags, addr = sock.recvmsg(4096, 1024)
    except BlockingIOError:
        return

    if not data:
        return

    original_dst = None

    for cmsg_level, cmsg_type, cmsg_data in ancdata:
        if cmsg_level == SOL_IP and cmsg_type == IP_RECVORIGDSTADDR:
            family, port, ip = struct.unpack("!HH4s", cmsg_data[:8])
            original_dst = (socket.inet_ntoa(ip), port)

    if not original_dst:
        return

    safe_print(addr, original_dst, data)

    asyncio.create_task(send_reply(original_dst, addr))


async def main():
    loop = asyncio.get_running_loop()

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(SOL_IP, IP_TRANSPARENT, 1)
    sock.setsockopt(SOL_IP, IP_RECVORIGDSTADDR, 1)
    sock.setsockopt(SOL_IP, IP_PKTINFO, 1)

    sock.bind((HOST, PORT))
    sock.setblocking(False)

    print(f"UDP transparent server listening on {HOST}:{PORT}...", flush=True)

    loop.add_reader(sock.fileno(), handle_packet, sock, loop)

    await asyncio.Event().wait()  # run forever


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("Server stopped", flush=True)
