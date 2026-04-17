import sys
import socket
import time

address = sys.argv[1]
port = int(sys.argv[2])

server = (address, port)

with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
    s.bind(('', 0))
    s.settimeout(2)
    dest_ip, dest_port = s.getsockname()

    s.sendto(b"test message", server)

    try:
        data, addr = s.recvfrom(4096)
        source_ip = addr[0]
        source_port = addr[1]
        #print(f"Received packet from Source IP: {source_ip}, Source Port: {source_port}")
        #print(f"Received packet from Dest IP: {dest_ip}, Dest Port: {dest_port}")
        print(data.decode('ascii'))
    except socket.timeout:
        #print("No reply received")
        pass
