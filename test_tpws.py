import socket, time
s = socket.socket()
s.connect(("127.0.0.1", 10809))
# SOCKS5 handshake
s.send(b"\x05\x01\x00")
print("SOCKS5 reply:", s.recv(2))
# Connect to some IP
s.send(b"\x05\x01\x00\x01\x01\x01\x01\x01\x01\xbb")
print("SOCKS5 connect reply:", s.recv(10))
# Send random bytes
s.send(b"RANDOM JUNK THAT IS NOT HTTP OR TLS")
time.sleep(1)
