import socket

HOST = "192.168.43.1"
PORT = 8391
TIMEOUT = 5

data = b'\x27\x06admin\x00\x01$\xaa\xaf\xd1\x91ei\x0c|\x9b\x1f\xfdv\x02\xed\xc6\xcb\xe8\xf5\xb9\xbb\x15\x9f \xa3\xb3\xe0\x02@\xd8P\x01'

addr = (HOST, PORT)

connection = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
connection.settimeout(TIMEOUT)

try:
    connection.connect(addr)
    print("[+] Connected")

    # Send
    connection.send(data)
    print("[+] Sent:", len(data))
    print("[+] HEX:", data.hex(" "))

    # Receive
    response = bytearray(connection.recv(4096))

    if len(response) == 0:
        raise ConnectionError("Server closed connection")

    print("[+] Received:", len(response))
    print("[+] HEX:", response.hex(" "))

finally:
    connection.close()
