import socket

s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.connect(("localhost", 5000))

request = "GET /api/v1/feeds/download/delta_add.jsonl.gz HTTP/1.1\r\nHost: localhost:5000\r\nConnection: close\r\n\r\n"
s.sendall(request.encode())

response = b""
while True:
    data = s.recv(4096)
    if not data:
        break
    response += data

header_end = response.find(b"\r\n\r\n")
headers = response[:header_end]
body = response[header_end+4:]

print("RAW HEADERS:")
print(headers.decode("utf-8"))
print(f"RAW BODY SIZE: {len(body)}")
