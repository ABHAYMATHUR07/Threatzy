import socket

def test_request(accept_encoding):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.connect(("localhost", 5000))
    request = f"GET /api/v1/feeds/download/delta_add.jsonl.gz HTTP/1.1\r\nHost: localhost:5000\r\nConnection: close\r\nAccept-Encoding: {accept_encoding}\r\n\r\n"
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
    print(f"--- Accept-Encoding: {accept_encoding} ---")
    for line in headers.decode("utf-8").split("\r\n"):
        if line.startswith("Content-Length:") or line.startswith("Content-Encoding:"):
            print(line)
    print(f"RAW BODY SIZE: {len(body)}")
    print()

test_request("identity")
test_request("gzip, deflate")
test_request("gzip")
