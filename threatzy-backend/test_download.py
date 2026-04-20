import requests
import json

url = "http://localhost:5000/api/v1/feeds/download/delta_add.jsonl.gz"
response = requests.get(url, stream=True)

with open("test_output.txt", "w") as f:
    f.write("Headers: " + json.dumps(dict(response.headers)) + "\n")
    
    total = 0
    for chunk in response.iter_content(chunk_size=8192):
        total += len(chunk)
    
    f.write(f"Downloaded {total} bytes\n")
