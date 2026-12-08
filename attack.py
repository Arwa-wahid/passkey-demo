"""Replays the captured demo password against the local bank only."""
import requests

r = requests.post("http://127.0.0.1:3100/login",
                  data={"username": "web", "password": "test"},
                  allow_redirects=False)
print(r.status_code, "ATTACK SUCCEEDED" if r.status_code == 302 else "ATTACK BLOCKED: " + r.text)
