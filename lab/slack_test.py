import os

import requests
from dotenv import load_dotenv

load_dotenv()
url = os.environ["SLACK_WEBHOOK_URL"]

payload = {"text": ":rotating_light: Test alert from the Authelia-BloodHound monitor (lab)"}
r = requests.post(url, json=payload, timeout=10)
print("status:", r.status_code, "| response:", r.text)