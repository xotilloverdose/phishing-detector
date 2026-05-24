import requests
from bs4 import BeautifulSoup
from urllib.parse import urlparse

url = input("Enter website URL: ")

try:
    response = requests.get(url, timeout=5)

    html = response.text

    soup = BeautifulSoup(html, "html.parser")

    forms = soup.find_all("form")

    suspicious_score = 0

    print("\nScanning website...\n")

    # Rule 1 — HTTP instead of HTTPS
    if url.startswith("http://"):
        suspicious_score += 2
        print("[!] Website does not use HTTPS")

    # Rule 2 — IP address in URL
    domain = urlparse(url).netloc

    if any(char.isdigit() for char in domain):
        suspicious_score += 2
        print("[!] URL contains suspicious numeric pattern")

    # Rule 3 — Too many hyphens
    if domain.count("-") > 2:
        suspicious_score += 1
        print("[!] Too many hyphens in domain")

    # Rule 4 — Login form detection
    if forms:
        print(f"[+] Found {len(forms)} form(s)")

        password_fields = soup.find_all("input", {"type": "password"})

        if password_fields:
            suspicious_score += 1
            print("[!] Password input field detected")

    print("\n=== RESULT ===")

    if suspicious_score >= 4:
        print("🚨 HIGH RISK — Possible phishing website")

    elif suspicious_score >= 2:
        print("⚠ Suspicious website")

    else:
        print("✓ Website looks relatively safe")

except Exception as e:
    print("Error:", e)