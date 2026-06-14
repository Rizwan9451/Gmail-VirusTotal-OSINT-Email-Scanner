import os
import re
import base64
import requests
import pandas as pd

from datetime import datetime, timedelta

from google.auth.transport.requests import Request
from google.oauth2.credentials import Credentials
from google_auth_oauthlib.flow import InstalledAppFlow
from googleapiclient.discovery import build


# ==========================
# CONFIGURATION
# ==========================

VT_API_KEY = ""  # add key
SCOPES = ["https://www.googleapis.com/auth/gmail.readonly"]

DOMAIN_CACHE_FILE = "domain_cache.xlsx"
URL_CACHE_FILE = "url_cache.xlsx"


# ==========================
# GMAIL AUTH
# ==========================

def gmail_authenticate():

    creds = None

    if os.path.exists("token.json"):
        creds = Credentials.from_authorized_user_file("token.json", SCOPES)

    if not creds or not creds.valid:

        if creds and creds.expired and creds.refresh_token:
            creds.refresh(Request())

        else:
            flow = InstalledAppFlow.from_client_secrets_file(
                "credentials.json",
                SCOPES
            )
            creds = flow.run_local_server(port=0)

        with open("token.json", "w") as f:
            f.write(creds.to_json())

    return build("gmail", "v1", credentials=creds)


# ==========================
# DATE QUERY
# ==========================

def build_query(date_str):

    d = datetime.strptime(date_str, "%Y-%m-%d")
    n = d + timedelta(days=1)

    return f"after:{d.strftime('%Y/%m/%d')} before:{n.strftime('%Y/%m/%d')}"


# ==========================
# EMAIL BODY
# ==========================

def extract_body(payload):

    text = ""

    if "parts" in payload:
        for part in payload["parts"]:
            if part.get("mimeType") == "text/plain":
                data = part["body"].get("data")
                if data:
                    text += base64.urlsafe_b64decode(data).decode("utf-8", errors="ignore")

    else:
        data = payload["body"].get("data")
        if data:
            text += base64.urlsafe_b64decode(data).decode("utf-8", errors="ignore")

    return text


# ==========================
# URL EXTRACTION
# ==========================

def extract_urls(text):
    return list(set(re.findall(r'https?://[^\s<>"\']+', text)))


# ==========================
# DOMAIN EXTRACTION
# ==========================

def extract_domain(sender):
    match = re.search(r'[\w\.-]+@([\w\.-]+)', sender)
    return match.group(1).strip().lower() if match else "unknown"


# ==========================
# VT CALL
# ==========================

def vt_check_domain(domain):

    url = f"https://www.virustotal.com/api/v3/domains/{domain}"
    headers = {"x-apikey": VT_API_KEY}

    r = requests.get(url, headers=headers, timeout=20)

    if r.status_code == 200:
        stats = r.json()["data"]["attributes"]["last_analysis_stats"]
        return stats

    return None


def vt_check_url(url_value):

    encoded = base64.urlsafe_b64encode(url_value.encode()).decode().strip("=")

    url = f"https://www.virustotal.com/api/v3/urls/{encoded}"
    headers = {"x-apikey": VT_API_KEY}

    r = requests.get(url, headers=headers, timeout=20)

    if r.status_code == 200:
        stats = r.json()["data"]["attributes"]["last_analysis_stats"]
        return stats

    return None


# ==========================
# VERDICT
# ==========================

def verdict(stats):

    if not stats:
        return "Unknown"

    if stats["malicious"] > 0:
        return "Malicious"

    if stats["suspicious"] > 0:
        return "Suspicious"

    return "Clean"


# ==========================
# LOAD CACHE
# ==========================

def load_cache(file):

    if os.path.exists(file):
        df = pd.read_excel(file)
        df.columns = df.columns.str.strip()
        return df

    return pd.DataFrame()


# ==========================
# SAVE CACHE (APPEND FIXED)
# ==========================

def save_cache(df_new, file, key):

    if df_new.empty:
        return

    if os.path.exists(file):
        df_old = pd.read_excel(file)
        df_old.columns = df_old.columns.str.strip()
        df = pd.concat([df_old, df_new], ignore_index=True)
    else:
        df = df_new

    df.drop_duplicates(subset=[key], inplace=True)
    df.to_excel(file, index=False)


# ==========================
# FETCH EMAILS
# ==========================

def get_emails(service, query):

    res = service.users().messages().list(userId="me", q=query).execute()
    msgs = res.get("messages", [])

    print(f"\nFound {len(msgs)} emails\n")

    emails = []

    for m in msgs:

        data = service.users().messages().get(
            userId="me",
            id=m["id"],
            format="full"
        ).execute()

        payload = data["payload"]
        headers = payload.get("headers", [])

        sender = ""
        subject = ""

        for h in headers:
            if h["name"] == "From":
                sender = h["value"]
            if h["name"] == "Subject":
                subject = h["value"]

        body = extract_body(payload)
        urls = extract_urls(body)

        emails.append({
            "sender": sender,
            "subject": subject,
            "urls": urls
        })

    return emails


# ==========================
# MAIN
# ==========================

def main():

    print("=" * 50)
    print(" Gmail + VirusTotal Excel Cache Scanner ")
    print("=" * 50)

    date_input = input("Enter Date (YYYY-MM-DD): ")

    service = gmail_authenticate()
    emails = get_emails(service, build_query(date_input))

    domain_cache = load_cache(DOMAIN_CACHE_FILE)
    url_cache = load_cache(URL_CACHE_FILE)

    new_domains = []
    new_urls = []
    report = []

    for email in emails:

        domain = extract_domain(email["sender"])
        subject = email["subject"]

        print(f"\nDOMAIN: {domain}")

        # ================= DOMAIN =================
        cached = domain_cache[domain_cache["Domain"] == domain] if not domain_cache.empty else pd.DataFrame()

        if not cached.empty:
            stats = cached.iloc[0].to_dict()
        else:
            stats = vt_check_domain(domain)

            if stats:
                new_domains.append({
                    "Domain": domain,
                    **stats,
                    "Verdict": verdict(stats)
                })

        report.append({
            "Type": "DOMAIN",
            "Subject": subject,
            "IOC": domain,
            "VT_Malicious": stats["malicious"] if stats else "N/A",
            "Verdict": verdict(stats)
        })

        # ================= URL =================
        for url in email["urls"]:

            print(f"URL: {url}")

            cached = url_cache[url_cache["URL"] == url] if not url_cache.empty else pd.DataFrame()

            if not cached.empty:
                stats = cached.iloc[0].to_dict()
            else:
                stats = vt_check_url(url)

                if stats:
                    new_urls.append({
                        "URL": url,
                        **stats,
                        "Verdict": verdict(stats)
                    })

            report.append({
                "Type": "URL",
                "Subject": subject,
                "IOC": url,
                "VT_Malicious": stats["malicious"] if stats else "N/A",
                "Verdict": verdict(stats)
            })

    # ================= SAVE OUTPUT =================
    pd.DataFrame(report).to_excel(f"Email_Report_{date_input}.xlsx", index=False)

    # ================= UPDATE CACHE FILES =================
    save_cache(pd.DataFrame(new_domains), DOMAIN_CACHE_FILE, "Domain")
    save_cache(pd.DataFrame(new_urls), URL_CACHE_FILE, "URL")

    print("\nDONE")
    print("Domain cache:", DOMAIN_CACHE_FILE)
    print("URL cache:", URL_CACHE_FILE)


if __name__ == "__main__":
    main()