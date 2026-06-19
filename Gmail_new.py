import os
import re
import json
import base64
import requests
import pandas as pd
import time
import threading
import tkinter as tk
from tkinter import ttk, messagebox, scrolledtext

from dotenv import load_dotenv
from datetime import datetime, timedelta

from google.auth.transport.requests import Request
from google.oauth2.credentials import Credentials
from google_auth_oauthlib.flow import InstalledAppFlow
from googleapiclient.discovery import build


# ==========================
# CONFIGURATION
# ==========================
load_dotenv()

VT_API_KEY = os.getenv("VT_API_KEY")
SCOPES = ["https://www.googleapis.com/auth/gmail.readonly"]

# Folder names
PROCESSED_FOLDER = "Processed email"
RAW_FOLDER = "Raw email"
REPORT_FOLDER = "Email report"
CACHE_FOLDER = "URL and domain Cache"

# Cache files
DOMAIN_CACHE_FILE = os.path.join(CACHE_FOLDER, "domain_cache.xlsx")
URL_CACHE_FILE = os.path.join(CACHE_FOLDER, "url_cache.xlsx")


# ==========================
# CREATE FOLDERS
# ==========================
def create_folders():
    os.makedirs(PROCESSED_FOLDER, exist_ok=True)
    os.makedirs(RAW_FOLDER, exist_ok=True)
    os.makedirs(REPORT_FOLDER, exist_ok=True)
    os.makedirs(CACHE_FOLDER, exist_ok=True)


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
            elif "parts" in part:
                for subpart in part["parts"]:
                    if subpart.get("mimeType") == "text/plain":
                        data = subpart["body"].get("data")
                        if data:
                            text += base64.urlsafe_b64decode(data).decode("utf-8", errors="ignore")
    else:
        data = payload.get("body", {}).get("data")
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
    if not VT_API_KEY:
        return None

    url = f"https://www.virustotal.com/api/v3/domains/{domain}"
    headers = {"x-apikey": VT_API_KEY}

    try:
        r = requests.get(url, headers=headers, timeout=20)
        if r.status_code == 200:
            stats = r.json()["data"]["attributes"]["last_analysis_stats"]
            return stats
        else:
            return None
    except Exception:
        return None


def vt_check_url(url_value):
    if not VT_API_KEY:
        return None

    encoded = base64.urlsafe_b64encode(url_value.encode()).decode().strip("=")
    url = f"https://www.virustotal.com/api/v3/urls/{encoded}"
    headers = {"x-apikey": VT_API_KEY}

    try:
        r = requests.get(url, headers=headers, timeout=20)
        if r.status_code == 200:
            stats = r.json()["data"]["attributes"]["last_analysis_stats"]
            return stats
        else:
            return None
    except Exception:
        return None


# ==========================
# VERDICT
# ==========================
def verdict(stats):
    if not stats:
        return "Unknown"

    if stats.get("malicious", 0) > 0:
        return "Malicious"

    if stats.get("suspicious", 0) > 0:
        return "Suspicious"

    return "Clean"


# ==========================
# LOAD CACHE
# ==========================
def load_cache(file):
    if os.path.exists(file):
        df = pd.read_excel(file, engine="openpyxl")
        df.columns = df.columns.str.strip()
        return df
    return pd.DataFrame()


# ==========================
# SAVE CACHE
# ==========================
def save_cache(df_new, file, key):
    if df_new.empty:
        return

    if os.path.exists(file):
        df_old = pd.read_excel(file, engine="openpyxl")
        df_old.columns = df_old.columns.str.strip()
        df = pd.concat([df_old, df_new], ignore_index=True)
    else:
        df = df_new

    df.drop_duplicates(subset=[key], inplace=True)
    df.to_excel(file, index=False, engine="openpyxl")


# ==========================
# SAVE JSON
# ==========================
def save_json(data, folder, filename):
    os.makedirs(folder, exist_ok=True)
    file_path = os.path.join(folder, filename)

    with open(file_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=4, ensure_ascii=False)

    return file_path


# ==========================
# FETCH EMAILS
# ==========================
def get_emails(service, query):
    res = service.users().messages().list(userId="me", q=query).execute()
    msgs = res.get("messages", [])

    emails = []
    raw_messages = []

    for m in msgs:
        data = service.users().messages().get(
            userId="me",
            id=m["id"],
            format="full"
        ).execute()

        raw_messages.append(data)

        payload = data.get("payload", {})
        headers = payload.get("headers", [])

        sender = ""
        subject = ""

        for h in headers:
            if h.get("name") == "From":
                sender = h.get("value", "")
            if h.get("name") == "Subject":
                subject = h.get("value", "")

        body = extract_body(payload)
        urls = extract_urls(body)

        emails.append({
            "message_id": data.get("id", ""),
            "thread_id": data.get("threadId", ""),
            "sender": sender,
            "subject": subject,
            "snippet": data.get("snippet", ""),
            "urls": urls,
            "body": body
        })

    return emails, raw_messages


# ==========================
# CORE SCAN FUNCTION
# ==========================
def scan_emails(date_input, log_callback=None, table_callback=None):
    def log(msg):
        if log_callback:
            log_callback(msg)

    create_folders()
    log(f"Starting scan for date: {date_input}")

    service = gmail_authenticate()
    emails, raw_messages = get_emails(service, build_query(date_input))
    log(f"Found {len(emails)} emails")

    raw_json_path = save_json(
        raw_messages,
        RAW_FOLDER,
        f"gmail_raw_{date_input}.json"
    )
    log(f"Raw JSON saved: {raw_json_path}")

    processed_json_path = save_json(
        emails,
        PROCESSED_FOLDER,
        f"gmail_processed_{date_input}.json"
    )
    log(f"Processed JSON saved: {processed_json_path}")

    domain_cache = load_cache(DOMAIN_CACHE_FILE)
    url_cache = load_cache(URL_CACHE_FILE)

    new_domains = []
    new_urls = []
    report = []

    for email in emails:
        domain = extract_domain(email["sender"])
        subject = email["subject"]

        log(f"Checking domain: {domain}")

        # DOMAIN CHECK
        stats = None
        cached = domain_cache[domain_cache["Domain"] == domain] if not domain_cache.empty and "Domain" in domain_cache.columns else pd.DataFrame()

        if not cached.empty:
            stats = {
                "malicious": cached.iloc[0].get("malicious", 0),
                "suspicious": cached.iloc[0].get("suspicious", 0),
                "undetected": cached.iloc[0].get("undetected", 0),
                "harmless": cached.iloc[0].get("harmless", 0),
                "timeout": cached.iloc[0].get("timeout", 0)
            }
            log(f"Domain cache hit: {domain}")
        else:
            stats = vt_check_domain(domain)
            if stats:
                new_domains.append({
                    "Domain": domain,
                    **stats,
                    "Verdict": verdict(stats)
                })
                log(f"Domain checked via VirusTotal: {domain}")
            else:
                log(f"VirusTotal domain lookup failed or no data: {domain}")

        report.append({
            "Type": "DOMAIN",
            "Subject": subject,
            "IOC": domain,
            "VT_Malicious": stats.get("malicious", "N/A") if stats else "N/A",
            "VT_Suspicious": stats.get("suspicious", "N/A") if stats else "N/A",
            "Verdict": verdict(stats)
        })

        # URL CHECK
        for url in email["urls"]:
            log(f"Checking URL: {url}")

            stats = None
            cached = url_cache[url_cache["URL"] == url] if not url_cache.empty and "URL" in url_cache.columns else pd.DataFrame()

            if not cached.empty:
                stats = {
                    "malicious": cached.iloc[0].get("malicious", 0),
                    "suspicious": cached.iloc[0].get("suspicious", 0),
                    "undetected": cached.iloc[0].get("undetected", 0),
                    "harmless": cached.iloc[0].get("harmless", 0),
                    "timeout": cached.iloc[0].get("timeout", 0)
                }
                log(f"URL cache hit: {url}")
            else:
                stats = vt_check_url(url)
                if stats:
                    new_urls.append({
                        "URL": url,
                        **stats,
                        "Verdict": verdict(stats)
                    })
                    log(f"URL checked via VirusTotal: {url}")
                else:
                    log(f"VirusTotal URL lookup failed or no data: {url}")

            report.append({
                "Type": "URL",
                "Subject": subject,
                "IOC": url,
                "VT_Malicious": stats.get("malicious", "N/A") if stats else "N/A",
                "VT_Suspicious": stats.get("suspicious", "N/A") if stats else "N/A",
                "Verdict": verdict(stats)
            })

            time.sleep(1)

    report_df = pd.DataFrame(report)

    report_file = os.path.join(REPORT_FOLDER, f"Email_Report_{date_input}.xlsx")
    report_df.to_excel(report_file, index=False, engine="openpyxl")
    log(f"Email report saved: {report_file}")

    save_cache(pd.DataFrame(new_domains), DOMAIN_CACHE_FILE, "Domain")
    save_cache(pd.DataFrame(new_urls), URL_CACHE_FILE, "URL")
    log(f"Domain cache saved: {DOMAIN_CACHE_FILE}")
    log(f"URL cache saved: {URL_CACHE_FILE}")

    if table_callback:
        table_callback(report_df)

    log("Scan completed successfully.")

    return report_df, report_file, raw_json_path, processed_json_path


# ==========================
# TKINTER UI
# ==========================
class EmailScannerUI:
    def __init__(self, root):
        self.root = root
        self.root.title("Gmail + VirusTotal Email Scanner")
        self.root.geometry("1100x700")
        self.root.configure(bg="#f4f6f8")

        title = tk.Label(
            root,
            text="Gmail + VirusTotal Email Scanner",
            font=("Arial", 18, "bold"),
            bg="#f4f6f8",
            fg="#1f2937"
        )
        title.pack(pady=10)

        input_frame = tk.Frame(root, bg="#f4f6f8")
        input_frame.pack(pady=5)

        tk.Label(
            input_frame,
            text="Enter Date (YYYY-MM-DD):",
            font=("Arial", 11),
            bg="#f4f6f8"
        ).grid(row=0, column=0, padx=5, pady=5)

        self.date_entry = tk.Entry(input_frame, width=20, font=("Arial", 11))
        self.date_entry.grid(row=0, column=1, padx=5, pady=5)
        self.date_entry.insert(0, datetime.today().strftime("%Y-%m-%d"))

        self.scan_button = tk.Button(
            input_frame,
            text="Run Scan",
            command=self.start_scan,
            bg="#2563eb",
            fg="white",
            font=("Arial", 11, "bold"),
            padx=12,
            pady=5
        )
        self.scan_button.grid(row=0, column=2, padx=10, pady=5)

        # Log area
        log_label = tk.Label(
            root,
            text="Execution Log",
            font=("Arial", 12, "bold"),
            bg="#f4f6f8",
            fg="#111827"
        )
        log_label.pack(anchor="w", padx=10, pady=(10, 0))

        self.log_text = scrolledtext.ScrolledText(root, height=12, font=("Consolas", 10))
        self.log_text.pack(fill="x", padx=10, pady=5)

        # Report table
        table_label = tk.Label(
            root,
            text="Report Preview",
            font=("Arial", 12, "bold"),
            bg="#f4f6f8",
            fg="#111827"
        )
        table_label.pack(anchor="w", padx=10, pady=(10, 0))

        self.tree_frame = tk.Frame(root)
        self.tree_frame.pack(fill="both", expand=True, padx=10, pady=5)

        columns = ("Type", "Subject", "IOC", "VT_Malicious", "VT_Suspicious", "Verdict")
        self.tree = ttk.Treeview(self.tree_frame, columns=columns, show="headings")

        for col in columns:
            self.tree.heading(col, text=col)
            self.tree.column(col, width=150, anchor="w")

        self.tree.column("Subject", width=280)
        self.tree.column("IOC", width=280)

        scrollbar_y = ttk.Scrollbar(self.tree_frame, orient="vertical", command=self.tree.yview)
        scrollbar_x = ttk.Scrollbar(self.tree_frame, orient="horizontal", command=self.tree.xview)
        self.tree.configure(yscrollcommand=scrollbar_y.set, xscrollcommand=scrollbar_x.set)

        self.tree.pack(side="left", fill="both", expand=True)
        scrollbar_y.pack(side="right", fill="y")
        scrollbar_x.pack(side="bottom", fill="x")

    def log(self, message):
        self.log_text.insert(tk.END, message + "\n")
        self.log_text.see(tk.END)
        self.root.update_idletasks()

    def populate_table(self, df):
        for row in self.tree.get_children():
            self.tree.delete(row)

        if df.empty:
            return

        for _, row in df.iterrows():
            self.tree.insert("", tk.END, values=(
                row.get("Type", ""),
                row.get("Subject", ""),
                row.get("IOC", ""),
                row.get("VT_Malicious", ""),
                row.get("VT_Suspicious", ""),
                row.get("Verdict", "")
            ))

    def start_scan(self):
        date_input = self.date_entry.get().strip()

        try:
            datetime.strptime(date_input, "%Y-%m-%d")
        except ValueError:
            messagebox.showerror("Invalid Date", "Please enter date in YYYY-MM-DD format.")
            return

        self.scan_button.config(state="disabled")
        self.log_text.delete("1.0", tk.END)

        for row in self.tree.get_children():
            self.tree.delete(row)

        thread = threading.Thread(target=self.run_scan_thread, args=(date_input,), daemon=True)
        thread.start()

    def run_scan_thread(self, date_input):
        try:
            report_df, report_file, raw_json_path, processed_json_path = scan_emails(
                date_input,
                log_callback=self.log,
                table_callback=self.populate_table
            )

            self.log("\n===== FINAL OUTPUT =====")
            self.log(f"Raw Gmail JSON saved at: {raw_json_path}")
            self.log(f"Processed JSON saved at: {processed_json_path}")
            self.log(f"Email report saved at: {report_file}")
            self.log(f"Total report rows: {len(report_df)}")

            messagebox.showinfo("Success", f"Scan completed successfully.\n\nReport saved at:\n{report_file}")

        except Exception as e:
            messagebox.showerror("Error", f"Something went wrong:\n{str(e)}")
            self.log(f"ERROR: {str(e)}")

        finally:
            self.scan_button.config(state="normal")


# ==========================
# MAIN
# ==========================
if __name__ == "__main__":
    root = tk.Tk()
    app = EmailScannerUI(root)
    root.mainloop()
