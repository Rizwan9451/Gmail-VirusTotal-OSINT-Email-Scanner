🔐 Gmail VirusTotal OSINT Email Scanner

A Python-based automated OSINT tool that scans Gmail emails for potentially malicious indicators such as suspicious domains and URLs. It integrates with the VirusTotal API to perform real-time threat intelligence analysis and maintains a persistent cache to reduce API usage and improve efficiency over time.

🚀 Features

📧 Fetch emails from Gmail for a specific date range

🔍 Extract URLs and sender domains from email content

🛡️ Check domains and URLs using VirusTotal API

💾 Persistent Excel-based caching to avoid duplicate API calls

⚡ Rate-limit handling for VirusTotal API

📊 Generates structured Excel reports for analysis

🔁 Reuses historical scan results to minimize API consumption

🧠 Use Case

Useful for SOC analysts, cybersecurity learners, and OSINT investigators to quickly identify phishing attempts, malicious links, and suspicious email sources.

🛠️ Tech Stack

Python

Google Gmail API

VirusTotal API

Pandas

OpenPyXL

