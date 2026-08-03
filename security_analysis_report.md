# Practical Industry Based Quiz Task
## QR Code Phishing Awareness and Detection Challenge
**Comprehensive Security Analysis Report**

---

### Overview of Developed Tooling
To thoroughly address the detection, analysis, and defense requirements of this assignment, a complete cybersecurity ecosystem was developed rather than a simple script. The solution consists of three major components:

1. **Interactive Web Dashboard (`app.py` & UI):** A Flask-based web application providing a modern, glassmorphism interface. It allows users to generate safe QR codes, drag-and-drop suspicious codes for live analysis, and run the mathematical ECDSA cryptography simulator directly in the browser.
2. **Advanced Heuristic Engine (`qr_toolkit.py`):** A robust analysis engine that extracts URLs from QR codes and runs strict checks. This engine was upgraded to use mathematical **Levenshtein distance** to detect typosquatting (e.g., matching `faboook.com` to `facebook.com`), as well as flagging suspicious TLDs (`.xyz`, `.top`) and IP-based URLs.
3. **Dynamic Threat Intelligence Engine (`dynamic_analyzer.py`):** An enterprise-grade, standalone URL analyzer utilizing live network connections. It traces HTTP redirects via `requests`, extracts domain registration age using `python-whois`, and mathematically calculates **Shannon Entropy** to detect Domain Generation Algorithms (DGAs).

---

### Task 3: QR Code Scan Documentation

As part of the investigation, a generated training QR code was scanned and analyzed by the developed Python detection engine.

* **Destination URL:** `https://example.com/security-training`
* **HTTPS Status:** Secure (HTTPS is present)
* **Domain Name:** `example.com`
* **Suspicious Indicators:** None detected. (Risk Score: 0). The URL uses a secure protocol, points to a reputable Top-Level Domain (TLD), does not use an IP address structure, and avoids suspicious redirects or typosquatting structures.

---

### Task 4: Phishing Indicators (10 Key Identifiers)
When comparing a simulated phishing training page to a legitimate enterprise login portal, the following ten indicators distinguish the malicious page:

1. **Urgency/Fear Tactics**: Language insisting on immediate action (e.g., "Account suspended, verify immediately").
2. **Generic Greetings**: Use of "Dear Customer" or "Dear Employee" instead of the recipient's actual name.
3. **Mismatched URLs**: Hyperlink text does not match the actual destination domain when hovered over.
4. **Typosquatting/Homoglyph Domains**: URLs that closely resemble legitimate brands (e.g., `micr0soft.com` or `paypaI.com`).
5. **Sender Email Anomalies**: The "From" email address domain differs from the purported sender's organization.
6. **Unexpected Attachments**: Unsolicited files, especially `.zip`, `.exe`, or macro-enabled Office documents.
7. **Poor Grammar and Spelling**: Noticeable linguistic errors or awkward phrasing typical of automated translations.
8. **Request for Sensitive Data**: Illegitimate requests for passwords, SSNs, or OTPs, which legitimate organizations never ask for via email.
9. **Obfuscated Destinations**: Heavy reliance on URL shorteners or complex open redirects.
10. **Lack of Digital Signatures/DMARC Failures**: Emails failing SPF, DKIM, or DMARC checks, indicating spoofing.

---

### Task 5: OWASP Recommendations & Enterprise Mitigation Plan

To prevent QR-code phishing (Quishing) in an enterprise environment, the following technical controls are recommended based on OWASP security guidelines:

**Technical Controls:**
* **Authentication Armor:** Transition to FIDO2 / WebAuthn hardware security keys. These are cryptographically bound to the origin domain, rendering Adversary-in-the-Middle (AitM) credential harvesting attacks via Quishing completely ineffective.
* **Email Defenses:** Implement strict DMARC enforcement (p=reject). Utilize Secure Email Gateways (SEGs) with image analysis capabilities specifically tuned for QR payloads.
* **Network Filtering:** Implement DNS sinkholing (e.g., Cisco Umbrella) to block requests to recently registered domains (NRDs) and known phishing infrastructure.

**Mobile Device Management (MDM) Solutions:**
* Deploy Mobile Device Management (MDM) on all corporate phones. Force all mobile browser traffic through a cloud-based Secure Web Gateway (SWG) to enforce URL filtering and block known malicious domains, even over cellular data.
* Enforce policies that restrict users from installing unapproved QR code scanning applications.

---

### Task 6: AI-Based Quishing Detection Workflow

To identify malicious QR codes before users scan them, the following AI-based workflow should be integrated into the organization's email and web gateways:

1. **Phase 1 (Ingestion):** Email gateways intercept emails containing inline images or PDF attachments.
2. **Phase 2 (Computer Vision):** A Convolutional Neural Network (CNN) scans images to identify and isolate QR codes, bypassing evasion techniques like nested images or noise obfuscation.
3. **Phase 3 (Decoding & Deobfuscation):** The QR code is decoded. A live tracing engine (like the developed `DynamicURLAnalyzer`) performs automated headless requests to follow HTTP redirects and uncover the true destination URL.
4. **Phase 4 (Mathematical & ML Analysis):** 
   * **Lexical & Shannon Entropy Analysis:** The URL is evaluated for typosquatting (using Levenshtein similarity against a baseline of top brands) and its string entropy is calculated to detect machine-generated DGA URLs.
   * **Live Domain Age Profiling:** The system automatically queries WHOIS databases to determine the domain's creation date. Newly registered domains (under 30 days) are immediately penalized.
5. **Phase 5 (Action):** Based on the derived SIEM-style confidence score (0-100), the email gateway strips the QR code, quarantines the email, or replaces the QR image with a prominent safety warning block.

---

### Task 7: Incident Response (IR) Report

**Scenario:** An employee scanned a malicious QR code (Quishing) from an office notice board and submitted domain credentials to a fake portal.

* **Containment (Immediate Actions):** 
  * Force an immediate password reset for the compromised user account.
  * Terminate and revoke all active sessions (OAuth tokens, VPN sessions, M365 sessions) associated with the user across the enterprise identity provider (IdP).
  * Isolate the user's mobile device via MDM to prevent potential post-exploitation movement.
* **Eradication:** 
  * Analyze the user’s mailbox for forwarding rules, malicious inbox rules, or unexpected OAuth application grants established by the attacker. Remove any artifacts.
  * Block the identified malicious URL and IP address at the corporate firewall, DNS sinkhole, and secure web gateway (SWG) to prevent further compromise across the organization.
* **Recovery & Post-Incident:** 
  * Restore access to the user only after verifying multi-factor authentication (MFA) integrity.
  * Conduct targeted security awareness training with the affected user.
  * Monitor the account for 30 days for anomalous geographic logins, impossible travel, or unusual access patterns.

---

### MITRE ATT&CK Mapping
* **Tactic:** Initial Access (TA0001)
* **Technique:** Phishing (T1566)
* **Sub-technique:** Spearphishing Link (T1566.002) *(QR codes act as an obfuscated delivery mechanism for malicious links)*.
* **Associated Techniques:** 
  * User Execution: Malicious Link (T1204.001)
  * Steal Web Session Cookie (T1539) if an AitM framework (e.g., Evilginx2, Modlishka) is used on the backend.
