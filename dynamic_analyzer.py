import math
import re
from urllib.parse import urlparse
from datetime import datetime, timezone
import difflib
import requests
import whois

class DynamicURLAnalyzer:
    def __init__(self):
        # Baseline list of top targeted brands
        self.top_brands = [
            'google.com', 'apple.com', 'microsoft.com', 'amazon.com', 'facebook.com',
            'paypal.com', 'netflix.com', 'linkedin.com', 'twitter.com', 'github.com',
            'yahoo.com', 'chase.com', 'wellsfargo.com', 'bankofamerica.com', 'instagram.com',
            'dropbox.com', 'salesforce.com', 'adobe.com', 'slack.com', 'zoom.us'
        ]
        
        # High-risk lexical keywords
        self.suspicious_keywords = ['login', 'secure', 'verify', 'account', 'update', 'banking', 'signin', 'auth']

    def _calculate_entropy(self, text):
        """Calculates the Shannon Entropy of a given string (used for DGA detection)."""
        if not text:
            return 0
        entropy = 0
        for x in set(text):
            p_x = float(text.count(x)) / len(text)
            entropy += - p_x * math.log2(p_x)
        return entropy

    def _get_domain_age_days(self, domain):
        """Uses WHOIS to find domain age. Returns -1 if it fails."""
        try:
            domain_info = whois.whois(domain)
            creation_date = domain_info.creation_date
            
            # WHOIS can return a list of dates or a single date
            if type(creation_date) == list:
                creation_date = creation_date[0]
                
            if not creation_date:
                return -1
                
            if isinstance(creation_date, str):
                return -1 # Parsing string dates is complex, skip for robust execution

            # Make naive datetime timezone-aware (UTC) to calculate difference safely
            if creation_date.tzinfo is None:
                creation_date = creation_date.replace(tzinfo=timezone.utc)
            
            now = datetime.now(timezone.utc)
            delta = now - creation_date
            return delta.days
            
        except Exception as e:
            # WHOIS timeouts, un-parseable formats, or privacy guards
            return -1

    def _trace_redirects(self, url):
        """Follows redirects and returns the final URL and the redirect count."""
        try:
            # Timeout of 5 seconds to prevent hanging on malicious infrastructure
            response = requests.head(url, allow_redirects=True, timeout=5)
            return response.url, len(response.history)
        except requests.exceptions.RequestException:
            # If the site is down or blocks HEAD requests, return the original URL
            return url, 0

    def analyze(self, raw_url):
        """Performs live heuristic and structural analyses on the URL."""
        score = 0
        flags_triggered = {}
        
        print(f"[*] Starting Analysis for: {raw_url}")
        
        # 1. URL Unshortening & Redirect Tracing
        final_url, redirect_count = self._trace_redirects(raw_url)
        if redirect_count > 2:
            score += 15
            flags_triggered['Excessive Redirects'] = f"{redirect_count} redirects detected (+15 points)."
            
        parsed_url = urlparse(final_url)
        domain = parsed_url.netloc.lower().split(':')[0] # Remove port if present
        
        # 2. SSL/TLS Inspection
        if final_url.startswith('http://'):
            score += 20
            flags_triggered['Unencrypted HTTP'] = "Traffic is not secured via SSL/TLS (+20 points)."
            
        # 3. IP-Based URL Check
        if re.search(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', domain):
            score += 40
            flags_triggered['IP Address URL'] = "URL uses an IP address instead of a domain name (+40 points)."
        else:
            # Only run Domain-specific checks if it's not an IP address
            
            # 4. Live WHOIS Domain Age Analysis
            age_days = self._get_domain_age_days(domain)
            if age_days != -1 and age_days < 30:
                score += 30
                flags_triggered['Ephemeral Domain'] = f"Domain is only {age_days} days old (+30 points)."

            # 5. Advanced Typosquatting (Levenshtein Distance)
            for brand in self.top_brands:
                if domain != brand and brand not in domain:
                    # Compare the core domain with known brands
                    similarity = difflib.SequenceMatcher(None, domain, brand).ratio()
                    if 0.75 <= similarity <= 0.95:
                        score += 30
                        flags_triggered['Typosquatting Detected'] = f"'{domain}' is {similarity*100:.1f}% similar to targeted brand '{brand}' (+30 points)."

            # 6. Shannon Entropy (DGA Detection)
            # Remove TLD for entropy calculation (e.g., 'google' from 'google.com')
            core_domain = domain.split('.')[0] if '.' in domain else domain
            entropy = self._calculate_entropy(core_domain)
            if entropy > 4.0:
                score += 15
                flags_triggered['High Entropy (DGA)'] = f"Domain string randomness is extremely high (Score: {entropy:.2f}) (+15 points)."

        # 7. Lexical Keyword Analysis (Path & Subdomains)
        full_path = parsed_url.path.lower() + parsed_url.netloc.lower()
        found_keywords = [kw for kw in self.suspicious_keywords if kw in full_path]
        if found_keywords:
            score += 10
            flags_triggered['Suspicious Keywords'] = f"Found target keywords: {', '.join(found_keywords)} (+10 points)."

        # Determine Risk Level
        if score >= 51:
            risk_level = "High"
        elif score >= 21:
            risk_level = "Medium"
        else:
            risk_level = "Low"

        return {
            "Original URL": raw_url,
            "Final Destination": final_url,
            "Risk Score": score,
            "Risk Level": risk_level,
            "Flags": flags_triggered
        }

# --- Main Execution Block ---
if __name__ == "__main__":
    analyzer = DynamicURLAnalyzer()
    
    test_urls = [
        "https://www.github.com",                   # Clean URL
        "http://paypa1-update.com/secure/login",    # Simulated Typosquat / HTTP / Keywords
        "http://192.168.1.100/verify"               # IP-based URL
    ]
    
    for url in test_urls:
        print("-" * 60)
        report = analyzer.analyze(url)
        print(f"\nFinal Risk Level: [{report['Risk Level'].upper()}] - Score: {report['Risk Score']}/100")
        print(f"Destination: {report['Final Destination']}")
        
        if report['Flags']:
            print("\nTriggered Flags:")
            for flag, reason in report['Flags'].items():
                print(f"  [!] {flag}: {reason}")
        else:
            print("\n  [+] No malicious indicators detected.")
        print("-" * 60 + "\n")
