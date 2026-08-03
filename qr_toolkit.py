import qrcode
import cv2
from pyzbar.pyzbar import decode
import re
from urllib.parse import urlparse
import difflib

def generate_safe_qr(url: str, output_filename: str):
    """
    Generates a QR code pointing to a safe training URL.
    """
    qr = qrcode.QRCode(
        version=1,
        error_correction=qrcode.constants.ERROR_CORRECT_H,
        box_size=10,
        border=4,
    )
    qr.add_data(url)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white")
    img.save(output_filename)
    print(f"[+] Safe QR code successfully generated and saved to: {output_filename}")


def analyze_qr_risk(image_path: str):
    """
    Reads a QR code image, extracts the URL, and performs heuristic risk analysis.
    """
    img = cv2.imread(image_path)
    if img is None:
        return {"Error": f"Could not load image at {image_path}"}

    decoded_objects = decode(img)
    if not decoded_objects:
        return {"Error": "No QR code detected in the image."}

    # Extract the first decoded QR code's data
    url = decoded_objects[0].data.decode('utf-8')
    print(f"[*] Decoded URL: {url}")

    score = 0
    reasons = []

    # 1. IP-address URLs (Regex)
    if re.search(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', url):
        score += 3
        reasons.append("IP address used instead of a domain name.")

    # 2. URL Shorteners
    shorteners = ['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'cutt.ly']
    parsed_url = urlparse(url)
    domain = parsed_url.netloc.lower()
    if not domain:
        # Fallback if the user typed "faboook.com" instead of "https://faboook.com"
        domain = url.split('/')[0].lower()
    if any(shortener in domain for shortener in shorteners):
        score += 2
        reasons.append("URL shortener detected (often used to obscure final destination).")

    # 3. Non-HTTPS links
    if url.startswith('http://'):
        score += 2
        reasons.append("Non-HTTPS link (traffic is unencrypted).")

    # 4. Typosquatting (Conceptual check)
    major_brands = [
        'paypal.com', 'microsoft.com', 'google.com', 'apple.com', 'amazon.com',
        'facebook.com', 'instagram.com', 'twitter.com', 'linkedin.com', 'netflix.com',
        'chase.com', 'wellsfargo.com', 'bankofamerica.com', 'github.com', 'yahoo.com'
    ]
    for brand in major_brands:
        if domain != brand and brand not in domain:
            # Using difflib to conceptualize Levenshtein distance
            similarity = difflib.SequenceMatcher(None, domain, brand).ratio()
            if 0.65 < similarity < 1.0:
                score += 3
                reasons.append(f"High probability of typosquatting targeting: {brand}")
                
    # 4b. Suspicious TLDs (Often used in phishing)
    suspicious_tlds = ['.xyz', '.top', '.tk', '.ml', '.ga', '.cf', '.gq', '.cc', '.info']
    if any(domain.endswith(tld) for tld in suspicious_tlds):
        score += 3
        reasons.append("Suspicious Top-Level Domain (TLD) detected.")
        
    # 4c. Hyphenated or long subdomains mimicking brands
    if domain.count('-') > 1 or len(domain.split('.')) > 3:
        score += 2
        reasons.append("Complex domain structure often used to spoof legitimate brands.")

    # 5. Excessive Redirects (Conceptual flag)
    # Attackers often chain redirects using URL parameters.
    if url.count('?') > 1 or url.count('http') > 1:
        score += 1
        reasons.append("URL structure indicates potential excessive or chained redirects.")

    # Calculate final Risk Level
    risk_level = "Low"
    if score >= 3:
        risk_level = "High"
    elif score >= 1:
        risk_level = "Medium"

    return {
        "Analyzed URL": url,
        "Risk Level": risk_level,
        "Risk Score": score,
        "Flags": reasons
    }

# Example Usage:
if __name__ == "__main__":
    # Generate
    generate_safe_qr("https://example.com/security-training", "safe_training.png")
    
    # Analyze
    result = analyze_qr_risk("safe_training.png")
    print("\n--- Risk Analysis Report ---")
    for key, value in result.items():
        print(f"{key}: {value}")
