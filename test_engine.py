import qr_toolkit

print("--- Step 1: Generating Training QR Code ---")
url = "http://127.0.0.1:5001/"
filename = "honeypot_test.png"
qr_toolkit.generate_safe_qr(url, filename)

print("\n--- Step 2: Analyzing QR Code ---")
result = qr_toolkit.analyze_qr_risk(filename)

print("Analysis Results:")
for key, value in result.items():
    print(f"{key}: {value}")
