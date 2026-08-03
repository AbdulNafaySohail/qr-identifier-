from flask import Flask, render_template, request, jsonify, send_file
import os
import ecdsa_implementation as ecc
import qr_toolkit as qr

app = Flask(__name__)
app.config['UPLOAD_FOLDER'] = 'uploads'

# Ensure upload directory exists
os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

@app.route('/')
def index():
    return render_template('index.html')

# --- QR Toolkit Endpoints ---

@app.route('/api/qr/generate', methods=['POST'])
def generate_qr():
    data = request.json
    url = data.get('url', 'https://example.com/security-training')
    filename = 'safe_training.png'
    filepath = os.path.join(app.config['UPLOAD_FOLDER'], filename)
    
    qr.generate_safe_qr(url, filepath)
    
    return jsonify({
        "success": True,
        "message": f"QR Code generated for {url}",
        "image_url": f"/api/qr/image/{filename}"
    })

@app.route('/api/qr/image/<filename>')
def get_qr_image(filename):
    filepath = os.path.join(app.config['UPLOAD_FOLDER'], filename)
    return send_file(filepath, mimetype='image/png')

@app.route('/api/qr/analyze', methods=['POST'])
def analyze_qr():
    if 'file' not in request.files:
        return jsonify({"Error": "No file part"}), 400
    
    file = request.files['file']
    if file.filename == '':
        return jsonify({"Error": "No selected file"}), 400
        
    filepath = os.path.join(app.config['UPLOAD_FOLDER'], file.filename)
    file.save(filepath)
    
    result = qr.analyze_qr_risk(filepath)
    return jsonify(result)


# --- ECDSA Endpoints ---

# Store keys in memory for this simple demo
demo_keys = {"d": None, "Q": None}

@app.route('/api/ecdsa/generate_keys', methods=['POST'])
def generate_keys():
    d, Q = ecc.generate_keypair()
    demo_keys["d"] = d
    demo_keys["Q"] = Q
    return jsonify({
        "private_key": hex(d),
        "public_key": {"x": hex(Q[0]), "y": hex(Q[1])}
    })

@app.route('/api/ecdsa/sign', methods=['POST'])
def sign_message():
    data = request.json
    message = data.get('message', '')
    
    if demo_keys["d"] is None:
        return jsonify({"error": "Keys not generated yet"}), 400
        
    r, s = ecc.sign_message(demo_keys["d"], message)
    return jsonify({
        "r": hex(r),
        "s": hex(s)
    })

@app.route('/api/ecdsa/verify', methods=['POST'])
def verify_signature():
    data = request.json
    message = data.get('message', '')
    r_hex = data.get('r', '')
    s_hex = data.get('s', '')
    
    try:
        r = int(r_hex, 16)
        s = int(s_hex, 16)
    except ValueError:
        return jsonify({"error": "Invalid hex format for r or s"}), 400
        
    if demo_keys["Q"] is None:
        return jsonify({"error": "Keys not generated yet"}), 400
        
    is_valid = ecc.verify_signature(demo_keys["Q"], message, r, s)
    return jsonify({
        "is_valid": is_valid
    })

if __name__ == '__main__':
    app.run(debug=True, port=5000)
