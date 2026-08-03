document.addEventListener('DOMContentLoaded', () => {
    // --- Tabs Logic ---
    const tabBtns = document.querySelectorAll('.tab-btn');
    const tabContents = document.querySelectorAll('.tab-content');

    tabBtns.forEach(btn => {
        btn.addEventListener('click', () => {
            tabBtns.forEach(b => b.classList.remove('active'));
            tabContents.forEach(c => c.classList.remove('active'));
            
            btn.classList.add('active');
            document.getElementById(btn.dataset.tab).classList.add('active');
        });
    });

    // --- QR Analyzer Logic ---
    
    // Generate QR
    const generateBtn = document.getElementById('generate-qr-btn');
    const urlInput = document.getElementById('qr-url-input');
    const qrResultContainer = document.getElementById('qr-result-container');
    const qrImage = document.getElementById('generated-qr-image');
    const qrMsg = document.getElementById('qr-generate-msg');

    generateBtn.addEventListener('click', async () => {
        generateBtn.disabled = true;
        generateBtn.textContent = "Generating...";
        
        try {
            const res = await fetch('/api/qr/generate', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ url: urlInput.value })
            });
            const data = await res.json();
            
            if (data.success) {
                // append timestamp to bypass cache
                qrImage.src = data.image_url + "?t=" + new Date().getTime(); 
                qrMsg.textContent = data.message;
                qrResultContainer.classList.remove('hidden');
            }
        } catch (e) {
            console.error(e);
        } finally {
            generateBtn.disabled = false;
            generateBtn.textContent = "Generate Safe QR";
        }
    });

    // Upload & Analyze QR
    const uploadZone = document.getElementById('upload-zone');
    const fileInput = document.getElementById('qr-file-input');
    const analyzeResult = document.getElementById('analyze-result');
    const resUrl = document.getElementById('res-url');
    const resLevel = document.getElementById('res-level');
    const resScore = document.getElementById('res-score');
    const resFlags = document.getElementById('res-flags');

    uploadZone.addEventListener('click', () => fileInput.click());

    uploadZone.addEventListener('dragover', (e) => {
        e.preventDefault();
        uploadZone.style.borderColor = 'var(--primary)';
    });

    uploadZone.addEventListener('dragleave', () => {
        uploadZone.style.borderColor = 'var(--border-color)';
    });

    uploadZone.addEventListener('drop', (e) => {
        e.preventDefault();
        uploadZone.style.borderColor = 'var(--border-color)';
        if (e.dataTransfer.files.length) {
            handleFileUpload(e.dataTransfer.files[0]);
        }
    });

    fileInput.addEventListener('change', (e) => {
        if (e.target.files.length) {
            handleFileUpload(e.target.files[0]);
        }
    });

    async function handleFileUpload(file) {
        uploadZone.innerHTML = "<p>Analyzing...</p>";
        const formData = new FormData();
        formData.append('file', file);

        try {
            const res = await fetch('/api/qr/analyze', {
                method: 'POST',
                body: formData
            });
            const data = await res.json();
            
            if (data.Error) {
                alert(data.Error);
                return;
            }

            resUrl.textContent = data['Analyzed URL'];
            resScore.textContent = data['Risk Score'];
            
            resLevel.textContent = data['Risk Level'];
            resLevel.className = "value badge " + data['Risk Level'].toLowerCase();
            
            resFlags.innerHTML = '';
            if (data.Flags && data.Flags.length > 0) {
                data.Flags.forEach(flag => {
                    const li = document.createElement('li');
                    li.textContent = flag;
                    resFlags.appendChild(li);
                });
            } else {
                resFlags.innerHTML = "<li>None. URL appears safe.</li>";
            }
            
            analyzeResult.classList.remove('hidden');

        } catch (e) {
            console.error(e);
            alert("Error analyzing QR code.");
        } finally {
            uploadZone.innerHTML = '<p>Drag & Drop a QR code image here or <span class="highlight">Browse</span></p>';
        }
    }


    // --- ECDSA Logic ---
    let signatureCache = { r: '', s: '' };
    
    const genKeysBtn = document.getElementById('generate-keys-btn');
    const keysOutput = document.getElementById('keys-output');
    
    const signBtn = document.getElementById('sign-btn');
    const msgInput = document.getElementById('message-input');
    const signOutput = document.getElementById('sign-output');
    
    const verifyBtn = document.getElementById('verify-btn');
    const verifyOutput = document.getElementById('verify-output');

    genKeysBtn.addEventListener('click', async () => {
        keysOutput.textContent = "Generating mathematically secure keys...";
        keysOutput.classList.remove('hidden');
        
        try {
            const res = await fetch('/api/ecdsa/generate_keys', { method: 'POST' });
            const data = await res.json();
            
            keysOutput.innerHTML = `<strong>Private Key (d):</strong>\n${data.private_key}\n\n<strong>Public Key (Q):</strong>\nX: ${data.public_key.x}\nY: ${data.public_key.y}`;
            
            // Enable next step
            signBtn.disabled = false;
        } catch (e) {
            console.error(e);
        }
    });

    signBtn.addEventListener('click', async () => {
        signOutput.textContent = "Signing...";
        signOutput.classList.remove('hidden');
        
        try {
            const res = await fetch('/api/ecdsa/sign', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ message: msgInput.value })
            });
            const data = await res.json();
            
            if (data.error) throw new Error(data.error);
            
            signatureCache.r = data.r;
            signatureCache.s = data.s;
            
            signOutput.innerHTML = `<strong>Signature Generated:</strong>\nr: ${data.r}\ns: ${data.s}`;
            
            // Enable next step
            verifyBtn.disabled = false;
        } catch (e) {
            console.error(e);
            signOutput.textContent = e.message;
        }
    });

    verifyBtn.addEventListener('click', async () => {
        verifyOutput.textContent = "Verifying mathematically...";
        verifyOutput.classList.remove('hidden');
        
        try {
            const res = await fetch('/api/ecdsa/verify', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ 
                    message: msgInput.value,
                    r: signatureCache.r,
                    s: signatureCache.s
                })
            });
            const data = await res.json();
            
            if (data.error) throw new Error(data.error);
            
            if (data.is_valid) {
                verifyOutput.innerHTML = `<span class="success-text">[+] SUCCESS: The signature is mathematically VALID. Ahsan trusts the message is from Alice and hasn't been tampered with.</span>`;
            } else {
                verifyOutput.innerHTML = `<span style="color:var(--danger)">[-] FAILURE: The signature is INVALID.</span>`;
            }
        } catch (e) {
            console.error(e);
            verifyOutput.textContent = e.message;
        }
    });
});
