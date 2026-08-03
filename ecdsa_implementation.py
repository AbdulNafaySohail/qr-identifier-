import hashlib
import os

# --- secp256k1 Curve Parameters ---
p  = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
n  = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
a  = 0
b  = 7
Gx = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
Gy = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
G  = (Gx, Gy)

# --- Elliptic Curve Math ---

def point_add(P, Q):
    """Adds two points P and Q on the elliptic curve."""
    if P is None: return Q
    if Q is None: return P
    
    x1, y1 = P
    x2, y2 = Q
    
    # If points are inverses of each other, return Point at Infinity (None)
    if x1 == x2 and y1 != y2:
        return None
        
    if x1 == x2:
        # Point doubling
        # m = (3 * x1^2 + a) / (2 * y1) mod p
        m = (3 * x1 * x1 + a) * pow(2 * y1, -1, p)
    else:
        # Point addition
        # m = (y2 - y1) / (x2 - x1) mod p
        m = (y2 - y1) * pow(x2 - x1, -1, p)
        
    m = m % p
    
    x3 = (m * m - x1 - x2) % p
    y3 = (m * (x1 - x3) - y1) % p
    
    return (x3, y3)


def point_double(P):
    """Doubles a point P on the elliptic curve."""
    return point_add(P, P)


def scalar_mult(k, P):
    """Multiplies point P by scalar k using the Double-and-Add algorithm."""
    R = None  # Point at infinity
    Q = P
    
    # Iterate over the bits of k
    while k > 0:
        if k % 2 == 1:
            R = point_add(R, Q)
        Q = point_double(Q)
        k //= 2
        
    return R

# --- Key Generation & Signature Algorithms ---

def generate_keypair():
    """Generates a private key (d) and public key (Q)."""
    while True:
        # Generate a cryptographically secure random private key
        d = int.from_bytes(os.urandom(32), 'big')
        # Ensure 1 <= d < n
        if 1 <= d < n:
            break
            
    # Calculate public key Q = d * G
    Q = scalar_mult(d, G)
    return d, Q


def sign_message(private_key, message: str):
    """Signs a message using the private key."""
    # Hash the message using SHA-256
    z = int(hashlib.sha256(message.encode('utf-8')).hexdigest(), 16)
    
    while True:
        # Generate cryptographically secure random nonce k
        k = int.from_bytes(os.urandom(32), 'big')
        if not (1 <= k < n):
            continue
            
        # Calculate curve point (x1, y1) = k * G
        R = scalar_mult(k, G)
        
        # Calculate r = x1 mod n
        r = R[0] % n
        if r == 0:
            continue
            
        # Calculate s = k^-1 * (z + r * d) mod n
        k_inv = pow(k, -1, n)
        s = (k_inv * (z + r * private_key)) % n
        
        if s == 0:
            continue
            
        return r, s


def verify_signature(public_key, message: str, r, s):
    """Verifies a signature (r, s) for a message using the public key."""
    # Step 1: Verify r and s are in the range [1, n-1]
    if not (1 <= r < n and 1 <= s < n):
        return False
        
    # Step 2: Hash the message
    z = int(hashlib.sha256(message.encode('utf-8')).hexdigest(), 16)
    
    # Step 3: Calculate w = s^-1 mod n
    w = pow(s, -1, n)
    
    # Step 4: Calculate u1 = z * w mod n and u2 = r * w mod n
    u1 = (z * w) % n
    u2 = (r * w) % n
    
    # Step 5: Calculate point (x1, y1) = u1 * G + u2 * Q
    P1 = scalar_mult(u1, G)
    P2 = scalar_mult(u2, public_key)
    R = point_add(P1, P2)
    
    # If point is at infinity, signature is invalid
    if R is None:
        return False
        
    # Step 6: Signature is valid if r == x1 mod n
    return (R[0] % n) == r

# --- Execution Block ---

if __name__ == "__main__":
    print("--- Elliptic Curve Digital Signature Algorithm (ECDSA) Demonstration ---")
    
    print("\n[1] Alice is generating her secp256k1 keypair...")
    alice_private, alice_public = generate_keypair()
    print(f"Alice Private Key (hex): {hex(alice_private)}")
    print(f"Alice Public Key (X, Y): \n  X: {hex(alice_public[0])}\n  Y: {hex(alice_public[1])}")
    
    message = "Hello Ahsan, let's meet at the secure drop point at 21:00."
    print(f"\n[2] Alice is signing the message: '{message}'")
    
    r, s = sign_message(alice_private, message)
    print(f"Signature generated:\n  r: {hex(r)}\n  s: {hex(s)}")
    
    print("\n[3] Ahsan is verifying Alice's signature using her Public Key...")
    is_valid = verify_signature(alice_public, message, r, s)
    
    if is_valid:
        print("[+] SUCCESS: The signature is mathematically VALID. Ahsan trusts the message is from Alice and hasn't been tampered with.")
    else:
        print("[-] FAILURE: The signature is INVALID.")
