import sys
import os

sys.path.append(os.path.join(os.path.dirname(__file__), "backend"))

from src.key_manager import KeyManager
from src.crypto_engine import HybridCipher

KEYS_DIR = os.path.join(os.path.dirname(__file__), "backend", "keys")
print(f"Testing keys in: {KEYS_DIR}")

km = KeyManager(key_dir=KEYS_DIR)
cipher = HybridCipher()

try:
    # 1. Load Keys
    print("Loading Public Key...")
    pub = km.load_public_key("public_key.pem")
    
    print("Loading Private Key (Password: 1234)...")
    priv = km.load_private_key("private_key.pem", password="1234")
    
    # 2. Encrypt
    msg = b"SECRET_MESSAGE"
    print(f"Encrypting: {msg}")
    encrypted = cipher.encrypt_data(msg, pub)
    
    # 3. Decrypt
    print("Decrypting...")
    decrypted = cipher.decrypt_data(encrypted, priv)
    
    print(f"Decrypted: {decrypted}")
    
    if msg == decrypted:
        print("SUCCESS: Keys are valid and matching.")
    else:
        print("FAILURE: Decrypted message does not match.")

except Exception as e:
    print(f"ERROR: {e}")
    import traceback
    traceback.print_exc()

