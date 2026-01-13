import sys
import os

# Add backend to path
sys.path.append(os.path.join(os.path.dirname(__file__), "backend"))

from src.key_manager import KeyManager

# Force correct directory
KEYS_DIR = os.path.join(os.path.dirname(__file__), "backend", "keys")
if not os.path.exists(KEYS_DIR):
    os.makedirs(KEYS_DIR)

print(f"Generating keys in: {KEYS_DIR}")

km = KeyManager(key_dir=KEYS_DIR)
# Generate with a default password '1234' so we can tell the user what to use
priv, pub = km.generate_keys(password="1234")

print(f"Success! Keys created:\n{priv}\n{pub}")
