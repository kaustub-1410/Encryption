from unittest.mock import patch
import sys
import os

# Ensure we can import main
sys.path.append(os.getcwd())
from main import main

print(">>> STARTING AUTOMATED DEMO OF ADVANCED HYBRID ENCRYPTION SYSTEM <<<")
print("--------------------------------------------------------------------")

# Inputs simulation: 
# 1. Generate Keys ("1")
#    - "Press Enter" ("")
# 2. Encrypt File ("2")
#    - "secret.txt"
#    - "keys/public_key.pem" (or verify prompt logic, main.py uses input() or "")
#    - "Press Enter" ("")
# 3. Decrypt File ("3")
#    - "secret.txt.enc"
#    - "keys/private_key.pem"
#    - "Press Enter" ("")
# 4. Exit ("4")

# Note: In main.py:
# choice = input
# key generation -> input("Press Enter...")
# encryption -> input file -> input pub key (default) -> input("Press Enter...")
# decryption -> input file -> input priv key (default) -> input("Press Enter...")

simulated_inputs = [
    "1",              # Generate Keys
    "",               # Press Enter
    "2",              # Encrypt File
    "secret.txt",     # Filepath
    "",               # Public Key (Default)
    "",               # Press Enter
    "3",              # Decrypt File
    "secret.txt.enc", # Encrypted Filepath
    "",               # Private Key (Default)
    "",               # Press Enter
    "4"               # Exit
]

# Use an iterator to yield inputs so we can debug if needed
input_iter = iter(simulated_inputs)

def mock_input(prompt=""):
    try:
        val = next(input_iter)
        # Verify prompts to ensure we are staying in sync (Optional, but good for debug)
        print(f"[USER INPUT] {val}") 
        return val
    except StopIteration:
        return "4" # Fallback exit

with patch('builtins.input', side_effect=mock_input):
    try:
        main()
    except SystemExit:
        print("\n>>> DEMO COMPLETED SUCCESSFULLY <<<")
    except Exception as e:
        print(f"\n>>> DEMO CRASHED: {e} <<<")
