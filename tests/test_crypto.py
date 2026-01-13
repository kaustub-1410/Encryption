import os
import sys
import unittest

# Add project root to path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.key_manager import KeyManager
from src.crypto_engine import HybridCipher

class TestHybridEncryption(unittest.TestCase):
    
    @classmethod
    def setUpClass(cls):
        cls.key_dir = "test_keys"
        cls.km = KeyManager(key_dir=cls.key_dir)
        cls.cipher = HybridCipher()
        
        # Generate keys once for tests
        cls.priv_path, cls.pub_path = cls.km.generate_keys()
        cls.private_key = cls.km.load_private_key()
        cls.public_key = cls.km.load_public_key()

    @classmethod
    def tearDownClass(cls):
        # Cleanup keys
        import shutil
        if os.path.exists(cls.key_dir):
            shutil.rmtree(cls.key_dir)

    def test_text_encryption_decryption(self):
        original_text = b"This is a secret message for interview!"
        
        # Encrypt
        encrypted_pkg = self.cipher.encrypt_data(original_text, self.public_key)
        self.assertNotEqual(original_text, encrypted_pkg)
        
        # Decrypt
        decrypted_text = self.cipher.decrypt_data(encrypted_pkg, self.private_key)
        self.assertEqual(original_text, decrypted_text)

    def test_integrity_tampering(self):
        original_text = b"Don't touch this!"
        encrypted_pkg = self.cipher.encrypt_data(original_text, self.public_key)
        
        # Tamper with the last byte (part of ciphertext)
        tampered_pkg = encrypted_pkg[:-1] + bytes([encrypted_pkg[-1] ^ 0xFF])
        
        with self.assertRaises(ValueError) as context:
            self.cipher.decrypt_data(tampered_pkg, self.private_key)
        
        self.assertTrue("Integrity Check Failed" in str(context.exception))

    def test_large_file_encryption(self):
        # Create a dummy 1MB file
        dummy_data = os.urandom(1024 * 1024)
        
        encrypted_pkg = self.cipher.encrypt_data(dummy_data, self.public_key)
        decrypted_data = self.cipher.decrypt_data(encrypted_pkg, self.private_key)
        
        self.assertEqual(dummy_data, decrypted_data)

if __name__ == "__main__":
    unittest.main()
