import os
import sys
import unittest
from PIL import Image

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.key_manager import KeyManager
from src.crypto_engine import HybridCipher
from src.steganography import Steganography

class TestAdvancedFeatures(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.test_dir = "test_v2_artifacts"
        if not os.path.exists(cls.test_dir):
            os.makedirs(cls.test_dir)
            
        cls.km = KeyManager(key_dir=cls.test_dir)
        cls.cipher = HybridCipher()
        cls.stego = Steganography()
        
        # Generate Password Protected Key (Sender)
        cls.sender_pass = "securepass123"
        cls.sender_priv_path, cls.sender_pub_path = cls.km.generate_keys(
            password=cls.sender_pass, 
            private_key_filename="sender_priv.pem", 
            public_key_filename="sender_pub.pem"
        )
        
        # Generate Standard Key (Receiver)
        cls.recv_priv_path, cls.recv_pub_path = cls.km.generate_keys(
            private_key_filename="recv_priv.pem", 
            public_key_filename="recv_pub.pem"
        )

        # Create a dummy cover image (100x100 white PNG)
        cls.cover_img_path = os.path.join(cls.test_dir, "cover.png")
        img = Image.new('RGB', (100, 100), color='white')
        img.save(cls.cover_img_path)

    @classmethod
    def tearDownClass(cls):
        # Optional: cleanup
        pass

    def test_full_pipeline_with_signature(self):
        """
        Test: Compression -> Sign (RSA-PSS) -> Encrypt -> Decrypt -> Verify -> Decompress
        """
        data = b"Military Grade Secrets! " * 50 # 1.2KB
        
        sender_priv = self.km.load_private_key("sender_priv.pem", password=self.sender_pass)
        sender_pub = self.km.load_public_key("sender_pub.pem")
        
        recv_pub = self.km.load_public_key("recv_pub.pem")
        recv_priv = self.km.load_private_key("recv_priv.pem")
        
        # Encrypt + Sign
        encrypted_pkg = self.cipher.encrypt_data(data, recv_pub, sender_private_key=sender_priv)
        
        # Decrypt + Verify
        decrypted_data = self.cipher.decrypt_data(encrypted_pkg, recv_priv, sender_public_key=sender_pub)
        
        self.assertEqual(data, decrypted_data)

    def test_password_protection_failure(self):
        """
        Ensure loading protected key without password fails.
        """
        with self.assertRaises(ValueError) as context:
            # Cryptography library raises ValueError or TypeError usually for bad password
             self.km.load_private_key("sender_priv.pem", password="wrongpassword")
        
        # Note: exact exception might be different depending on backend, but it raises Exception.

    def test_steganography(self):
        """
        Test hiding data in image.
        """
        secret_data = b"Hidden Payload"
        stego_path = os.path.join(self.test_dir, "stego.png")
        
        self.stego.hide_data(self.cover_img_path, secret_data, stego_path)
        
        revealed_data = self.stego.reveal_data(stego_path)
        self.assertEqual(secret_data, revealed_data)

    def test_lzma_compression_effect(self):
        """
        Verify that compression is actually happening (conceptually).
        Since we pad and add headers, small strings might get bigger. 
        We trust the library call, but we test the pipeline integrity.
        """
        # Compressible string
        data = b"A" * 10000 
        recv_pub = self.km.load_public_key("recv_pub.pem")
        
        # Encrypt without signing
        encrypted_pkg_compressed = self.cipher.encrypt_data(data, recv_pub)
        
        # Check size: 10KB -> LZMA < 1KB -> + Headers (~300B) < 2KB
        self.assertLess(len(encrypted_pkg_compressed), 2000)

if __name__ == "__main__":
    unittest.main()
