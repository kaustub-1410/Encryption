import os
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.backends import default_backend

class KeyManager:
    """
    Handles generation, storage, and loading of RSA-2048 key pairs.
    Now supports Passphrase protection for Private Keys.
    """

    def __init__(self, key_dir="keys"):
        self.key_dir = key_dir
        if not os.path.exists(self.key_dir):
            os.makedirs(self.key_dir)

    def generate_keys(self, password=None, private_key_filename="private_key.pem", public_key_filename="public_key.pem"):
        """
        Generates an RSA-2048 key pair.
        If password is provided, encrypts the private key using Best Practices (Scrypt).
        """
        print("Generating RSA-2048 Key Pair...")
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
            backend=default_backend()
        )
        
        public_key = private_key.public_key()

        # Determine Encryption Algorithm
        if password:
            print("Encrypting Private Key with Passphrase...")
            encryption_algo = serialization.BestAvailableEncryption(password.encode())
        else:
            print("WARNING: Saving Private Key without Passphrase!")
            encryption_algo = serialization.NoEncryption()

        # Save Private Key
        private_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=encryption_algo
        )
        
        priv_path = os.path.join(self.key_dir, private_key_filename)
        with open(priv_path, "wb") as f:
            f.write(private_pem)
        
        # Save Public Key
        public_pem = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        
        pub_path = os.path.join(self.key_dir, public_key_filename)
        with open(pub_path, "wb") as f:
            f.write(public_pem)
        
        return priv_path, pub_path

    def load_private_key(self, filename="private_key.pem", password=None):
        """
        Loads a private key. Requires password if the key is encrypted.
        """
        path = os.path.join(self.key_dir, filename)
        if not os.path.exists(path):
            raise FileNotFoundError(f"Private key not found at {path}")
            
        with open(path, "rb") as f:
            private_key = serialization.load_pem_private_key(
                f.read(),
                password=password.encode() if password else None,
                backend=default_backend()
            )
        return private_key

    def load_public_key(self, filename="public_key.pem"):
        """
        Loads a public key.
        """
        path = os.path.join(self.key_dir, filename)
        if not os.path.exists(path):
            raise FileNotFoundError(f"Public key not found at {path}")
            
        with open(path, "rb") as f:
            public_key = serialization.load_pem_public_key(
                f.read(),
                backend=default_backend()
            )
        return public_key
