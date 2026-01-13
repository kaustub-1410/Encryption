import os
import lzma
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding, hashes, hmac
from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
from cryptography.hazmat.backends import default_backend

class HybridCipher:
    """
    Implements Advanced Hybrid Encryption v2.0:
    - Layer 1: LZMA Compression
    - Layer 2: AES-256-CBC Encryption
    - Layer 3: HMAC-SHA256 Integrity
    - Layer 4: RSA-2048 Key Exchange (OAEP)
    - Layer 5: RSA Digital Signatures (PSS) (Optional)
    """

    def __init__(self):
        self.backend = default_backend()
        self.aes_key_size = 32  # 256 bits
        self.block_size = 128   # AES block size in bits

    # Removed generate_signing_keys as we reuse RSA keys


    def encrypt_data(self, data_bytes, recipient_public_key, sender_private_key=None):
        """
        Encrypts bytes using a multilayer hybrid approach.
        Format:
        [EncAESKey(256)] [IV(16)] [HMAC(32)] [SigLen(4)] [Signature(?)] [AES Ciphertext]
        """
        # 1. Compress Data (LZMA)
        compressed_data = lzma.compress(data_bytes)

        # 2. Generate Ephemeral Keys
        session_key = os.urandom(self.aes_key_size)
        iv = os.urandom(16)

        # 3. Encrypt Data with AES-256-CBC
        padder = padding.PKCS7(self.block_size).padder()
        padded_data = padder.update(compressed_data) + padder.finalize()

        cipher = Cipher(algorithms.AES(session_key), modes.CBC(iv), backend=self.backend)
        encryptor = cipher.encryptor()
        ciphertext = encryptor.update(padded_data) + encryptor.finalize()

        # 4. Calculate HMAC-SHA256 of Ciphertext
        h = hmac.HMAC(session_key, hashes.SHA256(), backend=self.backend)
        h.update(ciphertext)
        hmac_tag = h.finalize()

        # 5. Digital Signature (RSA-PSS)
        signature = b""
        if sender_private_key:
            signature = sender_private_key.sign(
                ciphertext + hmac_tag,
                asym_padding.PSS(
                    mgf=asym_padding.MGF1(hashes.SHA256()),
                    salt_length=asym_padding.PSS.MAX_LENGTH
                ),
                hashes.SHA256()
            )

        sig_len = len(signature).to_bytes(4, byteorder='big')

        # 6. Encrypt Session Key with RSA Public Key
        encrypted_session_key = recipient_public_key.encrypt(
            session_key,
            asym_padding.OAEP(
                mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )

        return encrypted_session_key + iv + hmac_tag + sig_len + signature + ciphertext

    def decrypt_data(self, encrypted_package, recipient_private_key, sender_public_key=None):
        """
        Decrypts the hybrid packet.
        Format: [EncAESKey(256)] [IV(16)] [HMAC(32)] [SigLen(4)] [Signature(?)] [Ciphertext]
        """
        KEY_LEN = 256
        IV_LEN = 16
        HMAC_LEN = 32
        LEN_FIELD = 4

        cursor = 0
        encrypted_session_key = encrypted_package[cursor : cursor+KEY_LEN]
        cursor += KEY_LEN
        
        iv = encrypted_package[cursor : cursor+IV_LEN]
        cursor += IV_LEN
        
        received_hmac = encrypted_package[cursor : cursor+HMAC_LEN]
        cursor += HMAC_LEN

        sig_len_bytes = encrypted_package[cursor : cursor+LEN_FIELD]
        sig_len = int.from_bytes(sig_len_bytes, byteorder='big')
        cursor += LEN_FIELD

        received_signature = b""
        if sig_len > 0:
            received_signature = encrypted_package[cursor : cursor+sig_len]
            cursor += sig_len
        
        ciphertext = encrypted_package[cursor:]

        # 1. Decrypt Session Key
        try:
            session_key = recipient_private_key.decrypt(
                encrypted_session_key,
                asym_padding.OAEP(
                    mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None
                )
            )
        except Exception:
            raise ValueError("Decryption failed: Invalid RSA Key.")

        # 2. Verify HMAC
        h = hmac.HMAC(session_key, hashes.SHA256(), backend=self.backend)
        h.update(ciphertext)
        try:
            h.verify(received_hmac)
        except:
            raise ValueError("Integrity Check Failed: Data has been tampered with!")

        # 3. Verify Signature (if exists and sender pub key provided)
        if sig_len > 0 and sender_public_key:
            try:
                sender_public_key.verify(
                    received_signature,
                    ciphertext + received_hmac,
                    asym_padding.PSS(
                        mgf=asym_padding.MGF1(hashes.SHA256()),
                        salt_length=asym_padding.PSS.MAX_LENGTH
                    ),
                    hashes.SHA256()
                )
            except:
                raise ValueError("Signature Verification Failed: Sender is NOT who they claim to be!")
        elif sig_len > 0 and not sender_public_key:
             # Signature exists but we weren't given a key to verify it.
             # We can warn or proceed. Safe to proceed, just authenticated encryption is verified.
             pass

        # 4. Decrypt AES
        cipher = Cipher(algorithms.AES(session_key), modes.CBC(iv), backend=self.backend)
        decryptor = cipher.decryptor()
        padded_data = decryptor.update(ciphertext) + decryptor.finalize()

        # 5. Unpad
        try:
            unpadder = padding.PKCS7(self.block_size).unpadder()
            compressed_data = unpadder.update(padded_data) + unpadder.finalize()
        except:
             raise ValueError("decryption failed: padding error")

        # 6. Decompress
        try:
            data = lzma.decompress(compressed_data)
        except lzma.LZMAError:
             # Fallback for backward compatibility? No, strictly v2
             raise ValueError("Decompression failed. Corrupt data.")

        return data
