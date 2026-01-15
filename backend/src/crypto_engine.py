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


    def encrypt_data(self, data_bytes, recipient_public_key, sender_private_key=None, algorithm="AES", compression="LZMA"):
        """
        Encrypts bytes using a multilayer hybrid approach.
        Format:
        [Header(1): AlgoType] [EncAESKey(256)] [IV(12/16)] [HMAC(32)] [SigLen(4)] [Signature(?)] [Ciphertext]
        AlgoType: 0=AES-256-CBC, 1=ChaCha20-Poly1305
        """
        # 1. Compress Data
        if compression == "LZMA":
            compressed_data = lzma.compress(data_bytes)
        elif compression == "ZLIB":
            import zlib
            compressed_data = zlib.compress(data_bytes)
        else:
            compressed_data = data_bytes

        # 2. Generate Ephemeral Keys
        session_key = os.urandom(self.aes_key_size)
        
        # 3. Encrypt Data
        algo_byte = b'\x00'
        ciphertext = b""
        iv = b""
        tag = b"" # For Poly1305

        if algorithm == "CHACHA20":
            algo_byte = b'\x01'
            iv = os.urandom(12) # 96-bit nonce
            # ChaCha20-Poly1305 does not need padding
            cipher = Cipher(algorithms.ChaCha20(session_key, iv), mode=None, backend=self.backend)
            encryptor = cipher.encryptor()
            ciphertext = encryptor.update(compressed_data)
            # Poly1305 is usually combined, but standard library separates or uses ChaCha20Poly1305 construction.
            # Using the AEAD construction:
            cipher = Cipher(algorithms.ChaCha20(session_key, iv), mode=None, backend=self.backend)
            # Wait, cryptography lib has ChaCha20Poly1305 as a separate primitive for easy use
            from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
            aad = b"authenticated_header" # Optional
            chacha = ChaCha20Poly1305(session_key)
            ciphertext = chacha.encrypt(iv, compressed_data, aad) 
            # Note: ChaCha20Poly1305.encrypt returns ciphertext + tag appended.
            # We don't need separate HMAC for integrity if using AEAD.
            # BUT to keep format consistent with AES-CBC legacy structure, we might stick to AES logic or fork logic.
            # Let's use clean fork logic based on Header.
            
            # REVISION: To allow robust structure, we will treat the "Ciphertext" block as the AEAD output.
            # We still need a separate HMAC? No, AEAD covers it. 
            # But the outer HMAC in our v1 was for the *encrypted ciphertext*. 
            # ChaCha20Poly1305 protects integrity of ciphertext itself.
            # Let's keep the HMAC layer for uniformity or drop it for ChaCha.
            # Let's iterate:
            # AES flow: Encrypt -> HMAC(Ciphertext)
            # ChaCha flow: AEAD Encrypt (includes Tag) -> HMAC(AEAD Output)? Redundant but safe.
            # Let's keep the HMAC for the "Hybrid Packet" integrity to protect the Header/Key/IV too?
            # Actually, standard Hybrid encryption: Encrypt key with RSA. Encrypt data with symmetric.
            
            # Simple approach:
            # 1. Encrypt data (AES-CBC or ChaCha20-Poly1305) -> produces 'core_cipher_blob'
            # 2. RSA Encrypt Session Key.
            # 3. Sign 'core_cipher_blob'.
            # 4. Pack.
            
            pass # Implemented below
        else:
            # AES-256-CBC default
            iv = os.urandom(16)
            padder = padding.PKCS7(self.block_size).padder()
            padded_data = padder.update(compressed_data) + padder.finalize()
            cipher = Cipher(algorithms.AES(session_key), modes.CBC(iv), backend=self.backend)
            encryptor = cipher.encryptor()
            ciphertext = encryptor.update(padded_data) + encryptor.finalize()

        # Handle ChaCha20 Implementation proper
        if algorithm == "CHACHA20":
             from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
             chacha = ChaCha20Poly1305(session_key)
             # IV for ChaCha is 12 bytes
             iv = os.urandom(12)
             # Combine IV + Ciphertext+Tag
             # We treat this whole thing as 'ciphertext' for the outer layers?
             # No, we need to store IV.
             real_ciphertext = chacha.encrypt(iv, compressed_data, None)
             # For uniformity, we put real_ciphertext into 'ciphertext' variable
             ciphertext = real_ciphertext
             # Padding iv to 16 bytes for fixed offset header? Or use dynamic parsing.
             # Our decryptor uses fixed offsets.
             # AES IV=16. ChaCha IV=12.
             # Let's pad ChaCha IV with 4 zeros for file format consistency or add metadata.
             iv = iv + b'\x00\x00\x00\x00' 

        # 4. Calculate HMAC-SHA256 of Ciphertext (for AES) or just reuse for ChaCha (double integrity)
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

        return algo_byte + encrypted_session_key + iv + hmac_tag + sig_len + signature + ciphertext

    def decrypt_data(self, encrypted_package, recipient_private_key, sender_public_key=None):
        """
        Decrypts the hybrid packet.
        Format: [Algo(1)] [EncAESKey(256)] [IV(16)] [HMAC(32)] [SigLen(4)] [Signature(?)] [Ciphertext]
        """
        KEY_LEN = 256
        IV_LEN = 16 # Fixed slot, even if ChaCha uses 12
        HMAC_LEN = 32
        LEN_FIELD = 4

        cursor = 0
        algo_byte = encrypted_package[cursor : cursor+1]
        cursor += 1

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
        # Note: For ChaCha, this HMAC is technically redundant if using Poly1305, but we check it anyway as it protects the blob structure
        h = hmac.HMAC(session_key, hashes.SHA256(), backend=self.backend)
        h.update(ciphertext)
        try:
            h.verify(received_hmac)
        except:
            raise ValueError("Integrity Check Failed: Data has been tampered with!")

        # 3. Verify Signature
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

        # 4. Decrypt Data
        compressed_data = b""
        
        if algo_byte == b'\x01': # ChaCha20
             from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
             chacha = ChaCha20Poly1305(session_key)
             real_iv = iv[:12] # Truncate padding
             try:
                compressed_data = chacha.decrypt(real_iv, ciphertext, None)
             except:
                raise ValueError("ChaCha20 Decryption Failed")
        else: # AES (Default)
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
        # Try LZMA first, if fail try ZLIB, else plain? Or assume LZMA default?
        # We didn't encode compression type. Let's try flexible decompression.
        try:
            data = lzma.decompress(compressed_data)
        except lzma.LZMAError:
            try:
                import zlib
                data = zlib.decompress(compressed_data)
            except:
                # Assume uncompressed
                data = compressed_data

        return data
