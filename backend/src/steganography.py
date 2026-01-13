from PIL import Image
import os
import base64
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

class Steganography:
    """
    Hides binary data inside a PNG using LSB. Supports AES-128 Encryption.
    """

    def _get_key(self, password: str, salt: bytes) -> bytes:
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=100000,
        )
        return base64.urlsafe_b64encode(kdf.derive(password.encode()))

    def hide_data(self, cover_image_path, secret_message, password=None, output_image_path=None):
        """
        Embeds secret_message (str) into cover image.
        If password provided, encrypts message first.
        """
        if not os.path.exists(cover_image_path):
            raise FileNotFoundError(f"Cover image not found: {cover_image_path}")

        # Prepare Data
        data_bytes = secret_message.encode('utf-8')

        if password:
            salt = os.urandom(16)
            key = self._get_key(password, salt)
            f = Fernet(key)
            # data structure: [SALT(16)][ENCRYPTED_DATA]
            encrypted = f.encrypt(data_bytes)
            final_payload = salt + encrypted
            # Add a flag to indicate encryption? 
            # Ideally we just assume if password is provided to reveal, we try to decrypt.
        else:
            final_payload = data_bytes

        # Standard LSB Encoding
        image = Image.open(cover_image_path).convert('RGB')
        pixels = image.load()
        width, height = image.size

        # Header: 4 bytes length
        data_len = len(final_payload)
        full_data = data_len.to_bytes(4, byteorder='big') + final_payload
        
        # Check capacity
        max_bytes = (width * height * 3) // 8
        if len(full_data) > max_bytes:
             raise ValueError(f"Data too large. Needed: {len(full_data)}, Capacity: {max_bytes}")

        data_bits = ''.join(format(byte, '08b') for byte in full_data)
        data_iter = iter(data_bits)

        # Inject
        try:
            for y in range(height):
                for x in range(width):
                    r, g, b = pixels[x, y]
                    for i in range(3): # RGB
                        try:
                            bit = next(data_iter)
                            val = [r,g,b][i]
                            val = (val & ~1) | int(bit)
                            if i == 0: r = val
                            elif i == 1: g = val
                            else: b = val
                        except StopIteration:
                            pixels[x, y] = (r, g, b)
                            raise StopIteration
                    pixels[x, y] = (r, g, b)
        except StopIteration:
             pass
        
        if not output_image_path:
            output_image_path = os.path.splitext(cover_image_path)[0] + "_stego.png"
            
        image.save(output_image_path, "PNG")
        return output_image_path


    def reveal_data(self, stego_image_path, password=None):
        """
        Extracts hidden data. Decrypts if password provided.
        """
        if not os.path.exists(stego_image_path):
            raise FileNotFoundError(f"Image not found: {stego_image_path}")

        image = Image.open(stego_image_path).convert('RGB')
        pixels = image.load()
        width, height = image.size

        bits = []
        for y in range(height):
            for x in range(width):
                r, g, b = pixels[x, y]
                bits.extend([str(r & 1), str(g & 1), str(b & 1)])
                # Optimization: Stop reading if we have enough? 
                # We need to read length first (32 bits = 32 pixels roughly)
                if len(bits) >= 32 and len(bits) % 8 == 0:
                     # Check length
                     l_bits = "".join(bits[:32])
                     l_val = int(l_bits, 2)
                     total_needed = 32 + (l_val * 8)
                     if len(bits) >= total_needed:
                         break
            else:
                continue
            break

        # Reconstruct
        length_bits = "".join(bits[:32])
        data_len = int(length_bits, 2)
        
        total_bits_needed = 32 + (data_len * 8)
        if len(bits) < total_bits_needed:
             # Just try to parse what we have or fail
             pass

        payload_bits = "".join(bits[32 : total_bits_needed])
        payload_bytes = bytearray()
        for i in range(0, len(payload_bits), 8):
            payload_bytes.append(int(payload_bits[i:i+8], 2))
        
        extracted_data = bytes(payload_bytes)

        if password:
            try:
                # Expect salt(16) + enc_data
                salt = extracted_data[:16]
                enc_data = extracted_data[16:]
                key = self._get_key(password, salt)
                f = Fernet(key)
                decrypted = f.decrypt(enc_data)
                return decrypted.decode('utf-8')
            except Exception as e:
                 return f"Decryption Failed: {str(e)}"
        else:
            try:
                return extracted_data.decode('utf-8')
            except:
                return extracted_data.hex() # Fallback if binary
