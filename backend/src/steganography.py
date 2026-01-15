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

    def hide_data(self, cover_image_path, secret_data, password=None, output_image_path=None, is_file=False):
        """
        Embeds secret_data (str key or bytes) into cover image.
        If is_file is True, secret_data must be bytes.
        Structure: [Len(4)] [Type(1)] [Data...]
        Type: 0 = Text, 1 = File (followed by FilenameLen(2) + Filename + FileBytes)
        """
        if not os.path.exists(cover_image_path):
            raise FileNotFoundError(f"Cover image not found: {cover_image_path}")

        # Prepare Data
        if is_file:
            # secret_data is already bytes tuple (filename, bytes) or just bytes?
            # Let's assume input secret_data is tuple (filename_str, file_bytes)
            filename, file_bytes = secret_data
            fname_bytes = filename.encode('utf-8')
            fname_len = len(fname_bytes).to_bytes(2, byteorder='big')
            # Type 1 payload: [FnameLen(2)] [Fname] [FileBytes]
            payload = b'\x01' + fname_len + fname_bytes + file_bytes
        else:
            # Text mode
            data_bytes = secret_data.encode('utf-8')
            # Type 0 payload: [Type(1)] [TextBytes]
            payload = b'\x00' + data_bytes

        if password:
            salt = os.urandom(16)
            key = self._get_key(password, salt)
            f = Fernet(key)
            # data structure: [SALT(16)][ENCRYPTED_DATA]
            encrypted = f.encrypt(payload)
            final_payload = salt + encrypted
        else:
            final_payload = payload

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
                
                # Parse Payload Type
                type_byte = decrypted[0]
                content = decrypted[1:]
                
                if type_byte == 1:
                    # File: [FnameLen(2)] [Fname] [FileBytes]
                    fname_len = int.from_bytes(content[:2], byteorder='big')
                    filename = content[2:2+fname_len].decode('utf-8')
                    file_data = content[2+fname_len:]
                    return {"type": "file", "filename": filename, "data": file_data}
                else:
                    return {"type": "text", "message": content.decode('utf-8')}

            except Exception as e:
                 return {"type": "error", "message": f"Decryption Failed: {str(e)}"}
        else:
            try:
                # No password, try to parse directly
                type_byte = extracted_data[0]
                content = extracted_data[1:]
                if type_byte == 1:
                     fname_len = int.from_bytes(content[:2], byteorder='big')
                     filename = content[2:2+fname_len].decode('utf-8')
                     file_data = content[2+fname_len:]
                     return {"type": "file", "filename": filename, "data": file_data}
                elif type_byte == 0:
                     return {"type": "text", "message": content.decode('utf-8')}
                else:
                     # Legacy fallback (v1 used raw bytes)
                     return {"type": "text", "message": extracted_data.decode('utf-8')}
            except:
                return {"type": "error", "message": "Failed to parse data"}
