from fastapi import FastAPI, UploadFile, File, Form, HTTPException
from fastapi.responses import FileResponse, JSONResponse
from fastapi.middleware.cors import CORSMiddleware
import shutil
import os
import sys

# Add backend directory to path so 'src' module can be found
sys.path.append(os.path.dirname(__file__))

from src.key_manager import KeyManager
from src.crypto_engine import HybridCipher
from src.steganography import Steganography
from src.utils import read_file_bytes, write_file_bytes

app = FastAPI(title="Advanced Encryption API")

# Enable CORS for Next.js
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Directories
TEMP_DIR = "temp_uploads"
if not os.path.exists(TEMP_DIR):
    os.makedirs(TEMP_DIR)

KEYS_DIR = os.path.join(os.path.dirname(__file__), "keys")
km = KeyManager(key_dir=KEYS_DIR)
cipher = HybridCipher()
stego = Steganography()

@app.get("/")
def read_root():
    return {"status": "System Online", "version": "3.0"}

@app.post("/keys/generate")
def generate_keys(password: str = Form(None)):
    try:
        priv, pub = km.generate_keys(password=password)
        return {"status": "success", "private_key_path": priv, "public_key_path": pub}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/encrypt")
async def encrypt_file(
    file: UploadFile = File(...),
    public_key_file: UploadFile = File(None), # Optional, uses default if None
    signing_key_file: UploadFile = File(None), # Optional
    signing_password: str = Form(None),
    algorithm: str = Form("AES"), # AES or CHACHA20
    compression: str = Form("LZMA") # LZMA, ZLIB, NONE
):
    try:
        # Save uploaded file
        file_path = os.path.join(TEMP_DIR, file.filename)
        with open(file_path, "wb") as buffer:
            shutil.copyfileobj(file.file, buffer)
            
        # Get Public Key
        if public_key_file:
            pk_path = os.path.join(TEMP_DIR, public_key_file.filename)
            with open(pk_path, "wb") as buffer:
                shutil.copyfileobj(public_key_file.file, buffer)
            pub_key = km.load_public_key(pk_path) # Need to adjust wrapper to accept full path
            # Hack: KeyManager wrapper forces keys/ dir. Let's fix it by loading manually here or temporary symlink.
            # Best fix: Use standard cryptography load functions here directly to handle temp paths.
            from cryptography.hazmat.primitives import serialization
            from cryptography.hazmat.backends import default_backend
            with open(pk_path, "rb") as f:
                pub_key = serialization.load_pem_public_key(f.read(), backend=default_backend())
        else:
            # Fallback to default
            pub_key = km.load_public_key("public_key.pem")

        # Get Signing Key
        priv_key = None
        if signing_key_file:
            sk_path = os.path.join(TEMP_DIR, signing_key_file.filename)
            with open(sk_path, "wb") as buffer:
                shutil.copyfileobj(signing_key_file.file, buffer)
            
            with open(sk_path, "rb") as f:
                priv_key = serialization.load_pem_private_key(
                    f.read(),
                    password=signing_password.encode() if signing_password else None,
                    backend=default_backend()
                )

        # Encrypt
        data = read_file_bytes(file_path)
        encrypted_data = cipher.encrypt_data(
            data, 
            pub_key, 
            sender_private_key=priv_key,
            algorithm=algorithm,
            compression=compression
        )
        
        out_path = file_path + ".enc"
        write_file_bytes(out_path, encrypted_data)
        
        return FileResponse(out_path, filename=f"{file.filename}.enc")

    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/decrypt")
async def decrypt_file(
    file: UploadFile = File(...),
    private_key_file: UploadFile = File(None),
    password: str = Form(None),
    sender_public_key: UploadFile = File(None)
):
    try:
        print(f"DEBUG: Decrypt called. Password received: '{password}'")
        # Save file
        file_path = os.path.join(TEMP_DIR, file.filename)
        with open(file_path, "wb") as buffer:
            shutil.copyfileobj(file.file, buffer)
            
        # Private Key
        if private_key_file:
             pk_path = os.path.join(TEMP_DIR, private_key_file.filename)
             with open(pk_path, "wb") as buffer:
                shutil.copyfileobj(private_key_file.file, buffer)
             
             from cryptography.hazmat.primitives import serialization
             from cryptography.hazmat.backends import default_backend
             with open(pk_path, "rb") as f:
                priv_key = serialization.load_pem_private_key(
                    f.read(),
                    password=password.encode() if password else None,
                    backend=default_backend()
                )
        else:
             priv_key = km.load_private_key("private_key.pem", password=password)

        # Sender Key
        sender_pub = None
        if sender_public_key:
             sp_path = os.path.join(TEMP_DIR, sender_public_key.filename)
             with open(sp_path, "wb") as buffer:
                shutil.copyfileobj(sender_public_key.file, buffer)
             with open(sp_path, "rb") as f:
                sender_pub = serialization.load_pem_public_key(f.read(), backend=default_backend())

        # Decrypt
        data = read_file_bytes(file_path)
        decrypted_data = cipher.decrypt_data(data, priv_key, sender_public_key=sender_pub)
        
        out_path = file_path.replace(".enc", "") + ".decrypted"
        write_file_bytes(out_path, decrypted_data)
        
    except Exception as e:
        import traceback
        with open("backend_error.log", "w") as f:
            f.write(traceback.format_exc())
        traceback.print_exc()
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/stego/hide")
async def hide_stego(
    image: UploadFile = File(...),
    message: str = Form(None),
    secret_file: UploadFile = File(None),
    password: str = Form(None)
):
    try:
        # Save image
        file_path = os.path.join(TEMP_DIR, image.filename)
        with open(file_path, "wb") as buffer:
            shutil.copyfileobj(image.file, buffer)
            
        # Hide Data
        if secret_file:
             # Save secret file temp
             sf_path = os.path.join(TEMP_DIR, secret_file.filename)
             with open(sf_path, "wb") as buffer:
                 shutil.copyfileobj(secret_file.file, buffer)
             
             # Read bytes
             with open(sf_path, "rb") as f:
                 file_bytes = f.read()
             
             # Hide (filename, bytes)
             secret_data = (secret_file.filename, file_bytes)
             output_path = stego.hide_data(file_path, secret_data, password, is_file=True)
        elif message:
             output_path = stego.hide_data(file_path, message, password, is_file=False)
        else:
             raise HTTPException(status_code=400, detail="Either message or secret_file must be provided")
        
        return FileResponse(output_path, filename=f"stego_{image.filename}")
    except Exception as e:
        import traceback
        traceback.print_exc()
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/stego/reveal")
async def reveal_stego(
    image: UploadFile = File(...),
    password: str = Form(None)
):
    try:
        # Save image
        file_path = os.path.join(TEMP_DIR, image.filename)
        with open(file_path, "wb") as buffer:
            shutil.copyfileobj(image.file, buffer)
            
        # Reveal Data
        result = stego.reveal_data(file_path, password)
        
        if result["type"] == "file":
             # We need to return a file download
             # Save to temp
             out_filename = "revealed_" + result["filename"]
             out_path = os.path.join(TEMP_DIR, out_filename)
             with open(out_path, "wb") as f:
                 f.write(result["data"])
             return FileResponse(out_path, filename=out_filename)
        elif result["type"] == "text":
             return {"status": "success", "message": result["message"]}
        else:
             return {"status": "error", "message": result["message"]}
    except Exception as e:
        import traceback
        traceback.print_exc()
        raise HTTPException(status_code=500, detail=str(e))

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
