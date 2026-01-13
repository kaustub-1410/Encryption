import os

def read_file_bytes(filepath):
    """Reads a file in binary mode and returns bytes."""
    if not os.path.exists(filepath):
        raise FileNotFoundError(f"File not found: {filepath}")
    with open(filepath, "rb") as f:
        return f.read()

def write_file_bytes(filepath, data):
    """Writes bytes to a file."""
    with open(filepath, "wb") as f:
        f.write(data)
    print(f"File saved successfully: {filepath}")
