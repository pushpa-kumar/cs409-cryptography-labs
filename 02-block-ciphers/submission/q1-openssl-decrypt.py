from Crypto.Cipher import AES

# Read key and IV (both stored in hex files)
with open("key.hex", "r") as f:
    key = bytes.fromhex(f.read().strip())

with open("iv.hex", "r") as f:
    iv = bytes.fromhex(f.read().strip())

# Read ciphertext (raw bytes)
with open("ciphertext.bin", "rb") as f:
    ciphertext = f.read()

# Create AES cipher in CBC mode
cipher = AES.new(key, AES.MODE_CBC, iv)

# Decrypt
plaintext = cipher.decrypt(ciphertext)

# Remove PKCS#7 padding (AES block size = 16 bytes)
pad_len = plaintext[-1]
plaintext = plaintext[:-pad_len]
print(plaintext)
