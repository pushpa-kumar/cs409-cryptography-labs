from pwn import *
from Crypto.Util.Padding import pad, unpad
from Crypto.Cipher import AES
from Crypto.Util.strxor import strxor
import os

HOST = "0.cloud.chals.io"
PORT = 11437

# Uncomment the 'process' line below when you want to test locally, uncomment the 'remote' line below when you want to execute your exploit on the server
# target = process(["python", "./server.py"])
target = remote(HOST, PORT)


def recvuntil(msg):
    resp = target.recvuntil(msg.encode()).decode()
    print(resp)
    return resp


def sendline(msg):
    print(msg)
    target.sendline(msg.encode())


def recvline():
    resp = target.recvline().decode()
    print(resp)
    return resp


def recvall():
    resp = target.recvall().decode()
    print(resp)
    return resp


def choice1(params: str) -> str:
    recvuntil("parameters: ")
    sendline("1")
    recvuntil("parameters: ")
    sendline(params)
    recvuntil("hex): ")
    ciphertext_hex = recvline().strip()
    return ciphertext_hex


def choice2(params_enc: str) -> tuple[bool, str]:
    recvuntil("parameters: ")
    sendline("2")
    recvuntil("hex): ")
    sendline(params_enc)
    resp = recvline().strip()
    if resp == "Invalid parameters! Incorrect padding or Non-ASCII characters detected!":
        recvuntil("hex): ")
        return False, recvline().strip()
    elif resp == "Your parameters have been successfully submitted!":
        return False, ""
    elif resp == "Welcome, admin!":
        recvuntil("flag: ")
        return True, recvline().strip()


# ===== YOUR CODE BELOW =====
# Use the function choice1(params) the send your parameters (str) to the server (Choice 1)
# It returns (given that your input was successfully processed) the ciphertext as a hex-string
#
# Use the function choice2(params_enc) to send your encrypted parameters (hex string) to the server (Choice 2)
# It returns a 2-tuple: the first component being a boolean indicating whether you got admin access (True) or not (False), the second component being the hex-string returned by the server (empty string in the case that the server returns nothing)
ct_hex = choice1("a=1")  # benign; server allows this
ct = bytes.fromhex(ct_hex)
assert len(ct) >= 16, "ciphertext too short"
C1 = ct[:16]
zero_block = b"\x00" * 16

# 2) Build malicious ciphertext: C1 || 0 || C1
malicious = C1 + zero_block + C1
got_admin, resp_hex = choice2(malicious.hex())
decrypted_hex = resp_hex.strip()
padded = bytes.fromhex(decrypted_hex)

# P1 = first block; P3 = third block
P1 = padded[0:16]
P3 = padded[32:48]

# Key = P1 xor P3
key = strxor(P1, P3)
print(" Recovered key (hex):", key.hex())

# 3) Locally encrypt the admin payload and submit to get the flag
admin_params = "x=1&admin=true"  # any valid param string containing admin=true
cipher = AES.new(key, AES.MODE_CBC, iv=key)
ct_admin = cipher.encrypt(pad(admin_params.encode(), AES.block_size))
print(" Sending forged ciphertext to get flag...")
got_admin, flag_enc = choice2(ct_admin.hex())

if got_admin:
    flag_hex = flag_enc.strip()
    flag_enc = bytes.fromhex(flag_hex)

    # Decrypt the flag using AES-CBC with IV = key
    cipher_flag = AES.new(key, AES.MODE_CBC, iv=key)
    flag_padded = cipher_flag.decrypt(flag_enc)
    flag = unpad(flag_padded, AES.block_size)
    print("Decrypted flag:", flag.decode())
else:
    print("Failed to get admin access. Server response:")
    print(flag_enc)
# ===== YOUR CODE ABOVE =====


try:
    target.close()
except:
    pass