from pwn import *
from Crypto.Cipher import AES
from Crypto.Util.strxor import strxor

HOST = "0.cloud.chals.io"
PORT = 23369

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


def send_to_server(input: str) -> tuple[str, str]:
    recvuntil("$ ")
    sendline(input)
    recvuntil("Encrypted Input (hex): ")
    inp_enc = recvline().strip()
    recvuntil("Encrypted Output (hex): ")
    outp_enc = recvline().strip()
    return (inp_enc, outp_enc)


# ===== YOUR CODE BELOW =====
# Use the send_to_server(input) function to send your input (str) to the server
# It returns a 2-tuple of strings as output: the first component being the encrypted input (hex-string), the second component being the encrypted output (hex-string)
# ===== MODIFIED ATTACK =====

# 1) Get ciphertext for a dummy parameter
ct_hex = choice1("a=1")
ct = bytes.fromhex(ct_hex)
assert len(ct) >= 16, "ciphertext too short"
C1 = ct[:16]
zero_block = b"\x00" * 16

# 2) New malicious ciphertext: C1 || 0 || 0
malicious = C1 + zero_block + zero_block
got_admin, resp_hex = choice2(malicious.hex())
decrypted_hex = resp_hex.strip()
padded = bytes.fromhex(decrypted_hex)

# Extract plaintext blocks
P1 = padded[0:16]
P3 = padded[32:48]

# Recover key using P1 xor P3
key = strxor(P1, P3)
print("[+] Recovered key (hex):", key.hex())

# 3) Locally encrypt the admin payload with IV=key
admin_params = "user=xyz&admin=true"  # must contain admin=true
cipher = AES.new(key, AES.MODE_CBC, iv=key)
ct_admin = cipher.encrypt(pad(admin_params.encode(), AES.block_size))
print("[+] Sending forged ciphertext to get flag...")
got_admin, flag_enc = choice2(ct_admin.hex())

if got_admin:
    flag_hex = flag_enc.strip()
    flag_enc = bytes.fromhex(flag_hex)

    cipher_flag = AES.new(key, AES.MODE_CBC, iv=key)
    flag_padded = cipher_flag.decrypt(flag_enc)
    flag = unpad(flag_padded, AES.block_size)
    print("[+] Decrypted flag:", flag.decode())
else:
    print("[-] Failed to get admin access. Server response:", flag_enc)

# ===== YOUR CODE ABOVE =====

target.close()
