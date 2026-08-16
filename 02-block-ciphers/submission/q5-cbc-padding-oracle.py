from pwn import *
from Crypto.Util.Padding import pad, unpad

HOST = "0.cloud.chals.io"
PORT = 19966

# target = process(["python", "./server.py"])  # local testing
target = remote(HOST, PORT)

def recvuntil(msg):
    out = target.recvuntil(msg.encode()).decode()
    print(out)
    return out

def sendline(msg):
    print(msg)
    target.sendline(msg.encode())

def recvline():
    out = target.recvline().decode()
    print(out)
    return out

def recvall():
    out = target.recvall().decode()
    print(out)
    return out


# --- Receive inputs ---
recvuntil("IV: ")
iv = bytes.fromhex(recvline())

recvuntil("Flag: ")
ciphertext = bytes.fromhex(recvline())


# --- Oracle ---
def check_padding(iv_hex: str, ct_hex: str) -> bool:
    recvuntil("validated:\n")
    sendline(ct_hex)
    recvuntil("IV:\n")
    sendline(iv_hex)
    return "Valid Padding!" in recvline()


# --- Attack helpers ---
def candidate_bytes(prev_block: bytes, pad_len: int):
    bias = " etaoinshrdlcumwfgypbvkjxqzETAOINSHRDLCUMWFGYPBVKJXQZ0123456789}{_.,!?'-:;()"
    chars = [ord(c) for c in bias]
    chars += list(range(32, 128)) + list(range(256))
    return [ch ^ pad_len ^ prev_block[-pad_len] for ch in chars]


def verify_guess(modified: bytearray, prev_block: bytes, curr_block: bytes, pad_len: int) -> bool:
    if not check_padding(prev_block.hex(), (modified + curr_block).hex()):
        return False
    if pad_len != 1:
        return True
    modified[-2] ^= 1
    ok = check_padding(prev_block.hex(), (modified + curr_block).hex())
    modified[-2] ^= 1
    return ok


def adjust_suffix(modified: bytearray, recovered: bytearray, prev_block: bytes, pad_len: int):
    for k in range(1, pad_len + 1):
        modified[-k] = recovered[-k] ^ (pad_len + 1) ^ prev_block[-k]


def recover_block(prev_block: bytes, curr_block: bytes) -> bytearray:
    recovered = bytearray(16)
    modified = bytearray(prev_block)

    for i in range(0, 16):            
        pad_len = i + 1               
        for guess in candidate_bytes(prev_block, pad_len):
            modified[-pad_len] = guess
            if verify_guess(modified, prev_block, curr_block, pad_len):
                recovered[-pad_len] = guess ^ pad_len ^ prev_block[-pad_len]
                adjust_suffix(modified, recovered, prev_block, pad_len)
                break
    return recovered


# --- Run attack ---
block1, block2 = ciphertext[:16], ciphertext[16:32]
plain1 = recover_block(iv, block1)
plain2 = recover_block(block1, block2)

print((plain1 + plain2).decode(errors="ignore"))

target.close()
