#!/usr/bin/env python3
from pwn import *
from binascii import unhexlify
from typing import Dict

HOST = "0.cloud.chals.io"
PORT = 23369

# connect
# target = process(["python", "./server.py"])
target = remote(HOST, PORT)

# --------- helper comms (from your template) ----------
def recvuntil(msg):
    resp = target.recvuntil(msg.encode()).decode()
    print(resp, end='')   # server already includes the prompt/newline
    return resp

def sendline(msg):
    print(msg)
    target.sendline(msg.encode())

def recvline():
    resp = target.recvline().decode()
    print(resp, end='')
    return resp

def recvall():
    resp = target.recvall().decode()
    print(resp)
    return resp

def send_to_server(input: str) -> tuple[str, str]:
    """
    Sends input string to server. Returns (inp_enc_hex, outp_enc_hex).
    """
    recvuntil("$ ")
    sendline(input)
    recvuntil("Encrypted Input (hex): ")
    inp_enc = recvline().strip()
    recvuntil("Encrypted Output (hex): ")
    outp_enc = recvline().strip()
    return (inp_enc, outp_enc)

BLOCK = 16
def chunks(b: bytes, n: int):
    for i in range(0, len(b), n):
        yield b[i:i+n]

def xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))

PREP_BLOCKS = 56
KNOWN_BYTE = b'C' 
MAX_FLAG_BLOCKS = 24

prep_plain = (KNOWN_BYTE * BLOCK) * PREP_BLOCKS   
inp_enc_hex, out_enc_hex = send_to_server(prep_plain.decode())
inp_enc = unhexlify(inp_enc_hex)


START_PREP_INDEX = 30
keystream_cache: Dict[int, bytes] = {}

for off in range(MAX_FLAG_BLOCKS):
    idx = START_PREP_INDEX + off
    cblk = inp_enc[idx*BLOCK : (idx+1)*BLOCK]
    ks = xor_bytes(cblk, KNOWN_BYTE * BLOCK)
    keystream_cache[off] = ks

flag_inp_enc_hex, flag_out_enc_hex = send_to_server("!flag")
flag_out = unhexlify(flag_out_enc_hex)

plaintext_parts = []
for i, cblk in enumerate(chunks(flag_out, BLOCK)):
    ks = keystream_cache[i]
    ks_use = ks[:len(cblk)]
    pblk = xor_bytes(cblk, ks_use)
    plaintext_parts.append(pblk)

recovered = b"".join(plaintext_parts)
print(recovered.decode())
target.close()