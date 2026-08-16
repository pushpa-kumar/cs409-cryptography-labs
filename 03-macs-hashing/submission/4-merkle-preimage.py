from pwn import *
from hashlib import sha256
import string

HOST = "0.cloud.chals.io"
PORT = 12145

# Uncomment the 'process' line below when you want to test locally, uncomment the 'remote' line below when you want to execute your exploit on the server
# target = process(["python", "./server.py"])
target = remote(HOST, PORT)


def recvuntil(msg):
    resp = target.recvuntil(msg.encode()).decode()
    print(resp, end='')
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
    print(resp, end='')
    return resp


def get_proof(index: int) -> tuple[int, list[str]]:
    recvuntil(f"-{DATA_LEN-1}: ")
    sendline(str(index))
    recvuntil("Value: ")
    val = int(recvline().strip())
    recvuntil("Proof: ")
    proof = eval(recvline().strip())
    return val, proof


recvuntil("Data Length: ")
DATA_LEN = int(recvline().strip())
recvuntil("Root Hash: ")
ROOT_HASH = recvline().strip()

# ===== YOUR CODE BELOW =====
# You can use the function "get_proof(index : int) -> tuple[int, list[str]]" to retrieve the ASCII value of the character at the specified index and a list of hexstrings of the proof
# Set the data variable to your guess of data (in bytes)
# The variable "DATA_LEN" stores the length of the flag
# The variable "ROOT_HASH" stores the root hash of the Merkle Tree

# ===== YOUR CODE (exploit) =====

charset = [ord(c) for c in string.printable]
discovered = [None] * DATA_LEN

for block in range(DATA_LEN // 4):
    idx = block * 4
    val, proof = get_proof(idx) 
    proof_bytes = [bytes.fromhex(h) for h in proof]

    discovered[idx] = val

    leaf_hash = proof_bytes[-1]

    found = False
    for c in charset:
        if sha256(bytes([c])).digest() == leaf_hash:
            discovered[idx+1] = c
            found = True
            break
    if not found:
        raise RuntimeError(f"Couldn't brute-force immediate sibling at block {block}, hash={leaf_hash.hex()}")

    pair_hash = proof_bytes[-2]
    found_pair = False
    for c2 in charset:
        h2 = sha256(bytes([c2])).digest()
        for c3 in charset:
            h3 = sha256(bytes([c3])).digest()
            if sha256(h2 + h3).digest() == pair_hash:
                discovered[idx+2] = c2
                discovered[idx+3] = c3
                found_pair = True
                break
        if found_pair:
            break
    if not found_pair:
        raise RuntimeError(f"Couldn't brute-force pair at block {block}, hash={pair_hash.hex()}")

data = bytes(discovered)

recvuntil("(in hex): ")
sendline(data.hex())

recvline()

target.close()
