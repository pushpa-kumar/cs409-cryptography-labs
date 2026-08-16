from pwn import *
import hashlib
import ecdsa
import random
from Crypto.Util.number import inverse

HOST = "0.cloud.chals.io"
PORT = 22754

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


recvuntil("Message 1: ")
msg1 = recvline().strip()

recvuntil("r = ")
r_1 = int(recvline().strip())
recvuntil("s = ")
s_1 = int(recvline().strip())

recvuntil("Message 2: ")
msg2 = recvline().strip()

recvuntil("r = ")
r_2 = int(recvline().strip())
recvuntil("s = ")
s_2 = int(recvline().strip())


# ===== YOUR CODE BELOW =====
# Enter the decimal form of the recovered nonce in the variable 'nonce_rec'
# Enter the decimal form of the recovered private key in the variable 'privkey_rec'

# compute hashes exactly the same way server does
h1 = int(hashlib.sha256(msg1.encode()).hexdigest(), 16)
h2 = int(hashlib.sha256(msg2.encode()).hexdigest(), 16)

# curve order
order = ecdsa.SECP256k1.generator.order()

# ensure values are modulo order
r = r_1 % order
s1 = s_1 % order
s2 = s_2 % order

# k = (h1 - h2) * inv(s1 - s2) mod order
num = (h1 - h2) % order
den = (s1 - s2) % order
k = (num * inverse(den, order)) % order

# priv = (s1 * k - h1) * inv(r) mod order
priv = ((s1 * k - h1) * inverse(r, order)) % order

nonce_rec = int(k)
privkey_rec = int(priv)
# ===== YOUR CODE ABOVE =====


recvuntil("Enter recovered nonce (as decimal): ")
sendline(str(nonce_rec))
recvuntil("Enter recvoered private_key (as decimal): ")
sendline(str(privkey_rec))

recvline()
recvline()
target.close()
