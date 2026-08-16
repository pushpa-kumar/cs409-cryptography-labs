from pwn import *
import hashlib
import ecdsa
import random
from Crypto.Util.number import inverse

HOST = "0.cloud.chals.io"
PORT = 24035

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


def point_to_tuple(point):
    return (int(point.x()), int(point.y()))

def tuple_to_point(tup):
    return ecdsa.ellipticcurve.Point(ecdsa.ellipticcurve.CurveFp(ecdsa.NIST256p.curve.p(), ecdsa.NIST256p.curve.a(), ecdsa.NIST256p.curve.b()), tup[0], tup[1])


# -----VARIANT 1-----
recvuntil("Public Key: ")
VARIANT1_PUBKEY = tuple_to_point(eval(recvline().strip()))

# ===== YOUR CODE BELOW =====
# Variables You Have:
#     - VARIANT1_PUBKEY: the public key point used in VARIANT 1 signatures
# Enter the five message (str) you want to get signed in the list 'msgs'

# We only need one signature to recover the private key for Variant 1,
# but server expects 5 messages; provide 5 arbitrary messages.
msgs = [
    "v1_message_1",
    "v1_message_2",
    "v1_message_3",
    "v1_message_4",
    "v1_message_5",
]
# ===== YOUR CODE ABOVE =====

assert len(msgs) == 5
sigs = []
for msg in msgs:
    recvuntil("]: ")
    sendline(msg)
    recvuntil("Signature: ")
    sigs.append(eval(recvline().strip()))
    sigs[-1] = (tuple_to_point(sigs[-1][0]), sigs[-1][1])

recvuntil("Variant 1: ")
challenge_msg_1 = recvline().strip().encode()

# ===== YOUR CODE BELOW =====
# Variables You Have:
#    - VARIANT1_PUBKEY: the public key point used in VARIANT 1 signatures
#    - msgs: the list of messages (str) you had submitted earlier
#    - sigs: list of respective (R, s) VARIANT 1 signatures for each of the messages you had submitted earlier
#    - challenge_msg_1: the message whose VARIANT 1 signature you have to provide
# Set the variable 'R' to the point R of the signature
# Set the variable 's' to the value s of the signature

# Recover private key for Variant 1 from one signature:
G = ecdsa.NIST256p.generator
q = G.order()

# Use first signature to recover private key
R0, s0 = sigs[0]
msg0 = msgs[0].encode()

# Recompute r as in server: r = H(msg + str(PUB.x())). % q
r0 = int(hashlib.sha256(msg0 + str(VARIANT1_PUBKEY.x()).encode()).hexdigest(), 16) % q

# compute h used in signature: h = H(R.x || PUB.x || msg)
h0 = int(hashlib.sha256(str(R0.x()).encode() + str(VARIANT1_PUBKEY.x()).encode() + msg0).hexdigest(), 16) % q

# priv = (s - r) * inv(h) mod q
# (if h == 0 this would fail, but extremely unlikely)
priv1 = ((s0 - r0) * inverse(h0, q)) % q

# Now forge signature on challenge_msg_1
r_c = int(hashlib.sha256(challenge_msg_1 + str(VARIANT1_PUBKEY.x()).encode()).hexdigest(), 16) % q
R = r_c * G
h_c = int(hashlib.sha256(str(R.x()).encode() + str(VARIANT1_PUBKEY.x()).encode() + challenge_msg_1).hexdigest(), 16) % q
s = (r_c + (h_c * priv1)) % q

# ===== YOUR CODE ABOVE =====

recvuntil(")): ")
sendline(f"({point_to_tuple(R)}, {int(s)})")


# -----VARIANT 2-----
recvuntil("Public Key: ")
VARIANT2_PUBKEY = tuple_to_point(eval(recvline().strip()))

# ===== YOUR CODE BELOW =====
# Variables You Have:
#     - VARIANT2_PUBKEY: the public key point used in VARIANT 1 signatures
# Enter the five message (str) you want to get signed in the list 'msgs'

# For Variant 2 the signer computes r = H(msg[:len(msg)//2] + str(priv).encode()).
# If we choose multiple messages with the same first-half, r will be identical across them.
# Then s = r + h*priv. With two signatures (same r, different h) we can solve for priv.
first_half = "A" * 40  # choose a reasonably long identical first half
msgs = [
    first_half + "0" * 40,
    first_half + "1" * 40,
    first_half + "2" * 40,
    first_half + "3" * 40,
    first_half + "4" * 40,
]
# ===== YOUR CODE ABOVE =====

assert len(msgs) == 5
sigs = []
for msg in msgs:
    recvuntil("]: ")
    sendline(msg)
    recvuntil("Signature: ")
    sigs.append(eval(recvline().strip()))
    sigs[-1] = (tuple_to_point(sigs[-1][0]), sigs[-1][1])

recvuntil("Variant 2: ")
challenge_msg_2 = recvline().strip().encode()

# ===== YOUR CODE BELOW =====
# Variables You Have:
#    - VARIANT2_PUBKEY: the public key point used in VARIANT 2 signatures
#    - msgs: the list of messages (str) you had submitted earlier
#    - sigs: list of respective (R, s) VARIANT 2 signatures for each of the messages you had submitted earlier
#    - challenge_msg_2: the message whose VARIANT 2 signature you have to provide
# Set the variable 'R' to the point R of the signature
# Set the variable 's' to the value s of the signature

# Recover private key for Variant 2 using two signatures with same r (same first-half)
G = ecdsa.NIST256p.generator
q = G.order()

# Pick two collected signatures with different h (use indexes 0 and 1)
R1, s1 = sigs[0]
R2, s2 = sigs[1]
msg1 = msgs[0].encode()
msg2 = msgs[1].encode()

# compute h1 and h2 for those signatures as server does:
h1 = int(hashlib.sha256(str(R1.x()).encode() + str(VARIANT2_PUBKEY.x()).encode() + msg1).hexdigest(), 16) % q
h2 = int(hashlib.sha256(str(R2.x()).encode() + str(VARIANT2_PUBKEY.x()).encode() + msg2).hexdigest(), 16) % q

# Now s1 = r + h1 * priv, s2 = r + h2 * priv  => s1 - s2 = (h1 - h2) * priv
# So priv = (s1 - s2) * inv(h1 - h2) mod q
den = (h1 - h2) % q
assert den != 0, "unexpected: h1 == h2. retry with different messages"
priv2 = ((s1 - s2) * inverse(den, q)) % q

# Forge signature for challenge_msg_2:
# Need r' = H(challenge_msg_2[:len//2] + str(priv2).encode()) % q
r_c2 = int(hashlib.sha256(challenge_msg_2[:len(challenge_msg_2)//2] + str(priv2).encode()).hexdigest(), 16) % q
R = r_c2 * G
h_c2 = int(hashlib.sha256(str(R.x()).encode() + str(VARIANT2_PUBKEY.x()).encode() + challenge_msg_2).hexdigest(), 16) % q
s = (r_c2 + (h_c2 * priv2)) % q

# ===== YOUR CODE ABOVE =====

recvuntil(")): ")
sendline(f"({point_to_tuple(R)}, {int(s)})")

target.interactive()
