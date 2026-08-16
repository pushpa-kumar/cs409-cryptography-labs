from pwn import *

HOST = "0.cloud.chals.io"
PORT = 32320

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


# ===== YOUR CODE BELOW =====


payload = "00"*1024 # TODO: This variable should finally contain the hex-string you want to send
# ===== YOUR CODE ABOVE =====


recvuntil("string: ")
sendline(payload)

for level in range(100):
    recvuntil("c1: ")
    c1 = recvline().strip()

    recvuntil("c2: ")
    c2 = recvline().strip()
    
    recvuntil("c1 or c2: ")

    # ===== YOUR CODE BELOW =====
    # Write code here to decide whether to send c1 or c2
    # The variable c1 (which is of type str) contains the hex-encoded version of c1 returned by the server
    # The variable c2 (which is of type str) contains the hex-encoded version of c2 returned by the server


    guess = 0 # TODO: Set guess to 1 or 2 accordingly if you think the correct answer is c1 vs. c2 respectively
    c1_bytes = bytes.fromhex(c1)
    c2_bytes = bytes.fromhex(c2)

    # Count matches to plaintext byte (0x00)
    matches_c1 = sum(1 for b in c1_bytes if b == 0x00)
    matches_c2 = sum(1 for b in c2_bytes if b == 0x00)

    # Our encryption will have zero matches
    if matches_c1 == 0:
        guess = 1
    else:
        guess = 2
    # ===== YOUR CODE ABOVE =====

    sendline(f"c{guess}")

recvall()
target.close()
