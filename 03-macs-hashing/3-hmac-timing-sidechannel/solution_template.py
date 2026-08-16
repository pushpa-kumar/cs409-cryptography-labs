from pwn import *
import time

HOST = "0.cloud.chals.io"
PORT = 30216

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


# ===== YOUR CODE BELOW =====
# The variable "msg_len" contains the length of the message that the server is asking for
# Set the message that you want to send to the server (in hex, as str) in the variable "msg"

recvuntil("of length ")
msg_len = int(recvuntil(" ")[:-1])
msg = "41" * msg_len

recvuntil("in hex): ")
sendline(msg)
known = ""  
hexchars = "0123456789abcdef"

for pos in range(10):
    best_char = None
    best_time = -1.0

    for c in hexchars:
        recvuntil("omniscience: ")
        guess = known + c + ("0" * (9 - pos))
        t0 = time.time()
        sendline(guess)
        resp = recvline()
        elapsed = time.time() - t0
        if "omniscient" in resp:
            flag_line = recvline()
            print("Flag:", flag_line)
            target.close()
            exit(0)

        if elapsed > best_time:
            best_time = elapsed
            best_char = c
    known += best_char
    print(f"Discovered so far: {known}")

# ===== YOUR CODE ABOVE =====

target.close()
