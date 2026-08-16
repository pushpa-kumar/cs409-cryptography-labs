import hashlib
with open("ciphertext.enc",'rb') as f:
    c=f.read()
# print(c.hex())

def guessKey(knownMessage:bytes,cypher:bytes):
    size=min(len(knownMessage),len(cypher))
    guess=b""
    for i in range(size):
        guess += chr((cypher[i] - knownMessage[i]) % 128).encode()
    return guess



knownMessage=b"cs409{"

guess = guessKey(knownMessage,c)
print(list(guess))

key=chr(guess[0]).encode()
for i in range(1,len(c)):
    key+=chr(hashlib.sha256(key).digest()[0]%128).encode()
msg=b""

for i in range(len(key)):
    msg += chr((c[i] - key[i]) % 128).encode()
print(msg.decode('ascii'))