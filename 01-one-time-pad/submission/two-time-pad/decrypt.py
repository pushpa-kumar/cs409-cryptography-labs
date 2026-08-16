with open("ciphertext1.enc", 'rb') as f:
    c1 = f.read()
with open("ciphertext2.enc", 'rb') as f:
    c2 = f.read()

p1_xor_p2 = bytes([x ^ y for x,y in zip(c1,c2)])

knownText1 = b"cs409{"
guess = bytes([x^y for x,y in zip(p1_xor_p2,knownText1)])
text = guess.decode("utf-8")
print(text)

secondText = b"Cryptanalysis"
guess = bytes([x^y for x,y in zip(p1_xor_p2,secondText)])
text = guess.decode("utf-8")
print(text)

knownText1 = b"cs409{one_time_pad"
guess = bytes([x^y for x,y in zip(p1_xor_p2,knownText1)])
text = guess.decode("utf-8")
print(text)

secondText = b"Cryptanalysis frequently"
guess = bytes([x^y for x,y in zip(p1_xor_p2,secondText)])
text = guess.decode("utf-8")
print(text)

knownText1 = b"cs409{one_time_pad_key_reuse"
guess = bytes([x^y for x,y in zip(p1_xor_p2,knownText1)])
text = guess.decode("utf-8")
print(text)

secondText = b"Cryptanalysis frequently involves"
guess = bytes([x^y for x,y in zip(p1_xor_p2,secondText)])
text = guess.decode("utf-8")
print(text)

knownText1 = b"cs409{one_time_pad_key_reuse_compromises"
guess = bytes([x^y for x,y in zip(p1_xor_p2,knownText1)])
text = guess.decode("utf-8")
print(text)

secondText = b"Cryptanalysis frequently involves statistical"
guess = bytes([x^y for x,y in zip(p1_xor_p2,secondText)])
text = guess.decode("utf-8")
print(text)

knownText1 = b"cs409{one_time_pad_key_reuse_compromises_security"
guess = bytes([x^y for x,y in zip(p1_xor_p2,knownText1)])
text = guess.decode("utf-8")
print(text)

secondText = b"Cryptanalysis frequently involves statistical attacks"
guess = bytes([x^y for x,y in zip(p1_xor_p2,secondText)])
text = guess.decode("utf-8")
print(text)
