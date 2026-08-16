#!/usr/bin/env python3
from pathlib import Path
import math

def load_bytes(path):
    return Path(path).read_bytes()

def int_to_base255_msb_first(x, n_digits):
    digits = [0] * n_digits
    for i in range(n_digits-1, -1, -1):
        digits[i] = x % 255
        x //= 255
    return digits, x

def base_digits_to_int_msf(digits, base):
    x = 0
    for d in digits:
        x = x * base + d
    return x

def recover_plaintext(ct_bytes, key_bytes):
    C = int.from_bytes(ct_bytes, 'big')

    if C == 0:
        n_prime = 1
    else:
        n_prime = math.floor(math.log(C, 255)) + 1
    if n_prime > len(key_bytes):
        raise ValueError(f"Need n'={n_prime} base-255 digits but keyfile has only {len(key_bytes)} bytes.")
    c_digits, rem = int_to_base255_msb_first(C, n_prime)
    if rem != 0:
        raise RuntimeError("unexpected leftover when extracting base-255 digits")
    p_digits = []
    for i in range(n_prime):
        ki = key_bytes[i]
        if not (1 <= ki <= 255):
            raise ValueError(f"Key byte {i} = {ki} not in 1..255")
        shift = (ki - 1) % 255
        pi = (c_digits[i] - shift) % 255
        p_digits.append(pi)

    M = base_digits_to_int_msf(p_digits, 255)
    if M == 0:
        plain_bytes = b'\x00'
    else:
        plain_len = (M.bit_length() + 7) // 8
        plain_bytes = M.to_bytes(plain_len, 'big')

    return plain_bytes, p_digits, n_prime

def main():
    ct_path = Path("ciphertext.enc")
    key_path = Path("keyfile")
    if not ct_path.exists() or not key_path.exists():
        print("Put ciphertext.enc and keyfile in current directory.")
        return

    ct = load_bytes(ct_path)
    key = load_bytes(key_path)

    print(f"ciphertext: {len(ct)} bytes, keyfile: {len(key)} bytes")

    try:
        plaintext, p_digits, n_prime = recover_plaintext(ct, key)
    except Exception as e:
        print("Error:", e)
        return
    txt = plaintext.decode('utf-8')
    print("Plaintext utf-8:\n", txt)

if __name__ == "__main__":
    main()
