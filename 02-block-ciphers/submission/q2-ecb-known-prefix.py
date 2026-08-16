# smart_decrypt.py
from pathlib import Path

HEADER = "_Have you heard about the \\{quick\\} brown fox which jumps over the lazy dog?\n__The decimal number system uses the digits 0123456789!\n___The flag is: "

def chunks(b: bytes, n: int):
    return [b[i:i+n] for i in range(0, len(b), n)]

def find_alignment(blocks, header):
    H = len(header)
    equal_pairs = [(i, j) for i in range(H) for j in range(i+1, H) if header[i] == header[j]]
    for s in range(0, len(blocks) - H + 1):
        ok = True
        for i, j in equal_pairs:
            if blocks[s + i] != blocks[s + j]:
                ok = False
                break
        if ok:
            return s
    return None

def main():
    ct = Path("ciphertext.bin").read_bytes()
    blocks = chunks(ct, 16)
    print("Total ciphertext blocks:", len(blocks))
    print("Total HEADER chars:", len(HEADER))

    s = find_alignment(blocks, HEADER)
    if s is None:
        print("Could not find alignment. Are you sure the HEADER string exactly matches the one used for encryption?")
        return

    print(f"Found header starting at block index: {s}")
    mapping = {}
    for i, ch in enumerate(HEADER):
        b = blocks[s + i]
        mapping[b] = ch
    recovered = ''.join(mapping.get(b, '?') for b in blocks)

    print("\nRecovered text (header + flag):\n")
    print(recovered)

    flag = recovered[s + len(HEADER):]

    print("\nRecovered flag (after header):\n", flag)

if __name__ == "__main__":
    main()
