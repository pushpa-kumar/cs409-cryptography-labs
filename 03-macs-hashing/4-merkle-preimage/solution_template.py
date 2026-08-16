#!/usr/bin/env python3
from pwn import *
from hashlib import sha256
import string
import sys
import time

# ===== CONFIG =====
HOST = "0.cloud.chals.io"
PORT = 12145
# For local testing uncomment below and comment remote(...) later
# target = process(["python", "./server.py"])

# pwnlib verbosity: set to 'debug' while debugging network/protocol issues, otherwise 'info' or 'warning'
context.log_level = 'debug'

# Create connection (remote)
def make_target():
    try:
        return remote(HOST, PORT, timeout=15)
    except Exception as e:
        print(f"[!] Could not connect to {HOST}:{PORT} -> {e}")
        raise

target = make_target()

# ===== Robust recv helpers (avoid raw EOFError) =====
def safe_recv(timeout=5):
    """Try to receive up to `timeout` seconds; return bytes (may be empty)."""
    try:
        b = target.recv(timeout=timeout)
        return b
    except EOFError:
        return b''
    except Exception as e:
        # generic catch so script prints something useful
        print(f"[!] recv error: {e}")
        return b''

def safe_recvuntil(tok: str, timeout=10) -> str:
    """Recv until token; if connection closes, print leftover and raise RuntimeError with context."""
    try:
        data = target.recvuntil(tok.encode(), timeout=timeout)
        s = data.decode(errors='replace')
        print(s, end='')
        return s
    except EOFError:
        # connection closed: try to fetch leftover data and show it
        try:
            leftover = target.recv(timeout=1)
            if leftover:
                print(leftover.decode(errors='replace'), end='')
        except Exception:
            pass
        raise RuntimeError(f"Connection closed by remote while waiting for: {tok!r}")
    except Exception as e:
        # other errors (timeout, etc.)
        raise RuntimeError(f"recvuntil error waiting for {tok!r}: {e}")

def safe_recvline(timeout=10) -> str:
    """Recv a single line, return decoded string (no trailing newline)."""
    try:
        data = target.recvline(timeout=timeout)
        s = data.decode(errors='replace')
        print(s, end='')
        return s
    except EOFError:
        raise RuntimeError("Connection closed by remote while waiting for a line")
    except Exception as e:
        raise RuntimeError(f"recvline error: {e}")

def safe_sendline(s: str):
    print(f">>> send: {s}")
    target.sendline(s.encode())

# ===== Proof retrieval wrapper =====
def get_proof(index: int, data_len: int) -> tuple[int, list[str]]:
    """
    Interacts with the service to ask for a leaf proof.
    Returns (value:int, proof:list(hexstrings))
    """
    # service prompts vary; adapt based on what server displays. These are from your original script.
    safe_recvuntil(f"-{data_len-1}: ")
    safe_sendline(str(index))
    safe_recvuntil("Value: ")
    val_line = safe_recvline().strip()
    try:
        val = int(val_line)
    except Exception:
        # if parsing fails, show debug and raise
        raise RuntimeError(f"Couldn't parse Value from line: {val_line!r}")
    safe_recvuntil("Proof: ")
    proof_line = safe_recvline().strip()
    # The server printed a Python list literal like "['abcd', '1234', ...]"
    try:
        proof = eval(proof_line, {"__builtins__": None}, {})
        if not isinstance(proof, list):
            raise RuntimeError("Proof is not a list")
    except Exception as e:
        raise RuntimeError(f"Couldn't parse Proof: {e}; raw proof line: {proof_line!r}")
    # ensure proof entries are strings of hex
    for p in proof:
        if not isinstance(p, str):
            raise RuntimeError("Malformed proof element (not a str)")
    return val, proof

# ===== Main exploit logic (adapted from your template) =====
def main():
    # Read initial prompts
    try:
        safe_recvuntil("Data Length: ")
        data_len_line = safe_recvline().strip()
        DATA_LEN = int(data_len_line)
    except Exception as e:
        # show the initial bytes to help debug
        print(f"[!] Error reading Data Length: {e}")
        banner = safe_recv(timeout=1)
        if banner:
            print("Initial bytes received (after error):")
            print(banner.decode(errors='replace'))
        return

    try:
        safe_recvuntil("Root Hash: ")
        ROOT_HASH = safe_recvline().strip()
    except Exception as e:
        print(f"[!] Error reading Root Hash: {e}")
        return

    print(f"[+] DATA_LEN = {DATA_LEN}, ROOT_HASH = {ROOT_HASH!r}")

    # Character set to brute force single-byte leaves (printable)
    charset = [ord(c) for c in string.printable]

    # discovered as integers (0-255) or None
    discovered = [None] * DATA_LEN

    # Strategy:
    # For i in 0..DATA_LEN-1: request proof for index i, record Value
    # The rest of your original script used blocks of 4 and specific proof layout;
    # we'll re-run a similar approach but a bit more defensive.
    try:
        # If the tree is constructed with 1-byte leaves hashed as sha256(byte)
        # then many proof elements will be sha256 digests (32 bytes hex)
        for i in range(0, DATA_LEN, 4):
            # request proof at index i
            val, proof = get_proof(i, DATA_LEN)
            discovered[i] = val
            # convert proof elements to bytes (hex)
            try:
                proof_bytes = [bytes.fromhex(h) for h in proof]
            except Exception as e:
                raise RuntimeError(f"Failed to decode proof hex strings: {e}; proof={proof}")

            # original template used:
            # leaf_hash = proof_bytes[-1]
            # try to brute-force the immediate sibling as a single-byte leaf
            # We'll attempt the same but check length to ensure it's 32 bytes
            if not proof_bytes:
                raise RuntimeError("Empty proof returned")

            leaf_hash = proof_bytes[-1]
            if len(leaf_hash) != 32:
                # unexpected; dump debug and attempt to continue
                print(f"[!] Unexpected final proof element length {len(leaf_hash)} (expected 32): {leaf_hash.hex()}")

            found = False
            for c in charset:
                if sha256(bytes([c])).digest() == leaf_hash:
                    # sibling found
                    discovered[i+1] = c
                    found = True
                    break
            if not found:
                # If not found in printable, try all bytes 0..255 (slower but more robust)
                for c in range(256):
                    if sha256(bytes([c])).digest() == leaf_hash:
                        discovered[i+1] = c
                        found = True
                        break
            if not found:
                raise RuntimeError(f"Couldn't brute-force immediate sibling at block starting {i}, hash={leaf_hash.hex()}")

            # Now handle pair_hash from your original script (proof_bytes[-2])
            if len(proof_bytes) < 2:
                raise RuntimeError("Proof too short to find pair hash (expected at least 2 elements)")

            pair_hash = proof_bytes[-2]
            found_pair = False

            # Attempt to find two bytes c2,c3 such that sha256(h2 + h3) == pair_hash
            # where h2 = sha256(bytes([c2])) and h3 = sha256(bytes([c3]))
            # First try printable x printable for speed, then fallback to full 256^2 if needed.
            printable = charset
            for c2 in printable:
                h2 = sha256(bytes([c2])).digest()
                for c3 in printable:
                    h3 = sha256(bytes([c3])).digest()
                    if sha256(h2 + h3).digest() == pair_hash:
                        discovered[i+2] = c2
                        discovered[i+3] = c3
                        found_pair = True
                        break
                if found_pair:
                    break

            if not found_pair:
                # fallback: try all bytes for c2 and printable for c3
                for c2 in range(256):
                    h2 = sha256(bytes([c2])).digest()
                    for c3 in printable:
                        h3 = sha256(bytes([c3])).digest()
                        if sha256(h2 + h3).digest() == pair_hash:
                            discovered[i+2] = c2
                            discovered[i+3] = c3
                            found_pair = True
                            break
                    if found_pair:
                        break

            if not found_pair:
                # final brute force (expensive) - all 256x256 combinations
                for c2 in range(256):
                    h2 = sha256(bytes([c2])).digest()
                    for c3 in range(256):
                        h3 = sha256(bytes([c3])).digest()
                        if sha256(h2 + h3).digest() == pair_hash:
                            discovered[i+2] = c2
                            discovered[i+3] = c3
                            found_pair = True
                            break
                    if found_pair:
                        break

            if not found_pair:
                raise RuntimeError(f"Couldn't brute-force pair at block starting {i}, hash={pair_hash.hex()}")

            print(f"[+] Block {i} discovered bytes: {[discovered[i+k] for k in range(4)]}")

        # Build final data; ensure no None remains
        if any(x is None for x in discovered):
            print("[!] Warning: some bytes in discovered are still None, filling with 0x3f ('?')")
            for idx, v in enumerate(discovered):
                if v is None:
                    discovered[idx] = ord('?')

        data = bytes(discovered[:DATA_LEN])
        print("[+] Final reconstructed data (hex):", data.hex())
        print("[+] Final reconstructed data (ascii, best-effort):", data.decode(errors='replace'))

        # Send submission (the server asked for hex)
        safe_recvuntil("(in hex): ")
        safe_sendline(data.hex())
        # read final lines until EOF or a short timeout
        try:
            tail = target.recv(timeout=5)
            if tail:
                print(tail.decode(errors='replace'))
        except Exception:
            pass

    except Exception as e:
        print(f"[!] Exploit failed: {e}")
        # capture any leftover data for debugging
        try:
            leftover = target.recv(timeout=1)
            if leftover:
                print("Leftover from server:")
                print(leftover.decode(errors='replace'))
        except Exception:
            pass
    finally:
        try:
            target.close()
        except Exception:
            pass

if __name__ == "__main__":
    main()
