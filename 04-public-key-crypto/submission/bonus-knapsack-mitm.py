from pwn import *
from Crypto.Util.number import bytes_to_long, long_to_bytes
import ast

HOST = "0.cloud.chals.io"
PORT = 26194

# Uncomment the 'process' line below when you want to test locally, uncomment the 'remote' line below when you want to execute your exploit on the server
# target = process(["python", "./server.py"])
# Using the standard pwn.remote approach. If you encounter a 403 error again, you might need to use a proxy.
target = remote(HOST, PORT)

context.log_level = 'debug'


def recvuntil(msg):
    # Fix: Ensure the message is encoded only if it is a string.
    if isinstance(msg, str):
        msg = msg.encode()
        
    # Returns bytes. Decode only for printing/display.
    resp = target.recvuntil(msg)
    print(resp.decode('utf-8', 'ignore'), end='')
    return resp


def sendline(msg):
    # msg must be a string here since it's used for printing, and is encoded implicitly later by pwn.
    print(msg)
    target.sendline(msg.encode())


def recvline():
    # Returns bytes. Decode only for printing/display.
    resp = target.recvline()
    print(resp.decode('utf-8', 'ignore'), end='')
    return resp


def recvall():
    # Returns bytes. Decode only for printing/display.
    resp = target.recvall()
    print(resp.decode('utf-8', 'ignore'), end='')
    return resp


recvuntil("Are you ready for the challenge?\n\n")

# --- CORE OPTIMIZATION FUNCTION (Chunked Lookup Table Generation) ---

def build_chunked_lookup_tables(v_half, N_HALF, chunk_size, pub):
    """
    Builds lookup tables for the given half of the v vector (v_A or v_B).
    Splits the 16-bit vector (N_HALF=16) into four 4-bit chunks (chunk_size=4).
    Returns a list of 4 LUTs, each of size 16.
    """
    # Number of chunks (4)
    num_chunks = N_HALF // chunk_size
    luts = []

    for chunk_idx in range(num_chunks):
        # Slice the relevant 4 elements of the vector for this chunk
        v_chunk = v_half[chunk_idx * chunk_size : (chunk_idx + 1) * chunk_size]
        
        # Initialize the lookup table for this chunk
        chunk_lut = {} 
        
        # Iterate through all 2^chunk_size (16) possible message values for this chunk
        for k_chunk in range(1 << chunk_size):
            C_chunk = 1
            
            # Calculate the product for this 4-bit message value
            for bit_idx in range(chunk_size):
                # The bits are mapped in reverse order within the chunk due to big-endian encoding
                bit = (k_chunk >> (chunk_size - 1 - bit_idx)) & 1
                if bit == 1:
                    C_chunk = (C_chunk * v_chunk[bit_idx]) % pub
            
            chunk_lut[k_chunk] = C_chunk
        
        luts.append(chunk_lut)
    
    return luts

# -------------------------------------------------------------------


for i in range(25):
    try:
        recvuntil(f"Challenge #{i}:\n")
    except EOFError:
        log.error(f"Connection closed by server before challenge {i} could start. Likely due to timeout from the previous round.")
        break

    ct_line = recvline().strip().decode()
    ct_bytes = ast.literal_eval(ct_line)
    c = bytes_to_long(ct_bytes) # Ciphertext integer

    v_line = recvline().strip().decode()
    v = ast.literal_eval(v_line) # Public key vector v

    pub_line = recvline().strip().decode()
    pub = int(pub_line) # Public modulus P

    # ===== YOUR CODE BELOW (Aggressively Optimized MITM Attack) =====
    
    N = 32 
    N_HALF = N // 2 
    CHUNK_SIZE = 4
    
    v_A = v[:N_HALF] 
    v_B = v[N_HALF:] 
    
    # --- Phase 0: Precompute modular inverses for v_B (CRITICAL SPEEDUP) ---
    log.info("Phase 0: Precalculating 16 modular inverses for v_B...")
    v_B_inv = [pow(val, -1, pub) for val in v_B]

    # --- Phase 1: Build Lookup Tables ---

    log.info("Phase 1: Building Chunked Lookup Tables...")
    
    # 1. LUTs for C_A (using v_A)
    # This LUT allows calculating C_A in 3 multiplications/4 lookups
    v_A_luts = build_chunked_lookup_tables(v_A, N_HALF, CHUNK_SIZE, pub)

    # 2. LUTs for C_B^-1 (using v_B_inv)
    # This LUT allows calculating C_B^-1 in 3 multiplications/4 lookups
    v_B_inv_luts = build_chunked_lookup_tables(v_B_inv, N_HALF, CHUNK_SIZE, pub)

    # 3. Precalculate all 2^16 values for C_A
    C_A_map = {}
    log.info("Phase 1b: Precalculating 2^16 C_A values using LUTs...")
    
    # k represents the 16-bit integer M_A (MSBs)
    for k in range(1 << N_HALF):
        # Split k into four 4-bit chunks (k0 is most significant chunk of M_A)
        k0 = (k >> 12) & 0xF
        k1 = (k >> 8) & 0xF
        k2 = (k >> 4) & 0xF
        k3 = k & 0xF
        
        # Calculate C_A using 4 lookups and 3 modular multiplications
        C_A = (v_A_luts[0][k0] * v_A_luts[1][k1]) % pub
        C_A = (C_A * v_A_luts[2][k2]) % pub
        C_A = (C_A * v_A_luts[3][k3]) % pub

        C_A_map[C_A] = k 

    # --- Phase 2: Compute C_B^-1 using LUTs and find match ---
    
    final_M = None
    log.info("Phase 2: Searching for match using C_B^-1 LUTs...")
    # k represents the 16-bit integer M_B (LSBs)
    for k in range(1 << N_HALF):
        # Split k into four 4-bit chunks (k0 is most significant chunk of M_B)
        k0 = (k >> 12) & 0xF
        k1 = (k >> 8) & 0xF
        k2 = (k >> 4) & 0xF
        k3 = k & 0xF
        
        # Calculate C_B^-1 using 4 lookups and 3 modular multiplications
        C_B_inv_val = (v_B_inv_luts[0][k0] * v_B_inv_luts[1][k1]) % pub
        C_B_inv_val = (C_B_inv_val * v_B_inv_luts[2][k2]) % pub
        C_B_inv_val = (C_B_inv_val * v_B_inv_luts[3][k3]) % pub
        
        # Calculate Target T = C * C_B^-1 mod P
        T = (c * C_B_inv_val) % pub
        
        if T in C_A_map:
            M_A = C_A_map[T]
            M_B = k
            
            # Combine M_A (MSBs) and M_B (LSBs) to form the 32-bit plaintext M
            final_M = (M_A << 16) | M_B
            log.success(f"Found match! M_A={M_A}, M_B={M_B}")
            break
            
    if final_M is not None:
        # Convert the integer M back to a 4-byte hex string
        message_bytes = long_to_bytes(final_M, N // 8)
        message = message_bytes.hex()
    else:
        log.error("MITM failed to find a match!")
        message = "" 

    # The variable "message" now holds the plaintext in hex format.
    # ===== YOUR CODE ABOVE =====

    # In case of timeout (EOFError), the connection is closed before this send is reached.
    try:
        target.sendlineafter(b"Tell me the plaintext (hex): ",
                            message.encode())

        # Check the response (response is now bytes, so b"Correct!" works as requested)
        response = recvline()
        if b"Correct!" in response:
            log.success(f"Challenge #{i} solved correctly.")
        else:
            # Decode error message for logging
            log.error(f"Incorrect solution for Challenge #{
                i}. Server response: {response.decode()}")
            break # Exit the loop if an error occurs
    except EOFError:
        log.error(f"Connection closed by server while sending/receiving answer for challenge {i}. Final answer not sent/checked. Likely a timeout.")
        break


# After 25 successful rounds, receive the flag
recvuntil(
    b"You have broken my unbreakable cipher, here is your reward:\n")
flag = recvline().strip().decode()
log.success(f"Flag: {flag}")

target.close()
