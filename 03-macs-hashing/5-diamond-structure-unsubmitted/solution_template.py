from pwn import *
from hashlib import md5
from Crypto.Util.Padding import pad, unpad
from Crypto.Random import get_random_bytes
from Crypto.Random.random import randint
from tqdm import tqdm

# added imports
import os, pickle, random, time

HOST = "0.cloud.chals.io"
PORT = 13071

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

# ----------------- Exploit implementation -----------------
# parameters
BLOCK_SIZE = 4                # bytes per block (matches challenge)
NUM_LAYERS = 16             # diamond layers (tweakable)
HBLOCKS_FILE = "hblocks.data" # cache filenames
EBLOCKS_FILE = "eblocks.data"

class LightHash:
    block_size = BLOCK_SIZE
    iv = b"\x42" * block_size

    @staticmethod
    def _compress(chain: bytes, block: bytes) -> bytes:
        return md5(chain + block).digest()[:LightHash.block_size]

    @staticmethod
    def digest_of(data: bytes) -> bytes:
        data_padded = pad(data, LightHash.block_size)
        chain = LightHash.iv
        for i in range(0, len(data_padded), LightHash.block_size):
            block = data_padded[i:i+LightHash.block_size]
            chain = LightHash._compress(chain, block)
        return chain

# helper: build or load diamond
def build_or_load_diamond(num_layers=NUM_LAYERS):
    if os.path.exists(HBLOCKS_FILE) and os.path.exists(EBLOCKS_FILE):
        try:
            with open(HBLOCKS_FILE, "rb") as f:
                hash_blocks = pickle.load(f)
            with open(EBLOCKS_FILE, "rb") as f:
                edge_blocks = pickle.load(f)
            print("[*] Loaded diamond from cache")
            return hash_blocks, edge_blocks
        except Exception as e:
            print("[!] Failed to load cache, rebuilding:", e)

    print("[*] Building diamond - this can take time. layers=", num_layers)
    hash_blocks = []
    edge_blocks = []
    for i in range(num_layers):
        hash_blocks.append([None] * (2 ** (num_layers - 1 - i)))
        if i != num_layers - 1:
            edge_blocks.append([None] * (2 ** (num_layers - 1 - i)))

    # layer 0 random CVs
    for idx in range(len(hash_blocks[0])):
        hash_blocks[0][idx] = get_random_bytes(BLOCK_SIZE)

    # collision finder (probabilistic with table sampling)
    def generate_colliding_message_blocks(h1, h2):
        # build table for h1 (sample size S)
        S = 1 << 16  # 65536 samples
        table = {}
        for _ in range(S):
            x = random.getrandbits(8 * BLOCK_SIZE)
            b = int.to_bytes(x, BLOCK_SIZE, 'big')
            out = LightHash._compress(h1, b)
            # If collision already present keep first
            if out not in table:
                table[out] = b

        # probe with random candidates until match
        tries = 0
        while True:
            tries += 1
            y = random.getrandbits(8 * BLOCK_SIZE)
            b2 = int.to_bytes(y, BLOCK_SIZE, 'big')
            out2 = LightHash._compress(h2, b2)
            if out2 in table:
                return table[out2], b2, out2
            # occasionally expand table to keep success prob high
            if tries % (1 << 13) == 0:
                for _ in range(1 << 13):
                    x = random.getrandbits(8 * BLOCK_SIZE)
                    b = int.to_bytes(x, BLOCK_SIZE, 'big')
                    out = LightHash._compress(h1, b)
                    if out not in table:
                        table[out] = b

    # build layers
    for layer in range(1, num_layers):
        print(f"[+] Layer {layer}/{num_layers-1} nodes={len(hash_blocks[layer])}")
        for idx in tqdm(range(len(hash_blocks[layer]))):
            h1 = hash_blocks[layer-1][idx*2]
            h2 = hash_blocks[layer-1][idx*2 + 1]
            b1, b2, out = generate_colliding_message_blocks(h1, h2)
            hash_blocks[layer][idx] = out
            edge_blocks[layer-1][idx*2] = b1
            edge_blocks[layer-1][idx*2 + 1] = b2

    # persist
    with open(HBLOCKS_FILE, "wb") as f:
        pickle.dump(hash_blocks, f)
    with open(EBLOCKS_FILE, "wb") as f:
        pickle.dump(edge_blocks, f)

    return hash_blocks, edge_blocks

# helper: build lookup from chaining value -> (layer, index)
def build_lookup(hash_blocks):
    lookup = {}
    for layer, arr in enumerate(hash_blocks):
        for idx, hv in enumerate(arr):
            lookup[hv] = (layer, idx)
    return lookup

# helper: path from node to root (list of blocks to append in order)
def path_blocks_from_node_to_root(layer, index, edge_blocks, num_layers=NUM_LAYERS):
    blocks = []
    cur_layer = layer
    cur_index = index
    while cur_layer < (num_layers - 1):
        blk = edge_blocks[cur_layer][cur_index]
        blocks.append(blk)
        cur_index //= 2
        cur_layer += 1
    return blocks

# Build / load diamond and choose final block and target_hash BEFORE interacting with server
hash_blocks, edge_blocks = build_or_load_diamond(NUM_LAYERS)
root_cv = hash_blocks[NUM_LAYERS - 1][0]
final_block = get_random_bytes(BLOCK_SIZE)
target_hash_bytes = LightHash._compress(root_cv, final_block)  # this is what we will send to server
target_hash = target_hash_bytes.hex()

print("[*] Selected target hash:", target_hash)
print("[*] Final block:", final_block.hex())

# Precompute lookup map
lookup = build_lookup(hash_blocks)

# ===== YOUR CODE BELOW =====
# Set your target hash (in hex) in the variable "target_hash"
# (we already computed it above)
# target_hash already defined as hex string
# ===== YOUR CODE ABOVE =====

recvuntil("Give me your target hash (in hex): ")
sendline(target_hash)

# ===== YOUR CODE BELOW =====
# Implement the function "get_cpft_message(prefix: bytes) -> bytes" to return a messgae which starts with the given prefix and has the same hash as the target hash

def get_cpft_message(prefix: bytes) -> bytes:
    """
    Returns a message (bytes) that:
      - starts with the given prefix
      - when hashed by the server's LightHash matches target_hash_bytes
    Strategy:
      - compute chaining value after prefix (we compute by padding prefix to block_size, then compressing;
        this matches the same approach used during build-time and is compatible with appending full blocks).
      - if that chaining value already exists in the diamond, use the precomputed path to root.
      - else try random full-block bridge candidates (4 bytes) and check if compress(chain_after_prefix, candidate)
        hits any diamond node. Once found, append candidate + path + final_block.
    """
    # compute chaining value after prefix as in previous approach (pad prefix to block boundary and compress)
    # Note: this is the same method used while reasoning about the attack in the lab.
    chain_after_prefix = LightHash.iv
    # We pad the prefix to block size here to get a CV after processing all complete blocks of prefix + padding;
    # appending a full block afterwards will be consistent with using the candidate block as the next full block to compress.
    prefix_padded = pad(prefix, BLOCK_SIZE)
    for i in range(0, len(prefix_padded), BLOCK_SIZE):
        block = prefix_padded[i:i+BLOCK_SIZE]
        chain_after_prefix = LightHash._compress(chain_after_prefix, block)

    # If chain_after_prefix already in diamond, use it
    if chain_after_prefix in lookup:
        layer, idx = lookup[chain_after_prefix]
        path_blocks = path_blocks_from_node_to_root(layer, idx, edge_blocks, NUM_LAYERS)
        suffix = b"".join(path_blocks) + final_block
        return prefix + suffix

    # Otherwise try random candidate bridge blocks
    max_trials = 5_000_000
    for attempt in range(max_trials):
        candidate_int = random.getrandbits(8 * BLOCK_SIZE)
        candidate_block = int.to_bytes(candidate_int, BLOCK_SIZE, 'big')
        chain_after_candidate = LightHash._compress(chain_after_prefix, candidate_block)
        if chain_after_candidate in lookup:
            layer, idx = lookup[chain_after_candidate]
            path_blocks = path_blocks_from_node_to_root(layer, idx, edge_blocks, NUM_LAYERS)
            suffix = candidate_block + b"".join(path_blocks) + final_block
            final_msg = prefix + suffix
            # local sanity check
            if LightHash.digest_of(final_msg) != target_hash_bytes:
                # This should be extremely unlikely; but if it happens, continue searching
                # (due to any difference in padding assumption)
                # continue searching
                continue
            return final_msg
        if attempt and attempt % 200_000 == 0:
            print(f"[!] Tried {attempt} bridge candidates, still searching...")

    raise RuntimeError("Failed to find bridge for prefix within trial budget; try larger diamond or more trials")

# ===== YOUR CODE ABOVE =====

NUM_TRIALS =100000
for _ in range(NUM_TRIALS):
    recvuntil("Custom Prefix: ")
    custom_prefix = bytes.fromhex(recvline())
    recvuntil("Enter your message: ")
    message = get_cpft_message(custom_prefix)
    sendline(message.hex())

recvline()
recvline()

target.close()
