# Technical Report

This report documents the vulnerability and exploitation approach for every
challenge across the four labs. Each section names the folder holding the
challenge material and the corresponding solve script.

## Lab 1 — One-Time Pad

### Two-Time Pad (`01-one-time-pad/two-time-pad/`)

**Vulnerability.** The same one-time-pad key is reused to encrypt two
different messages, so `c1 ⊕ c2 = m1 ⊕ m2` — the key cancels out entirely,
leaving the XOR of the two plaintexts directly recoverable from the
ciphertexts alone.

**Approach.** Crib-dragging: guess a short, plausible fragment `T` of `m1`
(e.g. a common word), XOR it against `c1 ⊕ c2` at every possible offset to
reveal the corresponding bytes of `m2`. Readable fragments of `m2` confirm
or refute the guess and suggest how to extend it. Alternating between
guessing fragments of `m1` and checking the fragments of `m2` it reveals
(and vice versa) lets both plaintexts be recovered in full without ever
knowing the key.

### One-Time Pad over Groups (`01-one-time-pad/otp-over-groups/`)

**Vulnerability.** The keystream is *not* independently random per byte —
it's generated deterministically from earlier key bytes by a known
generator. Knowing the first few key bytes is therefore enough to
regenerate the entire keystream.

**Approach.** Recover the initial key bytes from a known plaintext prefix
via `key[i] = (cipher[i] - known_plaintext[i]) mod 128`, then run the same
deterministic generator forward from those seed bytes to reconstruct the
rest of the key, and decrypt the full ciphertext.

### Faulty One-Time Pad Distinguishing Attack (`01-one-time-pad/faulty-otp-distinguishing-attack/`)

**Vulnerability.** The challenge's random-byte generator never emits the
byte `0x00`, biasing the keystream away from a uniform distribution. This
breaks the perfect indistinguishability an OTP is supposed to guarantee.

**Approach.** Submit 1024 copies of the plaintext byte `0x00` to the
challenger, which returns one genuine encryption and one truly-random
string of the same length for comparison. Because the key never contains
`0x00`, XOR-ing a `0x00` plaintext byte with the key can never itself
produce a `0x00` byte in the ciphertext — so the *real* encryption is
distinguishable as the string that never contains a `0x00` byte, while the
truly-random comparison string will contain one with overwhelming
probability over 1024 bytes.

### Fixing the Fault (`01-one-time-pad/fixing-the-fault/`)

Not an attack — this challenge instead hands over a "fixed" OTP variant
directly, over base-255 instead of base-256/XOR. The message bytes are
packed into one large base-256 integer, then re-expressed as base-255
digits `p_i`, and encrypted as `c_i = (p_i + k_i - 1) mod 255` using a
uniformly random, one-time key byte `k_i ∈ [1, 255]`.

Decryption inverts the transform: `p_i = (c_i - (k_i - 1)) mod 255`, then
the base-255 digits are converted back into base-256 bytes to recover the
message. Because the keyspace equals the message space and every key byte
is used exactly once, this construction retains an OTP's perfect secrecy
— the earlier challenge's "fault" (excluding `0x00` from the keyspace) is
eliminated by working in a base where the full digit range `[1, 255]` is
used uniformly.

## Lab 2 — Block Ciphers & AES Modes

### q1 — openssl Decryption (`02-block-ciphers/q1-openssl-decrypt/`)

No attack: the AES-128-CBC key and IV are provided directly in
`key.hex`/`iv.hex`. Decrypt with PyCryptodome (`Crypto.Cipher.AES`,
strip PKCS#7 padding) or the equivalent one-liner:

```bash
openssl enc -aes-128-cbc -d -in ciphertext.bin -K $(cat key.hex) -iv $(cat iv.hex)
```

### q2 — The Electron Code (`02-block-ciphers/q2-ecb-known-prefix/`)

**Vulnerability.** AES-**ECB** encrypts each 16-byte block completely
independently, so identical plaintext blocks (in the same block position)
always produce identical ciphertext blocks.

**Approach.** Split the ciphertext into 16-byte blocks. Use a known
plaintext header to build a `{ciphertext_block → plaintext_character}`
lookup by aligning each header character with the block it falls in.
Scanning the rest of the ciphertext and substituting any block that
matches an entry in this lookup then reveals plaintext characters beyond
the header — a classic ECB known-prefix/codebook attack.

### q3 — Never Painted by the Numbers (`02-block-ciphers/q3-ctr-keystream-reuse/`)

**Vulnerability.** AES-**CTR** keystream reuse: the server's counter
sequence is predictable/restarts from a fixed point across requests, so
attacker-chosen plaintext and the flag ciphertext end up encrypted under
the *same* keystream bytes at matching offsets.

**Approach.** Submit long, attacker-chosen input through the echo
endpoint. Since the plaintext is known, `keystream = ciphertext ⊕
plaintext` recovers the keystream bytes at each offset. Then request the
flag (`!flag`) and XOR its ciphertext with the recovered keystream at the
matching block offsets to recover the flag in full.

### q4 — The Catastrophic Equality (`02-block-ciphers/q4-cbc-iv-equals-key/`)

**Vulnerability.** The server uses AES-**CBC** with the **IV set equal to
the key**.

**Approach.** Since `C1 = E_key(P1 ⊕ IV) = E_key(P1 ⊕ key)`, submitting a
crafted ciphertext `C1 ‖ 0x00*16 ‖ C1` for decryption makes the server
return `P1' = D_key(C1) ⊕ key` and `P3' = D_key(C1) ⊕ 0` (i.e. plain
`D_key(C1)`). XOR-ing the two recovered blocks cancels the common
`D_key(C1)` term, leaving `P1' ⊕ P3' = key`. With the key recovered (and
IV = key), locally encrypt a forged `x=1&admin=true` cookie/message,
submit it to gain admin privileges, and decrypt the returned flag
ciphertext.

### q5 — Canis Lupus Familiaris (`02-block-ciphers/q5-cbc-padding-oracle/`)

**Vulnerability.** AES-CBC with PKCS#7 padding and a **padding oracle** —
the server reveals whether the decrypted plaintext's padding is valid.

**Approach.** A classic CBC padding-oracle attack (Vaudenay-style). Since
`P_i = D_key(C_i) ⊕ C_{i-1}`, systematically manipulating byte values in a
forged previous ciphertext block `C_{i-1}` and observing whether the
server reports valid padding reveals one intermediate-state byte of
`D_key(C_i)` at a time (`guess ⊕ target_padding ⊕ C_{i-1}[byte] → P_i[byte]`).
Repeating this byte-by-byte, block-by-block recovers the full plaintext —
without ever learning the encryption key itself.

## Lab 3 — MACs & Hashing

### 1 — openssl Sorcery (`03-macs-hashing/1-openssl-mac/`)

No attack: this challenge computes and compares three MAC constructions
directly via the OpenSSL CLI — HMAC-SHA256, CMAC (AES-128-CBC), and GMAC
(AES-128-GCM):

```bash
openssl mac -digest sha256 -macopt hexkey:$(cat key.hex) -in message.txt HMAC
openssl mac -cipher aes-128-cbc -macopt hexkey:$(cat key.hex) -in message.txt CMAC
openssl mac -cipher aes-128-gcm -macopt hexkey:$(cat key.hex) -macopt hexiv:$(cat iv.hex) -in message.txt GMAC
```

### 2 — Extension of Deception (`03-macs-hashing/2-cbc-mac-forgery/`)

**Vulnerability.** Raw CBC-MAC, with no length-prefixing or domain
separation, is malleable to a forgery attack whenever an oracle will MAC
arbitrary attacker-chosen messages.

**Approach.** Obtain the tag `S = CBC-MAC(D)` for a known message `D` and
its IV, plus `t = CBC-MAC(H)` for a chosen suffix `H` containing
`admin=true`. Construct a forged message `pad(D) ‖ Z`, where the first
block of `Z` is `Z_0 = H_0 ⊕ IV ⊕ S` and the remaining blocks equal `H`
unchanged. Because CBC chaining is linear under XOR, feeding `Z_0` into the
cipher right after `D`'s final chaining state `S` reproduces exactly the
same block-cipher input (`H_0 ⊕ IV`) that computing `CBC-MAC(H)` used from
the true IV — so every downstream chaining state matches, and the forged
message verifies under the *already-known* tag `t`.

### 3 — Tick-Tock on the HMAC (`03-macs-hashing/3-hmac-timing-sidechannel/`)

**Vulnerability.** The server compares a submitted MAC against the correct
one using non-constant-time string equality (exaggerated with an
artificial delay per matching byte), creating a timing side channel.

**Approach.** Brute-force the MAC one hex character at a time: for each
position, try all 16 possible hex digits, measure the server's response
latency, and keep whichever digit produces the largest delay (implying the
longest matching prefix so far). Repeating this per position recovers the
full MAC without ever learning the secret key directly.

### 4 — Commitment Issues, Merkle's Version (`03-macs-hashing/4-merkle-preimage/`)

**Vulnerability.** A Merkle tree is built over **single-ASCII-byte
leaves** — one leaf per flag character. The tiny leaf domain (≤128
printable values) makes brute-forcing a leaf's preimage from its hash
trivial, and each proof response leaks sibling/internal node hashes.

**Approach.** Query every 4th flag index. Each response reveals the ASCII
value at that index directly, plus a Merkle proof containing: a sibling
leaf hash (brute-force the byte at `i+1` by hashing every printable ASCII
candidate) and a higher-level internal node hash `H(h_{i+2} ‖ h_{i+3})`
(brute-force the pair at `i+2, i+3` jointly over the small printable
alphabet). This recovers 4 flag characters per query, so the full flag is
recovered in `n/4` queries total — a **preimage** attack against weak leaf
encoding, not a hash collision.

### 5 — Diamond Structure (unsubmitted exploration) (`03-macs-hashing/5-diamond-structure-unsubmitted/`)

`runme.py` builds a Kelsey–Kohno "Nostradamus" diamond structure of
colliding message-block chains against a toy, 4-byte-block MD-style hash
(an iterated, truncated-MD5 compression function), precomputing colliding
chains (persisted in `hblocks.data`/`eblocks.data`) so that many different
message prefixes can be "herded" into the same final hash value. No solve
script or write-up exists for this file in the submission folder — it's
included as further exploration of multicollision/herding attacks against
narrow-output, MD-style hash constructions, rather than a completed,
submitted challenge.

## Lab 4 — Public-Key Cryptography

### 1 — RSA-OAEP Decryption (`04-public-key-crypto/1-rsa-oaep/`)

No attack: the RSA private key is provided directly. Decrypt with:

```bash
openssl pkeyutl -decrypt -in cipher.bin -inkey priv.pem -pkeyopt rsa_padding_mode:oaep
```

### 3 — ECDSA Nonce Reuse (`04-public-key-crypto/3-ecdsa-nonce-reuse/`)

**Vulnerability.** Two ECDSA signatures (over secp256k1) reuse the same
random nonce `k`, producing two signatures that share the same `r`.

**Approach.** Given two signatures `(r, s1, h1)` and `(r, s2, h2)` over
different messages, recover the shared nonce:

```
k = (h1 - h2) * (s1 - s2)^-1 mod n
```

and then the private key:

```
d = (s1 * k - h1) * r^-1 mod n
```

This is the standard ECDSA nonce-reuse key-recovery attack — reusing a
nonce collapses the signature scheme's security to a solvable two-equation
linear system.

### 4 — Two Forgeable Signature Variants (`04-public-key-crypto/4-schnorr-forgery/`)

**Vulnerability.** A custom Schnorr-like signature scheme (over
NIST256p), offered in two flawed variants, each deriving the challenge
value `r` from insufficient or predictable input instead of fresh secret
randomness.

**Variant 1** — `r = H(msg ‖ pubkey.x)` is fully determined by public
information (message and public key), with no secret randomness at all.
A **single** signature `(R, s)` therefore leaks the private key directly:

```
priv = (s - r) * h^-1 mod q,   where h = H(R.x ‖ pubkey.x ‖ msg)
```

**Variant 2** — `r = H(msg[:len//2] ‖ priv)` depends only on the
*first half* of the message. Submitting several messages that share an
identical first half forces an identical `r` across their signatures.
Two such signatures with different `h` values give a solvable linear
system `s1 = r + h1·priv`, `s2 = r + h2·priv`:

```
priv = (s1 - s2) * (h1 - h2)^-1 mod q
```

In both variants, the recovered private key is then used to forge a valid
signature on the challenge message to claim the flag.

### Bonus — Multiplicative Knapsack Meet-in-the-Middle (`04-public-key-crypto/bonus-knapsack-mitm/`)

**Vulnerability.** A product-cipher/knapsack-style scheme encrypts a
32-bit message `M` as the product, modulo a public modulus `pub`, of
public values `v_i` for each set bit of `M`. No modular structure protects
this construction against a birthday-style meet-in-the-middle split.

**Approach.** Split the 32-bit message into two 16-bit halves — `M_A`
(high bits) and `M_B` (low bits). Precompute, for every possible 16-bit
half, its corresponding partial product `C_A` (from the `v_A` values) and
the modular inverse of its partial product `C_B^-1` (from the `v_B`
values), accelerated with chunked 4-bit lookup tables so each of the
`2^16` half-values needs only a handful of table lookups and
multiplications rather than up to 16 individually. Store every `C_A` value
in a hash map, then for each candidate `M_B` compute
`T = c · C_B^-1 mod pub` and check for a match in the `C_A` map — an
`O(2^16)` time/space attack in place of the naive `O(2^32)` brute force.
Repeated across the server's 25 challenge rounds to recover the flag.
