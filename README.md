# CS 409 — Introduction to Cryptography: Lab Solutions

Solutions, exploit scripts, and write-ups for the CS 409 (Introduction to
Cryptography) lab assignments — hands-on CTF-style challenges covering
classical ciphers, symmetric-key block cipher modes, MACs/hashing, and
public-key cryptography (RSA, ECDSA, Schnorr-style signatures, and
knapsack cryptosystems).

Each lab is a set of remote/local "challenge" services where a
cryptographic protocol is deliberately implemented with a flaw. The goal
of each challenge is to exploit that flaw — via a `server.py` you can also
run locally for testing — to recover a hidden flag or forge a credential,
without ever knowing the underlying secret key directly.

See [`REPORT.md`](REPORT.md) for the full technical write-up of every
challenge: the vulnerability, the attack, and how it was exploited.

## Contents

| Lab | Topic | Assignment | Report section |
|---|---|---|---|
| [`01-one-time-pad/`](01-one-time-pad/) | One-Time Pad | [assignment.pdf](01-one-time-pad/assignment.pdf) | [Lab 1](REPORT.md#lab-1--one-time-pad) |
| [`02-block-ciphers/`](02-block-ciphers/) | Block Ciphers & AES Modes | [assignment.pdf](02-block-ciphers/assignment.pdf) | [Lab 2](REPORT.md#lab-2--block-ciphers--aes-modes) |
| [`03-macs-hashing/`](03-macs-hashing/) | MACs & Hashing | — | [Lab 3](REPORT.md#lab-3--macs--hashing) |
| [`04-public-key-crypto/`](04-public-key-crypto/) | Public-Key Cryptography | — | [Lab 4](REPORT.md#lab-4--public-key-cryptography) |

Each lab folder contains the original challenge material (`server.py`,
sample ciphertexts, solution templates) in per-challenge subfolders, plus
a `submission/` subfolder holding the finished, submitted solve
script(s) and write-up PDF (where one was produced).

## Requirements

- Python 3.10+
- The [OpenSSL](https://www.openssl.org/) command-line tool (`openssl`) —
  used directly by some Lab 3/4 challenges instead of a Python script
- Install Python dependencies:

  ```bash
  pip install -r requirements.txt
  ```

## Running a solve script

Most challenges follow the same pattern: a `server.py` you can run
locally to stand up the challenge service, and a solve script that either
talks to it locally (uncomment the `process(...)` line inside the script)
or to a hosted instance (`remote(HOST, PORT)`). For example:

```bash
cd "02-block-ciphers/q5-cbc-padding-oracle"
python decrypt.py
```

A few challenges (mainly in Lab 3 and Lab 4) are solved directly with an
`openssl` shell one-liner instead — see the `.sh` files (e.g.
`03-macs-hashing/1-openssl-mac/solve.sh`).

## Excluded files (intentional)

Two files are deliberately **not** committed to this repository, since
they're secrets recovered or used while solving a challenge rather than
course material:

- `02-block-ciphers/q1-openssl-decrypt/flag.txt` — the decrypted flag for
  Lab 2's first challenge
- `04-public-key-crypto/1-rsa-oaep/priv.pem` — the RSA private key used to
  decrypt Lab 4's first challenge

Both are kept in the local working copy only and are excluded via
[`.gitignore`](.gitignore).

## Author

Pushpa Kumar (Roll No. 23B0983)
