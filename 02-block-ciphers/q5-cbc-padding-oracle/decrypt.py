from pwn import *
from Crypto.Util.Padding import pad, unpad

# Connection configuration
SERVER_HOST = "0.cloud.chals.io"
SERVER_PORT = 19966

# Establish connection
conn = remote(SERVER_HOST, SERVER_PORT)


class PaddingOracle:
    def __init__(self, connection):
        self.conn = connection

    def receive_until(self, delimiter):
        response = self.conn.recvuntil(delimiter.encode()).decode()
        print(response)
        return response

    def send_data(self, data):
        print(data)
        self.conn.sendline(data.encode())

    def receive_line(self):
        response = self.conn.recvline().decode()
        print(response)
        return response

    def check_padding_validity(self, iv_data, cipher_data):
        self.receive_until("validated:\n")
        self.send_data(cipher_data)
        self.receive_until("IV:\n")
        self.send_data(iv_data)
        server_response = self.receive_line()
        return "Valid Padding!" in server_response


# Initialize oracle and get encrypted data
oracle = PaddingOracle(conn)
oracle.receive_until("IV: ")
initialization_vector = bytes.fromhex(oracle.receive_line())
oracle.receive_until("Flag: ")
encrypted_flag = bytes.fromhex(oracle.receive_line())


def create_frequency_table():
    """Create a frequency-ordered list of potential bytes"""
    common_chars = " etaoinshrdlcumwfgypbvkjxqzETAOINSHRDLCUMWFGYPBVKJXQZ0123456789}{_.,!?'-:;()"
    byte_frequencies = [ord(char) for char in common_chars]
    byte_frequencies.extend(range(32, 128))  # Printable ASCII
    byte_frequencies.extend(range(256))  # All possible bytes
    return byte_frequencies


def decrypt_block(oracle, prev_block, current_block):
    """Decrypt a single block using padding oracle attack"""
    block_size = 16
    plaintext_block = bytearray(block_size)
    attack_iv = bytearray(prev_block)
    frequency_table = create_frequency_table()

    # Attack each byte position from right to left
    for position in range(1, block_size + 1):
        target_padding = position
        candidate_bytes = [byte_val ^ target_padding ^ prev_block[-position]
                           for byte_val in frequency_table]

        # Try each candidate byte
        for candidate in candidate_bytes:
            attack_iv[-position] = candidate

            if oracle.check_padding_validity(prev_block.hex(),
                                             (attack_iv + current_block).hex()):

                # Verify this isn't a false positive for padding byte 1
                if position == 1:
                    # Modify second-to-last byte and retest
                    attack_iv[-2] ^= 1
                    verification = oracle.check_padding_validity(prev_block.hex(),
                                                                 (attack_iv + current_block).hex())
                    attack_iv[-2] ^= 1  # Restore original value

                    if not verification:
                        continue  # False positive, try next candidate

                # Found correct byte
                plaintext_block[-position] = candidate ^ target_padding ^ prev_block[-position]

                # Update IV for next iteration
                for idx in range(1, position + 1):
                    attack_iv[-idx] = plaintext_block[-idx] ^ (target_padding + 1) ^ prev_block[-idx]
                break

    return bytes(plaintext_block)


# Extract blocks from encrypted data
block1 = encrypted_flag[:16]
block2 = encrypted_flag[16:32]

# Decrypt both blocks
decrypted_block1 = decrypt_block(oracle, initialization_vector, block1)
decrypted_block2 = decrypt_block(oracle, block1, block2)

# Combine and display result
complete_plaintext = decrypted_block1 + decrypted_block2
print(complete_plaintext.decode())

# Clean up connection
conn.close()