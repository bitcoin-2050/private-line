#!/usr/bin/env python3
# Copyright 2026 Mounir R'Quiba
# SPDX-License-Identifier: Apache-2.0
"""A call of the crate, opened a second time by a program in another language that shares nothing with it.

    python3 tests/second_calculation.py                    checks tests/data/recorded_call.txt
    python3 tests/second_calculation.py <file> --write     adds the keys that it finds to a call just recorded

The file holds the secret keys of a call and everything that was said. From these, the six secrets, the three keys and every message come out
again: ML-KEM-768 (FIPS 203), X25519 (RFC 7748), AES-256-GCM (SP 800-38D) and ChaCha20-Poly1305 (RFC 8439) are written here from their standards,
slowly. Python gives SHA-2 and SHA-3 alone.
"""
import hashlib
import pathlib
import sys

RECORD = pathlib.Path(__file__).parent / "data" / "recorded_call.txt"
SHA = lambda *parts: hashlib.sha256(b"".join(parts)).digest()

# ML-KEM-768, FIPS 203.
Q, N, K, DU, DV = 3329, 256, 3, 10, 4


def bit_reversed(number):
    return int(f"{number:07b}"[::-1], 2)


ZETAS = [pow(17, bit_reversed(i), Q) for i in range(128)]
GAMMAS = [pow(17, 2 * bit_reversed(i) + 1, Q) for i in range(128)]


def ntt(poly):  # algorithm 9
    poly, i, length = list(poly), 1, 128
    while length >= 2:
        for start in range(0, N, 2 * length):
            zeta, i = ZETAS[i], i + 1
            for j in range(start, start + length):
                t = zeta * poly[j + length] % Q
                poly[j + length], poly[j] = (poly[j] - t) % Q, (poly[j] + t) % Q
        length //= 2
    return poly


def inverse_ntt(poly):  # algorithm 10
    poly, i, length = list(poly), 127, 2
    while length <= 128:
        for start in range(0, N, 2 * length):
            zeta, i = ZETAS[i], i - 1
            for j in range(start, start + length):
                t = poly[j]
                poly[j] = (t + poly[j + length]) % Q
                poly[j + length] = zeta * (poly[j + length] - t) % Q
        length *= 2
    return [value * 3303 % Q for value in poly]


def multiply(left, right):  # algorithms 11 and 12
    out = []
    for i in range(128):
        (a0, a1), (b0, b1) = left[2 * i:2 * i + 2], right[2 * i:2 * i + 2]
        out += [(a0 * b0 + a1 * b1 * GAMMAS[i]) % Q, (a0 * b1 + a1 * b0) % Q]
    return out


def add(*polys):
    return [sum(values) % Q for values in zip(*polys)]


def bits(data):
    return [byte >> i & 1 for byte in data for i in range(8)]


def encode(poly, width):  # algorithm 5
    number = sum(value << width * i for i, value in enumerate(poly))
    return number.to_bytes(32 * width, "little")


def decode(data, width):  # algorithm 6
    number, mask = int.from_bytes(data, "little"), (1 << width) - 1
    return [number >> width * i & mask for i in range(N)]


def compress(poly, width):
    return [((value << width) + Q // 2) // Q % (1 << width) for value in poly]


def decompress(poly, width):
    return [(value * Q + (1 << width - 1)) >> width for value in poly]


def sample_ntt(seed):  # algorithm 7
    stream, out, i = hashlib.shake_128(seed).digest(3 * 1024), [], 0
    while len(out) < N:
        a, b, c = stream[i:i + 3]
        out += [value for value in (a + 256 * (b % 16), b // 16 + 16 * c) if value < Q]
        i += 3
    return out[:N]


def noise(seed, number):  # algorithm 8, with eta = 2
    drawn = bits(hashlib.shake_256(seed + bytes([number])).digest(128))
    return [(sum(drawn[4 * i:4 * i + 2]) - sum(drawn[4 * i + 2:4 * i + 4])) % Q for i in range(N)]


def matrix(rho):
    return [[sample_ntt(rho + bytes([j, i])) for j in range(K)] for i in range(K)]


def kem_keys(seed):  # algorithms 13 and 16
    d, z = seed[:32], seed[32:]
    both = hashlib.sha3_512(d + bytes([K])).digest()
    rho, sigma = both[:32], both[32:]
    secret = [ntt(noise(sigma, i)) for i in range(K)]
    error = [ntt(noise(sigma, K + i)) for i in range(K)]
    rows = [add(error[i], *(multiply(row[j], secret[j]) for j in range(K))) for i, row in enumerate(matrix(rho))]
    return secret, b"".join(encode(row, 12) for row in rows) + rho, z


def kem_encrypt(public, message, randomness):  # algorithm 14
    rows, rho = [ntt_row for ntt_row in (decode(public[384 * i:384 * (i + 1)], 12) for i in range(K))], public[384 * K:]
    y = [ntt(noise(randomness, i)) for i in range(K)]
    a = matrix(rho)
    u = [add(inverse_ntt(add(*(multiply(a[j][i], y[j]) for j in range(K)))), noise(randomness, K + i)) for i in range(K)]
    shown = decompress(decode(message, 1), 1)
    v = add(inverse_ntt(add(*(multiply(rows[i], y[i]) for i in range(K)))), noise(randomness, 2 * K), shown)
    return b"".join(encode(compress(part, DU), DU) for part in u) + encode(compress(v, DV), DV)


def kem_open(keys, sealed):  # algorithms 15 and 18
    secret, public, z = keys
    u = [decompress(decode(sealed[320 * i:320 * (i + 1)], DU), DU) for i in range(K)]
    v = decompress(decode(sealed[320 * K:], DV), DV)
    product = inverse_ntt(add(*(multiply(secret[i], ntt(u[i])) for i in range(K))))
    message = encode(compress([(a - b) % Q for a, b in zip(v, product)], 1), 1)
    both = hashlib.sha3_512(message + hashlib.sha3_256(public).digest()).digest()
    if kem_encrypt(public, message, both[32:]) != sealed:
        return hashlib.shake_256(z + sealed).digest(32)
    return both[:32]


# X25519, RFC 7748.
P = 2**255 - 19


def x25519(secret, point):
    secret = int.from_bytes(secret, "little") & ~7 & ~(1 << 255) | 1 << 254
    x1 = int.from_bytes(point, "little") & (1 << 255) - 1
    x2, z2, x3, z3, swapped = 1, 0, x1, 1, 0
    for place in reversed(range(255)):
        bit = secret >> place & 1
        if swapped ^ bit:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swapped = bit
        a, b, c, d = x2 + z2, x2 - z2, x3 + z3, x3 - z3
        aa, bb, da, cb = a * a % P, b * b % P, d * a % P, c * b % P
        e = aa - bb
        x3, z3 = pow(da + cb, 2, P), x1 * pow(da - cb, 2, P) % P
        x2, z2 = aa * bb % P, e * (aa + 121665 * e) % P
    if swapped:
        x2, z2 = x3, z3
    return (x2 * pow(z2, P - 2, P) % P).to_bytes(32, "little")


BASE = (9).to_bytes(32, "little")


# AES-256, FIPS 197, and GCM, SP 800-38D.
def times_two(byte):
    return byte << 1 ^ (0x11B if byte & 0x80 else 0)


def make_sbox():
    box, p, q = [0x63] * 256, 1, 1
    while True:
        p ^= times_two(p)
        q ^= q << 1
        q ^= q << 2
        q ^= q << 4
        q = (q ^ (0x09 if q & 0x80 else 0)) & 0xFF
        turned = q
        for turn in range(1, 5):
            turned ^= (q << turn | q >> 8 - turn) & 0xFF
        box[p & 0xFF] = turned ^ 0x63
        if p == 1:
            return box


SBOX = make_sbox()


def aes_keys(key):
    words, constant = [list(key[i:i + 4]) for i in range(0, 32, 4)], 1
    for i in range(8, 60):
        word = list(words[-1])
        if i % 8 == 0:
            word = [SBOX[byte] for byte in word[1:] + word[:1]]
            word[0] ^= constant
            constant = times_two(constant)
        elif i % 8 == 4:
            word = [SBOX[byte] for byte in word]
        words.append([a ^ b for a, b in zip(words[i - 8], word)])
    return [sum(words[i:i + 4], []) for i in range(0, 60, 4)]


def aes_block(keys, block):
    state = [a ^ b for a, b in zip(block, keys[0])]
    for number, key in enumerate(keys[1:], 1):
        state = [SBOX[state[(i + 4 * (i % 4)) % 16]] for i in range(16)]
        if number < 14:
            mixed = []
            for i in range(0, 16, 4):
                column = state[i:i + 4]
                whole = column[0] ^ column[1] ^ column[2] ^ column[3]
                mixed += [column[j] ^ whole ^ times_two(column[j] ^ column[(j + 1) % 4]) for j in range(4)]
            state = mixed
        state = [a ^ b for a, b in zip(state, key)]
    return bytes(state)


def in_the_field(x, y):  # the product of SP 800-38D, 6.3
    z = 0
    for place in reversed(range(128)):
        if x >> place & 1:
            z ^= y
        y = y >> 1 ^ (0xE1 << 120 if y & 1 else 0)
    return z


def padded(data):
    return data + bytes(-len(data) % 16)


def aes_gcm_open(key, nonce, in_plain, sealed):
    keys, message, tag = aes_keys(key), sealed[:-16], sealed[-16:]
    h = int.from_bytes(aes_block(keys, bytes(16)), "big")
    lengths = (8 * len(in_plain)).to_bytes(8, "big") + (8 * len(message)).to_bytes(8, "big")
    whole, y = padded(in_plain) + padded(message) + lengths, 0
    for i in range(0, len(whole), 16):
        y = in_the_field(y ^ int.from_bytes(whole[i:i + 16], "big"), h)
    block = lambda number: aes_block(keys, nonce + number.to_bytes(4, "big"))
    assert bytes(a ^ b for a, b in zip(y.to_bytes(16, "big"), block(1))) == tag, "the tag of AES-GCM"
    stream = b"".join(block(2 + i) for i in range(-(-len(message) // 16)))
    return bytes(a ^ b for a, b in zip(message, stream))


# ChaCha20-Poly1305, RFC 8439.
def chacha_block(key, number, nonce):
    words = lambda data: [int.from_bytes(data[i:i + 4], "little") for i in range(0, len(data), 4)]
    start = words(b"expand 32-byte k" + key + number.to_bytes(4, "little") + nonce)
    state = list(start)

    def quarter(a, b, c, d):
        for (x, y, z, turn) in ((a, b, d, 16), (c, d, b, 12), (a, b, d, 8), (c, d, b, 7)):
            state[x] = (state[x] + state[y]) & 0xFFFFFFFF
            mixed = state[z] ^ state[x]
            state[z] = (mixed << turn | mixed >> 32 - turn) & 0xFFFFFFFF

    for _ in range(10):
        for i in range(4):
            quarter(i, 4 + i, 8 + i, 12 + i)
        for i in range(4):
            quarter(i, 4 + (i + 1) % 4, 8 + (i + 2) % 4, 12 + (i + 3) % 4)
    return b"".join(((a + b) & 0xFFFFFFFF).to_bytes(4, "little") for a, b in zip(start, state))


def chacha_open(key, nonce, in_plain, sealed):
    message, tag, once = sealed[:-16], sealed[-16:], chacha_block(key, 0, nonce)
    r = int.from_bytes(once[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    whole = padded(in_plain) + padded(message) + len(in_plain).to_bytes(8, "little") + len(message).to_bytes(8, "little")
    total = 0
    for i in range(0, len(whole), 16):
        total = (total + int.from_bytes(whole[i:i + 16] + b"\x01", "little")) * r % (2**130 - 5)
    total = (total + int.from_bytes(once[16:32], "little")) % 2**128
    assert total.to_bytes(16, "little") == tag, "the tag of ChaCha20-Poly1305"
    stream = b"".join(chacha_block(key, 1 + i, nonce) for i in range(-(-len(message) // 64)))
    return bytes(a ^ b for a, b in zip(message, stream))


# The call itself, from the description at the top of src/exchange.rs.
SAID, WELCOME, GOODBYE, PIECE, ASKS, COMES, WAITS = 0, 1, 4, 6, 7, 8, 9


def pair_of(seed):
    keys = kem_keys(seed[:64])
    return keys, seed[64:], keys[1] + x25519(seed[64:], BASE)


def opened(cipher, key, number, in_plain, sealed):
    nonce = bytes(4) + number.to_bytes(8, "little")
    return {1: chacha_open, 2: aes_gcm_open}[cipher](key, nonce, in_plain, sealed)


def messages(cipher, key, said):
    """Each message of one end: its bytes, its word, its kind."""
    number = 0
    while said:
        if number and number % 1024 == 0:
            key = SHA(key, b"private-line 1, the next key")
        length = int.from_bytes(said[:4], "little")
        message = opened(cipher, key, number, said[:4], said[4:4 + length])
        word_length = message[-10]
        body = message[:-10]
        cut = len(body) - word_length
        yield body[:cut], body[cut:], message[-1]
        said, number = said[4 + length:], number + 1


def check_who(who, public, record):
    """The key of the caller, and the way from the pair of this call to the root that it has signed."""
    file = record["file_of_the_day"]
    assert who[:48] == record["caller"], "the key of the caller"
    place, path, end, signature = who[48], who[49:305], who[305:313], who[313:]
    assert (end, signature) == (file[30:38], file[70:5847]), "the end and the signature"
    level = [file[i:i + 32] for i in range(5847, len(file), 32)]
    while len(level) > 1:
        level = [SHA(b"\x01", level[i], level[i + 1]) for i in range(0, len(level), 2)]
    found = SHA(b"\x00", public)
    for step in range(8):
        beside = path[32 * step:32 * step + 32]
        found = SHA(b"\x01", beside, found) if place >> step & 1 else SHA(b"\x01", found, beside)
    assert found == level[0], "the root"
    return place


def check_signs(heard, asked):
    """A call over TCP: what the two lines say to each other between the words of the programs."""
    number = lambda value: value.to_bytes(8, "little")
    end_of = lambda messages: sum(4 + len(body) + len(word) + 10 + 16 for body, word, _ in messages)
    photo = asked[1][0] + asked[2][0]
    question, by = asked[0][0][:16], int.from_bytes(asked[0][0][16:], "little")
    until_the_last = number(end_of(heard[:6])) + number(60_000) + number(60_000)

    assert question == number(end_of(asked[:2])) + number(40_000), "until the end of the piece, with her patience"
    assert 10_000 <= by < 30_000, "her patience, less a trip and half of what is left, by the clock of the one who answers"
    assert [(word, kind) for _, word, kind in asked[:3]] == [(b"", ASKS), (b"", PIECE), (b"photo", SAID)]
    assert photo == bytes([7]) * 30_000, "the photo"
    waits = asked[5][0]
    assert asked[3:] == [(number(end_of(heard[:5])), b"", COMES), (number(end_of(heard[:6])), b"", COMES), (waits, b"", WAITS), (number(2), b"", GOODBYE)], "what the caller said"
    assert (waits[:16], waits[24:]) == (number(1) + number(40_000), number(2**64 - 1)), "until the photo is heard, whatever the one who answers says"
    assert heard == [
        (b"", b"", WELCOME), (number(end_of(asked[:1])), b"", COMES), (number(end_of(asked[:2])), b"", COMES), (b"lamps", b"order", SAID),
        (until_the_last, b"", ASKS), (b"", b"last", SAID), (number(1), b"", GOODBYE),
    ], "what the one who answers said"


def keys_of(record):
    """The six secrets and the three keys of a call. Every message of it opens on the way."""
    hello, answer, request = record["hello"], record["answer"], record["request"]
    cipher, start, sealed_who = answer[8], request[:2208], request[2208:]
    own_point = start[2176:]
    (day, day_curve, day_public), (new, new_curve, new_public) = pair_of(record["day_seed"]), pair_of(record["new_seed"])
    assert (answer[1097:2313], answer[2313:3529]) == (new_public, day_public), "the keys of the one who answers"

    seed, place = record["file_of_the_day"][38:70], record["place"][0]
    parts = [SHA(seed, b"private-line 1, a pair", bytes([place, which])) for which in range(3)]
    one_call, one_curve, one_public = pair_of(b"".join(parts))
    assert hello == b"private\x01" + hello[8:9] + one_public, "the hello"

    secrets = [
        kem_open(one_call, answer[9:1097]), kem_open(new, start[:1088]), kem_open(day, start[1088:2176]),
        x25519(one_curve, new_public[1184:]), x25519(day_curve, own_point), x25519(new_curve, own_point),
    ]
    said = SHA(b"private-line 1, what was said", SHA(record["purpose"]), record["answerer"], hello, answer, start)
    key = lambda usage, said: SHA(b"\0\0\0\x01", *secrets, said, b"private-line 1, " + usage)
    who_key = key(b"who calls", said)
    assert check_who(opened(cipher, who_key, 0, b"", sealed_who), one_public, record) == place
    said = SHA(said, sealed_who)
    of_the_caller, of_the_answerer = key(b"from the one who calls", said), key(b"from the one who answers", said)

    heard = list(messages(cipher, of_the_answerer, record["said_by_the_answerer"]))
    asked = list(messages(cipher, of_the_caller, record["said_by_the_caller"]))
    if len(heard) == 1:
        assert heard == [(b"", b"", WELCOME)], "the welcome"
        assert asked == [(i.to_bytes(4, "little"), b"count", SAID) for i in range(1026)], "what the caller said"
    else:
        check_signs(heard, asked)
    names = [f"secret_{i}" for i in range(1, 7)] + ["key_who_calls", "key_from_the_caller", "key_from_the_answerer"]
    return dict(zip(names, secrets + [who_key, of_the_caller, of_the_answerer]))


def read(path):
    calls, record = [], {}
    for line in path.read_text().splitlines():
        name, _, digits = line.partition(" ")
        if name == "call":
            record = {}
            calls.append(record)
        elif name and not name.startswith("#"):
            record[name] = bytes.fromhex(digits)
    return calls


def main():
    arguments = [argument for argument in sys.argv[1:] if argument != "--write"]
    path = pathlib.Path(arguments[0]) if arguments else RECORD
    lines = []
    for number, record in enumerate(read(path), 1):
        found = keys_of(record)
        if "--write" not in sys.argv:
            for name, value in found.items():
                assert record[name] == value, f"call {number}: {name}"
        lines += ["call"] + [f"{name} {value.hex()}" for name, value in {**record, **found}.items()]
        print(f"call {number}: every message opens, and the six secrets and three keys are the same")
    assert lines, "no call in this file"
    if "--write" in sys.argv:
        path.write_text("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
