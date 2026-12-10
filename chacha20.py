#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ChaCha20 — полная реализация потокового шифра (RFC 8439) на чистом Python 3.
Без внешних библиотек, работает в любом онлайн-компиляторе.
"""

import base64
import hashlib
import os
import struct
import sys

MASK32 = 0xFFFFFFFF
KEY_SIZE = 32
NONCE_SIZE = 12
BLOCK_SIZE = 64


# ---------------------------- 1. Ядро ChaCha20 ----------------------------

def _rotl32(x, n):
    return ((x << n) & MASK32) | (x >> (32 - n))


def _quarter_round(s, a, b, c, d):
    s[a] = (s[a] + s[b]) & MASK32; s[d] = _rotl32(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & MASK32; s[b] = _rotl32(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & MASK32; s[d] = _rotl32(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & MASK32; s[b] = _rotl32(s[b] ^ s[c], 7)


def chacha20_block(key, counter, nonce):
    """key: 32 байта, counter: 32-битный счётчик, nonce: 12 байт -> 64 байта гаммы."""
    if len(key) != KEY_SIZE:
        raise ValueError("Ключ должен быть ровно 32 байта")
    if len(nonce) != NONCE_SIZE:
        raise ValueError("Nonce должен быть ровно 12 байт")
    if not 0 <= counter <= MASK32:
        raise ValueError("Счётчик должен помещаться в 32 бита")

    constants = (0x61707865, 0x3320646E, 0x79622D32, 0x6B206574)  # "expand 32-byte k"
    state = (list(constants)
             + list(struct.unpack("<8I", key))
             + [counter]
             + list(struct.unpack("<3I", nonce)))

    w = state[:]
    for _ in range(10):  # 20 раундов
        _quarter_round(w, 0, 4, 8, 12)
        _quarter_round(w, 1, 5, 9, 13)
        _quarter_round(w, 2, 6, 10, 14)
        _quarter_round(w, 3, 7, 11, 15)
        _quarter_round(w, 0, 5, 10, 15)
        _quarter_round(w, 1, 6, 11, 12)
        _quarter_round(w, 2, 7, 8, 13)
        _quarter_round(w, 3, 4, 9, 14)

    out = [(w[i] + state[i]) & MASK32 for i in range(16)]
    return struct.pack("<16I", *out)


def chacha20_crypt(key, nonce, data, counter=1):
    """Шифрование и расшифрование (одна и та же операция): data XOR keystream."""
    out = bytearray()
    for offset in range(0, len(data), BLOCK_SIZE):
        block_counter = counter + offset // BLOCK_SIZE
        if block_counter > MASK32:
            raise ValueError("Сообщение слишком длинное для одного nonce")
        keystream = chacha20_block(key, block_counter, nonce)
        chunk = data[offset:offset + BLOCK_SIZE]
        out.extend(b ^ k for b, k in zip(chunk, keystream))
    return bytes(out)


# ---------------------- 3. API: текст + пароль ----------------------
# (определяется до самотестов, т.к. тесты проверяют PBKDF2)

KDF_ITERATIONS = 50_000


def _pbkdf2_sha256(password, salt, iterations, dklen):
    """PBKDF2-HMAC-SHA256 только на hashlib.sha256 (для сред без hashlib.pbkdf2_hmac)."""
    block = 64
    if len(password) > block:
        password = hashlib.sha256(password).digest()
    password = password.ljust(block, b"\x00")
    inner = hashlib.sha256(bytes(b ^ 0x36 for b in password))
    outer = hashlib.sha256(bytes(b ^ 0x5C for b in password))

    def prf(data):
        i = inner.copy()
        i.update(data)
        o = outer.copy()
        o.update(i.digest())
        return o.digest()

    result = b""
    index = 1
    while len(result) < dklen:
        u = prf(salt + struct.pack(">I", index))
        t = int.from_bytes(u, "big")
        for _ in range(iterations - 1):
            u = prf(u)
            t ^= int.from_bytes(u, "big")
        result += t.to_bytes(32, "big")
        index += 1
    return result[:dklen]


def derive_key(password, salt, iterations=KDF_ITERATIONS):
    """Получение 32-байтного ключа из пароля (PBKDF2-HMAC-SHA256)."""
    pw = password.encode("utf-8")
    if hasattr(hashlib, "pbkdf2_hmac"):
        return hashlib.pbkdf2_hmac("sha256", pw, salt, iterations, dklen=KEY_SIZE)
    return _pbkdf2_sha256(pw, salt, iterations, KEY_SIZE)


def _random_bytes(n):
    """Случайные байты; если os.urandom недоступен — запасной вариант через random."""
    try:
        return os.urandom(n)
    except Exception:
        import random
        return bytes(random.randrange(256) for _ in range(n))


def encrypt_text(text, password):
    """Результат — base64 от: salt(16) || nonce(12) || ciphertext."""
    salt = _random_bytes(16)
    nonce = _random_bytes(NONCE_SIZE)
    key = derive_key(password, salt)
    ct = chacha20_crypt(key, nonce, text.encode("utf-8"))
    return base64.b64encode(salt + nonce + ct).decode("ascii")


def decrypt_text(token, password):
    raw = base64.b64decode(token.encode("ascii"))
    if len(raw) < 16 + NONCE_SIZE:
        raise ValueError("Слишком короткие данные")
    salt, nonce, ct = raw[:16], raw[16:16 + NONCE_SIZE], raw[16 + NONCE_SIZE:]
    key = derive_key(password, salt)
    return chacha20_crypt(key, nonce, ct).decode("utf-8")


# ------------------- 2. Самотесты (векторы RFC 8439) -------------------

def self_test():
    # RFC 8439, 2.3.2: блочная функция
    key = bytes(range(32))
    nonce = bytes.fromhex("000000090000004a00000000")
    expected_block = bytes.fromhex(
        "10f1e7e4d13b5915500fdd1fa32071c4"
        "c7d1f4c733c068030422aa9ac3d46c4e"
        "d2826446079faa0914c2d705d98b02a2"
        "b5129cd1de164eb9cbd083e8a2503c4e"
    )
    assert chacha20_block(key, 1, nonce) == expected_block, "Провал: блочная функция"

    # RFC 8439, A.1 #1: нулевой ключ и nonce
    expected0 = bytes.fromhex(
        "76b8e0ada0f13d90405d6ae55386bd28"
        "bdd219b8a08ded1aa836efcc8b770dc7"
        "da41597c5157488d7724e03fb8d84a37"
        "6a43b8f41518a11cc387b669b2ee6586"
    )
    assert chacha20_block(bytes(32), 0, bytes(12)) == expected0, "Провал: нулевой вектор"

    # RFC 8439, 2.4.2: шифрование текста
    nonce = bytes.fromhex("000000000000004a00000000")
    plaintext = (b"Ladies and Gentlemen of the class of '99: If I could offer "
                 b"you only one tip for the future, sunscreen would be it.")
    expected_ct = bytes.fromhex(
        "6e2e359a2568f98041ba0728dd0d6981"
        "e97e7aec1d4360c20a27afccfd9fae0b"
        "f91b65c5524733ab8f593dabcd62b357"
        "1639d624e65152ab8f530c359f0861d8"
        "07ca0dbf500d6a6156a38e088a22b65e"
        "52bc514d16ccf806818ce91ab7793736"
        "5af90bbf74a35be6b40b8eedf2785e42"
        "874d"
    )
    ct = chacha20_crypt(key, nonce, plaintext, counter=1)
    assert ct == expected_ct, "Провал: шифрование"
    assert chacha20_crypt(key, nonce, ct, counter=1) == plaintext, "Провал: расшифрование"

    # Проверка собственного PBKDF2-HMAC-SHA256 (тестовые векторы)
    assert _pbkdf2_sha256(b"password", b"salt", 1, 32).hex() == \
        "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b", "Провал: PBKDF2 (c=1)"
    assert _pbkdf2_sha256(b"password", b"salt", 2, 32).hex() == \
        "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43", "Провал: PBKDF2 (c=2)"

    # Круг «шифр -> расшифр» на разных длинах
    assert chacha20_crypt(key, nonce, b"") == b""
    for n in (1, 63, 64, 65, 127, 128, 129, 1000):
        data = bytes((i * 7 + 3) & 0xFF for i in range(n))
        assert chacha20_crypt(key, nonce, chacha20_crypt(key, nonce, data)) == data
    return True


# ------------------- 4. Демонстрация и интерактив -------------------

def demo():
    print("=== Демонстрация с ключом и nonce (hex) ===")
    key = bytes(range(32))
    nonce = bytes.fromhex("000000000000004a00000000")
    message = "Привет, мир! Это потоковый шифр ChaCha20."
    enc = chacha20_crypt(key, nonce, message.encode("utf-8"))
    dec = chacha20_crypt(key, nonce, enc).decode("utf-8")
    print("Ключ (hex):     ", key.hex())
    print("Nonce (hex):    ", nonce.hex())
    print("Открытый текст: ", message)
    print("Шифртекст (hex):", enc.hex())
    print("Расшифровано:   ", dec)
    print()

    print("=== Демонстрация с паролем (случайные salt и nonce) ===")
    password = "мой секретный пароль"
    token = encrypt_text(message, password)
    print("Пароль:         ", password)
    print("Результат (b64):", token)
    print("Расшифровано:   ", decrypt_text(token, password))
    print()


def interactive():
    print("=== Интерактивный режим ===")
    while True:
        try:
            choice = input("Действие: [1] зашифровать, [2] расшифровать, [q] выход > ").strip().lower()
        except EOFError:
            print("\n(Ввод недоступен — интерактивный режим пропущен.)")
            return
        if choice in ("q", "й", "выход", ""):
            return
        try:
            if choice == "1":
                text = input("Текст: ")
                pwd = input("Пароль: ")
                print("Результат:", encrypt_text(text, pwd))
            elif choice == "2":
                token = input("Строка base64: ").strip()
                pwd = input("Пароль: ")
                print("Результат:", decrypt_text(token, pwd))
            else:
                print("Неизвестная команда.")
        except EOFError:
            return
        except Exception as e:
            print("Ошибка:", e)


def main():
    print("Запуск самотестов (векторы RFC 8439)...")
    self_test()
    print("Все тесты пройдены: реализация ChaCha20 корректна.\n")
    demo()
    if sys.stdin is not None and sys.stdin.isatty():
        interactive()


if __name__ == "__main__":
    main()
