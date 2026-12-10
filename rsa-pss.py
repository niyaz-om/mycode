"""Цифровая подпись RSA-PSS (RSASSA-PSS, RFC 8017) с пошаговым выводом.

Подписывают ЗАКРЫТЫМ ключом, проверяют ОТКРЫТЫМ.
Хэш: SHA-256, маска: MGF1-SHA-256, длина соли = длине хэша (32 байта).
"""
import hashlib
import hmac
import math
import secrets
import sys
from typing import Tuple

DIGEST_FACTORY = hashlib.sha256
H_LEN = DIGEST_FACTORY().digest_size
SALT_LEN = H_LEN

SMALL_PRIMES = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47)


# ---------- Простые числа ----------
def miller_rabin_check(candidate: int, witness_count: int = 40) -> bool:
    if candidate < 2:
        return False
    for prime in SMALL_PRIMES:
        if candidate == prime:
            return True
        if candidate % prime == 0:
            return False

    odd_part, r = candidate - 1, 0
    while odd_part % 2 == 0:
        odd_part //= 2
        r += 1

    for _ in range(witness_count):
        base = secrets.randbelow(candidate - 3) + 2
        x = pow(base, odd_part, candidate)
        if x in (1, candidate - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, candidate)
            if x == candidate - 1:
                break
        else:
            return False
    return True


def sample_prime(bit_len: int) -> int:
    if bit_len < 16:
        raise ValueError("Слишком малая битовая длина для простого числа")
    top_bit = 1 << (bit_len - 1)
    while True:
        val = secrets.randbelow(top_bit) | top_bit | 1
        if miller_rabin_check(val):
            return val


# ---------- Ключи ----------
def build_rsa_keys(modulus_bits: int = 2048, pub_exponent: int = 65537,
                   verbose: bool = False) -> Tuple[Tuple[int, int], Tuple[int, int]]:
    if modulus_bits < 512 or modulus_bits % 2 != 0:
        raise ValueError("Длина модуля должна быть чётной и не менее 512 бит")
    if pub_exponent < 3 or pub_exponent % 2 == 0:
        raise ValueError("Открытая экспонента должна быть нечётным числом >= 3")

    half = modulus_bits // 2
    while True:
        p, q = sample_prime(half), sample_prime(half)
        if p == q:
            continue
        n = p * q
        if n.bit_length() != modulus_bits:
            continue
        phi = (p - 1) * (q - 1)
        if math.gcd(pub_exponent, phi) != 1:
            continue
        d = pow(pub_exponent, -1, phi)
        if verbose:
            print(f"  [Шаг 1.1] Простое p ({half} бит): {str(p)[:28]}...")
            print(f"  [Шаг 1.2] Простое q ({half} бит): {str(q)[:28]}...")
            print(f"  [Шаг 1.3] Модуль n = p*q ({modulus_bits} бит): {str(n)[:28]}...")
            print(f"  [Шаг 1.4] phi(n) = (p-1)(q-1): {str(phi)[:28]}...")
            print(f"  [Шаг 1.5] Открытая экспонента e: {pub_exponent}")
            print(f"  [Шаг 1.6] Секретная экспонента d = e^(-1) mod phi(n): {str(d)[:28]}...")
        return (n, pub_exponent), (n, d)


# ---------- MGF1 и вспомогательные ----------
def mgf1(seed: bytes, out_len: int) -> bytes:
    out, counter = b"", 0
    while len(out) < out_len:
        out += DIGEST_FACTORY(seed + counter.to_bytes(4, "big")).digest()
        counter += 1
    return out[:out_len]


def xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


# ---------- EMSA-PSS: кодирование хэша сообщения ----------
def pss_encode(message: bytes, em_bits: int, verbose: bool = False) -> bytes:
    em_len = (em_bits + 7) // 8
    if em_len < H_LEN + SALT_LEN + 2:
        raise ValueError("Ключ слишком короткий для PSS")

    m_hash = DIGEST_FACTORY(message).digest()
    salt = secrets.token_bytes(SALT_LEN)
    m_prime = bytes(8) + m_hash + salt          # M' = 0x00*8 || mHash || salt
    h = DIGEST_FACTORY(m_prime).digest()        # H = Hash(M')

    ps = bytes(em_len - SALT_LEN - H_LEN - 2)
    db = ps + b"\x01" + salt                    # DB = PS || 0x01 || salt
    db_mask = mgf1(h, em_len - H_LEN - 1)
    masked_db = bytearray(xor_bytes(db, db_mask))

    clear_bits = 8 * em_len - em_bits           # старшие биты обнуляем, чтобы EM < n
    if clear_bits:
        masked_db[0] &= 0xFF >> clear_bits

    em = bytes(masked_db) + h + b"\xbc"

    if verbose:
        print(f"  [Шаг 2.1] Хэш сообщения mHash ({H_LEN} Б): {m_hash.hex()}")
        print(f"  [Шаг 2.2] Случайная соль ({SALT_LEN} Б): {salt.hex()}")
        print(f"  [Шаг 2.3] M' = 8 нулей || mHash || соль ({len(m_prime)} Б)")
        print(f"  [Шаг 2.4] H = SHA-256(M'): {h.hex()}")
        print(f"  [Шаг 2.5] DB = PS({len(ps)} Б нулей) || 0x01 || соль ({len(db)} Б)")
        print(f"  [Шаг 2.6] maskedDB = DB XOR MGF1(H): {bytes(masked_db).hex()[:48]}...")
        print(f"  [Шаг 2.7] EM = maskedDB || H || 0xBC ({len(em)} Б, "
              f"обнулено старших бит: {clear_bits})")
    return em


def pss_verify_encoding(message: bytes, em: bytes, em_bits: int,
                        verbose: bool = False) -> bool:
    em_len = (em_bits + 7) // 8
    if len(em) != em_len or em_len < H_LEN + SALT_LEN + 2:
        return False
    if em[-1] != 0xBC:
        return False

    masked_db = em[: em_len - H_LEN - 1]
    h = em[em_len - H_LEN - 1: -1]

    clear_bits = 8 * em_len - em_bits
    if clear_bits and masked_db[0] >> (8 - clear_bits):
        return False

    db = bytearray(xor_bytes(masked_db, mgf1(h, em_len - H_LEN - 1)))
    if clear_bits:
        db[0] &= 0xFF >> clear_bits

    ps_len = em_len - H_LEN - SALT_LEN - 2
    if any(db[:ps_len]) or db[ps_len] != 0x01:
        return False

    salt = bytes(db[-SALT_LEN:])
    m_hash = DIGEST_FACTORY(message).digest()
    h_check = DIGEST_FACTORY(bytes(8) + m_hash + salt).digest()
    ok = hmac.compare_digest(h, h_check)

    if verbose:
        print(f"  [Шаг 5.1] Из EM извлечены maskedDB, H и байт 0xBC")
        print(f"  [Шаг 5.2] Снята маска, восстановлена соль: {salt.hex()}")
        print(f"  [Шаг 5.3] Хэш полученного сообщения mHash: {m_hash.hex()}")
        print(f"  [Шаг 5.4] H' = SHA-256(0x00*8 || mHash || соль): {h_check.hex()}")
        print(f"  [Шаг 5.5] H из подписи:                          {h.hex()}")
        print(f"  [Шаг 5.6] H == H' ? {ok}")
    return ok


# ---------- Подпись и проверка ----------
def rsa_sign(private_key: Tuple[int, int], message: bytes,
             verbose: bool = False) -> bytes:
    n, d = private_key
    em_bits = n.bit_length() - 1
    key_bytes = (n.bit_length() + 7) // 8

    if verbose:
        print("\n--- ЭТАП 2: КОДИРОВАНИЕ PSS (хэш + соль + маска) ---")
    em = pss_encode(message, em_bits, verbose=verbose)

    m_int = int.from_bytes(em, "big")
    s_int = pow(m_int, d, n)                    # s = EM^d mod n  (закрытый ключ!)
    signature = s_int.to_bytes(key_bytes, "big")

    if verbose:
        print("\n--- ЭТАП 3: ПОДПИСЬ ЗАКРЫТЫМ КЛЮЧОМ ---")
        print(f"  [Шаг 3.1] EM переведён в число m: {str(m_int)[:28]}...")
        print(f"  [Шаг 3.2] s = m^d mod n: {str(s_int)[:28]}...")
        print(f"  [Шаг 3.3] Подпись ({len(signature)} Б, hex): {signature.hex()[:64]}...")
    return signature


def rsa_verify(public_key: Tuple[int, int], message: bytes, signature: bytes,
               verbose: bool = False) -> bool:
    n, e = public_key
    em_bits = n.bit_length() - 1
    em_len = (em_bits + 7) // 8
    key_bytes = (n.bit_length() + 7) // 8

    if len(signature) != key_bytes:
        return False
    s_int = int.from_bytes(signature, "big")
    if s_int >= n:
        return False

    m_int = pow(s_int, e, n)                    # m = s^e mod n  (открытый ключ)
    if verbose:
        print("\n--- ЭТАП 4: ПРОВЕРКА ОТКРЫТЫМ КЛЮЧОМ ---")
        print(f"  [Шаг 4.1] s переведён в число: {str(s_int)[:28]}...")
        print(f"  [Шаг 4.2] m = s^e mod n: {str(m_int)[:28]}...")
    if m_int >> (8 * em_len):
        return False
    em = m_int.to_bytes(em_len, "big")

    if verbose:
        print("\n--- ЭТАП 5: ПРОВЕРКА PSS-КОДИРОВАНИЯ ---")
    return pss_verify_encoding(message, em, em_bits, verbose=verbose)


# ---------- Самотесты ----------
def _tests(bits: int = 1024):
    pub, priv = build_rsa_keys(bits)
    other_pub = build_rsa_keys(bits)[0]
    msg = "Перевод 100 монет Алисе".encode("utf-8")

    sig = rsa_sign(priv, msg)
    assert rsa_verify(pub, msg, sig), "верная подпись должна проходить"
    assert not rsa_verify(pub, msg + b"!", sig), "изменённый текст"
    assert not rsa_verify(other_pub, msg, sig), "чужой ключ"

    bad = bytearray(sig)
    bad[len(bad) // 2] ^= 1
    assert not rsa_verify(pub, msg, bytes(bad)), "испорченная подпись"
    assert not rsa_verify(pub, msg, sig[:-1]), "неверная длина"

    # PSS вероятностна: одна и та же подпись дважды даёт разные значения,
    # но обе корректны
    sig2 = rsa_sign(priv, msg)
    assert sig != sig2 and rsa_verify(pub, msg, sig2)

    for n in (0, 1, 100, 5000):
        m = secrets.token_bytes(n)
        assert rsa_verify(pub, m, rsa_sign(priv, m))
    print("Все тесты пройдены.")


# ---------- Интерактивная демонстрация ----------
def main():
    print("=== Пошаговая подпись RSA-PSS ===")
    bits_input = input("Размер ключа в битах (по умолчанию 2048): ").strip()
    modulus_bits = int(bits_input) if bits_input else 2048
    text = input("Введите текст для подписи: ")
    msg = text.encode("utf-8")

    print("\n--- ЭТАП 1: ГЕНЕРАЦИЯ КЛЮЧЕЙ ---")
    pub, priv = build_rsa_keys(modulus_bits=modulus_bits, verbose=True)

    signature = rsa_sign(priv, msg, verbose=True)
    print(f"\nПолная подпись (hex): {signature.hex()}")

    ok = rsa_verify(pub, msg, signature, verbose=True)
    print(f"\nПодпись верна: {ok}")

    print("\n=== Проверка подделок ===")
    print("Изменённый текст :", rsa_verify(pub, (text + "!").encode("utf-8"), signature))
    other_pub, _ = build_rsa_keys(modulus_bits=modulus_bits)
    print("Чужой ключ       :", rsa_verify(other_pub, msg, signature))


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "test":
        _tests()
    else:
        main()
