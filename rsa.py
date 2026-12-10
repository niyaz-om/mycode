import hashlib
import hmac
import math
import secrets
from typing import Tuple

DIGEST_FACTORY = hashlib.sha256
DIGEST_SIZE = DIGEST_FACTORY().digest_size

SMALL_PRIMES = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47)


# ---------- Проверка и поиск простых чисел ----------
def miller_rabin_check(candidate: int, witness_count: int = 40) -> bool:
    if candidate < 2:
        return False
    for prime in SMALL_PRIMES:
        if candidate == prime:
            return True
        if candidate % prime == 0:
            return False

    odd_part = candidate - 1
    r = 0
    while odd_part % 2 == 0:
        odd_part //= 2
        r += 1

    for _ in range(witness_count):
        base = secrets.randbelow(candidate - 3) + 2
        remainder = pow(base, odd_part, candidate)
        if remainder == 1 or remainder == candidate - 1:
            continue

        for _ in range(r - 1):
            remainder = pow(remainder, 2, candidate)
            if remainder == candidate - 1:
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


# ---------- Генерация ключевой пары ----------
def build_rsa_keys(
    modulus_bits: int = 2048, pub_exponent: int = 65537, verbose: bool = False
) -> Tuple[Tuple[int, int], Tuple[int, int]]:
    if modulus_bits < 512 or modulus_bits % 2 != 0:
        raise ValueError("Длина модуля должна быть чётной и не менее 512 бит")
    if pub_exponent < 3 or pub_exponent % 2 == 0:
        raise ValueError("Открытая экспонента должна быть нечётным числом >= 3")

    half_bits = modulus_bits // 2
    while True:
        prime_a = sample_prime(half_bits)
        prime_b = sample_prime(half_bits)
        if prime_a == prime_b:
            continue

        modulus = prime_a * prime_b
        if modulus.bit_length() != modulus_bits:
            continue

        totient = (prime_a - 1) * (prime_b - 1)
        if math.gcd(pub_exponent, totient) != 1:
            continue

        priv_exponent = pow(pub_exponent, -1, totient)
        if verbose:
            print(f"  [Шаг 1.1] Сгенерировано простое p ({half_bits} бит): {str(prime_a)[:28]}...")
            print(f"  [Шаг 1.2] Сгенерировано простое q ({half_bits} бит): {str(prime_b)[:28]}...")
            print(f"  [Шаг 1.3] Вычислен модуль n = p * q ({modulus_bits} бит): {str(modulus)[:28]}...")
            print(f"  [Шаг 1.4] Вычислена функция Эйлера phi(n): {str(totient)[:28]}...")
            print(f"  [Шаг 1.5] Открытая экспонента e: {pub_exponent}")
            print(f"  [Шаг 1.6] Секретная экспонента d = e^(-1) mod phi(n): {str(priv_exponent)[:28]}...")
        return (modulus, pub_exponent), (modulus, priv_exponent)


# ---------- Вспомогательные функции OAEP ----------
def mask_gen_function(seed: bytes, out_len: int) -> bytes:
    blocks = []
    total = 0
    idx = 0
    while total < out_len:
        counter_bytes = idx.to_bytes(4, "big")
        digest = DIGEST_FACTORY(seed + counter_bytes).digest()
        blocks.append(digest)
        total += len(digest)
        idx += 1
    return b"".join(blocks)[:out_len]


def bitwise_xor(left: bytes, right: bytes) -> bytes:
    return bytes(a ^ b for a, b in zip(left, right))


def oaep_encode(payload: bytes, mod_bytes: int, label: bytes = b"", verbose: bool = False) -> bytes:
    max_payload = mod_bytes - 2 * DIGEST_SIZE - 2
    if len(payload) > max_payload:
        raise ValueError(
            f"Размер сообщения ({len(payload)} Б) превышает лимит OAEP ({max_payload} Б)"
        )

    label_digest = DIGEST_FACTORY(label).digest()
    zero_pad = bytes(mod_bytes - len(payload) - 2 * DIGEST_SIZE - 2)
    data_block = label_digest + zero_pad + b"\x01" + payload

    random_seed = secrets.token_bytes(DIGEST_SIZE)
    db_mask = mask_gen_function(random_seed, mod_bytes - DIGEST_SIZE - 1)
    masked_db = bitwise_xor(data_block, db_mask)

    seed_mask = mask_gen_function(masked_db, DIGEST_SIZE)
    masked_seed = bitwise_xor(random_seed, seed_mask)

    encoded = b"\x00" + masked_seed + masked_db

    if verbose:
        print(f"  [Шаг 2.1] Исходное сообщение ({len(payload)} Б): {payload!r}")
        print(f"  [Шаг 2.2] Хэш метки lHash ({DIGEST_SIZE} Б): {label_digest.hex()}")
        print(f"  [Шаг 2.3] Нулевой заполнитель PS ({len(zero_pad)} Б) + разделитель 0x01 + сообщение -> DB ({len(data_block)} Б)")
        print(f"  [Шаг 2.4] Случайный seed ({DIGEST_SIZE} Б): {random_seed.hex()}")
        print(f"  [Шаг 2.5] Маскированный DB (maskedDB): {masked_db.hex()[:48]}...")
        print(f"  [Шаг 2.6] Маскированный seed (maskedSeed): {masked_seed.hex()}")
        print(f"  [Шаг 2.7] Сформирован блок EM ({len(encoded)} Б): 00{masked_seed.hex()[:24]}...{masked_db.hex()[-24:]}")

    return encoded


def oaep_decode(encoded: bytes, mod_bytes: int, label: bytes = b"", verbose: bool = False) -> bytes:
    if len(encoded) != mod_bytes or mod_bytes < 2 * DIGEST_SIZE + 2:
        raise ValueError("Некорректный формат блока OAEP")

    lead_byte = encoded[0]
    masked_seed = encoded[1 : 1 + DIGEST_SIZE]
    masked_db = encoded[1 + DIGEST_SIZE :]

    seed_mask = mask_gen_function(masked_db, DIGEST_SIZE)
    seed = bitwise_xor(masked_seed, seed_mask)

    db_mask = mask_gen_function(seed, mod_bytes - DIGEST_SIZE - 1)
    data_block = bitwise_xor(masked_db, db_mask)

    expected_label_hash = DIGEST_FACTORY(label).digest()
    actual_label_hash = data_block[:DIGEST_SIZE]
    remainder = data_block[DIGEST_SIZE:]

    sep_index = remainder.find(b"\x01")
    zeros_valid = sep_index != -1 and all(b == 0 for b in remainder[:sep_index])
    label_valid = hmac.compare_digest(actual_label_hash, expected_label_hash)
    prefix_valid = lead_byte == 0

    if not (prefix_valid and label_valid and zeros_valid):
        raise ValueError("Ошибка декодирования или проверки целостности OAEP")

    recovered = remainder[sep_index + 1 :]
    if verbose:
        print(f"  [Шаг 4.1] Извлечён maskedSeed ({len(masked_seed)} Б) и maskedDB ({len(masked_db)} Б)")
        print(f"  [Шаг 4.2] Восстановлен seed: {seed.hex()}")
        print(f"  [Шаг 4.3] Снят маскирующий слой с DB, проверен хэш метки и разделитель 0x01")
        print(f"  [Шаг 4.4] Извлечены исходные байты ({len(recovered)} Б): {recovered!r}")

    return recovered


# ---------- Шифрование и расшифрование ----------
def rsa_encrypt(
    public_key: Tuple[int, int], message: bytes, label: bytes = b"", verbose: bool = False
) -> bytes:
    modulus, exponent = public_key
    key_bytes = (modulus.bit_length() + 7) // 8
    if verbose:
        print("\n--- ЭТАП 2: OAEP-ДОПОЛНЕНИЕ (PADDING) ---")
    padded = oaep_encode(message, key_bytes, label, verbose=verbose)
    m_int = int.from_bytes(padded, "big")
    c_int = pow(m_int, exponent, modulus)
    cipher_bytes = c_int.to_bytes(key_bytes, "big")

    if verbose:
        print("\n--- ЭТАП 3: МОДУЛЬНОЕ ВОЗВЕДЕНИЕ В СТЕПЕНЬ (ШИФРОВАНИЕ) ---")
        print(f"  [Шаг 3.1] EM переведён в целое число m: {str(m_int)[:28]}...")
        print(f"  [Шаг 3.2] Вычислено c = m^e mod n: {str(c_int)[:28]}...")
        print(f"  [Шаг 3.3] Итоговый шифртекст ({len(cipher_bytes)} Б, hex): {cipher_bytes.hex()[:64]}...")

    return cipher_bytes


def rsa_decrypt(
    private_key: Tuple[int, int], cipher_bytes: bytes, label: bytes = b"", verbose: bool = False
) -> bytes:
    modulus, priv_exp = private_key
    key_bytes = (modulus.bit_length() + 7) // 8
    if len(cipher_bytes) != key_bytes:
        raise ValueError("Неверная длина шифртекста")

    c_int = int.from_bytes(cipher_bytes, "big")
    if c_int >= modulus:
        raise ValueError("Шифртекст вне допустимого диапазона модуля")

    m_int = pow(c_int, priv_exp, modulus)
    encoded_block = m_int.to_bytes(key_bytes, "big")

    if verbose:
        print("\n--- ЭТАП 4: ОБРАТНОЕ ПРЕОБРАЗОВАНИЕ И СНЯТИЕ OAEP ---")
        print(f"  [Шаг 4.0] Вычислено m = c^d mod n: {str(m_int)[:28]}...")

    return oaep_decode(encoded_block, key_bytes, label, verbose=verbose)


if __name__ == "__main__":
    print("=== Пошаговый RSA-OAEP ===")
    bits_input = input("Введите размер ключа в битах (по умолчанию 2048, например 1024 или 2048): ").strip()
    modulus_bits = int(bits_input) if bits_input else 2048

    user_text = input("Введите текст для шифрования: ")
    user_label = input("Введите опциональную метку label (можно оставить пустой): ")

    msg_bytes = user_text.encode("utf-8")
    label_bytes = user_label.encode("utf-8")

    print("\n--- ЭТАП 1: ГЕНЕРАЦИЯ КЛЮЧЕЙ ---")
    pub, priv = build_rsa_keys(modulus_bits=modulus_bits, verbose=True)

    encrypted = rsa_encrypt(pub, msg_bytes, label=label_bytes, verbose=True)
    print(f"\n[🔒] Полный шифртекст (hex): {encrypted.hex()}")

    decrypted = rsa_decrypt(priv, encrypted, label=label_bytes, verbose=True)
    decrypted_text = decrypted.decode("utf-8")
    print(f"\n[🔓] Расшифрованный текст: {decrypted_text}")

    if decrypted_text == user_text:
        print("\n✅ Успешно! Исходный текст полностью восстановлен.")
ы
