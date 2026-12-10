import hashlib
import os

BLOCK_SIZE = 8          # байт (64 бита)
KEY_SIZE = 16           # байт (128 бит)
ROUNDS = 16
MASK32 = 0xFFFFFFFF


# ---------------------------------------------------------------- S-блок
def _rotl8(x, n):
    return ((x << n) | (x >> (8 - n))) & 0xFF


def _make_sbox():
    """Строим S-блок AES: обращение в GF(2^8) + аффинное преобразование."""
    sbox = [0] * 256
    p = q = 1
    while True:
        # p *= 3 в GF(2^8)
        p = p ^ ((p << 1) & 0xFF) ^ (0x1B if p & 0x80 else 0)
        # q /= 3 в GF(2^8)
        q ^= (q << 1) & 0xFF
        q ^= (q << 2) & 0xFF
        q ^= (q << 4) & 0xFF
        if q & 0x80:
            q ^= 0x09
        q &= 0xFF
        x = q ^ _rotl8(q, 1) ^ _rotl8(q, 2) ^ _rotl8(q, 3) ^ _rotl8(q, 4)
        sbox[p] = x ^ 0x63
        if p == 1:
            break
    sbox[0] = 0x63
    return sbox


SBOX = _make_sbox()


def _rotl32(x, n):
    return ((x << n) | (x >> (32 - n))) & MASK32


# ----------------------------------------------------- раундовая функция F
def F(r, k, trace=False):
    """Необратимость F не нужна - это ключевое свойство сети Фейстеля."""
    x1 = (r + k) & MASK32                      # нелинейность по модулю 2^32
    x2 = (SBOX[(x1 >> 24) & 0xFF] << 24) | (SBOX[(x1 >> 16) & 0xFF] << 16) | \
        (SBOX[(x1 >> 8) & 0xFF] << 8) | SBOX[x1 & 0xFF]   # подстановка
    x3 = x2 ^ _rotl32(x2, 3) ^ _rotl32(x2, 13) ^ _rotl32(x2, 22)  # диффузия
    x4 = (x3 ^ 0x9E3779B9) & MASK32            # константа против нулевых точек
    if trace:
        print(f"      F: (R+K) mod 2^32 = {x1:08x}")
        print(f"      F: после S-блоков = {x2:08x}")
        print(f"      F: после сдвигов  = {x3:08x}")
        print(f"      F: XOR константа  = {x4:08x}")
    return x4


# ---------------------------------------------------- расписание ключей
def key_schedule(key: bytes):
    if len(key) != KEY_SIZE:
        raise ValueError("Ключ должен быть 16 байт (128 бит)")
    subkeys = []
    state = hashlib.sha256(key).digest()
    for i in range(ROUNDS):
        state = hashlib.sha256(state + key + bytes([i])).digest()
        subkeys.append(int.from_bytes(state[:4], "big"))
    return subkeys


# ------------------------------------------------- шифрование одного блока
def _feistel_block(block: bytes, subkeys, trace=False) -> bytes:
    v = int.from_bytes(block, "big")
    l, r = (v >> 32) & MASK32, v & MASK32
    if trace:
        print(f"    Начало: L0 = {l:08x}, R0 = {r:08x}")
    for i, k in enumerate(subkeys, 1):
        if trace:
            print(f"    --- Раунд {i:2d} ---  K{i} = {k:08x}")
        f = F(r, k, trace)
        new_r = l ^ f
        if trace:
            print(f"      L{i} = R{i-1} = {r:08x}")
            print(f"      R{i} = L{i-1} XOR F = {l:08x} XOR {f:08x} = {new_r:08x}")
        l, r = r, new_r
    # отмена последней перестановки -> симметрия шифрования/расшифрования
    l, r = r, l
    if trace:
        print("    Финальная перестановка половин")
        print(f"    Результат: {l:08x}{r:08x}")
    return ((l << 32) | r).to_bytes(BLOCK_SIZE, "big")


def encrypt_block(block, key):
    return _feistel_block(block, key_schedule(key))


def decrypt_block(block, key):
    return _feistel_block(block, key_schedule(key)[::-1])


# --------------------------------------------------- PKCS#7 и режим ECB
def pad(data: bytes) -> bytes:
    n = BLOCK_SIZE - len(data) % BLOCK_SIZE
    return data + bytes([n]) * n


def unpad(data: bytes) -> bytes:
    if not data or len(data) % BLOCK_SIZE:
        raise ValueError("Неверная длина данных")
    n = data[-1]
    if n < 1 or n > BLOCK_SIZE or data[-n:] != bytes([n]) * n:
        raise ValueError("Неверное дополнение (неверный ключ?)")
    return data[:-n]


def encrypt(data: bytes, key: bytes, trace=False) -> bytes:
    """ECB: каждый блок шифруется независимо. IV нет."""
    sk = key_schedule(key)
    orig_len = len(data)
    data = pad(data)
    if trace:
        npad = len(data) - orig_len
        print(f"\n[Паддинг текста PKCS#7] Длина текста: {orig_len} байт, "
              f"добавлено {npad} байт со значением {npad:02x}")
        print(f"[Паддинг текста] Данные: {data[:orig_len].hex()} | "
              f"{data[orig_len:].hex()}  (текст | паддинг)")
        print("\n[1] Ключ (128 бит):", key.hex())
        print("[2] Раундовые ключи:")
        for i, k in enumerate(sk, 1):
            print(f"    K{i:<2d} = {k:08x}")
        print("[3] Текст после паддинга (блоки по 8 байт):", data.hex())
        print("[4] Режим ECB: блоки независимы, IV не используется")
    out = []
    for n, i in enumerate(range(0, len(data), BLOCK_SIZE), 1):
        blk = data[i:i + BLOCK_SIZE]
        if trace:
            print(f"\n=== БЛОК {n} ===")
            print(f"  Открытый блок (вход в сеть Фейстеля): {blk.hex()}")
        enc = _feistel_block(blk, sk, trace)
        if trace:
            print(f"  Шифрблок {n}: {enc.hex()}")
        out.append(enc)
    return b"".join(out)


def decrypt(data: bytes, key: bytes, trace=False) -> bytes:
    if not data or len(data) % BLOCK_SIZE:
        raise ValueError("Неверная длина шифртекста")
    sk = key_schedule(key)[::-1]
    if trace:
        print("\n[1] Ключ (128 бит):", key.hex())
        print("[2] Раундовые ключи (в ОБРАТНОМ порядке):")
        for i, k in enumerate(sk, 1):
            print(f"    K{i:<2d} = {k:08x}")
        print("[3] Режим ECB: блоки независимы, IV не используется")
    out = []
    for n, i in enumerate(range(0, len(data), BLOCK_SIZE), 1):
        blk = data[i:i + BLOCK_SIZE]
        if trace:
            print(f"\n=== БЛОК {n} ===")
            print(f"  Шифрблок: {blk.hex()}")
        plain = _feistel_block(blk, sk, trace)
        if trace:
            print(f"  Открытый блок {n}: {plain.hex()}")
        out.append(plain)
    return unpad(b"".join(out))


# ------------------------------------------------------------ самопроверка
def _bit_diff(a: bytes, b: bytes) -> int:
    return sum(bin(x ^ y).count("1") for x, y in zip(a, b))


def _tests():
    assert SBOX[0] == 0x63 and SBOX[1] == 0x7C and SBOX[0x53] == 0xED
    assert len(set(SBOX)) == 256, "S-блок должен быть перестановкой"

    key = os.urandom(KEY_SIZE)

    # 1. Обратимость блока
    for _ in range(1000):
        b = os.urandom(BLOCK_SIZE)
        assert decrypt_block(encrypt_block(b, key), key) == b

    # 2. Обратимость для сообщений любой длины
    for n in (0, 1, 7, 8, 9, 100, 1000):
        m = os.urandom(n)
        assert decrypt(encrypt(m, key), key) == m

    # 3. Лавинный эффект: изменение 1 бита открытого текста
    total, N = 0, 500
    for _ in range(N):
        b = bytearray(os.urandom(BLOCK_SIZE))
        c1 = encrypt_block(bytes(b), key)
        b[0] ^= 1
        total += _bit_diff(c1, encrypt_block(bytes(b), key))
    print(f"Лавинный эффект (текст): {total / N:.1f} из 64 бит (идеал ~32)")

    # 4. Лавинный эффект: изменение 1 бита ключа
    total = 0
    for _ in range(N):
        b = os.urandom(BLOCK_SIZE)
        k2 = bytearray(key)
        k2[0] ^= 1
        total += _bit_diff(encrypt_block(b, key), encrypt_block(b, bytes(k2)))
    print(f"Лавинный эффект (ключ):  {total / N:.1f} из 64 бит (идеал ~32)")

    # 5. ECB детерминирован: одинаковые сообщения -> одинаковые шифртексты
    assert encrypt(b"hello", key) == encrypt(b"hello", key)

    # 6. Одинаковые блоки внутри сообщения -> одинаковые шифрблоки (слабость ECB)
    ct = encrypt(b"ABCDEFGH" * 3, key)
    blocks = [ct[i:i + BLOCK_SIZE] for i in range(0, len(ct), BLOCK_SIZE)]
    assert blocks[0] == blocks[1] == blocks[2]

    print("Все тесты пройдены.")


def demo_ecb_weakness():
    """Показывает главный недостаток ECB: повторы в тексте видны в шифртексте."""
    key = prepare_key("demo-key", show=False)
    text = "ПЕРЕВОД:100 ПЕРЕВОД:100 ПЕРЕВОД:100".encode("cp1251")
    ct = encrypt(text, key)
    print("\nОткрытый текст:", text.decode("cp1251"))
    print("Шифртекст по блокам (8 байт):")
    for i in range(0, len(ct), BLOCK_SIZE):
        print(f"  блок {i // BLOCK_SIZE + 1}: {ct[i:i + BLOCK_SIZE].hex()}")
    print("Одинаковые блоки открытого текста дают одинаковые шифрблоки,"
          "\nпоэтому структура данных просматривается. Это слабость ECB.")


def prepare_key(password: str, show=True) -> bytes:
    """Ключ: 1..16 символов. Дополняется (паддинг) до 128 бит = 16 байт.
    Кодировка cp1251: русские и латинские буквы занимают по 1 байту,
    поэтому 16 символов = 16 байт."""
    if not 1 <= len(password) <= KEY_SIZE:
        raise ValueError(f"Длина ключа должна быть от 1 до {KEY_SIZE} символов "
                         f"(введено: {len(password)}).")
    try:
        raw = password.encode("cp1251")
    except UnicodeEncodeError:
        raise ValueError("Ключ может содержать только русские/латинские "
                         "буквы, цифры и обычные знаки.")
    n = KEY_SIZE - len(raw)
    key = raw + bytes([n]) * n if n else raw     # паддинг ключа (PKCS#7-стиль)
    if show:
        print(f"\n[Ключ] Введено символов: {len(password)}")
        print(f"[Ключ] Байты ключа:       {raw.hex()}")
        if n:
            print(f"[Ключ] Паддинг: добавлено {n} байт со значением {n:02x}")
        else:
            print("[Ключ] Паддинг не нужен (ровно 16 символов)")
        print(f"[Ключ] Итоговый ключ (128 бит): {key.hex()}")
    return key


def do_encrypt():
    text = input("Введите текст для шифрования: ")
    password = input(f"Введите ключ (до {KEY_SIZE} символов): ")
    try:
        key = prepare_key(password)
    except ValueError as e:
        print("Ошибка:", e)
        return
    ct = encrypt(text.encode("utf-8"), key, trace=True)
    print("\n=== ИТОГ ===\nШифртекст (hex):")
    print(ct.hex())


def do_decrypt():
    hex_str = input("Введите шифртекст (hex): ").strip()
    password = input(f"Введите ключ (до {KEY_SIZE} символов): ")
    try:
        key = prepare_key(password)
        ct = bytes.fromhex(hex_str)
        if len(ct) < BLOCK_SIZE:
            raise ValueError("Шифртекст слишком короткий")
        pt = decrypt(ct, key, trace=True)
        print("\n=== ИТОГ ===\nРасшифрованный текст:")
        print(pt.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as e:
        if "Длина ключа" in str(e) or "Ключ может" in str(e):
            print("Ошибка:", e)
        else:
            print("Ошибка: неверный шифртекст или неверный ключ.")


def main():
    while True:
        print("\n=== Шифр Фейстеля (режим ECB) ===")
        print("1 - Зашифровать")
        print("2 - Расшифровать")
        print("3 - Самотест")
        print("4 - Демонстрация слабости ECB")
        print("0 - Выход")
        choice = input("Выберите действие: ").strip()
        if choice == "1":
            do_encrypt()
        elif choice == "2":
            do_decrypt()
        elif choice == "3":
            _tests()
        elif choice == "4":
            demo_ecb_weakness()
        elif choice == "0":
            break
        else:
            print("Неверный выбор.")


if __name__ == "__main__":
    main()
