# -*- coding: utf-8 -*-
"""
SHA-3 (Keccak, FIPS 202) на чистом Python.
Версия для онлайн-компилятора в браузере: без input(), os, hashlib и файлов.
"""

# ======================================================================
# НАСТРОЙКИ: текст для хэширования (меняйте здесь)
# ======================================================================
TEXT = "привет иЛЬДАР"

# ======================================================================
# БЛОК 1. Константы Keccak
# Маска 64 бит, 24 раундовые константы и таблица сдвигов для шага rho.
# ======================================================================
MASK64 = 0xFFFFFFFFFFFFFFFF

ROUND_CONSTANTS = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A,
    0x8000000080008000, 0x000000000000808B, 0x0000000080000001,
    0x8000000080008081, 0x8000000000008009, 0x000000000000008A,
    0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
    0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
    0x000000000000800A, 0x800000008000000A, 0x8000000080008081,
    0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]

ROTATION = [
    [0, 36, 3, 41, 18],
    [1, 44, 10, 45, 2],
    [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39, 8, 14],
]

# ======================================================================
# БЛОК 2. Параметры вариантов
# имя: (rate в байтах, длина хэша в байтах, байт домена).
# 0x06 для SHA-3, 0x1F для SHAKE (длина выхода SHAKE задаётся вручную).
# ======================================================================
VARIANTS = {
    "sha3_224": (144, 28, 0x06),
    "sha3_256": (136, 32, 0x06),
    "sha3_384": (104, 48, 0x06),
    "sha3_512": (72, 64, 0x06),
    "shake_128": (168, None, 0x1F),
    "shake_256": (136, None, 0x1F),
}


# ======================================================================
# БЛОК 3. Циклический сдвиг влево для 64-битных чисел
# ======================================================================
def rol64(v, s):
    s %= 64
    return ((v << s) | (v >> (64 - s))) & MASK64 if s else v


# ======================================================================
# БЛОК 4. Перестановка Keccak-f[1600]
# Ядро алгоритма: 24 раунда (theta, rho+pi, chi, iota)
# над состоянием 5x5 из 64-битных слов.
# ======================================================================
def keccak_f1600(A):
    for rnd in range(24):
        # theta: смешивание столбцов
        C = [A[x][0] ^ A[x][1] ^ A[x][2] ^ A[x][3] ^ A[x][4] for x in range(5)]
        D = [C[(x - 1) % 5] ^ rol64(C[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                A[x][y] ^= D[x]
        # rho + pi: сдвиги слов и перестановка позиций
        B = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                B[y][(2 * x + 3 * y) % 5] = rol64(A[x][y], ROTATION[x][y])
        # chi: нелинейное преобразование строк
        for x in range(5):
            for y in range(5):
                A[x][y] = B[x][y] ^ ((~B[(x + 1) % 5][y] & MASK64) & B[(x + 2) % 5][y])
        # iota: добавление раундовой константы
        A[0][0] ^= ROUND_CONSTANTS[rnd]


# ======================================================================
# БЛОК 5. Класс SHA3 (конструкция «губка»)
# update() добавляет данные, hexdigest() возвращает хэш.
# ======================================================================
class SHA3:
    def __init__(self, variant="sha3_256", data=b""):
        variant = variant.lower().replace("-", "_")
        if variant not in VARIANTS:
            raise ValueError("Неизвестный вариант: " + variant)
        self.rate, self.digest_size, self.suffix = VARIANTS[variant]
        self.state = [[0] * 5 for _ in range(5)]
        self.buffer = bytearray()
        if data:
            self.update(data)

    # Поглощение одного полного блока в состояние
    def _absorb(self, block):
        for i in range(self.rate // 8):
            self.state[i % 5][i // 5] ^= int.from_bytes(block[8 * i:8 * i + 8], "little")
        keccak_f1600(self.state)

    # Добавление данных (можно вызывать многократно)
    def update(self, data):
        if isinstance(data, str):
            data = data.encode("utf-8")
        self.buffer += data
        while len(self.buffer) >= self.rate:
            self._absorb(bytes(self.buffer[:self.rate]))
            del self.buffer[:self.rate]
        return self

    # Получение хэша в байтах; исходный объект не портится
    def digest(self, length=None):
        if self.digest_size is None and length is None:
            raise ValueError("Для SHAKE укажите длину выхода")
        saved = self.state
        self.state = [row[:] for row in saved]
        # паддинг: байт домена, нули, старший бит в конце блока
        pad = bytearray(self.buffer) + bytes([self.suffix])
        while len(pad) % self.rate:
            pad.append(0)
        pad[-1] |= 0x80
        for off in range(0, len(pad), self.rate):
            self._absorb(bytes(pad[off:off + self.rate]))
        # выдача результата («выжимание»)
        need = self.digest_size if self.digest_size else length
        out = bytearray()
        while len(out) < need:
            for i in range(self.rate // 8):
                out += self.state[i % 5][i // 5].to_bytes(8, "little")
            if len(out) < need:
                keccak_f1600(self.state)
        self.state = saved
        return bytes(out[:need])

    # Хэш в виде hex-строки
    def hexdigest(self, length=None):
        return "".join("%02x" % b for b in self.digest(length))


# ======================================================================
# БЛОК 6. Функции-обёртки
# Короткие вызовы: sha3_256("текст"), shake_128("текст", 32).
# ======================================================================
def sha3_224(d): return SHA3("sha3_224", d).hexdigest()
def sha3_256(d): return SHA3("sha3_256", d).hexdigest()
def sha3_384(d): return SHA3("sha3_384", d).hexdigest()
def sha3_512(d): return SHA3("sha3_512", d).hexdigest()
def shake_128(d, n=32): return SHA3("shake_128", d).hexdigest(n)
def shake_256(d, n=64): return SHA3("shake_256", d).hexdigest(n)


# ======================================================================
# БЛОК 7. Вывод хэшей текста
# Показывает все варианты SHA-3 и SHAKE для заданного текста.
# ======================================================================
def show_hashes(text):
    print("Исходный текст: %r\n" % text)
    for name in ("sha3_224", "sha3_256", "sha3_384", "sha3_512"):
        print(name.upper().replace("_", "-") + ":")
        print("  " + SHA3(name, text).hexdigest())
    print("SHAKE128 (32 байта):\n  " + shake_128(text, 32))
    print("SHAKE256 (64 байта):\n  " + shake_256(text, 64))
    print()


# ======================================================================
# БЛОК 8. Проверка по эталонным значениям NIST
# Сверка хэшей пустой строки и "abc" с известными правильными.
# ======================================================================
def known_vectors():
    print("=== Проверка по эталонам NIST ===")
    tests = [
        ("SHA3-224('')", sha3_224(""),
         "6b4e03423667dbb73b6e15454f0eb1abd4597f9a1b078e3f5b5a6bc7"),
        ("SHA3-256('')", sha3_256(""),
         "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"),
        ("SHA3-256('abc')", sha3_256("abc"),
         "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"),
        ("SHA3-512('')", sha3_512(""),
         "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a6"
         "15b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26"),
        ("SHAKE128('', 32 байта)", shake_128("", 32),
         "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26"),
    ]
    for name, got, expected in tests:
        print("  %-24s %s" % (name, "OK" if got == expected else "ОШИБКА"))
    print()


# ======================================================================
# БЛОК 9. Проверка инкрементального update()
# Хэш по кускам должен совпадать с хэшем всего текста сразу.
# ======================================================================
def update_test():
    data = ("Длинный текст для проверки " * 100).encode("utf-8")
    h = SHA3("sha3_256")
    for i in range(0, len(data), 77):
        h.update(data[i:i + 77])
    ok = h.hexdigest() == sha3_256(data)
    print("=== update() по кускам: %s ===\n" % ("OK" if ok else "ОШИБКА"))


# ======================================================================
# БЛОК 10. Запуск
# Всё выполняется автоматически, без ввода с клавиатуры.
# ======================================================================
if __name__ == "__main__":
    show_hashes(TEXT)
    known_vectors()
    update_test()
