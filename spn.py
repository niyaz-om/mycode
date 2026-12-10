# --- НАСТОЯЩИЕ КРИПТОГРАФИЧЕСКИЕ ТАБЛИЦЫ (AES S-box) ---

S_BOX = [
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16
]

INV_S_BOX = [
    0x52, 0x09, 0x6A, 0xD5, 0x30, 0x36, 0xA5, 0x38, 0xBF, 0x40, 0xA3, 0x9E, 0x81, 0xF3, 0xD7, 0xFB,
    0x7C, 0xE3, 0x39, 0x82, 0x9B, 0x2F, 0xFF, 0x87, 0x34, 0x8E, 0x43, 0x44, 0xC4, 0xDE, 0xE9, 0xCB,
    0x54, 0x7B, 0x94, 0x32, 0xA6, 0xC2, 0x23, 0x3D, 0xEE, 0x4C, 0x95, 0x0B, 0x42, 0xFA, 0xC3, 0x4E,
    0x08, 0x2E, 0xA1, 0x66, 0x28, 0xD9, 0x24, 0xB2, 0x76, 0x5B, 0xA2, 0x49, 0x6D, 0x8B, 0xD1, 0x25,
    0x72, 0xF8, 0xF6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xD4, 0xA4, 0x5C, 0xCC, 0x5D, 0x65, 0xB6, 0x92,
    0x6C, 0x70, 0x48, 0x50, 0xFD, 0xED, 0xB9, 0xDA, 0x5E, 0x15, 0x46, 0x57, 0xA7, 0x8D, 0x9D, 0x84,
    0x90, 0xD8, 0xAB, 0x00, 0x8C, 0xBC, 0xD3, 0x0A, 0xF7, 0xE4, 0x58, 0x05, 0xB8, 0xB3, 0x45, 0x06,
    0xD0, 0x2C, 0x1E, 0x8F, 0xCA, 0x3F, 0x0F, 0x02, 0xC1, 0xAF, 0xBD, 0x03, 0x01, 0x13, 0x8A, 0x6B,
    0x3A, 0x91, 0x11, 0x41, 0x4F, 0x67, 0xDC, 0xEA, 0x97, 0xF2, 0xCF, 0xCE, 0xF0, 0xB4, 0xE6, 0x73,
    0x96, 0xAC, 0x74, 0x22, 0xE7, 0xAD, 0x35, 0x85, 0xE2, 0xF9, 0x37, 0xE8, 0x1C, 0x75, 0xDF, 0x6E,
    0x47, 0xF1, 0x1A, 0x71, 0x1D, 0x29, 0xC5, 0x89, 0x6F, 0xB7, 0x62, 0x0E, 0xAA, 0x18, 0xBE, 0x1B,
    0xFC, 0x56, 0x3E, 0x4B, 0xC6, 0xD2, 0x79, 0x20, 0x9A, 0xDB, 0xC0, 0xFE, 0x78, 0xCD, 0x5A, 0xF4,
    0x1F, 0xDD, 0xA8, 0x33, 0x88, 0x07, 0xC7, 0x31, 0xB1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xEC, 0x5F,
    0x60, 0x51, 0x7F, 0xA9, 0x19, 0xB5, 0x4A, 0x0D, 0x2D, 0xE5, 0x7A, 0x9F, 0x93, 0xC9, 0x9C, 0xEF,
    0xA0, 0xE0, 0x3B, 0x4D, 0xAE, 0x2A, 0xF5, 0xB0, 0xC8, 0xEB, 0xBB, 0x3C, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2B, 0x04, 0x7E, 0xBA, 0x77, 0xD6, 0x26, 0xE1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0C, 0x7D
]


def _generate_famous_pbox():
    p_box = [(i * 37) % 128 for i in range(128)]
    seen = set()
    for i in range(128):
        while p_box[i] in seen:
            p_box[i] = (p_box[i] + 1) % 128
        seen.add(p_box[i])

    inv_p_box = [0] * 128
    for i, val in enumerate(p_box):
        inv_p_box[val] = i
    return p_box, inv_p_box


P_BOX, INV_P_BOX = _generate_famous_pbox()


class CustomCipher128:
    BLOCK_SIZE = 16  # Фиксированный размер блока: 16 байт (128 бит)

    def __init__(self, key_bytes: bytes, rounds: int = 4):
        if not key_bytes:
            raise ValueError("Ключ шифрования не может быть пустым")
        if rounds < 1:
            raise ValueError("Количество раундов должно быть больше 0")
        self.rounds = rounds
        self.key = self._pad_key(key_bytes)
        self.round_keys = self._key_expansion()

    def _pad_key(self, key_bytes: bytes) -> bytes:
        """Строго приводит любой ключ к фиксированному размеру в 16 байт."""
        if len(key_bytes) >= self.BLOCK_SIZE:
            return key_bytes[:self.BLOCK_SIZE]
        padded = bytearray(key_bytes)
        while len(padded) < self.BLOCK_SIZE:
            padded.extend(key_bytes)
        return bytes(padded[:self.BLOCK_SIZE])

    def _key_expansion(self) -> list:
        """Генерирует раундовые ключи с защитой от симметрии."""
        keys = []
        base_key = bytearray(self.key)
        for i in range(self.rounds + 1):
            shift = (i * 3) % self.BLOCK_SIZE
            shifted_key = base_key[shift:] + base_key[:shift]
            round_key = bytearray(b ^ (i & 0xFF) for b in shifted_key)
            keys.append(round_key)
        return keys

    def _pad(self, data: bytes) -> bytearray:
        """PKCS#7 дополнение до кратности 16 байтам."""
        padding_len = self.BLOCK_SIZE - (len(data) % self.BLOCK_SIZE)
        padded = bytearray(data)
        padded.extend([padding_len] * padding_len)
        return padded

    def _unpad(self, data: bytearray) -> bytes:
        """Безопасное удаление PKCS#7 дополнения."""
        if not data:
            raise ValueError("Пустые данные при снятии дополнения")
        padding_len = data[-1]
        if padding_len < 1 or padding_len > self.BLOCK_SIZE or len(data) < padding_len:
            raise ValueError("Некорректное PKCS#7 дополнение")
        if any(b != padding_len for b in data[-padding_len:]):
            raise ValueError("Повреждённые байты PKCS#7 дополнения")
        return bytes(data[:-padding_len])

    def _sub_bytes(self, block: bytearray, inverse: bool = False) -> bytearray:
        """Нелинейная замена байтов по таблице S-box."""
        box = INV_S_BOX if inverse else S_BOX
        return bytearray(box[b] for b in block)

    def _permute(self, block: bytearray, inverse: bool = False) -> bytearray:
        """Линейная перестановка битов по таблице P-box."""
        val = int.from_bytes(block, "big")
        box = INV_P_BOX if inverse else P_BOX

        new_val = 0
        for i in range(128):
            bit = (val >> (127 - i)) & 1
            if bit:
                target_pos = box[i]
                new_val |= (1 << (127 - target_pos))

        return bytearray(new_val.to_bytes(self.BLOCK_SIZE, "big"))

    def encrypt_block(self, block: bytearray, verbose: bool = False) -> bytearray:
        """Шифрование одного блока (SPN-сеть)."""
        b = bytearray(block)
        if verbose:
            print(f"    [Вход блока]: {b.hex()}")

        for i in range(self.rounds):
            b = bytearray(x ^ y for x, y in zip(b, self.round_keys[i]))
            if verbose:
                print(f"      Раунд {i+1} (Ключ):    {b.hex()}")

            b = self._sub_bytes(b, inverse=False)
            if verbose:
                print(f"      Раунд {i+1} (S-box):   {b.hex()}")

            if i < self.rounds - 1:
                b = self._permute(b, inverse=False)
                if verbose:
                    print(f"      Раунд {i+1} (P-box):   {b.hex()}")

        b = bytearray(x ^ y for x, y in zip(b, self.round_keys[self.rounds]))
        if verbose:
            print(f"    [Выход блока]: {b.hex()}")
        return b

    def decrypt_block(self, block: bytearray, verbose: bool = False) -> bytearray:
        """Дешифрование одного блока (строго обратный порядок к encrypt_block)."""
        b = bytearray(block)
        if verbose:
            print(f"    [Вход шифроблока]: {b.hex()}")

        # 1. Снимаем финальный ключ выбеления
        b = bytearray(x ^ y for x, y in zip(b, self.round_keys[self.rounds]))
        if verbose:
            print(f"      Снятие выбеления:  {b.hex()}")

        # 2. Обращаем последний раунд (в нём не было P-box)
        last = self.rounds - 1
        b = self._sub_bytes(b, inverse=True)
        if verbose:
            print(f"      Раунд {last+1} (InvS-box): {b.hex()}")
        b = bytearray(x ^ y for x, y in zip(b, self.round_keys[last]))
        if verbose:
            print(f"      Раунд {last+1} (InvКлюч):  {b.hex()}")

        # 3. Обращаем предыдущие раунды: InvP-box -> InvS-box -> InvКлюч
        for i in range(self.rounds - 2, -1, -1):
            b = self._permute(b, inverse=True)
            if verbose:
                print(f"      Раунд {i+1} (InvP-box): {b.hex()}")
            b = self._sub_bytes(b, inverse=True)
            if verbose:
                print(f"      Раунд {i+1} (InvS-box): {b.hex()}")
            b = bytearray(x ^ y for x, y in zip(b, self.round_keys[i]))
            if verbose:
                print(f"      Раунд {i+1} (InvКлюч):  {b.hex()}")

        if verbose:
            print(f"    [Восстановленный блок]: {b.hex()}")
        return b

    def encrypt(self, plaintext: str, verbose: bool = False) -> bytes:
        data_bytes = plaintext.encode("utf-8")
        padded_data = self._pad(data_bytes)
        ciphertext = bytearray()

        for idx, i in enumerate(range(0, len(padded_data), self.BLOCK_SIZE)):
            block = padded_data[i:i + self.BLOCK_SIZE]
            if verbose:
                print(f"\n--- ШИФРОВАНИЕ БЛОКА #{idx+1} ---")
            encrypted_block = self.encrypt_block(block, verbose=verbose)
            ciphertext.extend(encrypted_block)
        return bytes(ciphertext)

    def decrypt(self, ciphertext: bytes, verbose: bool = False) -> str:
        if len(ciphertext) == 0 or len(ciphertext) % self.BLOCK_SIZE != 0:
            raise ValueError("Длина шифротекста должна быть кратна размеру блока (16 байт)")

        plaintext_bytes = bytearray()
        for idx, i in enumerate(range(0, len(ciphertext), self.BLOCK_SIZE)):
            block = bytearray(ciphertext[i:i + self.BLOCK_SIZE])
            if verbose:
                print(f"\n--- ДЕШИФРОВАНИЕ БЛОКА #{idx+1} ---")
            decrypted_block = self.decrypt_block(block, verbose=verbose)
            plaintext_bytes.extend(decrypted_block)
        return self._unpad(plaintext_bytes).decode("utf-8")


# --- ИНТЕРАКТИВНЫЙ ЗАПУСК ---
if __name__ == "__main__":
    print("=== CustomCipher128 (Фиксированный ключ 16 байт) ===")
    user_key = input("Введите ключ шифрования: ")
    user_text = input("Введите текст для шифрования: ")

    cipher = CustomCipher128(key_bytes=user_key.encode("utf-8"), rounds=4)
    print(f"Используемый реальный ключ (16 байт): {cipher.key}")

    print("\n" + "=" * 50)
    print("ПРОЦЕСС ШИФРОВАНИЯ:")
    print("=" * 50)
    ciphertext = cipher.encrypt(user_text, verbose=True)
    print(f"\n[🔒] Итоговый шифротекст (Hex): {ciphertext.hex()}")

    print("\n" + "=" * 50)
    print("ПРОЦЕСС ДЕШИФРОВАНИЯ:")
    print("=" * 50)
    decrypted_text = cipher.decrypt(ciphertext, verbose=True)
    print(f"\n[🔓] Итоговый расшифрованный текст: {decrypted_text}")

    if user_text == decrypted_text:
        print("\n✅ Успешно! Всё расшифровано без ошибок.")
