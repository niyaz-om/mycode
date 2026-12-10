
import secrets


class EllipticCurve:
    def __init__(self, p, a, b, generator, order):
        self.p = p
        self.a = a
        self.b = b
        self.G = generator
        self.n = order

    def is_valid(self):
        return (4 * self.a**3 + 27 * self.b**2) % self.p != 0

    def is_on_curve(self, point):
        if point is None:
            return True

        x, y = point
        return (y**2 - x**3 - self.a*x - self.b) % self.p == 0

    def inverse(self, value):
        return pow(value % self.p, -1, self.p)

    def point_add(self, P, Q):
        if P is None:
            return Q
        if Q is None:
            return P

        x1, y1 = P
        x2, y2 = Q

        if x1 == x2 and (y1 + y2) % self.p == 0:
            return None

        if P == Q:
            slope = (3*x1**2 + self.a) * self.inverse(2*y1)
        else:
            slope = (y2-y1) * self.inverse(x2-x1)

        slope %= self.p

        x3 = (slope**2 - x1 - x2) % self.p
        y3 = (slope*(x1-x3) - y1) % self.p

        return x3, y3

    def scalar_multiply(self, k, point):
        result = None
        current = point

        while k > 0:
            if k & 1:
                result = self.point_add(result, current)

            current = self.point_add(current, current)
            k >>= 1

        return result

    def generate_keys(self):
        private_key = secrets.randbelow(self.n - 1) + 1
        public_key = self.scalar_multiply(private_key, self.G)

        return private_key, public_key

    def encrypt(self, message, public_key):
        k = secrets.randbelow(self.n - 1) + 1

        C1 = self.scalar_multiply(k, self.G)
        shared = self.scalar_multiply(k, public_key)

        C2 = self.point_add(message, shared)

        return C1, C2

    def decrypt(self, ciphertext, private_key):
        C1, C2 = ciphertext

        shared = self.scalar_multiply(private_key, C1)

        if shared is None:
            negative_shared = None
        else:
            negative_shared = (
                shared[0],
                (-shared[1]) % self.p
            )

        return self.point_add(C2, negative_shared)


def demonstrate():
    # Создание эллиптической кривой
    curve = EllipticCurve(
        p=97,
        a=2,
        b=3,
        generator=(0, 10),
        order=50
    )

    print("ПРОВЕРКА ЭЛЛИПТИЧЕСКОЙ КРИВОЙ")

    print("Кривая корректна:", curve.is_valid())
    print("Генератор находится на кривой:",
          curve.is_on_curve(curve.G))

    print("\nПРОВЕРКА ОПЕРАЦИЙ")

    P = curve.G
    Q = curve.point_add(P, P)

    print("P =", P)
    print("2P =", Q)
    print("5P =", curve.scalar_multiply(5, P))
    print("50P =", curve.scalar_multiply(50, P))

    # Генерация ключей
    private_key, public_key = curve.generate_keys()

    print("\nГЕНЕРАЦИЯ КЛЮЧЕЙ")
    print("Закрытый ключ:", private_key)
    print("Открытый ключ:", public_key)

    # Проверка открытого ключа
    print("Открытый ключ корректен:",
          curve.is_on_curve(public_key))

    # Тестовое сообщение
    message = (3, 6)

    print("\nИСХОДНОЕ СООБЩЕНИЕ")
    print("Сообщение:", message)

    # Шифрование
    encrypted = curve.encrypt(message, public_key)

    print("\nШИФРОВАНИЕ")
    print("Зашифрованное сообщение:", encrypted)

    # Расшифрование
    decrypted = curve.decrypt(encrypted, private_key)

    print("\nРАСШИФРОВАНИЕ")
    print("Расшифрованное сообщение:", decrypted)
    print("Результат совпадает:", decrypted == message)


if __name__ == "__main__":
    demonstrate()
