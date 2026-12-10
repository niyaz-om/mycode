"""Эллиптическая кривая y^2 = x^3 + ax + b над полем F_p
и схема шифрования Эль-Гамаля на ней (учебная реализация)."""

from __future__ import annotations

import secrets
from dataclasses import dataclass
from typing import Optional, Tuple

Point = Optional[Tuple[int, int]]  # None — точка на бесконечности (нейтральный элемент)


class CurveError(ValueError):
    """Ошибка параметров кривой или точки."""


def is_prime(n: int) -> bool:
    if n < 2:
        return False
    i = 2
    while i * i <= n:
        if n % i == 0:
            return False
        i += 1
    return True


@dataclass(frozen=True)
class EllipticCurve:
    p: int
    a: int
    b: int
    G: Tuple[int, int]
    n: int  # порядок точки G

    # ---------- проверка параметров ----------
    def __post_init__(self):
        if not is_prime(self.p) or self.p <= 3:
            raise CurveError("p должно быть простым и > 3")
        if not self.is_valid():
            raise CurveError("Кривая сингулярна: 4a^3 + 27b^2 = 0 (mod p)")
        if not self.is_on_curve(self.G) or self.G is None:
            raise CurveError("Генератор не лежит на кривой")
        if self.scalar_multiply(self.n, self.G) is not None:
            raise CurveError("n*G != O: неверный порядок генератора")

    def is_valid(self) -> bool:
        return (4 * self.a**3 + 27 * self.b**2) % self.p != 0

    def is_on_curve(self, point: Point) -> bool:
        if point is None:
            return True
        x, y = point
        if not (0 <= x < self.p and 0 <= y < self.p):
            return False
        return (y * y - x**3 - self.a * x - self.b) % self.p == 0

    def is_in_subgroup(self, point: Point) -> bool:
        """Точка на кривой и n*P = O (защита от подмены ключа)."""
        return self.is_on_curve(point) and self.scalar_multiply(self.n, point) is None

    # ---------- арифметика ----------
    def _inv(self, value: int) -> int:
        return pow(value % self.p, -1, self.p)

    def negate(self, point: Point) -> Point:
        if point is None:
            return None
        x, y = point
        return x, (-y) % self.p

    def point_add(self, P: Point, Q: Point) -> Point:
        if P is None:
            return Q
        if Q is None:
            return P

        x1, y1 = P
        x2, y2 = Q

        if x1 == x2 and (y1 + y2) % self.p == 0:
            return None  # P + (-P) = O (в т.ч. удвоение точки с y = 0)

        if P == Q:
            slope = (3 * x1 * x1 + self.a) * self._inv(2 * y1)
        else:
            slope = (y2 - y1) * self._inv(x2 - x1)
        slope %= self.p

        x3 = (slope * slope - x1 - x2) % self.p
        y3 = (slope * (x1 - x3) - y1) % self.p
        return x3, y3

    def scalar_multiply(self, k: int, point: Point) -> Point:
        """Лестница Монтгомери: одинаковая последовательность операций
        для любого бита (устойчивее к атакам по времени, чем double-and-add)."""
        if point is None:
            return None
        if k < 0:
            return self.scalar_multiply(-k, self.negate(point))

        r0, r1 = None, point
        for bit in bin(k)[2:]:
            if bit == "0":
                r1 = self.point_add(r0, r1)
                r0 = self.point_add(r0, r0)
            else:
                r0 = self.point_add(r0, r1)
                r1 = self.point_add(r1, r1)
        return r0

    # ---------- ключи и шифрование ----------
    def generate_keys(self) -> Tuple[int, Point]:
        private_key = secrets.randbelow(self.n - 1) + 1  # 1 .. n-1
        return private_key, self.scalar_multiply(private_key, self.G)

    def encrypt(self, message: Point, public_key: Point) -> Tuple[Point, Point]:
        if message is None or not self.is_on_curve(message):
            raise CurveError("Сообщение должно быть точкой на кривой")
        if public_key is None or not self.is_in_subgroup(public_key):
            raise CurveError("Недопустимый открытый ключ")

        while True:
            k = secrets.randbelow(self.n - 1) + 1
            C1 = self.scalar_multiply(k, self.G)
            shared = self.scalar_multiply(k, public_key)
            if shared is not None:  # иначе маска не скрывает сообщение
                break

        C2 = self.point_add(message, shared)
        return C1, C2

    def decrypt(self, ciphertext: Tuple[Point, Point], private_key: int) -> Point:
        C1, C2 = ciphertext
        if C1 is None or not self.is_on_curve(C1) or not self.is_on_curve(C2):
            raise CurveError("Некорректный шифртекст")
        shared = self.scalar_multiply(private_key, C1)
        return self.point_add(C2, self.negate(shared))


# ======================= проверки =======================
def run_checks(curve: EllipticCurve) -> None:
    G, n = curve.G, curve.n

    # групповые аксиомы на случайных точках подгруппы
    for _ in range(50):
        P = curve.scalar_multiply(secrets.randbelow(n), G)
        Q = curve.scalar_multiply(secrets.randbelow(n), G)
        R = curve.scalar_multiply(secrets.randbelow(n), G)
        assert curve.point_add(P, Q) == curve.point_add(Q, P), "коммутативность"
        assert curve.point_add(curve.point_add(P, Q), R) == \
               curve.point_add(P, curve.point_add(Q, R)), "ассоциативность"
        assert curve.point_add(P, curve.negate(P)) is None, "обратный элемент"

    # согласованность умножения
    for k in range(0, 2 * n):
        expected = None
        for _ in range(k):
            expected = curve.point_add(expected, G)
        assert curve.scalar_multiply(k, G) == expected, f"k={k}"
    assert curve.scalar_multiply(n, G) is None
    assert curve.scalar_multiply(n + 1, G) == G


def demonstrate() -> None:
    curve = EllipticCurve(p=97, a=2, b=3, G=(0, 10), n=50)

    print("ПРОВЕРКА КРИВОЙ")
    print("Кривая несингулярна :", curve.is_valid())
    print("G на кривой         :", curve.is_on_curve(curve.G))
    print("n*G = O             :", curve.scalar_multiply(curve.n, curve.G) is None)

    run_checks(curve)
    print("Групповые аксиомы и умножение: OK")

    private_key, public_key = curve.generate_keys()
    print("\nКЛЮЧИ")
    print("Закрытый:", private_key)
    print("Открытый:", public_key, "| в подгруппе:", curve.is_in_subgroup(public_key))

    message = (3, 6)
    encrypted = curve.encrypt(message, public_key)
    decrypted = curve.decrypt(encrypted, private_key)

    print("\nШИФРОВАНИЕ")
    print("Сообщение      :", message)
    print("Шифртекст      :", encrypted)
    print("Расшифровано   :", decrypted)
    print("Совпадает      :", decrypted == message)

    # массовая проверка
    for pt in [(x, y) for x in range(97) for y in range(97) if curve.is_on_curve((x, y))]:
        assert curve.decrypt(curve.encrypt(pt, public_key), private_key) == pt
    print("Все точки кривой шифруются/расшифровываются корректно")


if __name__ == "__main__":
    demonstrate()
