"""Emulador determinista en Python puro de `java.util.Random` (OpenJDK).

Reproduce bit a bit el Generador Congruencial Lineal (LCG) truncado de 48 bits
especificado en `java.util.Random` de OpenJDK, incluyendo el mezclado XOR inicial,
el muestreo por rechazo de `nextInt(bound)` y la generación de códigos OTP
vulnerables bajo CWE-330, sin emplear el módulo `random` de Python.
"""

from __future__ import annotations

import time
from typing import Any

from src.generators.base import OTPGeneratorStrategy, OTPRecord


class JavaRandom:
    """Motor PRNG puro que replica `java.util.Random` de OpenJDK bit a bit."""

    MULTIPLIER: int = 0x5DEECE66D
    ADDEND: int = 0xB
    MASK: int = (1 << 48) - 1
    DOUBLE_UNIT: float = 1.0 / (1 << 53)

    def __init__(self, seed: int) -> None:
        """Inicializa el LCG de 48 bits aplicando `initial_scramble(seed)`."""
        self.state: int = self.initial_scramble(seed)

    @classmethod
    def initial_scramble(cls, seed: int) -> int:
        """Aplica `(seed ^ 0x5DEECE66DL) & ((1L << 48) - 1)` descartando bits >= 48."""
        return (int(seed) ^ cls.MULTIPLIER) & cls.MASK

    def set_seed(self, seed: int) -> None:
        """Reinicializa el estado interno de 48 bits con una nueva semilla."""
        self.state = self.initial_scramble(seed)

    def next(self, bits: int) -> int:
        """Avanza el estado LCG y extrae los `bits` superiores como `int` de 32 bits con signo.

        Args:
            bits: Cantidad de bits pseudoaleatorios a extraer (1 <= bits <= 32).

        Returns:
            Entero con signo de 32 bits equivalente al tipo `int` de Java.

        Raises:
            ValueError: Si `bits` está fuera del rango [1, 32].
        """
        if not (1 <= bits <= 32):
            raise ValueError(f"bits debe estar en el rango [1, 32] (recibido: {bits}).")

        self.state = (self.state * self.MULTIPLIER + self.ADDEND) & self.MASK
        val = self.state >> (48 - bits)
        if val >= 0x80000000:
            val -= 0x100000000
        return val

    def next_int(self, bound: int | None = None) -> int:
        """Emula `Random.nextInt()` y `Random.nextInt(int bound)` de OpenJDK.

        Args:
            bound: Cota superior exclusiva (1 <= bound <= 2^31 - 1), o None para
                retornar un `int` completo de 32 bits con signo.

        Returns:
            Entero de 32 bits con signo si `bound is None`, o entero uniforme
            en `[0, bound - 1]` si se especifica `bound`.

        Raises:
            ValueError: Si `bound <= 0` o excede `Integer.MAX_VALUE` (2147483647).
        """
        if bound is None:
            return self.next(32)
        if bound <= 0 or bound > 0x7FFFFFFF:
            raise ValueError(
                f"bound debe ser positivo y <= 2147483647 (recibido: {bound})."
            )
        if (bound & -bound) == bound:
            return (bound * self.next(31)) >> 31

        while True:
            bits = self.next(31)
            val = bits % bound
            if (bits - val + (bound - 1)) < 0x80000000:
                return val

    def next_long(self) -> int:
        """Emula `Random.nextLong()`: `((long)(next(32)) << 32) + next(32)` con signo de 64 bits."""
        hi = self.next(32)
        lo = self.next(32)
        res = ((hi << 32) + lo) & 0xFFFFFFFFFFFFFFFF
        if res >= 0x8000000000000000:
            res -= 0x10000000000000000
        return res

    def next_double(self) -> float:
        """Emula `Random.nextDouble()` con precisión de mantisa IEEE-754 de 53 bits."""
        return ((self.next(26) << 27) + self.next(27)) * self.DOUBLE_UNIT


class JavaUtilRandomGenerator(OTPGeneratorStrategy):
    """Estrategia OTP que emula `java.util.Random.nextInt(10^d)` bajo CWE-330."""

    ALGORITHM_ID: str = "java_util_random"

    def __init__(self, digits: int = 4, seed: int | None = None) -> None:
        """Inicializa el emulador de `java.util.Random` para generación de OTPs.

        Args:
            digits: Longitud decimal del código OTP (1 <= digits <= 9, por defecto 4).
            seed: Semilla entera explícita. Si es None, usa `int(time.time())`.

        Raises:
            ValueError: Si `digits <= 0` o si `10^digits` supera `Integer.MAX_VALUE` (digits > 9).
        """
        if seed is None:
            resolved_seed = int(time.time())
            self._seed_mode = "unix_time"
        else:
            resolved_seed = int(seed)
            self._seed_mode = "fixed"

        super().__init__(digits=digits, seed=resolved_seed)
        if self._digits > 9:
            raise ValueError(
                f"java.util.Random.nextInt(int) admite hasta 9 dígitos decimales "
                f"(10^d <= 2147483647; recibido: {self._digits})."
            )

        self._bound: int = 10**self._digits
        self._upper_bound: int = self._bound - 1
        self._engine: JavaRandom = JavaRandom(seed=resolved_seed)
        self._initial_scrambled_state: int = self._engine.state

    @property
    def algorithm_name(self) -> str:
        """Identificador canónico del algoritmo para la fábrica y el manifiesto."""
        return self.ALGORITHM_ID

    @property
    def seed_mode(self) -> str:
        """Modo de obtención de la semilla ('fixed' o 'unix_time')."""
        return self._seed_mode

    @property
    def engine(self) -> JavaRandom:
        """Instancia subyacente del motor puro JavaRandom."""
        return self._engine

    def generate_one(self, seq_id: int) -> OTPRecord:
        """Genera un código OTP mediante `nextInt(10^d)` con relleno de ceros."""
        emission_ts: float = round(time.time(), 6)
        raw_value: int = self._engine.next_int(self._bound)
        otp_str: str = f"{raw_value:0{self._digits}d}"
        return OTPRecord(
            id=seq_id,
            timestamp=emission_ts,
            otp=otp_str,
        )

    def get_metadata(self) -> dict[str, Any]:
        """Devuelve los metadatos técnicos del LCG de 48 bits de Java."""
        base_meta = super().get_metadata()
        base_meta.update(
            {
                "source_language": "Java",
                "reference_implementation": "OpenJDK java.util.Random",
                "prng_family": "LCG 48-bit (0x5DEECE66D, 0xB)",
                "cwe_id": "CWE-330",
                "state_bits": 48,
                "seed_mode": self._seed_mode,
                "initial_scrambled_state_hex": f"0x{self._initial_scrambled_state:012x}",
                "range_min": 0,
                "range_max": self._upper_bound,
                "extraction_method": "nextInt_bound_rejection_sampling",
                "zero_padded": True,
            }
        )
        return base_meta
