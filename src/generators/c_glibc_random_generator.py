"""Emulador determinista en Python puro de `rand()` de GNU C Library (`glibc`).

Nota sobre el estándar ISO C:
    El estándar ISO/IEC 9899 (ISO C) no impone un único algoritmo universal para
    `rand()` / `srand()`; únicamente muestra un ejemplo LCG de 15 bits y delega
    la implementación concreta a cada biblioteca estándar (por ejemplo, MSVCRT
    en Windows o `libc` en sistemas POSIX). Este módulo emula de forma exacta la
    implementación `TYPE_3` de GNU C Library (`glibc`, `stdlib/random_r.c`), que
    constituye la implementación estándar en entornos Linux modernos, sin usar
    el módulo `random` de Python.
"""

from __future__ import annotations

import time
from typing import Any

from src.generators.base import OTPGeneratorStrategy, OTPRecord


class GlibcRand:
    """Motor PRNG puro que replica `srand()` y `rand()` de `glibc` (`TYPE_3`).

    Implementa el generador aditivo con realimentación lineal sobre un registro
    de desplazamiento de grado `DEG = 31` y separación `SEP = 3` (polinomio
    trinomial x^31 + x^3 + 1), inicializado mediante el LCG de Park-Miller con
    descomposición de Schrage y 310 pasos de calentamiento.
    """

    DEG: int = 31
    SEP: int = 3
    RAND_MAX: int = 2147483647

    def __init__(self, seed: int = 1) -> None:
        """Inicializa el arreglo de estado de 31 palabras y ejecuta `srand(seed)`."""
        self.state: list[int] = [0] * self.DEG
        self.fptr: int = self.SEP
        self.rptr: int = 0
        self.srand(seed)

    def srand(self, seed: int) -> None:
        """Emula `srand(unsigned int seed)` de `glibc` (`__srandom_r`, `TYPE_3`).

        Trata `seed == 0` como `1`, puebla `state[1..30]` mediante el LCG de
        Park-Miller (`16807 * x mod 2147483647`) con división truncada hacia
        cero igual que en C, y descarta las primeras `10 * DEG` (310) salidas.
        """
        s = int(seed) & 0xFFFFFFFF
        if s == 0:
            s = 1

        word = s if s < 0x80000000 else s - 0x100000000
        self.state[0] = word & 0xFFFFFFFF

        for i in range(1, self.DEG):
            hi = int(word / 127773)
            lo = word - hi * 127773
            word = 16807 * lo - 2836 * hi
            if word < 0:
                word += 2147483647
            self.state[i] = word & 0xFFFFFFFF

        self.fptr = self.SEP
        self.rptr = 0
        for _ in range(10 * self.DEG):
            self.rand()

    def rand(self) -> int:
        """Emula `rand()` en `glibc`: suma `state[fptr] + state[rptr]` y descarta el LSB."""
        val = (self.state[self.fptr] + self.state[self.rptr]) & 0xFFFFFFFF
        self.state[self.fptr] = val
        self.fptr = (self.fptr + 1) % self.DEG
        self.rptr = (self.rptr + 1) % self.DEG
        return val >> 1


class CGlibcRandGenerator(OTPGeneratorStrategy):
    """Estrategia OTP que emula `rand() % 10^d` sobre GNU libc (`TYPE_3`) bajo CWE-330.

    Nota: ISO C no prescribe un único algoritmo universal para `rand()`. Esta
    estrategia reproduce específicamente el generador `TYPE_3` de `glibc`
    (`stdlib/random_r.c`), estándar en distribuciones GNU/Linux, aplicando la
    extracción clásica vulnerable por reducción modular (`rand() % 10^d`).
    """

    ALGORITHM_ID: str = "c_glibc_rand"

    def __init__(self, digits: int = 4, seed: int | None = None) -> None:
        """Inicializa el emulador `glibc rand()` con semilla fija o tiempo UNIX.

        Args:
            digits: Longitud decimal del código OTP (por defecto 4).
            seed: Semilla entera explícita. Si es None, usa `int(time.time())`.
        """
        if seed is None:
            resolved_seed = int(time.time())
            self._seed_mode = "unix_time"
        else:
            resolved_seed = int(seed)
            self._seed_mode = "fixed"

        super().__init__(digits=digits, seed=resolved_seed)
        self._modulus: int = 10**self._digits
        self._upper_bound: int = self._modulus - 1
        self._engine: GlibcRand = GlibcRand(seed=resolved_seed)

    @property
    def algorithm_name(self) -> str:
        """Identificador canónico del algoritmo para la fábrica y el manifiesto."""
        return self.ALGORITHM_ID

    @property
    def seed_mode(self) -> str:
        """Modo de obtención de la semilla ('fixed' o 'unix_time')."""
        return self._seed_mode

    @property
    def engine(self) -> GlibcRand:
        """Instancia subyacente del motor puro GlibcRand."""
        return self._engine

    def generate_one(self, seq_id: int) -> OTPRecord:
        """Genera un código OTP mediante `rand() % 10^d` con relleno de ceros."""
        emission_ts: float = round(time.time(), 6)
        raw_value: int = self._engine.rand() % self._modulus
        otp_str: str = f"{raw_value:0{self._digits}d}"
        return OTPRecord(
            id=seq_id,
            timestamp=emission_ts,
            otp=otp_str,
        )

    def get_metadata(self) -> dict[str, Any]:
        """Devuelve los metadatos técnicos del generador `TYPE_3` de GNU libc."""
        base_meta = super().get_metadata()
        base_meta.update(
            {
                "source_language": "C",
                "reference_implementation": "GNU libc rand() (TYPE_3, stdlib/random_r.c)",
                "iso_c_specification_note": (
                    "ISO/IEC 9899 no fija un algoritmo universal para rand(); "
                    "se emula específicamente GNU libc TYPE_3 (estándar en Linux)."
                ),
                "prng_family": "Additive Feedback Generator TYPE_3 (DEG=31, SEP=3)",
                "cwe_id": "CWE-330",
                "rand_max": self._engine.RAND_MAX,
                "seed_mode": self._seed_mode,
                "range_min": 0,
                "range_max": self._upper_bound,
                "extraction_method": "modulo_reduction",
                "zero_padded": True,
            }
        )
        return base_meta
