"""Emulador determinista en Python puro de `System.Random` (C# / .NET).

Reproduce bit a bit el generador sustractivo de Knuth implementado en `.NET Framework`
(`mscorlib`) y preservado en `.NET 6+` (`Net5CompatSeedImpl`) cuando se invoca el
constructor con semilla explícita `new Random(int seed)`, incluyendo el colapso de
signo `Math.Abs(seed)` y el escalado en punto flotante bajo CWE-330, sin importar
el módulo `random` de Python.
"""

from __future__ import annotations

import time
from typing import Any

from src.generators.base import OTPGeneratorStrategy, OTPRecord


class DotNetCompatRandom:
    """Motor PRNG puro compatible bit a bit con `new System.Random(int seed)` de .NET."""

    MBIG: int = 2147483647
    MSEED: int = 161803398

    def __init__(self, seed: int) -> None:
        """Inicializa `SeedArray[56]` replicando la aritmética `Int32` de .NET.

        Args:
            seed: Semilla entera (se trunca a `Int32` con signo de 32 bits).
        """
        seed32 = self._to_int32(int(seed))
        subtraction = self.MBIG if seed32 == -2147483648 else abs(seed32)
        mj = self._to_int32(self.MSEED - subtraction)

        self.seed_array: list[int] = [0] * 56
        self.seed_array[55] = mj
        mk = 1

        for i in range(1, 55):
            ii = (21 * i) % 55
            self.seed_array[ii] = mk
            mk = self._to_int32(mj - mk)
            if mk < 0:
                mk = self._to_int32(mk + self.MBIG)
            mj = self.seed_array[ii]

        for _k in range(1, 5):
            for i in range(1, 56):
                n = i + 30
                if n >= 55:
                    n -= 55
                self.seed_array[i] = self._to_int32(
                    self.seed_array[i] - self.seed_array[1 + n]
                )
                if self.seed_array[i] < 0:
                    self.seed_array[i] = self._to_int32(
                        self.seed_array[i] + self.MBIG
                    )

        self.inext: int = 0
        self.inextp: int = 21

    @staticmethod
    def _to_int32(value: int) -> int:
        """Convierte un entero arbitrario a complemento a dos de 32 bits con signo (`Int32`)."""
        masked = value & 0xFFFFFFFF
        return masked - 0x100000000 if masked >= 0x80000000 else masked

    def internal_sample(self) -> int:
        """Emula `InternalSample()` avanzando los punteros `inext` e `inextp` en [1, 55]."""
        loc_inext = self.inext + 1
        if loc_inext >= 56:
            loc_inext = 1

        loc_inextp = self.inextp + 1
        if loc_inextp >= 56:
            loc_inextp = 1

        ret_val = self._to_int32(
            self.seed_array[loc_inext] - self.seed_array[loc_inextp]
        )
        if ret_val == self.MBIG:
            ret_val -= 1
        if ret_val < 0:
            ret_val = self._to_int32(ret_val + self.MBIG)

        self.seed_array[loc_inext] = ret_val
        self.inext = loc_inext
        self.inextp = loc_inextp
        return ret_val

    def sample(self) -> float:
        """Emula `Sample()` proyectando `InternalSample()` al intervalo [0.0, 1.0)."""
        return self.internal_sample() * (1.0 / self.MBIG)

    def next_int(self, max_value: int | None = None) -> int:
        """Emula `Random.Next()` y `Random.Next(int maxValue)` de `Net5CompatSeedImpl`.

        Args:
            max_value: Cota superior exclusiva (>= 0), o None para devolver
                directamente `internal_sample()` en `[0, Int32.MaxValue)`.

        Returns:
            Entero pseudoaleatorio en `[0, max_value)` (o `0` si `max_value == 0`).

        Raises:
            ValueError: Si `max_value < 0`.
        """
        if max_value is None:
            return self.internal_sample()
        if max_value < 0:
            raise ValueError(
                f"max_value no puede ser negativo (recibido: {max_value})."
            )
        return int(self.sample() * max_value)


class DotNetSystemRandomGenerator(OTPGeneratorStrategy):
    """Estrategia OTP que emula `System.Random(seed).Next(10^d)` bajo CWE-330."""

    ALGORITHM_ID: str = "dotnet_system_random"

    def __init__(self, digits: int = 4, seed: int | None = None) -> None:
        """Inicializa la estrategia `System.Random` de C# / .NET.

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
        self._bound: int = 10**self._digits
        self._upper_bound: int = self._bound - 1
        self._engine: DotNetCompatRandom = DotNetCompatRandom(seed=resolved_seed)

    @property
    def algorithm_name(self) -> str:
        """Identificador canónico del algoritmo para la fábrica y el manifiesto."""
        return self.ALGORITHM_ID

    @property
    def seed_mode(self) -> str:
        """Modo de obtención de la semilla ('fixed' o 'unix_time')."""
        return self._seed_mode

    @property
    def engine(self) -> DotNetCompatRandom:
        """Instancia subyacente del motor puro DotNetCompatRandom."""
        return self._engine

    def generate_one(self, seq_id: int) -> OTPRecord:
        """Genera un código OTP mediante `Next(10^d)` con relleno de ceros."""
        emission_ts: float = round(time.time(), 6)
        raw_value: int = self._engine.next_int(self._bound)
        otp_str: str = f"{raw_value:0{self._digits}d}"
        return OTPRecord(
            id=seq_id,
            timestamp=emission_ts,
            otp=otp_str,
        )

    def get_metadata(self) -> dict[str, Any]:
        """Devuelve los metadatos técnicos del generador sustractivo de .NET."""
        base_meta = super().get_metadata()
        base_meta.update(
            {
                "source_language": "C# / .NET",
                "reference_implementation": (
                    "System.Random(int seed) (Net5CompatSeedImpl / mscorlib)"
                ),
                "prng_family": "Knuth Subtractive Generator (SeedArray[56])",
                "cwe_id": "CWE-330",
                "effective_seed_bits": 31,
                "seed_mode": self._seed_mode,
                "range_min": 0,
                "range_max": self._upper_bound,
                "extraction_method": "sample_float_scaling",
                "zero_padded": True,
            }
        )
        return base_meta
