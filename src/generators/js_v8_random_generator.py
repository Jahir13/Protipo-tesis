"""Emulador determinista en Python puro de V8 Math.random() (JavaScript / Node.js).

Implementa desde cero el núcleo `XorShift128+` empleado por el motor V8 y su
estrategia asociada de generación de códigos OTP bajo la vulnerabilidad CWE-330
(patrón histórico de `otp-generator < 3.0.0`, CVE-2021-23451), sin utilizar el
módulo `random` de Python ni dependencias externas.
"""

from __future__ import annotations

import hashlib
import struct
import time
from typing import Any

from src.generators.base import OTPGeneratorStrategy, OTPRecord


class V8XorShift128Plus:
    """Motor PRNG puro XorShift128+ compatible bit a bit con V8 `Math.random()`.

    Mantiene dos palabras de estado de 64 bits sin signo (`state0`, `state1`)
    que no pueden ser simultáneamente cero.
    """

    MASK64: int = 0xFFFFFFFFFFFFFFFF

    def __init__(self, state0: int, state1: int, linear_bug: bool = False) -> None:
        """Inicializa el estado de 128 bits del generador XorShift128+.

        Args:
            state0: Primera palabra de estado de 64 bits sin signo.
            state1: Segunda palabra de estado de 64 bits sin signo.
            linear_bug: Si es True, reproduce la regresión lineal de Chromium
                (Issue 456384547) que retorna `state0` omitiendo la suma modular.

        Raises:
            ValueError: Si el estado de 128 bits resultante es completamente nulo.
        """
        s0 = int(state0) & self.MASK64
        s1 = int(state1) & self.MASK64
        if (s0 | s1) == 0:
            raise ValueError(
                "El estado de 128 bits de V8XorShift128Plus no puede ser nulo (0, 0)."
            )
        self.state0: int = s0
        self.state1: int = s1
        self.linear_bug: bool = bool(linear_bug)

    def step_raw(self) -> int:
        """Avanza una transición del autómata XorShift128+ y devuelve 64 bits crudos."""
        s1 = self.state0
        s0 = self.state1
        self.state0 = s0
        s1 ^= (s1 << 23) & self.MASK64
        s1 ^= s1 >> 17
        s1 ^= s0
        s1 ^= s0 >> 26
        self.state1 = s1 & self.MASK64
        if self.linear_bug:
            return self.state0
        return (self.state0 + self.state1) & self.MASK64

    @staticmethod
    def to_double(raw64: int) -> float:
        """Convierte una salida entera de 64 bits a double IEEE-754 en [0.0, 1.0)."""
        bits = ((raw64 & V8XorShift128Plus.MASK64) >> 12) | 0x3FF0000000000000
        return struct.unpack("<d", struct.pack("<Q", bits))[0] - 1.0

    def math_random(self) -> float:
        """Emula una invocación directa a `Math.random()` en el motor V8."""
        return self.to_double(self.step_raw())


class JavaScriptV8MathRandomGenerator(OTPGeneratorStrategy):
    """Estrategia OTP que emula `Math.random()` de V8 (patrón CVE-2021-23451).

    Deriva de forma determinista el par de estados de 64 bits `(state0, state1)`
    a partir de la semilla entera usando SHA-256 y construye cada código OTP
    seleccionando dígito por dígito mediante `int(math_random() * 10)` sobre el
    alfabeto decimal `"0123456789"`.
    """

    ALGORITHM_ID: str = "js_v8_math_random"
    DIGITS_ALPHABET: str = "0123456789"

    def __init__(
        self,
        digits: int = 4,
        seed: int | None = None,
        linear_bug: bool = False,
    ) -> None:
        """Inicializa la estrategia V8 `Math.random()` y deriva su estado de 128 bits.

        Args:
            digits: Cantidad de dígitos decimales por código OTP (por defecto 4).
            seed: Semilla entera explícita. Si es None, usa `int(time.time())`.
            linear_bug: Activa opcionalmente la variante lineal sin suma final.
        """
        if seed is None:
            resolved_seed = int(time.time())
            self._seed_mode = "unix_time"
        else:
            resolved_seed = int(seed)
            self._seed_mode = "fixed"

        super().__init__(digits=digits, seed=resolved_seed)

        state0, state1 = self.derive_state_from_seed(resolved_seed)
        self._initial_state0: int = state0
        self._initial_state1: int = state1
        self._engine: V8XorShift128Plus = V8XorShift128Plus(
            state0=state0,
            state1=state1,
            linear_bug=linear_bug,
        )

    @staticmethod
    def derive_state_from_seed(seed: int) -> tuple[int, int]:
        """Deriva `(state0, state1)` de 64 bits big-endian mediante SHA-256(str(seed))."""
        digest = hashlib.sha256(str(seed).encode("utf-8")).digest()
        state0 = int.from_bytes(digest[0:8], byteorder="big", signed=False)
        state1 = int.from_bytes(digest[8:16], byteorder="big", signed=False)
        if (state0 | state1) == 0:
            return (1, 1)
        return (state0, state1)

    @property
    def algorithm_name(self) -> str:
        """Identificador canónico del algoritmo para la fábrica y el manifiesto."""
        return self.ALGORITHM_ID

    @property
    def seed_mode(self) -> str:
        """Modo de obtención de la semilla ('fixed' o 'unix_time')."""
        return self._seed_mode

    @property
    def engine(self) -> V8XorShift128Plus:
        """Instancia subyacente del motor puro V8XorShift128Plus."""
        return self._engine

    def generate_one(self, seq_id: int) -> OTPRecord:
        """Genera un código OTP seleccionando `d` dígitos con `int(math_random() * 10)`."""
        emission_ts: float = round(time.time(), 6)
        otp_str: str = "".join(
            self.DIGITS_ALPHABET[int(self._engine.math_random() * 10)]
            for _ in range(self._digits)
        )
        return OTPRecord(
            id=seq_id,
            timestamp=emission_ts,
            otp=otp_str,
        )

    def get_metadata(self) -> dict[str, Any]:
        """Devuelve los metadatos técnicos completos para auditoría de caja blanca."""
        base_meta = super().get_metadata()
        base_meta.update(
            {
                "source_language": "JavaScript / Node.js",
                "reference_implementation": (
                    "V8 Math.random() (patrón CVE-2021-23451, otp-generator < 3.0.0)"
                ),
                "prng_family": "XorShift128+",
                "cwe_id": "CWE-330",
                "cve_reference": "CVE-2021-23451",
                "state_bits": 128,
                "seed_mode": self._seed_mode,
                "initial_state0_hex": f"0x{self._initial_state0:016x}",
                "initial_state1_hex": f"0x{self._initial_state1:016x}",
                "linear_bug": self._engine.linear_bug,
                "extraction_method": "digit_by_digit_float_scaling",
                "zero_padded": True,
            }
        )
        return base_meta
