"""Módulo de estrategias y fábrica de generadores de códigos OTP."""

from src.generators.base import OTPGeneratorStrategy, OTPRecord
from src.generators.c_glibc_random_generator import CGlibcRandGenerator, GlibcRand
from src.generators.dotnet_random_generator import (
    DotNetCompatRandom,
    DotNetSystemRandomGenerator,
)
from src.generators.factory import OTPGeneratorFactory
from src.generators.java_random_generator import JavaRandom, JavaUtilRandomGenerator
from src.generators.js_v8_random_generator import (
    JavaScriptV8MathRandomGenerator,
    V8XorShift128Plus,
)
from src.generators.python_random_generator import PythonRandomRandintGenerator

__all__ = [
    "OTPGeneratorStrategy",
    "OTPRecord",
    "OTPGeneratorFactory",
    "PythonRandomRandintGenerator",
    "V8XorShift128Plus",
    "JavaScriptV8MathRandomGenerator",
    "JavaRandom",
    "JavaUtilRandomGenerator",
    "DotNetCompatRandom",
    "DotNetSystemRandomGenerator",
    "GlibcRand",
    "CGlibcRandGenerator",
]
