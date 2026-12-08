"""Pruebas unitarias de vectores de referencia y pruebas de integración PRNG/OTP.

Ejecutable tanto con `pytest` como con `python -m unittest discover -s tests -v`
sin requerir dependencias externas en tiempo de ejecución.
"""

from __future__ import annotations

import ast
import json
import math
import tempfile
import unittest
from pathlib import Path

from src.exporters.dataset_exporter import DatasetExporter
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
from src.metrics.entropy_analyzer import EntropyAnalyzer


class TestV8XorShift128Plus(unittest.TestCase):
    """Verifica el núcleo V8 `XorShift128+` (`Math.random()`)."""

    def test_reference_vectors_ieee754(self) -> None:
        engine = V8XorShift128Plus(
            state0=0x123456789ABCDEF0,
            state1=0xFEDCBA9876543210,
        )
        expected = [
            0.8105831232661624,
            0.1988536023713936,
            0.8396997906315795,
        ]
        actual = [engine.math_random() for _ in range(3)]
        for exp_val, act_val in zip(expected, actual):
            self.assertTrue(
                math.isclose(act_val, exp_val, rel_tol=1e-15, abs_tol=1e-15),
                msg=f"Discrepancia en V8 math_random(): esperado {exp_val}, obtenido {act_val}",
            )
            self.assertAlmostEqual(act_val, exp_val, places=15)
            self.assertEqual(act_val, exp_val)

    def test_rejects_null_state(self) -> None:
        with self.assertRaises(ValueError):
            V8XorShift128Plus(0, 0)
        with self.assertRaises(ValueError):
            V8XorShift128Plus(1 << 64, 0)

    def test_linear_bug_mode(self) -> None:
        s0, s1 = 0x123456789ABCDEF0, 0xFEDCBA9876543210
        normal_engine = V8XorShift128Plus(s0, s1, linear_bug=False)
        buggy_engine = V8XorShift128Plus(s0, s1, linear_bug=True)
        raw_normal = normal_engine.step_raw()
        raw_buggy = buggy_engine.step_raw()
        self.assertEqual(raw_buggy, s1)
        self.assertNotEqual(raw_normal, raw_buggy)


class TestJavaRandom(unittest.TestCase):
    """Verifica el núcleo LCG de 48 bits de `java.util.Random` (OpenJDK)."""

    def test_next_int_unbounded_seed_12345(self) -> None:
        rng = JavaRandom(12345)
        expected = [1553932502, -2090749135, -287790814, -355989640, -716867186]
        actual = [rng.next_int() for _ in range(5)]
        self.assertEqual(actual, expected)

    def test_next_int_bounded_1000000_seed_12345(self) -> None:
        rng = JavaRandom(12345)
        expected = [966251, 109080, 588241, 488828, 50055]
        actual = [rng.next_int(1_000_000) for _ in range(5)]
        self.assertEqual(actual, expected)

    def test_upper_16_bits_of_seed_are_discarded(self) -> None:
        seed_base = 12345
        seed_high_bits = seed_base | (1 << 50)
        rng_a = JavaRandom(seed_base)
        rng_b = JavaRandom(seed_high_bits)
        seq_a = [rng_a.next_int() for _ in range(20)]
        seq_b = [rng_b.next_int() for _ in range(20)]
        self.assertEqual(seq_a, seq_b)

    def test_power_of_two_bound_and_extra_methods(self) -> None:
        rng = JavaRandom(12345)
        for _ in range(25):
            val = rng.next_int(16)
            self.assertTrue(0 <= val < 16)
        dbl = rng.next_double()
        self.assertTrue(0.0 <= dbl < 1.0)
        lng = rng.next_long()
        self.assertTrue(-(1 << 63) <= lng < (1 << 63))
        with self.assertRaises(ValueError):
            rng.next_int(0)
        with self.assertRaises(ValueError):
            rng.next_int(-10)

    def test_next_long_exact_with_negative_lower_word_and_digits_limit(self) -> None:
        rng_words = JavaRandom(12345)
        hi = rng_words.next(32)
        lo = rng_words.next(32)
        self.assertLess(lo, 0)

        rng_long = JavaRandom(12345)
        self.assertEqual(rng_long.next_long(), 6674089274190705457)
        self.assertEqual((hi << 32) + lo, 6674089274190705457)

        with self.assertRaises(ValueError):
            JavaUtilRandomGenerator(digits=10, seed=12345)


class TestDotNetCompatRandom(unittest.TestCase):
    """Verifica el núcleo sustractivo de Knuth `System.Random(int seed)` (.NET)."""

    def test_next_int_seed_12345(self) -> None:
        rng = DotNetCompatRandom(12345)
        expected = [143337951, 150666398, 1663795458, 1097663221, 1712597933]
        actual = [rng.next_int() for _ in range(5)]
        self.assertEqual(actual, expected)

    def test_sign_collision_positive_and_negative_seed(self) -> None:
        rng_pos = DotNetCompatRandom(12345)
        rng_neg = DotNetCompatRandom(-12345)
        seq_pos = [rng_pos.next_int() for _ in range(25)]
        seq_neg = [rng_neg.next_int() for _ in range(25)]
        self.assertEqual(seq_pos, seq_neg)

    def test_int32_min_value_matches_int32_max_value(self) -> None:
        rng_min = DotNetCompatRandom(-2147483648)
        rng_max = DotNetCompatRandom(2147483647)
        expected_min_max = [1559595546, 1755192844, 1649316172, 1198642031, 442452829]
        seq_min = [rng_min.next_int() for _ in range(5)]
        seq_max = [rng_max.next_int() for _ in range(5)]
        self.assertEqual(seq_min, seq_max)
        self.assertEqual(seq_min, expected_min_max)

    def test_negative_max_value_raises(self) -> None:
        rng = DotNetCompatRandom(42)
        with self.assertRaises(ValueError):
            rng.next_int(-1)

    def test_seed_zero_and_unix_timestamp_with_bounded_calls(self) -> None:
        cases = (
            (
                0,
                [1559595546, 1755192844, 1649316166, 1198642031, 442452829],
                [7262, 8173, 7680, 5581, 2060],
                [726243, 817325, 768022, 558161, 206033],
            ),
            (
                1765149200,
                [272601324, 1978960658, 2081201448, 1560609785, 1212091705],
                [1269, 9215, 9691, 7267, 5644],
                [126939, 921525, 969134, 726715, 564424],
            ),
        )
        for seed, exp_next, exp_10k, exp_1m in cases:
            self.assertEqual([DotNetCompatRandom(seed).next_int() for _ in range(1)], exp_next[:1])
            rng_raw = DotNetCompatRandom(seed)
            rng_10k = DotNetCompatRandom(seed)
            rng_1m = DotNetCompatRandom(seed)
            self.assertEqual([rng_raw.next_int() for _ in range(5)], exp_next)
            self.assertEqual([rng_10k.next_int(10_000) for _ in range(5)], exp_10k)
            self.assertEqual([rng_1m.next_int(1_000_000) for _ in range(5)], exp_1m)


class TestGlibcRand(unittest.TestCase):
    """Verifica el núcleo `rand()` / `srand()` de GNU libc (`TYPE_3`)."""

    def test_seed_1_reference_vectors(self) -> None:
        rng = GlibcRand(1)
        expected = [1804289383, 846930886, 1681692777, 1714636915, 1957747793]
        actual = [rng.rand() for _ in range(5)]
        self.assertEqual(actual, expected)

    def test_seed_12345_reference_vectors(self) -> None:
        rng = GlibcRand(12345)
        expected = [383100999, 858300821, 357768173, 455528251, 133005921]
        actual = [rng.rand() for _ in range(5)]
        self.assertEqual(actual, expected)

    def test_seed_0_collapses_to_seed_1(self) -> None:
        rng_zero = GlibcRand(0)
        rng_one = GlibcRand(1)
        seq_zero = [rng_zero.rand() for _ in range(30)]
        seq_one = [rng_one.rand() for _ in range(30)]
        self.assertEqual(seq_zero, seq_one)

    def test_extreme_bit31_and_unix_timestamp_seeds(self) -> None:
        rng_bit31 = GlibcRand(0x80000000)
        self.assertEqual(
            [rng_bit31.rand() for _ in range(5)],
            [1336741213, 1210407648, 1447044896, 337392383, 82502902],
        )

        rng_unix = GlibcRand(1765149200)
        self.assertEqual(
            [rng_unix.rand() for _ in range(5)],
            [292190822, 295209180, 1940762775, 617108731, 1433499108],
        )


class TestFactoryAndStrategiesIntegration(unittest.TestCase):
    """Pruebas de integración de las 5 estrategias en `OTPGeneratorFactory`."""

    EXPECTED_ALGORITHMS: tuple[str, ...] = (
        "c_glibc_rand",
        "dotnet_system_random",
        "java_util_random",
        "js_v8_math_random",
        "python_random_randint",
    )

    def test_all_five_algorithms_registered(self) -> None:
        self.assertEqual(
            tuple(OTPGeneratorFactory.available_algorithms()),
            self.EXPECTED_ALGORITHMS,
        )

    def test_deterministic_reproducibility_for_all_strategies(self) -> None:
        for algo_id in self.EXPECTED_ALGORITHMS:
            gen_a = OTPGeneratorFactory.create(algorithm_id=algo_id, digits=6, seed=987654321)
            otps_a = [r.otp for r in gen_a.generate_batch(count=50)]

            gen_b = OTPGeneratorFactory.create(algorithm_id=algo_id, digits=6, seed=987654321)
            otps_b = [r.otp for r in gen_b.generate_batch(count=50)]
            self.assertEqual(
                otps_a,
                otps_b,
                msg=f"La estrategia {algo_id} no fue determinista con semilla fija.",
            )

    def test_isolated_instance_state_for_new_emulators(self) -> None:
        new_emulators = (
            "c_glibc_rand",
            "dotnet_system_random",
            "java_util_random",
            "js_v8_math_random",
        )
        for algo_id in new_emulators:
            gen_a = OTPGeneratorFactory.create(algorithm_id=algo_id, digits=6, seed=987654321)
            gen_b = OTPGeneratorFactory.create(algorithm_id=algo_id, digits=6, seed=987654321)
            otps_a = [r.otp for r in gen_a.generate_batch(count=50)]
            otps_b = [r.otp for r in gen_b.generate_batch(count=50)]
            self.assertEqual(otps_a, otps_b)

    def test_otp_format_and_leading_zeros_across_digit_lengths(self) -> None:
        for algo_id in self.EXPECTED_ALGORITHMS:
            for digits in (4, 6, 8):
                gen = OTPGeneratorFactory.create(
                    algorithm_id=algo_id,
                    digits=digits,
                    seed=12345,
                )
                records = gen.generate_batch(count=150)
                self.assertEqual(len(records), 150)

                has_leading_zero = False
                for expected_id, rec in enumerate(records):
                    self.assertEqual(rec.id, expected_id)
                    self.assertIsInstance(rec.timestamp, float)
                    self.assertEqual(len(rec.otp), digits)
                    self.assertTrue(rec.otp.isdigit())
                    if rec.otp.startswith("0"):
                        has_leading_zero = True

                self.assertTrue(
                    has_leading_zero,
                    msg=f"Se esperaba al menos un OTP con cero a la izquierda en 150 muestras ({algo_id}, d={digits}).",
                )

    def test_entropy_analyzer_and_exporter_pipeline_for_all_strategies(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_path = Path(tmp_dir)
            for algo_id in self.EXPECTED_ALGORITHMS:
                gen = OTPGeneratorFactory.create(
                    algorithm_id=algo_id,
                    digits=4,
                    seed=12345,
                )
                records = gen.generate_batch(count=100)
                tokens = [r.otp for r in records]

                report = EntropyAnalyzer.analyze_tokens(tokens)
                self.assertEqual(report.sample_size, 100)
                self.assertEqual(report.token_length, 4)
                self.assertGreater(report.digit_shannon_entropy_bits, 2.5)

                csv_file = tmp_path / f"dataset_{algo_id}.csv"
                manifest_file = tmp_path / f"manifest_{algo_id}.json"

                DatasetExporter.export_csv(records=records, csv_path=csv_file)
                DatasetExporter.export_manifest(
                    generator=gen,
                    records=records,
                    csv_path=csv_file,
                    manifest_path=manifest_file,
                    entropy_report=report,
                )

                self.assertTrue(csv_file.is_file())
                self.assertTrue(manifest_file.is_file())

                csv_report = EntropyAnalyzer.analyze_csv(csv_file)
                self.assertEqual(
                    csv_report.token_shannon_entropy_bits,
                    report.token_shannon_entropy_bits,
                )

                manifest_payload = json.loads(manifest_file.read_text(encoding="utf-8"))
                self.assertEqual(manifest_payload["algorithm"], algo_id)
                self.assertEqual(manifest_payload["initial_seed"], 12345)
                self.assertIn("source_language", manifest_payload["generator_details"])
                self.assertIn("reference_implementation", manifest_payload["generator_details"])
                self.assertEqual(manifest_payload["generator_details"]["cwe_id"], "CWE-330")
                self.assertTrue(manifest_payload["generator_details"]["zero_padded"])
                self.assertEqual(
                    manifest_payload["dataset_sha256"],
                    DatasetExporter.compute_sha256(csv_file),
                )

    def test_unix_time_mode_reproducibility_and_invalid_inputs(self) -> None:
        for algo_id in self.EXPECTED_ALGORITHMS:
            gen_unix = OTPGeneratorFactory.create(algorithm_id=algo_id, digits=4, seed=None)
            meta_unix = gen_unix.get_metadata()
            self.assertEqual(meta_unix["seed_mode"], "unix_time")
            self.assertIsInstance(gen_unix.seed, int)
            otps_unix = [r.otp for r in gen_unix.generate_batch(count=25)]

            gen_replay = OTPGeneratorFactory.create(
                algorithm_id=algo_id,
                digits=4,
                seed=gen_unix.seed,
            )
            self.assertEqual(gen_replay.get_metadata()["seed_mode"], "fixed")
            otps_replay = [r.otp for r in gen_replay.generate_batch(count=25)]
            self.assertEqual(otps_unix, otps_replay)

            with self.assertRaises(ValueError):
                OTPGeneratorFactory.create(algorithm_id=algo_id, digits=0, seed=12345)
            with self.assertRaises(ValueError):
                OTPGeneratorFactory.create(algorithm_id=algo_id, digits=-4, seed=12345)
            with self.assertRaises(ValueError):
                gen_replay.generate_batch(count=0)
            with self.assertRaises(ValueError):
                gen_replay.generate_batch(count=-5)

    def test_static_ast_prohibits_random_and_numpy_in_new_emulators(self) -> None:
        generators_dir = Path(__file__).resolve().parent.parent / "src" / "generators"
        emulated_files = [
            "js_v8_random_generator.py",
            "java_random_generator.py",
            "dotnet_random_generator.py",
            "c_glibc_random_generator.py",
        ]
        forbidden_roots = {"random", "secrets", "numpy"}

        for filename in emulated_files:
            file_path = generators_dir / filename
            self.assertTrue(file_path.is_file(), msg=f"No existe {file_path}")
            tree = ast.parse(file_path.read_text(encoding="utf-8"), filename=str(file_path))

            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        root_pkg = alias.name.split(".")[0]
                        self.assertNotIn(
                            root_pkg,
                            forbidden_roots,
                            msg=f"Importación prohibida '{alias.name}' detectada en {filename}",
                        )
                elif isinstance(node, ast.ImportFrom):
                    if node.module is not None:
                        root_pkg = node.module.split(".")[0]
                        self.assertNotIn(
                            root_pkg,
                            forbidden_roots,
                            msg=f"Importación prohibida 'from {node.module}' detectada en {filename}",
                        )
                elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                    self.assertNotEqual(
                        node.func.id,
                        "__import__",
                        msg=f"Uso prohibido de __import__ detectado en {filename}",
                    )


if __name__ == "__main__":
    unittest.main()
