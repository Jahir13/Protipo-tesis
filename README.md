# Módulo Evaluador de Entropía y Construcción de Dataset (CWE-330)

![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![Dependencias en Ejecución](https://img.shields.io/badge/Runtime_Dependencies-0_(Stdlib_Only)-2EA043)
![Debilidad Modelada](https://img.shields.io/badge/CWE-330_Insufficient_Randomness-D93F0B)
![Tests](https://img.shields.io/badge/Tests-24_Passing_(unittest_%2F_pytest)-2EA043)
![Uso](https://img.shields.io/badge/Uso-Investigaci%C3%B3n_Acad%C3%A9mica_(EPN)-512BD4)

Componente generador de muestras sintéticas y evaluador preliminar de entropía desarrollado como parte del Trabajo de Integración Curricular en **Ingeniería en Software** (**Escuela Politécnica Nacional — EPN**).

Este repositorio resuelve el problema de **sintetizar de manera controlada, determinista y auditable lotes de Contraseñas de Un Solo Uso (OTP) generadas en el servidor mediante Generadores de Números Pseudoaleatorios (PRNG) estadísticos no criptográficos**, tipificados bajo la debilidad **[CWE-330: Use of Insufficiently Random Values](https://cwe.mitre.org/data/definitions/330.html)**. Además de producir las secuencias vulnerables, cuantifica en memoria su dispersión mediante métricas de **Entropía de Shannon** y exporta un contrato de datos verificable mediante huella criptográfica **SHA-256** para su consumo por módulos externos de criptoanálisis y evaluación de riesgo.

### Características Clave

- **Cero dependencias externas en tiempo de ejecución:** Construido íntegramente sobre la biblioteca estándar de Python 3.10+ (`struct`, `hashlib`, `math`, `csv`, `json`, `time`, `dataclasses`, `argparse`, `pathlib`).
- **Arquitectura limpia y extensible (*Strategy* + *Factory*):** Desacopla por completo los motores matemáticos de generación respecto al analizador de entropía y la capa de exportación.
- **5 ecosistemas PRNG débiles operativos:** Incluye `random.randint()` de CPython (`MT19937`) y **4 emuladores deterministas en Python puro** implementados bit a bit desde cero sin importar `random`, `secrets` ni `numpy`: JavaScript/Node.js V8 (`XorShift128+`, patrón CVE-2021-23451), Java OpenJDK (`java.util.Random`), C#/.NET (`System.Random`) y C GNU `libc` (`rand()` `TYPE_3`).
- **Trazabilidad e integridad criptográfica:** Exporta simultáneamente el conjunto de muestras (`data/dataset_otp.csv`) con relleno estricto de ceros a la izquierda (*zero-padding*) y un manifiesto técnico de caja blanca (`data/manifest.json`) firmado con el hash `SHA-256` del dataset.
- **Suite de verificación bit a bit:** 24 pruebas automatizadas que validan vectores oficiales IEEE-754 y enteros de 32/48/64 bits, colisiones de semilla, reproducibilidad por tiempo UNIX e inspección estática de árboles sintácticos (AST).

---

## Tabla de Contenidos

1. [Integración en la Arquitectura Global (Ecosistema de 3 Componentes)](#1-integración-en-la-arquitectura-global-ecosistema-de-3-componentes)
2. [Arquitectura Interna y Estructura del Proyecto](#2-arquitectura-interna-y-estructura-del-proyecto)
3. [Catálogo de Emuladores PRNG Implementados (CWE-330)](#3-catálogo-de-emuladores-prng-implementados-cwe-330)
4. [Contrato de Datos (`dataset_otp.csv` y `manifest.json`)](#4-contrato-de-datos-dataset_otpcsv-y-manifestjson)
5. [Métricas Matemáticas Implementadas (`EntropyAnalyzer`)](#5-métricas-matemáticas-implementadas-entropyanalyzer)
6. [Guía de Instalación y Uso (CLI)](#6-guía-de-instalación-y-uso-cli)
7. [Validación y Suite de Pruebas](#7-validación-y-suite-de-pruebas)
8. [Hoja de Ruta (Siguiente Iteración)](#8-hoja-de-ruta-siguiente-iteración)
9. [Aviso de Uso Ético y Académico](#9-aviso-de-uso-ético-y-académico)

---

## 1. Integración en la Arquitectura Global (Ecosistema de 3 Componentes)

El proyecto general de investigación se divide en **tres módulos independientes** que interactúan de forma desacoplada a través del sistema de archivos mediante contratos formales en CSV y JSON:

```mermaid
flowchart LR
    subgraph C1["1. Módulo Evaluador (Este Repositorio)"]
        GEN["Emuladores PRNG (CWE-330)"] --> ENT["Analizador de Entropía de Shannon"]
        ENT --> EXP["Exportador CSV + Manifiesto SHA-256"]
    end

    subgraph ART["Contrato de Datos en Disco"]
        CSV["data/dataset_otp.csv (id, timestamp, otp)"]
        MAN["data/manifest.json (initial_seed, sha256, métricas)"]
    end

    subgraph C2["2. Módulo Predictor (Consumidor 1)"]
        BB["Ataque de Caja Negra (Recuperación de estado / semilla)"]
        WB["Verificación de Caja Blanca (Contraste de hallazgos)"]
    end

    subgraph C3["3. Módulo Validador (Consumidor 2)"]
        VAL["Evaluación de Severidad, Riesgo y Remediación (CSPRNG / TOTP)"]
    end

    EXP --> CSV
    EXP --> MAN
    CSV -->|"Entrada observable"| BB
    BB -->|"Semilla / estado inferido"| WB
    MAN -.->|"Solo validación post-ataque"| WB
    MAN -->|"Métricas y trazabilidad CWE-330"| VAL
    WB -->|"Evidencia de predicción exitosa"| VAL
```

### Roles dentro del Flujo de Investigación

1. **Módulo Evaluador (este repositorio):** Simula en entorno controlado la generación de códigos OTP en el servidor empleando PRNGs estadísticos débiles (con semilla fija o basada en reloj UNIX), calcula métricas preliminares de Entropía de Shannon y distribuciones de frecuencia decimal, y persiste los artefactos `data/dataset_otp.csv` y `data/manifest.json`.
2. **Módulo Predictor (componente consumidor 1):** Opera en dos fases estrictamente separadas:
   - *Fase de caja negra:* Consume únicamente `data/dataset_otp.csv` (`id`, `timestamp`, `otp`) sin leer el manifiesto, ejecutando ataques de acotamiento temporal de semilla o reconstrucción algebraica del estado interno para predecir futuros códigos OTP.
   - *Fase de validación en caja blanca:* Consulta `data/manifest.json` para verificar la integridad del archivo (`dataset_sha256`) y contrastar si la semilla o estado recuperado coincide con `initial_seed` y `generator_details`.
3. **Módulo Validador (componente consumidor 2):** Reúne las métricas entrópicas del Evaluador y las tasas de predicción efectiva del Predictor para fundamentar el impacto técnico de la vulnerabilidad (CWE-330 / calificación de severidad) y validar controles criptográficos de remediación (migración a CSPRNG o esquemas estandarizados como TOTP).

### Interfaz de Artefactos Compartidos

| Artefacto | Productor | Consumidor(es) | Propósito Técnico | Mecanismo de Integridad |
| :--- | :--- | :--- | :--- | :--- |
| `data/dataset_otp.csv` | Módulo Evaluador | Módulo Predictor (Caja Negra) | Suministrar la secuencia observada `(id, timestamp, otp)` preservando ceros a la izquierda. | Resumen SHA-256 almacenado en `manifest.json` (`dataset_sha256`). |
| `data/manifest.json` | Módulo Evaluador | Módulo Predictor (Caja Blanca) y Módulo Validador | Documentar algoritmo, `initial_seed`, `seed_mode`, parámetros internos del motor PRNG, referencia `CWE-330` y métricas preliminares de entropía. | Vínculo criptográfico `dataset_sha256` hacia el archivo CSV generado en la misma corrida. |

---

## 2. Arquitectura Interna y Estructura del Proyecto

### Árbol Real del Repositorio

```text
Implementacion de tesis/
├── data/
│   ├── dataset_otp.csv                     # Lote de muestras OTP exportado (id, timestamp, otp)
│   └── manifest.json                       # Manifiesto de auditoría con hash SHA-256 y métricas
├── src/
│   ├── __init__.py
│   ├── generators/
│   │   ├── __init__.py                     # Exportación pública de motores y estrategias
│   │   ├── base.py                         # Contrato OTPGeneratorStrategy (ABC) y OTPRecord
│   │   ├── factory.py                      # Registro central OTPGeneratorFactory
│   │   ├── python_random_generator.py      # Estrategia nativa CPython random.randint (MT19937)
│   │   ├── js_v8_random_generator.py       # Núcleo V8XorShift128Plus + estrategia V8 Math.random()
│   │   ├── java_random_generator.py        # Núcleo JavaRandom + estrategia OpenJDK java.util.Random
│   │   ├── dotnet_random_generator.py      # Núcleo DotNetCompatRandom + estrategia .NET System.Random
│   │   └── c_glibc_random_generator.py     # Núcleo GlibcRand + estrategia GNU libc rand() TYPE_3
│   ├── metrics/
│   │   ├── __init__.py
│   │   └── entropy_analyzer.py             # Cálculo de Entropía de Shannon, cotas y frecuencias
│   └── exporters/
│       ├── __init__.py
│       └── dataset_exporter.py             # Serialización CSV/JSON y cálculo SHA-256 por bloques
├── tests/
│   ├── __init__.py
│   └── test_emulated_generators.py         # 24 pruebas unitarias, de integración y auditoría AST
├── main.py                                 # CLI principal del Módulo Evaluador
├── evaluate_entropy.py                     # CLI utilitario independiente para auditar archivos CSV
├── requirements.txt                        # Especificación de dependencias (0 runtime; pytest opcional)
└── .gitignore
```

### Flujo de Componentes Internos

```mermaid
flowchart TD
    CLI["main.py (CLI Orquestador)"] -->|"create(algorithm_id, digits, seed)"| FAC["OTPGeneratorFactory"]
    FAC -->|"Instancia"| STRAT["OTPGeneratorStrategy (Interfaz ABC)"]

    STRAT --- PY["PythonRandomRandintGenerator"]
    STRAT --- V8["JavaScriptV8MathRandomGenerator -> V8XorShift128Plus"]
    STRAT --- JV["JavaUtilRandomGenerator -> JavaRandom"]
    STRAT --- DN["DotNetSystemRandomGenerator -> DotNetCompatRandom"]
    STRAT --- GL["CGlibcRandGenerator -> GlibcRand"]

    CLI -->|"generate_batch(count)"| REC["list[OTPRecord]"]
    REC -->|"analyze_tokens(tokens)"| ANA["EntropyAnalyzer -> EntropyReport"]
    REC -->|"export_csv()"| EXP["DatasetExporter"]
    ANA -->|"export_manifest()"| EXP

    EVAL["evaluate_entropy.py (CLI Independiente)"] -->|"analyze_csv(csv_path)"| ANA
```

### Aplicación de los Patrones *Strategy* y *Factory*

Cada generador externo separa dos niveles dentro de su propio módulo en [`src/generators/`](src/generators/):
1. **Motor PRNG puro** (`V8XorShift128Plus`, `JavaRandom`, `DotNetCompatRandom`, `GlibcRand`): Replica exclusivamente la máquina de estados y métodos nativos del lenguaje original para permitir validación matemática bit a bit.
2. **Estrategia OTP** (subclase de [`OTPGeneratorStrategy`](src/generators/base.py)): Envuelve al motor puro, resuelve el modo de semilla (`unix_time` o `fixed`), formatea la salida decimal con *zero-padding* en un [`OTPRecord`](src/generators/base.py) inmutable y expone sus parámetros técnicos mediante `get_metadata()`.

Gracias a [`OTPGeneratorFactory`](src/generators/factory.py), añadir un nuevo generador en futuras iteraciones (por ejemplo, `secrets.randbelow` o TOTP RFC 6238) solo requiere crear una subclase de `OTPGeneratorStrategy` e invocar `OTPGeneratorFactory.register("nuevo_id", NuevaClase)` (o añadirla a `_registry`), sin modificar `main.py`, `EntropyAnalyzer` ni `DatasetExporter`. El menú `--algorithm` del CLI descubre automáticamente todos los algoritmos registrados mediante `OTPGeneratorFactory.available_algorithms()`.

---

## 3. Catálogo de Emuladores PRNG Implementados (CWE-330)

La fábrica [`OTPGeneratorFactory`](src/generators/factory.py) registra actualmente **5 estrategias operativas**:

| ID de Algoritmo (`--algorithm`) | Lenguaje / Ecosistema | Familia Matemática y Estado | Método de Extracción OTP | Particularidades Técnicas Reproducidas |
| :--- | :--- | :--- | :--- | :--- |
| `python_random_randint` *(por defecto)* | Python ([`python_random_generator.py`](src/generators/python_random_generator.py)) | **Mersenne Twister (`MT19937`)** — 624 palabras de 32 bits (19 937 bits) | `random.randint(0, 10^d - 1)` + *zero-padding* | Usa el módulo estándar `random` de CPython (`Modules/_randommodule.c`) sin fuente criptográfica. |
| `js_v8_math_random` | JavaScript / Node.js ([`js_v8_random_generator.py`](src/generators/js_v8_random_generator.py)) | **`XorShift128+`** — Dos estados `uint64` no nulos (`state0`, `state1`, 128 bits) | Escalado flotante dígito a dígito: `int(math_random() * 10)` sobre `"0123456789"` | Replica el patrón vulnerable de `otp-generator < 3.0.0` (**CVE-2021-23451**). Deriva `(state0, state1)` con `SHA-256(str(seed))`, expone ambos estados iniciales en hex y soporta `linear_bug` (Chromium Issue 456384547). |
| `java_util_random` | Java OpenJDK ([`java_random_generator.py`](src/generators/java_random_generator.py)) | **LCG truncado de 48 bits** (`a = 0x5DEECE66D`, `c = 0xB`, `m = 2^48`) | `nextInt(10^d)` con muestreo por rechazo exacto de OpenJDK (`d <= 9`) | Replica `initial_scramble` (`(seed ^ 0x5DEECE66D) & ((1 << 48) - 1)`), que descarta los 16 bits superiores de semillas de 64 bits. Incluye `next_long()` y `next_double()`. |
| `dotnet_system_random` | C# / .NET ([`dotnet_random_generator.py`](src/generators/dotnet_random_generator.py)) | **Generador Sustractivo de Knuth** (`SeedArray[56]`, `MBIG = 2147483647`, `MSEED = 161803398`) | Escalado flotante `int(sample() * 10^d)` | Replica `Net5CompatSeedImpl` / `mscorlib` para `new Random(int seed)` con desbordamiento `Int32` exacto y colapso de signo `Math.Abs(seed)` (`+seed == -seed`, `Int32.MinValue == Int32.MaxValue`), reduciendo la semilla efectiva a **31 bits**. |
| `c_glibc_rand` | C / GNU `libc` ([`c_glibc_random_generator.py`](src/generators/c_glibc_random_generator.py)) | **Generador Aditivo `TYPE_3`** (`DEG = 31`, `SEP = 3`, `RAND_MAX = 2147483647`) | Reducción modular directa `rand() % 10^d` | Inicializa `state[0..30]` con el LCG de Park-Miller (`16807`) mediante descomposición de Schrage con truncamiento hacia cero (`int(word / 127773)`), colapso `srand(0) == srand(1)` y 310 rondas de calentamiento. *Nota:* ISO/IEC 9899 no impone un único algoritmo universal para `rand()`; se emula específicamente `glibc TYPE_3` (estándar en Linux). |

> **Garantía de aislamiento matemático:** Ninguno de los 4 emuladores externos (`js_v8_random_generator.py`, `java_random_generator.py`, `dotnet_random_generator.py`, `c_glibc_random_generator.py`) importa ni invoca `random`, `secrets` ni `numpy`. Todos operan exclusivamente mediante aritmética entera modular, desplazamientos de bits y empaquetado IEEE-754 (`struct`), condición verificada de forma automática mediante inspección AST en la suite de pruebas.

---

## 4. Contrato de Datos (`dataset_otp.csv` y `manifest.json`)

### 4.1. Archivo Tabular `data/dataset_otp.csv`

Contiene exclusivamente las 3 columnas observables requeridas por el Módulo Predictor en fase de caja negra:

| Columna | Tipo Lógico | Descripción |
| :--- | :--- | :--- |
| `id` | `int` | Índice secuencial consecutivo de emisión (`0` hasta `sample_size - 1`). |
| `timestamp` | `float` (6 dec.) | Marca de tiempo UNIX en segundos con precisión de microsegundos capturada en el instante de emisión. |
| `otp` | `str` | Código OTP decimal de longitud fija `d` con relleno de ceros a la izquierda (*zero-padding*). |

Ejemplo real de salida (`c_glibc_rand`, `d = 4`):

```csv
id,timestamp,otp
0,1796705576.775397,9702
1,1796705576.775425,1934
2,1796705576.775437,2464
3,1796705576.775440,0348
4,1796705576.775444,9166
```

> **Importante al consumir el CSV:** Los módulos consumidores deben leer siempre la columna `otp` como cadena de texto (`dtype=str` en `pandas` o `csv.DictReader` en Python estándar). Si se parsea como entero (`int`), valores como `"0348"` o `"0042"` perderán sus ceros iniciales, alterando la reconstrucción de bits y las frecuencias posicionales.

### 4.2. Manifiesto de Auditoría `data/manifest.json`

Documenta el contexto completo de caja blanca de la corrida y sella criptográficamente el CSV exportado:

```json
{
    "role": "Evaluador",
    "cwe_reference": "CWE-330: Use of Insufficiently Random Values",
    "algorithm": "c_glibc_rand",
    "token_length": 4,
    "sample_size": 100,
    "initial_seed": 1796705576,
    "generation_date": "2026-12-08T04:52:56.778587+00:00",
    "generation_unix_timestamp": 1796705576,
    "dataset_file": "C:/Users/jahir/Tesis/Implementacion de tesis/data/dataset_otp.csv",
    "dataset_sha256": "512c258938af530144db688a8061a16e4a6651121ec4b926e0f9d09cb0ca698c",
    "generator_details": {
        "algorithm": "c_glibc_rand",
        "digits": 4,
        "seed": 1796705576,
        "source_language": "C",
        "reference_implementation": "GNU libc rand() (TYPE_3, stdlib/random_r.c)",
        "iso_c_specification_note": "ISO/IEC 9899 no fija un algoritmo universal para rand(); se emula específicamente GNU libc TYPE_3 (estándar en Linux).",
        "prng_family": "Additive Feedback Generator TYPE_3 (DEG=31, SEP=3)",
        "cwe_id": "CWE-330",
        "rand_max": 2147483647,
        "seed_mode": "fixed",
        "range_min": 0,
        "range_max": 9999,
        "extraction_method": "modulo_reduction",
        "zero_padded": true
    },
    "preliminary_entropy_metrics": {
        "sample_size": 100,
        "token_length": 4,
        "unique_tokens": 99,
        "token_shannon_entropy_bits": 6.623856,
        "max_theoretical_token_entropy_bits": 13.287712,
        "max_sample_entropy_bits": 6.643856,
        "digit_shannon_entropy_bits": 3.309804,
        "max_theoretical_digit_entropy_bits": 3.321928,
        "digit_efficiency": 0.99635,
        "positional_entropy_bits": [3.269631, 3.249287, 3.163799, 3.28138],
        "digit_counts": {"0": 37, "1": 40, "2": 47, "3": 34, "4": 51, "5": 38, "6": 44, "7": 37, "8": 35, "9": 37},
        "digit_frequencies": {"0": 0.0925, "1": 0.1, "2": 0.1175, "3": 0.085, "4": 0.1275, "5": 0.095, "6": 0.11, "7": 0.0925, "8": 0.0875, "9": 0.0925}
    }
}
```

**Descripción de campos principales:**
- `role` y `cwe_reference`: Identifican al componente emisor y la debilidad criptográfica modelada.
- `algorithm`, `token_length`, `sample_size`: Parámetros estructurales del experimento.
- `initial_seed` y `generator_details.seed_mode`: Semilla entera efectiva utilizada (`"unix_time"` cuando fue derivada automáticamente de `int(time.time())`, o `"fixed"` cuando se inyectó con `--seed`).
- `dataset_sha256`: Resumen criptográfico SHA-256 en hexadecimal calculado sobre los bytes exactos de `dataset_otp.csv`.
- `generator_details`: Metadatos específicos de cada motor (incluyendo `initial_state0_hex` e `initial_state1_hex` en `js_v8_math_random`, o `initial_scrambled_state_hex` en `java_util_random`).
- `preliminary_entropy_metrics`: Serialización íntegra del objeto [`EntropyReport`](src/metrics/entropy_analyzer.py).

### 4.3. Verificación de Integridad SHA-256 por Módulos Consumidores

Antes de ejecutar pruebas de predicción o validación, el consumidor debe comprobar que `dataset_otp.csv` coincida con `dataset_sha256`:

**En PowerShell (Windows):**
```powershell
(Get-FileHash -Algorithm SHA256 .\data\dataset_otp.csv).Hash.ToLower()
Get-Content .\data\manifest.json | ConvertFrom-Json | Select-Object -ExpandProperty dataset_sha256
```

**En Bash (Linux / macOS):**
```bash
sha256sum data/dataset_otp.csv
python3 -c 'import json; print(json.load(open("data/manifest.json"))["dataset_sha256"])'
```

---

## 5. Métricas Matemáticas Implementadas (`EntropyAnalyzer`)

El módulo [`src/metrics/entropy_analyzer.py`](src/metrics/entropy_analyzer.py) evalúa cada lote de tamaño $N$ y longitud decimal $d$ calculando la Entropía de Shannon $H(X) = -\sum p(x) \log_2 p(x)$ en tres niveles complementarios:

1. **Entropía sobre tokens completos ($H(W)$):**
   - Mide la dispersión empírica de las credenciales completas (`token_shannon_entropy_bits`) junto con el conteo de valores únicos (`unique_tokens`).
   - Reporta dos referencias superiores indispensables:
     - **Cota teórica del espacio (`max_theoretical_token_entropy_bits`):** $H_{\max}(W) = d \cdot \log_2(10)$ (ej. $13.287712\text{ bits}$ para $d = 4$).
     - **Cota máxima muestral (`max_sample_entropy_bits`):** $H_{\max,\text{muestra}} = \min(\log_2 N, d \log_2 10)$. Cuando $N < 10^d$ (por ejemplo, $N = 100$ tokens de $4$ dígitos), la entropía empírica jamás puede superar $\log_2(100) \approx 6.643856\text{ bits}$. Reportar esta cota evita confundir un tamaño de muestra pequeño con un colapso del generador.
2. **Entropía global por dígito decimal y eficiencia normalizada ($\eta$):**
   - Evalúa los $N \cdot d$ dígitos concatenados sobre el alfabeto $\{0, \dots, 9\}$ (`digit_shannon_entropy_bits`) frente al máximo teórico $\log_2(10) \approx 3.321928\text{ bits/dígito}$, calculando la eficiencia entrópica normalizada $\eta = H(D) / \log_2(10) \in [0, 1]$ (`digit_efficiency`).
3. **Entropía posicional por columna ($D_1, \dots, D_d$) y frecuencias decimales:**
   - Calcula la entropía independiente de cada posición del código (`positional_entropy_bits`, útil para detectar truncamientos en el primer dígito o sesgos en bits menos significativos) y tabula los conteos absolutos (`digit_counts`) y frecuencias relativas (`digit_frequencies`) de `0` a `9`.

> **Advertencia metodológica (Seguridad Criptográfica vs. Entropía de Shannon):**
> Una eficiencia entrópica cercana al $100\%$ en la distribución de dígitos **no implica que el generador sea criptográficamente seguro**. Los PRNG estadísticos como `MT19937`, `XorShift128+`, `LCG` o `glibc TYPE_3` están diseñados precisamente para distribuir sus salidas de forma uniforme, pero carecen de resistencia a la predicción del siguiente bit (*next-bit test*): su función de transición es determinista e invertible, permitiendo al Módulo Predictor reconstruir su estado interno o recuperar su semilla a partir de unas pocas muestras observadas.

---

## 6. Guía de Instalación y Uso (CLI)

### Requisitos Previos

- **Python 3.10 o superior** (probado hasta Python 3.14).
- **Sin instalación obligatoria de paquetes:** El motor y los scripts CLI funcionan directamente con una instalación estándar de Python.
- *(Opcional)* Si se desea ejecutar las pruebas con `pytest` en lugar de `unittest`:
  ```bash
  python -m pip install -r requirements.txt
  ```

### Argumentos de [`main.py`](main.py)

| Flag Corto / Largo | Tipo | Valor por Defecto | Descripción |
| :--- | :--- | :--- | :--- |
| `-a`, `--algorithm` | `str` | `python_random_randint` | Estrategia PRNG: `python_random_randint`, `js_v8_math_random`, `java_util_random`, `dotnet_system_random`, `c_glibc_rand`. |
| `-n`, `--count` | `int` | `100` | Cantidad total de tokens OTP a emitir en el lote ($N > 0$). |
| `-d`, `--digits` | `int` | `4` | Longitud en dígitos decimales de cada OTP ($d > 0$; $d \le 9$ en `java_util_random`). |
| `-s`, `--seed` | `int` | `None` | Semilla entera fija (`seed_mode="fixed"`). Si se omite, toma `int(time.time())` (`seed_mode="unix_time"`). |
| `--csv-out` | `str` | `data/dataset_otp.csv` | Ruta relativa al proyecto para guardar el archivo CSV exportado. |
| `--manifest-out` | `str` | `data/manifest.json` | Ruta relativa al proyecto para guardar el manifiesto JSON. |

### Argumentos de [`evaluate_entropy.py`](evaluate_entropy.py)

| Flag Corto / Largo | Tipo | Valor por Defecto | Descripción |
| :--- | :--- | :--- | :--- |
| `-c`, `--csv` | `str` | `data/dataset_otp.csv` | Ruta (relativa o absoluta) a un archivo CSV existente con columna `otp`. |

### Ejemplos de Ejecución

**PowerShell (Windows) / Bash (Linux y macOS):**

```bash
# 1. Ejecución por defecto (100 OTPs, 4 dígitos, python_random_randint, semilla = tiempo UNIX actual)
python main.py

# 2. Corridas reproducibles con semilla fija para cada uno de los 5 generadores implementados
python main.py --algorithm python_random_randint --count 100 --digits 4 --seed 12345
python main.py --algorithm js_v8_math_random     --count 100 --digits 4 --seed 12345
python main.py --algorithm java_util_random      --count 100 --digits 6 --seed 12345
python main.py --algorithm dotnet_system_random  --count 100 --digits 6 --seed 12345
python main.py --algorithm c_glibc_rand          --count 100 --digits 4 --seed 12345

# 3. Auditoría independiente de entropía sobre un dataset CSV ya generado (sin regenerar muestras)
python evaluate_entropy.py --csv data/dataset_otp.csv
```

### Ejemplo Real de Salida en Consola

```text
====================================================================
 REPORTE DE EVALUACION DE ENTROPIA Y DISTRIBUCION DE DIGITOS (OTP)
====================================================================
 Tamano de muestra (N)              : 100 tokens
 Longitud del token (d)             : 4 digitos
 Tokens unicos observados           : 99 / 100
--------------------------------------------------------------------
 METRICAS DE ENTROPIA DE SHANNON
--------------------------------------------------------------------
 Entropia del conjunto de OTPs      : 6.623856 bits
 Maximo alcanzable en muestra (log2N): 6.643856 bits
 Maximo teorico del espacio (10^d)  : 13.287712 bits
 Entropia global por digito (0-9)   : 3.309307 bits/digito
 Maximo teorico por digito (log2 10): 3.321928 bits/digito
 Eficiencia entropica de digitos    : 99.62 %
--------------------------------------------------------------------
 ENTROPIA POSICIONAL POR COLUMNA
--------------------------------------------------------------------
   Posicion D_1                     : 3.255722 bits
   Posicion D_2                     : 3.251267 bits
   Posicion D_3                     : 3.249272 bits
   Posicion D_4                     : 3.292625 bits
--------------------------------------------------------------------
 DISTRIBUCION DE FRECUENCIAS DE DIGITOS DECIMALES (Espacio = 10%)
--------------------------------------------------------------------
 Digito | Frecuencia Abs. | Frecuencia Rel. | Barra visual
--------------------------------------------------------------------
   0    |         36      |       9.00 %    | #########
   1    |         41      |      10.25 %    | ##########
   ...
   9    |         43      |      10.75 %    | ###########
====================================================================
 [OK] Algoritmo empleado : c_glibc_rand
 [OK] Semilla utilizada  : 12345 (visible para auditoria)
 [OK] Dataset exportado  : .../data/dataset_otp.csv
 [OK] Manifiesto JSON    : .../data/manifest.json
====================================================================
```

---

## 7. Validación y Suite de Pruebas

La suite [`tests/test_emulated_generators.py`](tests/test_emulated_generators.py) contiene **24 pruebas automatizadas** ejecutables directamente con la librería estándar:

```bash
# Ejecución con la biblioteca estándar de Python (recomendado, sin instalar paquetes)
python -m unittest discover -s tests -v

# Alternativa con pytest (si está instalado en el entorno)
python -m pytest -v
```

**Cobertura verificada por la suite:**
- **V8 `XorShift128Plus`:** Exactitud IEEE-754 a doble precisión sobre vectores conocidos, rechazo de estado nulo `(0, 0)` y comportamiento del modo `linear_bug`.
- **OpenJDK `JavaRandom`:** Vectores exactos en `next_int()`, `next_int(1_000_000)`, compensación de signo de 64 bits en `next_long()` cuando la palabra inferior es negativa, descarte de los 16 bits superiores de la semilla y validación de cota `digits <= 9`.
- **.NET `DotNetCompatRandom`:** Vectores exactos validados contra `[System.Random]` real de .NET (`seed = 0`, `12345`, `1765149200`), colisión de signo `+12345 == -12345` y equivalencia en el borde `Int32.MinValue == Int32.MaxValue`.
- **GNU `libc` `GlibcRand`:** Vectores de referencia para `seed = 1`, `12345`, `0x80000000` (verificación de división truncada hacia cero en Schrage), `1765149200` y colapso `srand(0) == srand(1)`.
- **Integración, reproducibilidad y AST:** Aislamiento de estado entre instancias simultáneas, preservación de ceros a la izquierda para $d \in \{4, 6, 8\}$, reproducibilidad completa del modo `unix_time`, verificación del digest `dataset_sha256` e inspección estática AST que prohíbe importar `random`, `secrets` o `numpy` en los 4 emuladores.

---

## 8. Hoja de Ruta (Siguiente Iteración)

Siguiendo el desarrollo incremental del Trabajo de Integración Curricular, las siguientes capacidades están planificadas para incorporarse sobre la arquitectura actual en la próxima iteración (y **no** forman parte del código operativo de este corte):

- [ ] **Línea base segura con CSPRNG:** Estrategia de control basada en `secrets.randbelow(10**d)` con muestreo por rechazo libre de sesgo modular.
- [ ] **Derivación determinista TOTP (RFC 6238):** Estrategia determinista basada en tiempo validada contra los vectores oficiales de prueba del Apéndice B de RFC 6238 (y evaluación de HOTP RFC 4226 como extensión opcional).
- [ ] **Escenarios dedicados de degradación aritmética:** Inyección explícita de sesgo modular severo (p. ej., reducción desde registros de 15 bits) y truncamiento deliberado de ceros a la izquierda en el rango $[10^{d-1}, 10^d - 1]$, escalando corridas sistemáticas a $4$, $6$ y $8$ dígitos.
- [ ] **Batería formal de contrastes de hipótesis estadística ($\alpha = 0.01$):** Implementación de la prueba de bondad de ajuste Chi-cuadrado ($\chi^2$) sobre dígitos decimales y de las pruebas binarias de Frecuencias Monobit y de Rachas (*Runs Test*) de **NIST SP 800-22** sobre flujos concatenados de $n \ge 10^5\text{ bits}$.
- [ ] **Esquema tabular extendido multiescenario:** Consolidación de la tupla unificada de 10 atributos por registro para experimentos comparativos mixtos y factor temporal $T_i$ de TOTP.

---

## 9. Aviso de Uso Ético y Académico

Este software ha sido desarrollado **exclusivamente con fines de investigación académica, docencia universitaria y evaluación experimental controlada** sobre conjuntos de datos sintéticos dentro de la Facultad de Ingeniería de Sistemas de la **Escuela Politécnica Nacional (EPN)**.

- Todos los generadores implementados en este corte modelan **debilidades criptográficas deliberadas (CWE-330)** con el propósito de estudiar su predictibilidad y auditar métricas de entropía.
- **Nunca utilice `random`, `Math.random()`, `java.util.Random`, `System.Random` ni `rand()` para generar contraseñas, tokens OTP, identificadores de sesión o claves criptográficas en sistemas reales.** En entornos de producción deben emplearse exclusivamente generadores criptográficamente seguros provistos por el sistema operativo (`secrets` en Python, `crypto.randomInt` en Node.js, `java.security.SecureRandom` en Java, `RandomNumberGenerator` en .NET o `getrandom()` / `/dev/urandom` en C/Linux).
