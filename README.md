 # Multi-Algorithm Encryption & Decryption GUI

Professional, educational project that demonstrates multiple classic and modern
cryptographic algorithms through two interfaces: a Python/Tkinter graphical
interface and a C++ console engine. The implementation uses hand-written
algorithms (no external crypto libraries) for learning and demonstration
purposes.

## Repository Contents

- `security_project.py` — Python Tkinter GUI (primary user interface).
- `crypto_engine.cpp` — C++ implementation of the same algorithms (console).
- `crypto_engine.exe` — optional prebuilt C++ executable (not committed by default).
- `build_cpp.bat` — Windows batch script to compile `crypto_engine.cpp`.
- `run_cpp.bat` — Windows batch script to run the compiled engine.
- `security project 2026.pdf` — original project brief and requirements.

## Quick Start

Requirements:
- Python 3.x (for the GUI)
- A C++ toolchain (MSYS2 / MinGW-w64 or Visual Studio Build Tools) if you
  want to compile and use the C++ engine.

Run the Python GUI:

```powershell
python security_project.py
```

If `python` is not in `PATH` on this machine, run with an explicit interpreter:

```powershell
C:\Users\Ahmed\.cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe security_project.py
```

Optional: run the C++ engine (build then run). From PowerShell:

```powershell
.\build_cpp.bat
.\run_cpp.bat
```

If your environment cannot find a compiler, install MSYS2 / MinGW-w64 or
Visual Studio Build Tools and re-run `build_cpp.bat`.

## Supported Algorithms (GUI & Engine)

- Vigenère Cipher — classical polyalphabetic substitution.
- Vernam (one-time pad style) — requires key length == plaintext length.
- Playfair Cipher — digraph substitution for alphabetic text.
- DES-style 64-bit block cipher (educational, simplified) — expects 8-char key.
- AES-style 128-bit block cipher (educational, simplified) — expects 16-char key.
- RC4 stream cipher — simple stream cipher demonstration.
- RSA (educational) — small-prime demonstration using `p,q,e` key format.
- Hashes: MD5, SHA-1, SHA-256 — one-way digests (no decrypt available).

Notes:
- The Python implementation does not depend on external cryptography libraries —
  algorithms are implemented from first principles for learning.
- If `crypto_engine.exe` is present in the same folder as `security_project.py`,
  the Python GUI will offload heavy operations to the C++ engine automatically;
  otherwise the GUI uses the internal Python implementations.

## Usage Examples

Run the compiled engine directly (after building):

```powershell
.\crypto_engine.exe encrypt Vigenere HELLO KEY
.\crypto_engine.exe decrypt Vigenere RIJVS KEY
```

RSA key example (format `p,q,e`):

```text
3557,2579,65537
```

Key requirements (summary):
- Vernam: key must equal plaintext byte length.
- DES-style: 8-character key.
- AES-style: 16-character key.

Hash algorithms are one-way; the GUI will not enable a Decrypt action for
MD5, SHA-1, or SHA-256.

## Integration: Python GUI ↔ C++ Engine

- The GUI detects `crypto_engine.exe` at runtime and will execute it as a
  subprocess to perform algorithms when available. This provides a performance
  comparison between interpreted and compiled implementations.
- Keep `crypto_engine.exe` next to `security_project.py` to enable this mode.

## Development & Building

- To rebuild the C++ engine on Windows, run `build_cpp.bat`. This script is
  configured to use a common MinGW toolchain; adjust as needed for other
  compilers.
- The repository intentionally avoids linking against external crypto
  libraries so the implementation remains self-contained and educational.

## Security Considerations

This project is explicitly educational. Do NOT use these implementations for
real-world security or production systems — they are for demonstration only.

- Passwords or keys stored in `db` files or examples are not secure.
- The RSA implementation is for teaching and uses small primes; it is not
  secure for production use.
- Hash outputs are standard, but the overall system does not provide secure
  authentication, secure key management, or networked encryption protections.

## Troubleshooting

- If `build_cpp.bat` reports "no compiler found", install MSYS2 / MinGW-w64
  or Visual Studio Build Tools and re-run the script.
- If the GUI appears unresponsive when calling the C++ engine, ensure the
  executable has correct permissions and that the GUI is spawning subprocesses
  correctly on your platform.

## Contributing

Contributions are welcome. Suggested improvements:

- Tests for each algorithm to verify correctness across edge cases.
- A secure, production-ready backend using established crypto libraries if the
  intent is to harden this project for real use (not recommended in this repo).

Please open a pull request with descriptive tests and rationale.

## License

This repository is provided for educational purposes. Reuse and adaptation are
permitted; include attribution if you republish substantial portions.

