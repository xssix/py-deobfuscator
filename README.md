# PY-DEOB

![Python](https://img.shields.io/badge/python-3.6+-blue.svg)
![License](https://img.shields.io/badge/license-MIT-green.svg)
![Status](https://img.shields.io/badge/status-active-success.svg)
![Maintained](https://img.shields.io/badge/maintained-yes-brightgreen.svg)

**Made with ♥ by xssix**

Advanced Python deobfuscator that loads obfuscated scripts into memory and captures the deobfuscated code during runtime execution. Works by hooking Python's built-in functions to intercept dynamically executed code.

## What It Does

Hooks into `compile()`, `exec()`, and `eval()` to capture code as it's being deobfuscated at runtime. Also performs static AST and bytecode analysis. Extracts encryption keys, passwords, tokens, and detects encoding methods (base64, zlib, marshal, etc.). 

## Usage

```bash
python pydeob.py <obfuscated_file.py>
```

Or drag and drop a file onto `pydeob.bat` (Windows).

## Requirements

Python 3.6+ (no external dependencies)

---

Made with love by **xssix**
