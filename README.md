# CS2 Dumper - Python Edition

[![Python](https://img.shields.io/badge/python-3.8%2B-blue)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-windows-lightgrey)](#)

A powerful **external memory dumper** for Counter-Strike 2 that extracts game offsets, schemas, interfaces, and buttons **without requiring any modifications to the game**.

## 🎯 Features

### What It Dumps

- **🔧 Offsets** - Memory offsets for critical game structures (entities, game rules, view matrix, etc.)
- **📚 Schemas** - Class definitions with field names, types, and offsets from CS2's reflection system
- **🔌 Interfaces** - Source 2 engine interface registrations across all game modules
- **🎮 Buttons** - Input button definitions for game controls

### Output Formats

Generate files in multiple formats for easy integration:
- **JSON** - Universal format for any language
- **C++** - Header files with `constexpr` offsets
- **C#** - Static class with constants
- **Python** - Python module with offset definitions
- **Rust** - Rust source files

## 📦 Installation

### Prerequisites

- **Python 3.8+** installed
- **CS2 running** (must be in a match/main menu)
- **Windows OS** (CS2 is Windows-only)

### Setup

1. **Clone the repository:**
```bash
git clone https://github.com/lukixploit/cs2-easy-dump.git
cd cs2-dumper
```

2. **Install dependencies:**
```bash
pip install -r requirements.txt
```

**Required packages:**
- `pymem` - Windows process memory reading
- `pefile` - PE file parsing for export tables

## 🚀 Usage

### Quick Start

Make sure CS2 is running, then:

```bash
python main.py
```

That's it! The dumper will automatically:
1. Attach to the CS2 process
2. Scan memory for patterns
3. Extract offsets, schemas, interfaces, and buttons
4. Export results to the `output/` directory

### Command Line Options

```bash
# Basic usage (all dumpers, all formats)
python main.py

# Custom output directory
python main.py --output ./my-output

# Specific formats only
python main.py --format json cpp

# Dump only offsets
python main.py --only-offsets

# Dump only schemas
python main.py --only-schemas

# Verbose logging (for debugging)
python main.py -v

# Combine options
python main.py --only-offsets --only-interfaces --format json -v
```

### Full Help

```bash
python main.py --help
```

## 📂 Output Files

All generated files are saved to the `output/` directory (created automatically):

### Offset Files
- `offsets.json` - All offsets in JSON format
- `offsets.hpp` - C++ header file
- `offsets.cs` - C# static class
- `offsets.py` - Python module
- `offsets.rs` - Rust source file

### Schema Files (per module)
- `schemasystem_dll.json` - Schema classes and enums
- `client_dll.json` - Client-specific schemas
- Plus `.hpp`, `.cs`, `.py`, `.rs` variants

### Interface Files
- `interfaces.json` - All interface registrations
- Plus `.hpp`, `.cs`, `.py`, `.rs` variants

### Button Files
- `buttons.json` - Button definitions
- Plus format-specific variants

### Info File
- `info.json` - Metadata about the dump (timestamp, CS2 build, etc.)

## 🔍 How It Works

### Pattern Scanning (Like IDA/Ghidra, But Automated)

The dumper uses **byte pattern scanning** to find code locations in CS2's memory. Each pattern is a signature that matches specific instructions, even when CS2 updates change exact addresses.

**Example pattern:**
```python
"dwGlobalVars": "488915u4 488942"
```

This pattern means:
- `488915` - Literal bytes (the x86-64 `mov` instruction opcode)
- `u4` - 4 wildcard bytes (the RIP-relative offset, which changes per update)
- `488942` - More literal bytes (next instruction)

When CS2 updates, only the wildcard bytes change - the opcode stays the same, so the pattern still works!

### RIP-Relative Address Resolution

x86-64 uses RIP-relative addressing for data references. The dumper automatically resolves these:

```
Instruction: 48 89 05 [rel32]
                  ↓
Effective Address = RIP + rel32 + instruction_length
```

### Schema System Parsing

CS2 has a built-in **reflection system** (SchemaSystem) that stores class metadata:

```
SchemaSystem
  └─ type_scopes (UtlVector)
      └─ SchemaSystemTypeScope (one per DLL)
          ├─ class_bindings (UtlTsHash)
          │   └─ SchemaClassBinding
          │       ├─ name
          │       ├─ fields[]
          │       └─ base_classes
          └─ enum_bindings (UtlTsHash)
              └─ SchemaEnumBinding
                  ├─ name
                  └─ enumerators[]
```

The dumper reads this structure directly from memory to extract all class/enum definitions.

### Interface Registration

Source 2 modules export a `CreateInterface` function that maintains a linked list of registered interfaces:

```
CreateInterface
  └─ InterfaceReg* (list head)
      └─ InterfaceReg
          ├─ create_fn (function pointer)
          ├─ name (interface name string)
          └─ next (InterfaceReg*)
              └─ ...
```

The dumper traverses this linked list to extract all interface names and their addresses.

### Callback System

Some offsets are found as side-effects of scanning other patterns (matching the Rust pelite implementation):

```python
# When dwPrediction is found, scan for dwLocalPlayerPawn
"dwPrediction": {
    "callback": "find_local_player_pawn",
    "pattern": "4c39b6u4 74? 4488be",
    "target": "dwLocalPlayerPawn",
}
```

## 🛠️ Pattern Syntax

The dumper uses **Rust pelite-compatible** pattern syntax:

| Syntax | Meaning | Example |
|--------|---------|---------|
| `488905` | Literal bytes (no spaces) | `488905` = `0x48, 0x89, 0x05` |
| `u4` | 4 wildcard bytes | `8b81u4` = `0x8B, 0x81, ?, ?, ?, ?` |
| `u1` | 1 wildcard byte | `488d7eu1` = `0x48, 0x8D, 0x7E, ?` |
| `[N]` | N wildcard bytes | `[8]` = 8 wildcards |
| `c3` | Literal 0xC3 byte | `c3` = RET instruction |
| `cccccc` | Multiple 0xCC bytes | `cccccccccccccccc` = 16 × INT3 |
| `?` | Single wildcard | `488d4c24?` |
| `${'} ` | RVA capture marker | `488905${'} ` |

**Important:**
- Patterns are **case-insensitive** (`48` = `48`)
- Spaces are **optional** (used for readability)
- `${'} ` is metadata, removed before scanning

## 📊 Example Output

### offsets.json
```json
{
  "client.dll": {
    "dwCSGOInput": 36826928,
    "dwEntityList": 38485608,
    "dwLocalPlayerPawn": 11818357,
    "dwViewMatrix": 36784912
  },
  "engine2.dll": {
    "dwBuildNumber": 6353172,
    "dwNetworkGameClient": 9478608
  }
}
```

### offsets.hpp
```cpp
#pragma once

namespace offsets {
    namespace client_dll {
        constexpr std::uintptr_t dwCSGOInput = 0x231EF30;
        constexpr std::uintptr_t dwEntityList = 0x24B3E68;
        constexpr std::uintptr_t dwLocalPlayerPawn = 0xB45575;
        constexpr std::uintptr_t dwViewMatrix = 0x2314B10;
    }

    namespace engine2_dll {
        constexpr std::uintptr_t dwBuildNumber = 0x60F114;
        constexpr std::uintptr_t dwNetworkGameClient = 0x90A1D0;
    }
}
```

### schemasystem_dll.json
```json
{
  "schemasystem.dll": {
    "classes": {
      "C_BasePlayerController": {
        "fields": {
          "m_iszPlayerName": 1456,
          "m_iConnected": 1448,
          "m_hPawn": 1420
        },
        "metadata": ["MNetworkExcludeByUserGroup"],
        "parent": "C_BaseEntity"
      }
    },
    "enums": {
      "fieldtype_t": {
        "alignment": 1,
        "members": {
          "FIELD_FLOAT32": 1,
          "FIELD_STRING": 2,
          "FIELD_INTEGER": 5
        }
      }
    }
  }
}
```

## 🔧 Troubleshooting

### "Failed to connect to cs2.exe"
- **Problem:** CS2 is not running or process name is different
- **Solution:** Make sure CS2 is running in a match or main menu

### "Pattern not found" warnings
- **Problem:** CS2 update changed the patterns
- **Solution:** Patterns need to be updated. Check the Rust version for latest patterns

### "Invalid type scope count"
- **Problem:** SchemaSystem address is incorrect
- **Solution:** This can happen if CS2 memory layout changed. Try running again

### Permission errors
- **Problem:** Insufficient privileges to read CS2 memory
- **Solution:** Run the dumper as Administrator

## 📝 Architecture

### Project Structure

```
cs2-dumper/
├── main.py                    # Entry point
├── core/
│   ├── process.py             # Process/memory operations
│   └── pattern_scanner.py     # PE-based pattern scanning
├── dumpers/
│   ├── patterns.py            # Byte pattern definitions
│   ├── offsets_dumper.py      # Offset extraction
│   ├── schema_dumper.py       # Schema class/enum extraction
│   ├── interfaces_dumper.py   # Interface extraction
│   └── buttons_dumper.py      # Button extraction
├── exporters/
│   ├── json_exporter.py       # JSON output
│   ├── cpp_exporter.py        # C++ header output
│   ├── csharp_exporter.py     # C# output
│   └── python_exporter.py     # Python output
└── output/                    # Generated files
```

### How It Differs From the Rust Version

This Python version is a **port** of the original Rust dumper ([cs2-dumper](https://github.com/ekknod/cs2-dumper)), with some differences:

| Feature | Rust Version | Python Version |
|---------|--------------|----------------|
| Memory Access | memflow (kernel driver) | pymem (user-mode) |
| Pattern Engine | pelite (native) | pefile (Python) |
| Speed | ⚡ Very fast | 🐢 Slower (Python overhead) |
| Setup | Requires Rust toolchain | Just `pip install` |
| Schemas | ✅ Full support | ⚠️ Partial (WIP) |
| Interfaces | ✅ Full support | ⚠️ Partial (WIP) |

**Use this Python version if:**
- ✅ You want easy setup without Rust toolchain
- ✅ You're comfortable with Python
- ✅ You mainly need offsets (most reliable)

**Use the Rust version if:**
- ✅ You need schemas and interfaces working perfectly
- ✅ You want maximum performance
- ✅ You have Rust installed

## ⚠️ Disclaimer

**This tool is for educational purposes only.**

- This is an **external memory reader** - it does NOT inject code into CS2
- It reads publicly available memory structures (patterns, schemas, interfaces)
- **No guarantees** - use at your own risk
- This tool does **not bypass** VAC or any anti-cheat systems
- Always follow Valve's Terms of Service

## 🤝 Contributing

Contributions are welcome! Please feel free to submit a Pull Request.

### Development Setup

```bash
# Clone the repository
git clone https://github.com/lukixploit/cs2-easy-dump.git
cd cs2-easy-dump

# Create virtual environment (recommended)
python -m venv venv
venv\Scripts\activate  # Windows
source venv/bin/activate  # Linux/Mac

# Install dependencies
pip install -r requirements.txt

# Run with verbose logging
python main.py -v
```

### Code Style

- Follow PEP 8 for Python code style
- Add type hints where possible
- Write docstrings for all public methods
- Keep functions focused and testable

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.


## 📞 Support

- **Issues:** Open a GitHub issue
- **Discussions:** Use GitHub Discussions
- **Documentation:** Check this README and inline docs

---

**Made with ❤️ for the CS2 modding community**
