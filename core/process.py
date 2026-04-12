"""
CS2 Process Module
https://github.com/lukixploit/cs2-easy-dump
"""

import logging
from typing import Optional, List

import pymem
import pymem.process
import pymem.memory

logger = logging.getLogger("cs2-dumper.process")


class CS2Process:
    """Manages connection and memory reading with the CS2 process."""

    def __init__(self, process_name: str = "cs2.exe"):
        self.process_name = process_name
        self.pm: Optional[pymem.Pymem] = None
        self.process_id: Optional[int] = None
        self.modules: dict = {}

    def connect(self) -> None:
        """Connect to the CS2 process."""
        logger.debug(f"Attempting to attach to {self.process_name}...")
        self.pm = pymem.Pymem(self.process_name)
        self.process_id = self.pm.process_id
        logger.debug(f"Attached to {self.process_name} (PID: {self.process_id})")

        # Cache modules
        self._load_modules()

    def _load_modules(self) -> None:
        """Load and cache process modules."""
        logger.debug("Loading modules...")
        for module in pymem.process.enum_process_module(self.pm.process_handle):
            name = module.name.lower() if hasattr(module, 'name') else module.szModule.lower()
            self.modules[name] = module
        logger.debug(f"Loaded {len(self.modules)} modules")

    def get_module(self, module_name: str):
        """Get a module by name (case-insensitive)."""
        module_name = module_name.lower()
        if not module_name.endswith(".dll"):
            module_name += ".dll"

        if module_name in self.modules:
            return self.modules[module_name]
        return None

    def get_module_base(self, module_name: str) -> int:
        """Get the base address of a module."""
        module = self.get_module(module_name)
        if module:
            return module.lpBaseOfDll
        raise ValueError(f"Module {module_name} not found")

    def read_bytes(self, address: int, length: int) -> bytes:
        """Read bytes from memory."""
        return pymem.memory.read_bytes(self.pm.process_handle, address, length)

    def read_int(self, address: int) -> int:
        """Read a 32-bit integer from memory."""
        return pymem.memory.read_int(self.pm.process_handle, address)

    def read_uint(self, address: int) -> int:
        """Read an unsigned 32-bit integer from memory."""
        return pymem.memory.read_uint(self.pm.process_handle, address)

    def read_int64(self, address: int) -> int:
        """Read a 64-bit integer from memory."""
        return pymem.memory.read_longlong(self.pm.process_handle, address)

    def read_uint64(self, address: int) -> int:
        """Read an unsigned 64-bit integer from memory."""
        return pymem.memory.read_ulonglong(self.pm.process_handle, address)

    def read_float(self, address: int) -> float:
        """Read a float from memory."""
        return pymem.memory.read_float(self.pm.process_handle, address)

    def read_string(self, address: int, max_length: int = 256) -> str:
        """Read a string from memory."""
        try:
            return pymem.memory.read_string(self.pm.process_handle, address, max_length)
        except Exception:
            return ""

    def read_utf8_lossy(self, address: int, max_length: int = 256) -> str:
        try:
            data = self.read_bytes(address, max_length)
            null_pos = data.find(b'\x00')
            if null_pos != -1:
                data = data[:null_pos]
            return data.decode('utf-8', errors='replace')
        except Exception:
            return ""

    def read_chain(self, address: int, offsets: List[int]) -> int:
        """Read a pointer chain (address + offsets)."""
        current = address
        for offset in offsets:
            current = self.read_int64(current + offset)
        return current

    def scan_pattern(self, module_name: str, pattern: bytes, wildcards: bytes = b'') -> Optional[int]:
        """
        Scan a module for a byte pattern.
        
        Args:
            module_name: Name of the module to scan
            pattern: Byte pattern to search for
            wildcards: Bytes indicating wildcard positions (0x00 = wildcard)
            
        Returns:
            Address where pattern was found, or None
        """
        module = self.get_module(module_name)
        if not module:
            logger.error(f"Module {module_name} not found")
            return None

        # Read module memory
        try:
            memory = self.read_bytes(module.lpBaseOfDll, module.SizeOfImage)
        except Exception as e:
            logger.error(f"Failed to read {module_name} memory: {e}")
            return None

        # Search for pattern
        pattern_len = len(pattern)
        for i in range(len(memory) - pattern_len):
            match = True
            for j in range(pattern_len):
                if wildcards and j < len(wildcards) and wildcards[j] == 0:
                    continue  # Wildcard position
                if memory[i + j] != pattern[j]:
                    match = False
                    break
            if match:
                return module.lpBaseOfDll + i

        return None

    def close(self) -> None:
        """Close the process handle."""
        if self.pm:
            self.pm.close_process()
            logger.debug("Process handle closed")