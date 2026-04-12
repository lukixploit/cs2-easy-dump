"""
CS2 Offsets Dumper
https://github.com/lukixploit/cs2-easy-dump
"""

import logging
from typing import Dict, Optional

from core.pattern_scanner import PatternScanner
from dumpers.patterns import ALL_PATTERNS, RESOLVE_PATTERNS, PATTERN_CALLBACKS

logger = logging.getLogger("cs2-dumper.offsets")


class OffsetsDumper:
    """Dumps offsets from CS2 modules using PE-based pattern scanning."""

    def __init__(self, process):
        self.process = process
        self.scanner = PatternScanner(process)

    def dump(self) -> Dict[str, Dict[str, int]]:
        """
        Dump all offsets from all modules.

        Returns:
            Dictionary mapping module_name -> {offset_name: rva}
        """
        result = {}

        for module_name, patterns in ALL_PATTERNS.items():
            module_offsets = self._dump_module(module_name, patterns)
            if module_offsets:
                result[module_name] = module_offsets

        return result

    def _dump_module(self, module_name: str, patterns: Dict[str, str]) -> Dict[str, int]:
        """Dump offsets for a single module."""
        result = {}
        resolve_list = RESOLVE_PATTERNS.get(module_name, [])
        callbacks = PATTERN_CALLBACKS.get(module_name, {})

        for name, pattern in patterns.items():
            needs_resolve = name in resolve_list

            if needs_resolve:
                rva = self.scanner.scan_and_resolve(module_name, pattern)
            else:
                rva = self.scanner.scan_module(module_name, pattern)

            if rva is not None:
                result[name] = rva
                logger.debug(f"Found {name} at RVA 0x{rva:X}")
                
                # Check if this pattern has a callback to find additional offsets
                if name in callbacks:
                    callback_info = callbacks[name]
                    callback_pattern = callback_info["pattern"]
                    target_offset = callback_info["target"]
                    
                    # Scan for the callback pattern relative to the found offset
                    callback_rva = self.scanner.scan_module(module_name, callback_pattern)
                    if callback_rva is not None:
                        # Calculate offset relative to the base pattern
                        relative_offset = callback_rva - rva
                        result[target_offset] = callback_rva
                        logger.debug(f"Found {target_offset} (via {name}) at RVA 0x{callback_rva:X}")
                    else:
                        logger.warning(f"Failed to find {target_offset} via {name}")
            else:
                logger.warning(f"Failed to find offset for {module_name}::{name}")

        return result

    def dump_single_module(self, module_name: str) -> Dict[str, int]:
        """Dump offsets for a specific module."""
        patterns = ALL_PATTERNS.get(module_name, {})
        if not patterns:
            logger.warning(f"No patterns defined for {module_name}")
            return {}
        return self._dump_module(module_name, patterns)