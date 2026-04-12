"""
CS2 Pattern Scanner (PE-based)
https://github.com/lukixploit/cs2-easy-dump
"""

import logging
import re
import struct
from typing import Optional, Dict, List, Tuple

import pefile

logger = logging.getLogger("cs2-dumper.scanner")


class PatternScanner:
    """
    Pattern scanner that mimics pelite's behavior from the Rust dumper.
    Parses PE files and scans only the .text (code) section.
    """

    def __init__(self, process):
        self.process = process
        self._pe_cache: Dict[str, Tuple[pefile.PE, bytes, int]] = {}

    def _get_pe(self, module_name: str) -> Optional[Tuple[pefile.PE, bytes, int]]:
        """Get parsed PE object and .text section bytes, cached."""
        if module_name in self._pe_cache:
            return self._pe_cache[module_name]

        module = self.process.get_module(module_name)
        if not module:
            logger.error(f"Module {module_name} not found")
            return None

        try:
            # Read the entire module from memory
            module_bytes = self.process.read_bytes(module.lpBaseOfDll, module.SizeOfImage)

            # Parse as PE
            pe = pefile.PE(data=module_bytes, fast_load=True)

            # Find .text section
            text_section = None
            for section in pe.sections:
                name = section.Name.decode('ascii', errors='ignore').strip('\x00')
                if name == '.text':
                    text_section = section
                    break

            if text_section is None:
                logger.error(f"No .text section found in {module_name}")
                return None

            # Get .text section data
            text_start = text_section.PointerToRawData
            text_end = text_start + text_section.SizeOfRawData
            text_bytes = module_bytes[text_start:text_end]

            # Virtual address of .text section
            text_virtual_address = text_section.VirtualAddress

            result = (pe, text_bytes, text_virtual_address)
            self._pe_cache[module_name] = result
            return result

        except Exception as e:
            logger.error(f"Failed to parse PE for {module_name}: {e}")
            return None

    def parse_pattern(self, pattern_str: str) -> Tuple[List[Optional[int]], int]:
        """
        Parse a pattern string in the Rust/pelite format.

        Supported syntax:
            "488905" - compact hex (no spaces)
            "u4" - 4 wildcard bytes
            "u1" - 1 wildcard byte
            "[4]" - 4 wildcard bytes
            "[8]" - 8 wildcard bytes
            "c3" - literal byte 0xC3 (not wildcard!)
            "cccccccccccccccc" - multiple 0xCC bytes
            "??" - 1 wildcard byte (legacy support)
            "?" - 1 wildcard byte (in some patterns like "488d4c24?")
            "${'}" - marker for RVA capture (handled separately)

        Returns:
            Tuple of (pattern_list, first_wildcard_index)
            pattern_list: List of byte values (None = wildcard)
            first_wildcard_index: Index of first wildcard for RVA capture
        """
        # Remove ${'} capture markers (they're metadata, not pattern bytes)
        pattern_str = pattern_str.replace("${'}", "")
        
        # Normalize: convert to lowercase and remove most spaces
        pattern_str = pattern_str.lower().strip()
        
        # Parse the pattern
        tokens = []
        i = 0
        s = pattern_str

        while i < len(s):
            # Skip spaces
            if s[i] == ' ':
                i += 1
                continue

            # Check for uN syntax (u4, u1, etc.) - wildcards
            if s[i] == 'u' and i + 1 < len(s) and s[i+1].isdigit():
                count = int(s[i+1])
                tokens.extend([None] * count)
                i += 2
                continue

            # Check for [N] syntax - wildcards
            if s[i] == '[':
                j = s.index(']', i)
                count = int(s[i+1:j])
                tokens.extend([None] * count)
                i = j + 1
                continue

            # Check for ?? wildcard (legacy)
            if s[i:i+2] == '??':
                tokens.append(None)
                i += 2
                continue

            # Check for ? single wildcard
            if s[i] == '?':
                tokens.append(None)
                i += 1
                continue

            # Parse hex byte (2 characters)
            if i + 1 < len(s):
                hex_str = s[i:i+2]
                # Check if it's valid hex
                try:
                    byte_val = int(hex_str, 16)
                    tokens.append(byte_val)
                    i += 2
                    continue
                except ValueError:
                    pass

            # Single hex digit (shouldn't happen normally)
            try:
                tokens.append(int(s[i], 16))
                i += 1
            except ValueError:
                # Skip invalid character
                i += 1

        # Find the first wildcard index
        first_wildcard_index = -1
        for idx, token in enumerate(tokens):
            if token is None:
                first_wildcard_index = idx
                break

        return tokens, first_wildcard_index

    def scan_module(self, module_name: str, pattern_str: str) -> Optional[int]:
        """
        Scan a module's .text section for a pattern.
        
        Returns:
            RVA (Relative Virtual Address) where the pattern was found,
            or None if not found.
        """
        result = self._get_pe(module_name)
        if result is None:
            return None

        pe, text_bytes, text_va = result

        # Parse the pattern
        pattern, first_wildcard_idx = self.parse_pattern(pattern_str)
        pattern_len = len(pattern)

        if pattern_len == 0:
            return None

        # Scan the .text section
        for i in range(len(text_bytes) - pattern_len + 1):
            match = True
            for j in range(pattern_len):
                if pattern[j] is None:
                    continue  # Wildcard
                if text_bytes[i + j] != pattern[j]:
                    match = False
                    break
            
            if match:
                # Calculate RVA
                # The RVA is the offset within .text + .text virtual address
                rva = i + text_va
                
                # If there's a wildcard, return the RVA of the wildcard position
                if first_wildcard_idx >= 0:
                    rva = i + first_wildcard_idx + text_va
                
                logger.debug(f"Pattern found in {module_name} at RVA 0x{rva:X}")
                return rva

        logger.warning(f"Pattern not found in {module_name}: {pattern_str}")
        return None

    def scan_and_resolve(self, module_name: str, pattern_str: str) -> Optional[int]:
        """
        Scan for a pattern and resolve the relative address at the wildcard position.

        This handles RIP-relative addressing patterns like "48 89 05 ?? ?? ?? ??" 
        where the wildcard position contains a 32-bit relative offset that needs to be resolved.
        
        In x86-64 RIP-relative addressing:
        - The instruction has the form: <opcode> <rel32>
        - The effective address = RIP + rel32
        - RIP points to the next instruction (current instruction address + instruction length)
        
        For "48 89 05 ?? ?? ?? ??":
        - 48 89 05 is the opcode (3 bytes)
        - ?? ?? ?? ?? is the rel32 offset (4 bytes)
        - Total instruction length = 7 bytes
        """
        result = self._get_pe(module_name)
        if result is None:
            return None

        pe, text_bytes, text_va = result

        # Parse the pattern
        pattern, first_wildcard_idx = self.parse_pattern(pattern_str)
        pattern_len = len(pattern)

        if pattern_len == 0 or first_wildcard_idx < 0:
            return self.scan_module(module_name, pattern_str)

        # Scan the .text section
        for i in range(len(text_bytes) - pattern_len + 1):
            match = True
            for j in range(pattern_len):
                if pattern[j] is None:
                    continue  # Wildcard
                if text_bytes[i + j] != pattern[j]:
                    match = False
                    break

            if match:
                # Found the pattern, now resolve the relative address
                # The wildcard position contains the 32-bit RIP-relative offset
                wildcard_offset_in_text = i + first_wildcard_idx

                # Read the 4-byte relative offset at the wildcard position
                if wildcard_offset_in_text + 4 > len(text_bytes):
                    continue

                rel_offset = struct.unpack('<i', text_bytes[wildcard_offset_in_text:wildcard_offset_in_text+4])[0]

                # Calculate the absolute RVA
                # For RIP-relative: effective_address = instruction_rva + instruction_length + rel_offset
                # The instruction starts at (text_va + i), and for "48 89 05 [rel32]" the length is 7
                instruction_rva = text_va + i
                instruction_length = first_wildcard_idx + 4  # Opcode bytes + 4-byte rel32
                resolved_rva = instruction_rva + instruction_length + rel_offset

                logger.debug(
                    f"Pattern found at text_offset=0x{i:X}, "
                    f"wildcard_at=0x{wildcard_offset_in_text:X}, "
                    f"rel_offset=0x{rel_offset:X}, "
                    f"resolved RVA=0x{resolved_rva:X}"
                )
                return resolved_rva

        logger.warning(f"Pattern not found in {module_name}: {pattern_str}")
        return None

    def clear_cache(self):
        """Clear the PE cache."""
        for pe, _, _ in self._pe_cache.values():
            pe.close()
        self._pe_cache.clear()