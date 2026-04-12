"""
CS2 Interfaces Dumper
https://github.com/lukixploit/cs2-easy-dump
"""

import logging
import struct
from typing import Dict, List, Optional

logger = logging.getLogger("cs2-dumper.interfaces")


class InterfaceRegistration:
    """Represents an interface registration."""
    def __init__(self, name: str, address: int):
        self.name = name
        self.address = address

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "address": self.address,
        }


class InterfacesDumper:
    """Dumps interfaces from CS2 modules."""

    # Modules to scan for interfaces
    INTERFACE_MODULES = [
        "client.dll",
        "engine2.dll",
        "schemasystem.dll",
        "materialsystem2.dll",
        "panorama.dll",
        "resourcesystem.dll",
        "networksystem.dll",
        "soundsystem.dll",
        "vphysics2.dll",
        "steamnetworkingsockets.dll",
        "inputsystem.dll",
    ]

    def __init__(self, process):
        self.process = process

    def dump(self) -> Dict[str, List[dict]]:
        """
        Dump all interfaces from CS2 modules.

        Returns:
            Dictionary mapping module_name -> list of interface registrations
        """
        result = {}

        for module_name in self.INTERFACE_MODULES:
            try:
                interfaces = self._dump_module(module_name)
                if interfaces:
                    result[module_name] = interfaces
                    logger.debug(f"Found {len(interfaces)} interfaces in {module_name}")
            except Exception as e:
                logger.debug(f"Failed to dump interfaces from {module_name}: {e}")

        return result

    def _dump_module(self, module_name: str) -> List[dict]:
        """Dump interfaces from a single module."""
        interfaces = []

        module = self.process.get_module(module_name)
        if not module:
            logger.debug(f"Module {module_name} not found")
            return interfaces

        try:
            # Find CreateInterface export
            create_interface_rva = self._find_create_interface(module_name)
            if create_interface_rva is None:
                logger.debug(f"No CreateInterface export found in {module_name}")
                return interfaces

            # Resolve the CreateInterface function to get the interface list pointer
            module_base = self.process.get_module_base(module_name)
            create_interface_addr = module_base + create_interface_rva
            
            # Read the interface list head pointer
            # CreateInterface typically contains a RIP-relative reference to the interface list
            list_ptr_addr = self._resolve_rip_relative(create_interface_addr)
            if list_ptr_addr is None:
                return interfaces

            # Read the list head (first InterfaceReg pointer)
            list_head = self.process.read_int64(list_ptr_addr)
            if list_head == 0:
                return interfaces

            # Traverse the InterfaceReg linked list
            interfaces = self._read_interface_list(list_head, module_base, module_name)

        except Exception as e:
            logger.debug(f"Error dumping {module_name} interfaces: {e}")

        return [i.to_dict() for i in interfaces]

    def _find_create_interface(self, module_name: str) -> Optional[int]:
        """Find the CreateInterface export RVA."""
        try:
            module = self.process.get_module(module_name)
            if not module:
                return None

            # Parse the PE file to find CreateInterface export
            from core.pattern_scanner import PatternScanner
            scanner = PatternScanner(self.process)
            
            # Read module memory
            module_bytes = self.process.read_bytes(module.lpBaseOfDll, module.SizeOfImage)
            
            # Try to parse PE and check exports
            try:
                import pefile
                pe = pefile.PE(data=module_bytes, fast_load=True)
                
                # Check if CreateInterface is in the export table
                if hasattr(pe, 'DIRECTORY_ENTRY_EXPORT'):
                    for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
                        if exp.name and b'CreateInterface' in exp.name:
                            # Return the RVA of the export
                            pe.close()
                            return exp.address
                
                pe.close()
            except Exception:
                pass
            
            # Fallback: Try to find CreateInterface by pattern scanning
            # Common pattern for CreateInterface function prologue
            patterns = [
                "48 89 5C 24 08 48 89 74 24 10 57 48 83 EC 20",  # Common prologue
                "48 8B C4 48 89 58 08 48 89 70 10 55 41 54",    # Another common prologue
                "40 53 48 83 EC 20 48 8B D9",                    # Minimal prologue
            ]

            for pattern in patterns:
                rva = scanner.scan_module(module_name, pattern)
                if rva is not None:
                    return rva

            return None

        except Exception as e:
            logger.debug(f"Error finding CreateInterface in {module_name}: {e}")
            return None

    def _resolve_rip_relative(self, instruction_addr: int) -> Optional[int]:
        """Resolve a RIP-relative address at the given instruction.
        
        Scans forward from the instruction to find a RIP-relative LEA/MOV
        and returns the resolved absolute address.
        """
        try:
            # Read some bytes from the instruction to find RIP-relative pattern
            # Typically within the first 32 bytes of the function
            code = self.process.read_bytes(instruction_addr, 64)
            
            # Look for RIP-relative pattern: <opcode> <rel32>
            # Common opcodes: 48 8D (lea), 48 8B (mov), 48 89 (mov)
            for i in range(min(32, len(code) - 7)):
                # Check for common RIP-relative patterns
                if code[i:i+2] in [b'\x48\x8D', b'\x48\x8B', b'\x48\x89']:
                    # Check if next 4 bytes are a relative offset
                    rel_offset = struct.unpack('<i', code[i+2:i+6])[0]
                    
                    # Calculate absolute address
                    # RIP points to next instruction
                    instr_addr = instruction_addr + i
                    resolved_addr = instr_addr + 6 + rel_offset  # 2 (opcode) + 4 (rel32)
                    
                    return resolved_addr
            
            return None

        except Exception as e:
            logger.debug(f"Error resolving RIP-relative at 0x{instruction_addr:X}: {e}")
            return None

    def _read_interface_list(self, list_head: int, module_base: int, module_name: str) -> List['InterfaceRegistration']:
        """Read the InterfaceReg linked list.

        InterfaceReg structure (from Rust interface.rs):
        - 0x00: create_fn pointer (Pointer64<void>)
        - 0x08: name pointer (Pointer64<ReprCString>)
        - 0x10: next pointer (Pointer64<InterfaceReg>)
        """
        interfaces = []
        visited = set()

        current_reg_ptr = list_head

        while current_reg_ptr != 0 and current_reg_ptr not in visited:
            visited.add(current_reg_ptr)

            try:
                # Read name pointer at offset 0x08
                name_ptr = self.process.read_int64(current_reg_ptr + 0x08)
                if name_ptr == 0:
                    # Read next pointer at offset 0x10
                    next_ptr = self.process.read_int64(current_reg_ptr + 0x10)
                    current_reg_ptr = next_ptr
                    continue

                # Read interface name
                name = self.process.read_utf8_lossy(name_ptr, 128)
                if not name or len(name) > 200:
                    # Read next pointer at offset 0x10
                    next_ptr = self.process.read_int64(current_reg_ptr + 0x10)
                    current_reg_ptr = next_ptr
                    continue

                # Read create_fn pointer at offset 0x00
                create_fn = self.process.read_int64(current_reg_ptr + 0x00)

                # Read next pointer at offset 0x10
                next_ptr = self.process.read_int64(current_reg_ptr + 0x10)

                # Calculate RVA of the create function
                if create_fn >= module_base:
                    rva = create_fn - module_base
                else:
                    rva = create_fn

                interfaces.append(InterfaceRegistration(name, rva))

                current_reg_ptr = next_ptr

            except Exception as e:
                logger.debug(f"Error reading interface reg at 0x{current_reg_ptr:X}: {e}")
                break

        return interfaces