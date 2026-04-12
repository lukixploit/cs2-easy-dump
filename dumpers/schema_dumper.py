"""
CS2 Schema Dumper
https://github.com/lukixploit/cs2-easy-dump
"""

import logging
import struct
from typing import Dict, List, Optional, Tuple

logger = logging.getLogger("cs2-dumper.schemas")


# Schema system pattern (matches Rust: "4c8d35${'} 0f2845")
SCHEMA_SYSTEM_PATTERN = "4c8d35u4 0f2845"


class SchemaClassField:
    """Represents a field in a schema class."""
    def __init__(self, name: str, type_name: str, offset: int):
        self.name = name
        self.type_name = type_name
        self.offset = offset

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "type_name": self.type_name,
            "offset": self.offset,
        }


class SchemaClass:
    """Represents a schema class."""
    def __init__(self, name: str, module_name: str, parent_name: Optional[str] = None):
        self.name = name
        self.module_name = module_name
        self.parent_name = parent_name
        self.fields: List[SchemaClassField] = []
        self.metadata: List[dict] = []

    def to_dict(self) -> dict:
        return {
            "fields": {f.name: f.offset for f in self.fields},
            "metadata": self.metadata,
            "parent": self.parent_name,
        }


class SchemaEnum:
    """Represents a schema enum."""
    def __init__(self, name: str, alignment: int = 4, size: int = 4):
        self.name = name
        self.alignment = alignment
        self.size = size
        self.members: List[Tuple[str, int]] = []

    def to_dict(self) -> dict:
        return {
            "alignment": self.alignment,
            "members": {name: value for name, value in self.members},
        }


class SchemaDumper:
    """Dumps schema information from CS2."""

    def __init__(self, process):
        self.process = process
        self.scanner = None  # Will be created lazily

    def _get_scanner(self):
        """Lazy import to avoid circular dependency."""
        if self.scanner is None:
            from core.pattern_scanner import PatternScanner
            self.scanner = PatternScanner(self.process)
        return self.scanner

    def dump(self) -> Dict[str, dict]:
        """
        Dump all schemas from CS2.

        Returns:
            Dictionary mapping module_name -> {"classes": {...}, "enums": {...}}
        """
        result = {}

        # Find schema system
        schema_system_addr = self._find_schema_system()
        if schema_system_addr is None:
            logger.error("Could not find SchemaSystem")
            return result

        logger.info(f"SchemaSystem found at 0x{schema_system_addr:X}")

        # Read type scopes from schema system
        type_scopes = self._read_type_scopes(schema_system_addr)

        for module_name, classes, enums in type_scopes:
            if classes or enums:
                result[module_name] = {
                    "classes": {c.name: c.to_dict() for c in classes},
                    "enums": {e.name: e.to_dict() for e in enums},
                }
                logger.debug(f"Module {module_name}: {len(classes)} classes, {len(enums)} enums")

        return result

    def _find_schema_system(self) -> Optional[int]:
        """Find the SchemaSystem address."""
        scanner = self._get_scanner()
        
        # Use scan_and_resolve to properly handle RIP-relative addressing
        # This matches Rust pelite's behavior with ${'}  capture
        rva = scanner.scan_and_resolve("schemasystem.dll", SCHEMA_SYSTEM_PATTERN)
        
        if rva is None:
            return None

        # The resolved RVA points directly to the SchemaSystem structure
        module_base = self.process.get_module_base("schemasystem.dll")
        schema_system_addr = module_base + rva

        logger.debug(f"SchemaSystem structure at absolute address: 0x{schema_system_addr:X}")

        return schema_system_addr

    def _read_type_scopes(self, schema_system_addr: int) -> List[Tuple[str, List[SchemaClass], List[SchemaEnum]]]:
        """Read type scopes from the schema system.

        SchemaSystem structure (from Rust schema_system.rs):
        - 0x0000: pad_0[0x190]
        - 0x0190: type_scopes (UtlVector<SchemaSystemTypeScope*>)
        - 0x01A0: pad_1[0xE0]
        - 0x0280: registration_count (i32)

        UtlVector structure:
        - 0x00: count (i32)
        - 0x04: pad[4]
        - 0x08: data pointer
        """
        result = []

        try:
            # Read registration count to validate
            reg_count_addr = schema_system_addr + 0x0280
            reg_count = self.process.read_int(reg_count_addr)
            logger.debug(f"Schema system registration count: {reg_count}")

            # Read type_scopes UtlVector at offset 0x190
            type_scopes_ptr = schema_system_addr + 0x190

            # Read UtlVector fields
            count = self.process.read_int(type_scopes_ptr)

            logger.debug(f"Type scope count: {count}")

            # Validate range
            if count <= 0 or count > 1000:
                logger.warning(f"Invalid type scope count: {count} (expected 1-1000)")
                return result

            # Read data pointer at offset 0x08
            scopes_array = self.process.read_int64(type_scopes_ptr + 0x08)

            if scopes_array == 0:
                logger.warning("Type scopes array is null")
                return result

            logger.debug(f"Type scopes array at 0x{scopes_array:X}")

            for i in range(count):
                try:
                    # Read pointer to SchemaSystemTypeScope
                    scope_addr = self.process.read_int64(scopes_array + i * 8)
                    if scope_addr == 0:
                        continue

                    # Read module name from type_scope.name[256] at offset 0x08
                    module_name = self.process.read_utf8_lossy(scope_addr + 0x08, 256)
                    if not module_name or len(module_name) > 256:
                        continue

                    # Read classes and enums from the type scope
                    classes = self._read_classes_from_scope(scope_addr)
                    enums = self._read_enums_from_scope(scope_addr)

                    if classes or enums:
                        dll_name = f"{module_name}.dll" if not module_name.endswith(".dll") else module_name
                        result.append((dll_name, classes, enums))

                except Exception as e:
                    logger.debug(f"Error reading type scope {i}: {e}")
                    continue

        except Exception as e:
            logger.error(f"Error reading type scopes: {e}")

        return result

    def _read_classes_from_scope(self, scope_addr: int) -> List[SchemaClass]:
        """Read classes from a type scope."""
        classes = []

        try:
            # Read class_bindings UtlTsHash at offset 0x560
            class_bindings_addr = scope_addr + 0x560
            classes = self._read_utl_ts_hash(class_bindings_addr, self._read_class_binding)
        except Exception as e:
            logger.debug(f"Error reading classes from scope: {e}")

        return classes

    def _read_enums_from_scope(self, scope_addr: int) -> List[SchemaEnum]:
        """Read enums from a type scope."""
        enums = []

        try:
            # Read enum_bindings UtlTsHash at offset 0x1DD0
            enum_bindings_addr = scope_addr + 0x1DD0
            enums = self._read_utl_ts_hash(enum_bindings_addr, self._read_enum_binding)
        except Exception as e:
            logger.debug(f"Error reading enums from scope: {e}")

        return enums

    def _read_utl_ts_hash(self, hash_addr: int, read_element_fn) -> List:
        """Read all elements from a UtlTsHash."""
        results = []

        try:
            # Buckets start at offset 0x60
            buckets_addr = hash_addr + 0x60

            # Iterate through all 256 buckets
            for bucket_idx in range(256):
                bucket_addr = buckets_addr + (bucket_idx * 0x18)

                # Read first_uncommitted pointer at offset 0x10 (allocated elements)
                first_uncommitted_ptr = self.process.read_int64(bucket_addr + 0x10)

                # Traverse linked list
                current = first_uncommitted_ptr
                visited = set()

                while current != 0 and current not in visited:
                    visited.add(current)

                    try:
                        # Read data pointer at offset 0x10
                        data_ptr = self.process.read_int64(current + 0x10)

                        if data_ptr != 0:
                            element = read_element_fn(data_ptr)
                            if element:
                                results.append(element)

                        # Read next pointer at offset 0x08
                        current = self.process.read_int64(current + 0x08)

                    except Exception as e:
                        logger.debug(f"Error reading hash element at 0x{current:X}: {e}")
                        break

        except Exception as e:
            logger.debug(f"Error reading UtlTsHash at 0x{hash_addr:X}: {e}")

        return results

    def _read_class_binding(self, binding_ptr: int) -> Optional[SchemaClass]:
        """Read a single class binding."""
        try:
            # Read class name pointer at offset 0x08
            name_ptr = self.process.read_int64(binding_ptr + 0x08)
            if name_ptr == 0:
                return None

            name = self.process.read_utf8_lossy(name_ptr, 128)
            if not name or len(name) > 200:
                return None

            # Read module name pointer at offset 0x10
            module_ptr = self.process.read_int64(binding_ptr + 0x10)
            module_name = ""
            if module_ptr:
                module_name = self.process.read_utf8_lossy(module_ptr, 128)

            # Check for parent class
            parent_name = None
            base_classes_ptr = self.process.read_int64(binding_ptr + 0x38)
            if base_classes_ptr and base_classes_ptr != binding_ptr:
                base_binding_ptr = self.process.read_int64(base_classes_ptr)
                if base_binding_ptr and base_binding_ptr != binding_ptr:
                    base_name_ptr = self.process.read_int64(base_binding_ptr + 0x08)
                    if base_name_ptr:
                        parent_name = self.process.read_utf8_lossy(base_name_ptr, 128)

            # Read fields
            fields = self._read_class_fields(binding_ptr)

            cls = SchemaClass(name, module_name or "unknown", parent_name)
            cls.fields = fields
            return cls

        except Exception as e:
            logger.debug(f"Error reading class binding at 0x{binding_ptr:X}: {e}")
            return None

    def _read_class_fields(self, binding_ptr: int) -> List[SchemaClassField]:
        """Read fields from a class binding."""
        fields = []

        try:
            # Read field_count (i16) at offset 0x1C
            field_count_bytes = self.process.read_bytes(binding_ptr + 0x1C, 2)
            if not field_count_bytes:
                return fields
            field_count = struct.unpack('<h', field_count_bytes)[0]

            if field_count <= 0 or field_count > 500:
                return fields

            # Read fields pointer at offset 0x28
            field_array = self.process.read_int64(binding_ptr + 0x28)
            if field_array == 0:
                return fields

            for i in range(min(field_count, 500)):
                try:
                    field_ptr = self.process.read_int64(field_array + i * 8)
                    if field_ptr == 0:
                        continue

                    field = self._read_field(field_ptr)
                    if field:
                        fields.append(field)

                except Exception as e:
                    logger.debug(f"Error reading field {i}: {e}")
                    continue

        except Exception as e:
            logger.debug(f"Error reading class fields at 0x{binding_ptr:X}: {e}")

        return fields

    def _read_field(self, field_ptr: int) -> Optional[SchemaClassField]:
        """Read a single class field."""
        try:
            # Field name pointer at offset 0x00
            name_ptr = self.process.read_int64(field_ptr + 0x00)
            name = self.process.read_utf8_lossy(name_ptr, 128) if name_ptr else "unknown"

            # Field type pointer at offset 0x08
            type_ptr = self.process.read_int64(field_ptr + 0x08)
            type_name = "unknown"
            if type_ptr:
                type_name_ptr = self.process.read_int64(type_ptr + 0x08)
                if type_name_ptr:
                    type_name = self.process.read_utf8_lossy(type_name_ptr, 128)

            # Field offset at offset 0x10
            offset = self.process.read_int(field_ptr + 0x10)

            type_name = type_name.replace(" ", "")

            return SchemaClassField(name, type_name, offset)

        except Exception as e:
            logger.debug(f"Error reading field at 0x{field_ptr:X}: {e}")
            return None

    def _read_enum_binding(self, binding_ptr: int) -> Optional[SchemaEnum]:
        """Read a single enum binding."""
        try:
            # Read name pointer at offset 0x08
            name_ptr = self.process.read_int64(binding_ptr + 0x08)
            name = self.process.read_utf8_lossy(name_ptr, 128) if name_ptr else ""

            if not name or len(name) > 200:
                return None

            # Read alignment at offset 0x19
            alignment = 4
            try:
                alignment_bytes = self.process.read_bytes(binding_ptr + 0x19, 1)
                if alignment_bytes:
                    alignment = struct.unpack('B', alignment_bytes)[0]
            except:
                pass

            # Read enum members
            members = self._read_enum_members(binding_ptr)

            return SchemaEnum(name, alignment, alignment)

        except Exception as e:
            logger.debug(f"Error reading enum binding at 0x{binding_ptr:X}: {e}")
            return None

    def _read_enum_members(self, binding_ptr: int) -> List[Tuple[str, int]]:
        """Read enum members."""
        members = []

        try:
            # Read enumerator_count (u16) at offset 0x1C
            enum_count_bytes = self.process.read_bytes(binding_ptr + 0x1C, 2)
            if not enum_count_bytes:
                return members
            member_count = struct.unpack('<H', enum_count_bytes)[0]

            if member_count <= 0 or member_count > 200:
                return members

            # Read enumerators pointer at offset 0x20
            member_array = self.process.read_int64(binding_ptr + 0x20)
            if member_array == 0:
                return members

            for i in range(min(member_count, 200)):
                try:
                    member_ptr = self.process.read_int64(member_array + i * 8)
                    if member_ptr == 0:
                        continue

                    # Read member name pointer at offset 0x08
                    name_ptr = self.process.read_int64(member_ptr + 0x08)
                    name = self.process.read_utf8_lossy(name_ptr, 128)

                    # Read member value at offset 0x10
                    value = self.process.read_int64(member_ptr + 0x10)

                    if name:
                        members.append((name, value))

                except Exception as e:
                    logger.debug(f"Error reading enum member {i}: {e}")
                    continue

        except Exception as e:
            logger.debug(f"Error reading enum members at 0x{binding_ptr:X}: {e}")

        return members
