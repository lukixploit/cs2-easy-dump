#!/usr/bin/env python3
"""
CS2 Dumper - Python Edition
https://github.com/lukixploit/cs2-easy-dump
"""

import argparse
import logging
import sys
import time
from pathlib import Path

from core.process import CS2Process
from dumpers.offsets_dumper import OffsetsDumper
from dumpers.schema_dumper import SchemaDumper
from dumpers.interfaces_dumper import InterfacesDumper
from dumpers.buttons_dumper import ButtonsDumper
from exporters.json_exporter import JsonExporter
from exporters.cpp_exporter import CppExporter
from exporters.csharp_exporter import CSharpExporter
from exporters.python_exporter import PythonExporter

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger("cs2-dumper")


def parse_args():
    parser = argparse.ArgumentParser(
        description="CS2 Dumper - Extract offsets, schemas, and interfaces from CS2",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
    python main.py                          # Run with defaults
    python main.py --format json            # Only JSON output
    python main.py --format json cpp        # JSON and C++ output
    python main.py --output ./my-output     # Custom output directory
    python main.py --only-offsets           # Only dump offsets
    python main.py --only-schemas           # Only dump schemas
    python main.py -v                       # Verbose logging
        """,
    )

    parser.add_argument(
        "-p",
        "--process",
        default="cs2.exe",
        help="Process name to attach to (default: cs2.exe)",
    )
    parser.add_argument(
        "-o",
        "--output",
        default="./output",
        help="Output directory (default: ./output)",
    )
    parser.add_argument(
        "-f",
        "--format",
        nargs="+",
        default=["json", "cpp", "csharp", "python"],
        choices=["json", "cpp", "csharp", "python"],
        help="Output file formats (default: json cpp csharp python)",
    )
    parser.add_argument(
        "--only-offsets",
        action="store_true",
        help="Only dump offsets",
    )
    parser.add_argument(
        "--only-schemas",
        action="store_true",
        help="Only dump schemas/classes",
    )
    parser.add_argument(
        "--only-interfaces",
        action="store_true",
        help="Only dump interfaces",
    )
    parser.add_argument(
        "--only-buttons",
        action="store_true",
        help="Only dump buttons",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Enable verbose/debug logging",
    )

    return parser.parse_args()


def main():
    args = parse_args()

    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)
        logger.setLevel(logging.DEBUG)

    logger.info("=" * 60)
    logger.info("  CS2 Dumper - Python Edition")
    logger.info("  github.com/lukixploit/cs2-easy-dump")
    logger.info("=" * 60)

    dump_all = not (
        args.only_offsets or args.only_schemas or args.only_interfaces or args.only_buttons
    )

    output_path = Path(args.output)
    output_path.mkdir(parents=True, exist_ok=True)
    logger.info(f"Output directory: {output_path.absolute()}")

    try:
        process = CS2Process(args.process)
        process.connect()
        logger.info(f"Successfully connected to {args.process}")
    except Exception as e:
        logger.error(f"Failed to connect to {args.process}: {e}")
        logger.error("Make sure CS2 is running.")
        sys.exit(1)

    result = {
        "offsets": {},
        "schemas": {},
        "interfaces": {},
        "buttons": [],
    }

    start_time = time.time()

    try:
        if dump_all or args.only_offsets:
            logger.info("Dumping offsets...")
            offsets_dumper = OffsetsDumper(process)
            result["offsets"] = offsets_dumper.dump()
            total_offsets = sum(len(v) for v in result["offsets"].values())
            logger.info(f"  Found {total_offsets} offsets across {len(result['offsets'])} modules")

        if dump_all or args.only_schemas:
            logger.info("Dumping schemas...")
            schema_dumper = SchemaDumper(process)
            result["schemas"] = schema_dumper.dump()
            total_classes = sum(len(v.get("classes", [])) for v in result["schemas"].values())
            total_enums = sum(len(v.get("enums", [])) for v in result["schemas"].values())
            logger.info(f"  Found {total_classes} classes and {total_enums} enums")

        if dump_all or args.only_interfaces:
            logger.info("Dumping interfaces...")
            interfaces_dumper = InterfacesDumper(process)
            result["interfaces"] = interfaces_dumper.dump()
            total_interfaces = sum(len(v) for v in result["interfaces"].values())
            logger.info(f"  Found {total_interfaces} interfaces across {len(result['interfaces'])} modules")

        if dump_all or args.only_buttons:
            logger.info("Dumping buttons...")
            buttons_dumper = ButtonsDumper(process)
            result["buttons"] = buttons_dumper.dump()
            logger.info(f"  Found {len(result['buttons'])} buttons")

        elapsed = time.time() - start_time
        logger.info(f"Dump completed in {elapsed:.2f} seconds")
        logger.info("Exporting results...")

        exporters = {
            "json": JsonExporter,
            "cpp": CppExporter,
            "csharp": CSharpExporter,
            "python": PythonExporter,
        }

        for fmt in args.format:
            exporter_cls = exporters[fmt]
            exporter = exporter_cls(result, output_path)
            exporter.export()
            logger.info(f"  Exported {fmt} files to {output_path}")

        logger.info("=" * 60)
        logger.info("  Done! All files saved successfully.")
        logger.info("=" * 60)

    except Exception as e:
        logger.error(f"Error during dumping: {e}", exc_info=args.verbose)
        sys.exit(1)
    finally:
        process.close()


if __name__ == "__main__":
    main()