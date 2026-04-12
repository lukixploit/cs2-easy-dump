"""
CS2 Buttons Dumper
https://github.com/lukixploit/cs2-easy-dump
"""

import logging
from typing import Dict, List

logger = logging.getLogger("cs2-dumper.buttons")

# Pattern to find button definitions
BUTTON_PATTERN = "48 8D 05 ?? ?? ?? ?? 48 C7 44 24 ?? ?? ?? ?? ??"


class ButtonDefinition:
    """Represents a button definition."""
    def __init__(self, name: str, address: int):
        self.name = name
        self.address = address

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "address": self.address,
        }


class ButtonsDumper:
    """Dumps button definitions from CS2."""

    def __init__(self, process):
        self.process = process

    def dump(self) -> List[dict]:
        """
        Dump all buttons from CS2.
        
        Returns:
            List of button definitions
        """
        buttons = []

        # Scan client.dll for button definitions
        try:
            buttons = self._scan_buttons()
        except Exception as e:
            logger.error(f"Failed to dump buttons: {e}")

        return [b.to_dict() for b in buttons]

    def _scan_buttons(self) -> List[ButtonDefinition]:
        """Scan for button definitions."""
        buttons = []

        # Known button names from CS2
        # These are typically exported as global variables
        known_buttons = [
            "attack",
            "attack2",
            "jump",
            "forward",
            "back",
            "use",
            "pause",
            "score",
            "left",
            "right",
            "moveleft",
            "moveright",
            "reload",
            "duck",
            "speed",
            "zoom",
            "crouch",
            "walk",
        ]

        # Simplified button scanning - full implementation would scan memory
        # for the actual button registration structures

        return buttons