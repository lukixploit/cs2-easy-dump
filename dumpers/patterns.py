"""
CS2 Offset Patterns
https://github.com/lukixploit/cs2-easy-dump
"""

# Patterns for client.dll
# Based on: src/analysis/offsets.rs lines 74-101
CLIENT_DLL_PATTERNS = {
    "dwCSGOInput": "488905u4 0f57c0 0f1105",
    "dwEntityList": "48890du4 e9u4 cc",
    "dwGameEntitySystem": "488b1du4 48891du4 4c63b3",
    "dwGameEntitySystem_highestEntityIndex": "ff81u4 4885d2",
    "dwGameRules": "48891du4 ff15u4 84c0",
    "dwGlobalVars": "488915u4 488942",
    "dwGlowManager": "488b05u4 c3 cccccccccccccccc 8b41",
    "dwLocalPlayerController": "488b05u4 4189be",
    "dwPlantedC4": "488b15u4 41ffc0 488d4c24? 448905u4",
    "dwPrediction": "488d05u4 c3 cccccccccccccccc 405356 4154",
    "dwSensitivity": "488d0du8 660f6ecd",
    "dwSensitivity_sensitivity": "488d7eu1 480fbae0? 72? 85d2 490f4fff",
    "dwViewMatrix": "488d0du4 48c1e006",
    "dwViewRender": "488905u4 488bc8 4885c0",
    "dwWeaponC4": "488b15u4 488b5c24? ffc0 8905u4 488bc6 488934ea 80be",
}

# Patterns for engine2.dll
# Based on: src/analysis/offsets.rs lines 103-114
ENGINE2_DLL_PATTERNS = {
    "dwBuildNumber": "8905u4 488d0du4 ff15u4 488b0d",
    "dwNetworkGameClient": "48893du4 ff87",
    "dwNetworkGameClient_clientTickCount": "8b81u4 c3 cccccccccccccccccc 8b81u4 c3 cccccccccccccccccc 83b9",
    "dwNetworkGameClient_deltaTick": "4c8db7u4 4c897c24",
    "dwNetworkGameClient_isBackgroundMap": "0fb681u4 c3 cccccccccccccccc 0fb681u4 c3 cccccccccccccccc 4053",
    "dwNetworkGameClient_localPlayer": "428b94d3u4 5b 49ffe3 32c0 5b c3 cccccccccccccccc 4053",
    "dwNetworkGameClient_maxClients": "8b81u4 c3????????? 8b81u4 c3????????? 8b81",
    "dwNetworkGameClient_serverTickCount": "8b81u4 c3 cccccccccccccccccc 83b9",
    "dwNetworkGameClient_signOnState": "448b81u4 488d0d",
    "dwWindowHeight": "8b05u4 8903",
    "dwWindowWidth": "8b05u4 8907",
}

# Patterns for inputsystem.dll
# Based on: src/analysis/offsets.rs lines 116-117
INPUTSYSTEM_DLL_PATTERNS = {
    "dwInputSystem": "488905u4 33c0",
}

# Patterns for matchmaking.dll
# Based on: src/analysis/offsets.rs lines 119-120
MATCHMAKING_DLL_PATTERNS = {
    "dwGameTypes": "488d0du4 ff90",
}

# Patterns for soundsystem.dll
# Based on: src/analysis/offsets.rs lines 122-124
SOUNDSYSTEM_DLL_PATTERNS = {
    "dwSoundSystem": "488d05u4 c3 cccccccccccccccc 488915",
    "dwSoundSystem_engineViewData": "0f1147u1 0f104e? 0f118f",
}

# All modules and their patterns
ALL_PATTERNS = {
    "client.dll": CLIENT_DLL_PATTERNS,
    "engine2.dll": ENGINE2_DLL_PATTERNS,
    "inputsystem.dll": INPUTSYSTEM_DLL_PATTERNS,
    "matchmaking.dll": MATCHMAKING_DLL_PATTERNS,
    "soundsystem.dll": SOUNDSYSTEM_DLL_PATTERNS,
}

# Patterns that need scan_and_resolve (RIP-relative addressing)
# These are patterns with ${'} in the Rust version
RESOLVE_PATTERNS = {
    "client.dll": [
        "dwCSGOInput",
        "dwEntityList",
        "dwGameEntitySystem",
        "dwGameRules",
        "dwGlobalVars",
        "dwGlowManager",
        "dwLocalPlayerController",
        "dwPlantedC4",
        "dwPrediction",
        "dwSensitivity",
        "dwViewMatrix",
        "dwViewRender",
        "dwWeaponC4",
    ],
    "engine2.dll": [
        "dwBuildNumber",
        "dwNetworkGameClient",
        "dwWindowHeight",
        "dwWindowWidth",
    ],
    "inputsystem.dll": [
        "dwInputSystem",
    ],
    "matchmaking.dll": [
        "dwGameTypes",
    ],
    "soundsystem.dll": [
        "dwSoundSystem",
    ],
}

# Pattern callbacks/dependencies (from Rust)
# Some offsets are found as side-effects of scanning other patterns
PATTERN_CALLBACKS = {
    "client.dll": {
        "dwCSGOInput": {
            "callback": "find_view_angles",
            "pattern": "f2420f108428u4",
            "target": "dwViewAngles",
        },
        "dwPrediction": {
            "callback": "find_local_player_pawn",
            "pattern": "4c39b6u4 74? 4488be",
            "target": "dwLocalPlayerPawn",
        },
    },
}