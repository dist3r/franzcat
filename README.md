# 🐱 FranzCat

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT) ![AI Assisted Development](https://img.shields.io/badge/AI-Assisted%20hubcopilot&logoColor=white) 

![Claude Code](https://img.shields.io/badge/Claude%20Code-%23D97757.svg?style=for-the-badge&logo=claudecode&logoColor=white)  ![Python](https://img.shields.io/badge/python-%233670A0.svg?style=for-the-badge&logo=python&logoColor=ffdd54)

Kafka testing tool for developers, QA engineers, SREs, platform engineers, and security testers.

FranzCat provides a desktop interface for interacting with Kafka brokers and Confluent Schema Registry. It supports Avro schemas, payload generation, Kafka topics read and write operations, and mTLS connectivity.

See the [Changelog](CHANGELOG.md) for recent changes.

---

# Installation

## Requirements
 - Python 3.10 or newer
 - Network access to a Kafka broker (and optionally a Confluent Schema Registry)

## Setup

1. Clone the repository:

   ```bash
   git clone https://github.com/s0shell/franzcat.git
   cd franzcat
   ```

2. Create and activate a virtual environment (recommended):

   ```bash
   python3 -m venv .venv
   source .venv/bin/activate        # Windows: .venv\Scripts\activate
   ```

3. Install the dependencies:

   ```bash
   pip install -r requirements.txt
   ```

4. Run the application:

   ```bash
   python main.py
   ```

## Dependencies

| Package | Purpose |
|---|---|
| PyQt6 | Desktop UI |
| confluent-kafka | Kafka producer/consumer |
| fastavro | Avro schema parsing and payload encoding |
| requests, urllib3 | Schema Registry (HTTP/mTLS) communication |

## Settings

Form values (URLs, brokers, topics, certificate paths, checkboxes, theme, window size) are saved automatically to `settings.json` in the per-user config directory and restored on the next start:

The location is the OS-standard application config directory (Qt `AppConfigLocation`), for example `~/Library/Preferences/FranzCat/FranzCat/settings.json` on macOS. Linux and Windows use their respective standard config directories (typically under `~/.config` and `%LOCALAPPDATA%`).

Set the `FRANZCAT_CONFIG` environment variable to use a different file. The key passphrase and message payloads are intentionally **not** stored.

## Environments

An environment is a predefined connection (Schema Registry URL, broker address, mTLS options, certificate paths, default topic and consumer group). Pick one from the **Environment** selector at the top of the window, or leave it on `(custom)` and type values yourself. Fields stay editable after an environment is applied; a `modified` marker shows when they differ from the file.

Environments are JSON files in the `profiles/` folder next to the application (use **OPEN FOLDER** in the app), one file per environment. See [`profiles/example.json.sample`](profiles/example.json.sample); copy it to `profiles/<name>.json` and edit. Every section is optional, `~` and `$ENV_VARS` in certificate paths are expanded, and secrets such as the key passphrase are not supported. Click **RELOAD** after editing a file. Your own `profiles/*.json` files are git-ignored, so company-specific data stays out of the repository.

On start the last selected environment is applied again; if `(custom)` was selected, the values from your last session are restored instead.

## Message log

The **LOGS** tab records every message received in the **READ** tab and every message delivered by the **SEND** tab to a log file.

1. Enter a **Log Folder** (**BROWSE** opens a folder picker; the folder is created if it does not exist). Only the folder is needed: the file name is generated from the current time, e.g. `franzcat-20261204-101532.log`. An existing file is never overwritten or appended to.
2. **START** opens a new file and begins logging, **STOP** closes it. The output window keeps its content.
3. **RESET** clears the output window and continues logging into a new file.

Each entry is one line, `timestamp | mode | hostname | topic | content`:

```
2026-12-04T10:15:32.123+01:00 | READ  | kafka1.example.com | orders | {"id":1,"name":"x"}
2026-12-04T10:15:35.870+01:00 | WRITE | kafka1.example.com | orders-out | {"id":2,"name":"y"}
```

- `mode` is `READ`, `WRITE` or `FUZZ`. `hostname` is the host of the broker (the **Broker** field, ports removed; several bootstrap servers are comma-separated).
- A `WRITE` / `FUZZ` entry is made when the broker acknowledges the message; failed deliveries are not logged as messages (they are noted as events — see below).
- `content` of an Avro message is the record decoded with the loaded schema, as compact JSON (not when **Ignore schema** is checked). Other text is logged exactly as it was received or sent, and binary data as `<binary N bytes> <hex>`. Line breaks inside the content are written as `\n`, so an entry is always a single line.
- The **FUZZ** tab also writes *event* lines, `timestamp | EVENT | level | source | text`, for run start/stop, per-message field→payload mappings, send results and type-coercion bypasses.
- Only messages that arrive while logging is started are recorded. The window shows the most recent 5000 entries; the file contains all of them.

## Field fuzzer

The **FUZZ** tab sends a stream of messages whose fields are filled from a payload file, to probe how consumers handle unexpected input. It reuses the Randomizer: it builds a baseline sample message from an Avro schema and shows it as **editable JSON** (the schema itself is kept internally, never shown).

1. **LOAD FROM SCHEMA TAB** uses the schema fetched in the **SCHEMA** tab; **PASTE SCHEMA…** takes a schema you paste and generates the sample the same way.
2. Edit the sample's **values** (never its structure). To target specific fields, set their value to the marker `<<FUZZ>>` — on a field of any type, including numbers.
3. **Target**: *Fuzz all fields* (every primitive leaf, descending into nested records but not array/map elements) or *Fuzz marked fields only* (the `<<FUZZ>>` fields).
4. **Payload File**: a plain-text file, one payload per line (empty lines skipped).
5. **Strategy**: *Same payload in all fields*, *Sequential across fields*, or *Random per field*.
6. Set a **Delay (ms)** and an optional **Max messages** limit, then **START FUZZING** / **STOP FUZZING**. The status line shows state (Idle / Running / Stopping / Stopped / Completed / Error), messages sent (`X / N`), elapsed time and error count (hover for the last error).

Before a run starts, the sample must be valid JSON that still matches the schema structure, marked mode must have at least one marker, and the payload file must exist with at least one line. Where a text payload cannot be coerced to a non-string field's type, the raw value is sent anyway (an intentional type-mismatch fuzz) and logged as a bypass. Fuzzer actions are recorded through the **LOGS** tab, so start logging there to keep a record of a run.

---

# Features

## Schema Registry
 - Load schema by ID
 - Schema preview
 - Supports (m)TLS connections

## Paload Generation
 - Avro payload randomizer
 - Automatic generation based on loaded schema

## Topic Reading
 - Read from earliest/specific/latest offset
 - Message navigation
 - Raw payload inspection
 - Hex / Base64 view

## Topic Writing
 - Publish generated payloads
 - Manual JSON publishing
 - Raw payload mode

## Field Fuzzing
 - Target marked fields or every primitive field
 - Payloads from a file, with same / sequential / random assignment
 - Adjustable rate, optional message limit, live status
 - Type-mismatch fuzzing with coercion bypass, fully logged

## Message Logging
 - Log messages read and sent to a file
 - Timestamp, mode, hostname, topic and content per entry

## Security
 - (m)TLS support
 - CA verification controls

 ---
 # Screenshots

 ![](docs/screenshots/1.png)
 ![](docs/screenshots/2.png)
 ![](docs/screenshots/3.png)
 ![](docs/screenshots/4.png)