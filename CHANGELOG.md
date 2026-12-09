# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added
- FUZZ tab: a field fuzzer. Builds a baseline sample message from an Avro schema (reusing the Randomizer's schema selection and generation), shown as editable JSON. Mark fields with `<<FUZZ>>` or fuzz every primitive field; feed payloads from a text file (one per line) with three assignment strategies (same value in all fields / sequential across fields / random per field); control the send delay and an optional message limit. A live status indicator shows state, messages sent, elapsed time and errors, and every action is recorded through the LOGS tab. Non-string fields coerce text payloads to their type, falling back to sending the raw value (an intentional type-mismatch fuzz) which is logged.
- LOGS tab: record every message read or sent into a log file. Choose a folder (the file name `franzcat-<date>-<time>.log` is generated), then START / STOP logging; RESET clears the output window and continues in a new file. Each entry holds timestamp, mode (`READ` / `WRITE`), broker hostname, topic name and message content.

## [1.02] - 2026-10-22

### Added
- Environments: pick a predefined connection (Schema Registry URL, broker, mTLS, certificate paths, default topic/group) from the new Environment selector, or keep typing values yourself with `(custom)`. Definitions are JSON files in `./profiles`.
- The selected environment is re-applied on start; with `(custom)` the last entered values are restored.

## [1.01] - 2026-10-22

### Added
- Persistent settings: form values, theme and window geometry are saved to `settings.json` and restored on restart (#3).
- Installation instructions in the README (#4).

### Changed
- Application version is now defined in one place (`APP_VERSION`).

## [1.0]

### Added
- Initial release: Schema Registry loading, Avro payload randomizer, topic reading and writing, (m)TLS support.

### Fixed
- Schema panel is re-rendered after switching theme (#1).
