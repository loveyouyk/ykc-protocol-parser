# YunKuaiChong Protocol V1.6 Parser

A Cursor plugin that parses YunKuaiChong (云快充) EV charging protocol V1.6 hex messages into structured, human-readable field tables with business descriptions.

## Features

- **50+ frame types** fully supported (login, heartbeat, real-time data, BMS, transactions, billing, etc.)
- **Deterministic Python script** for byte-level parsing — no LLM guesswork for data decoding
- **Zero dependencies** — pure Python 3.6+, no pip install needed
- **CRC-16/MODBUS verification** with clear pass/fail indication
- **All data types** covered: BCD, BIN (little-endian), ASCII, CP56Time2a
- **Body-only mode** — auto-detects frame type when the 0x68 header is missing
- **Variable-length frames** — offline card data (0x44-0x48) with repeating card segments

## Usage

In Cursor Agent chat, provide a hex message and ask to parse it:

```
解析云快充报文：68A2C6CE003B2025041201000101...
```

Or invoke explicitly with `/ykc-protocol-parser`.

## Output Format

The skill produces three sections:

1. **Frame Summary** — frame type, direction, CRC verification status
2. **Field Table** — each field with raw hex, decoded value, data type, and length
3. **Business Interpretation** — domain context explaining what the message means

## Supported Frame Types

| Range | Category | Examples |
|-------|----------|---------|
| 0x01-0x06 | Login & Heartbeat | Charger authentication, heartbeat, billing model verification |
| 0x09-0x0A | Billing | Tariff model request/response with 48 time periods |
| 0x12-0x13 | Real-time Monitoring | Active charging data: voltage, current, SOC, faults |
| 0x15-0x25 | BMS Communication | DC fast-charge handshake, config, status, termination |
| 0x31-0x36 | Charge Operations | Start/stop charging, auth results |
| 0x3B-0x40 | Transaction Records | Complete charge records with time-of-use billing |
| 0x41-0x48 | Card Management | Balance updates, offline card sync/clear/query |
| 0x51-0x58 | Platform Settings | Work params, time sync, billing model config |
| 0x61-0x63 | Ground Lock | Lock status, remote lock control |
| 0x91-0x94 | Remote Maintenance | Restart, firmware update |
| 0xA1-0xA4 | Parallel Charging | Multi-gun parallel charge operations |

## Requirements

- Python 3.6+ (used by the parsing script)
- Cursor IDE with Agent mode

## License

MIT
