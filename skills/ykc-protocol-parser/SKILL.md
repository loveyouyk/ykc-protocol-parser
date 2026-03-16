---
name: ykc-protocol-parser
description: >-
  Parse YunKuaiChong (云快充) EV charging protocol V1.6 hex messages into
  structured field-level tables with business descriptions. Use when user
  provides hex strings from charging pile TCP communication, mentions 云快充
  protocol parsing, YKC protocol decoding, or asks to analyze charging pile
  messages like 0x01, 0x03, 0x13, 0x3B etc.
---

# 云快充协议 V1.6 报文解析 Skill

## Overview

Parse raw hex byte strings of the YunKuaiChong (YKC) EV charging protocol V1.6 into human-readable field tables. Covers 50+ frame types (fixed-length frames fully decoded; variable-length frames like offline card 0x44-0x48 decode repeating card data segments). Uses a **deterministic Python script** for byte-level parsing (BCD, BIN little-endian, CP56Time2a, CRC16 verification) — the agent only provides business interpretation on top of the structured JSON output.

> **Body-only mode**: If input lacks the `0x68` frame header, the script first matches frame type by body length. This is **heuristic** (not deterministic). If multiple frame types share the same body length, the script returns an ambiguity error and requires explicit `--frame-type 0xXX`. In body-only mode, output shows `crc_ok: "N/A"` since no CRC is available.

## Workflow

### Step 1: Run the Parser Script

Execute the parsing script with the user's hex string. The script handles ALL deterministic operations: hex normalization, frame header parsing, field extraction, type conversion, CRC verification, and enum lookups. The script is located at `scripts/parse_ykc.py` relative to this skill file.

```bash
# Linux / macOS / Windows (python in PATH)
python3 "<skill_root>/scripts/parse_ykc.py" "<hex_string>"

# Windows fallback (if only py launcher available)
py -3 "<skill_root>/scripts/parse_ykc.py" "<hex_string>"

# Body-only input with explicit frame type (required if ambiguous)
python3 "<skill_root>/scripts/parse_ykc.py" --frame-type 0x3B "<body_hex>"
```

> **Note for agent**: Replace `<skill_root>` with the actual directory containing this `SKILL.md` file. In Cursor, the skill directory is typically `<workspace>/.cursor/skills/ykc-protocol-parser`. Try `python3` first; if it fails on Windows, retry with `py -3` or `python`.

The script outputs structured JSON containing:
- `header`: frame type, name, direction, CRC verification result
- `fields[]`: each field with `name`, `raw_hex`, `value`, `display`, `type`, `length`
- `warnings[]`: any parsing anomalies
- `_auto_detect` (optional): when input lacks `0x68` header, the script auto-detects the frame type by matching body length to known frame definitions
- `candidates[]` (on ambiguity): possible frame types for body-only input
- `tail_unparsed_hex` (optional): bytes that do not belong to any complete frame in multi-frame streams

If the script fails (e.g., Python not available), fall back to manual parsing using the rules in [protocol-reference.md](protocol-reference.md) and the decoding rules below.

### Step 2: Format Output

Transform the JSON into the **three-section** output format:

#### Section A: Frame Summary
```
📦 帧类型: 0xXX - [frame_name]
📡 方向: [direction]
📏 数据长度: XX bytes
🔢 序列号: XXXX
🔒 加密: [encrypt]
✅ CRC校验: [通过/失败/N/A] (计算值: XXXX, 报文值: XXXX)
```

#### Section B: Message Body Field Table

Map each entry in `fields[]` to a table row. Use the `display` value as the primary decoded representation.

| # | 字段名称 | 原始HEX | 解码值 | 数据类型 | 长度 | 说明 |
|---|----------|---------|--------|----------|------|------|
| 1 | {name}   | {raw_hex} | {display} | {type} | {length}B | {business_desc} |

#### Section C: Business Interpretation

Provide 2-3 sentences of business context based on the decoded values. Reference:

| Frame Type | Key Business Logic |
|---|---|
| 0x01 Login | Charger connecting first time; check pile type, gun count, firmware version |
| 0x03 Heartbeat | Periodic liveness check; gun status normal/fault; respond with 0x04 within 3s |
| 0x13 Real-time Data | Active charging session: power = voltage × current; check SOC, temperature, faults |
| 0x3B Transaction | Complete charge record: verify time period amounts sum to total; check stop reason |
| 0x15-0x25 BMS | Battery management handshake/config/status during DC fast charging |
| 0x31-0x36 Operations | Start/stop charging commands and responses; check auth result and failure reason |
| 0x0A/0x58 Billing | Tariff model with 48 time periods; rates in 元/kWh at ×10⁻⁵ precision |

### Step 3: Anomaly Alerts

Flag these conditions when detected:
- CRC mismatch (`crc_ok: false`) → warn data corruption
- SOC > 100% or temperature > 100°C → sensor anomaly
- 硬件故障 bits active → list specific faults
- 停止原因 in 0x6A-0x90 range → abnormal termination, needs attention
- Voltage × Current power exceeds typical range (>250kW AC / >600kW DC) → verify

## Fallback: Manual Decoding Rules

If the script is unavailable, decode manually:

- **BCD**: Each byte = 2 decimal digits. `0x55 0x03` → `"5503"`. Read left-to-right.
- **BIN (LE)**: Little-endian. `0x7D 0x19` (2B) → `0x197D` = 6525. Apply scale/offset.
- **ASCII**: Direct byte-to-char. `0x56 0x34` → `"V4"`.
- **CP56Time2a** (7B): Bytes[0-1]=ms(LE), [2]=min(b0-5), [3]=hour(b0-4), [4]=day(b0-4), [5]=month(b0-3), [6]=year(b0-6)+2000.
- **CRC16**: Poly 0xA001 (CRC-16/MODBUS), init 0xFFFF, reflected. Range: seq_num through end of body. Frame stores [low_byte, high_byte].

## Frame Type Quick Reference

| Code | Name | Direction |
|------|------|-----------|
| 0x01 | 充电桩登录认证 | 桩→平台 |
| 0x02 | 登录认证应答 | 平台→桩 |
| 0x03 | 充电桩心跳包 | 桩→平台 |
| 0x04 | 心跳包应答 | 平台→桩 |
| 0x05 | 计费模型验证请求 | 桩→平台 |
| 0x06 | 计费模型验证请求应答 | 平台→桩 |
| 0x09 | 充电桩计费模型请求 | 桩→平台 |
| 0x0A | 计费模型请求应答 | 平台→桩 |
| 0x12 | 读取实时监测数据 | 平台→桩 |
| 0x13 | 上传实时监测数据 | 桩→平台 |
| 0x15 | 充电握手 | 桩→平台 |
| 0x17 | 参数配置 | 桩→平台 |
| 0x19 | 充电结束 | 桩→平台 |
| 0x1B | 错误报文 | 桩→平台 |
| 0x1D | 充电阶段BMS中止 | 桩→平台 |
| 0x21 | 充电阶段充电机中止 | 桩→平台 |
| 0x23 | BMS需求与充电机输出 | 桩→平台 |
| 0x25 | 充电过程BMS信息 | 桩→平台 |
| 0x31 | 充电桩主动申请启动充电 | 桩→平台 |
| 0x32 | 运营平台确认启动充电 | 平台→桩 |
| 0x33 | 远程启动充电命令回复 | 桩→平台 |
| 0x34 | 运营平台远程控制启机 | 平台→桩 |
| 0x35 | 远程停机命令回复 | 桩→平台 |
| 0x36 | 运营平台远程停机 | 平台→桩 |
| 0x3B | 交易记录 | 桩→平台 |
| 0x40 | 交易记录确认 | 平台→桩 |
| 0x41 | 余额更新应答 | 桩→平台 |
| 0x42 | 远程账户余额更新 | 平台→桩 |
| 0x51 | 充电桩工作参数设置应答 | 桩→平台 |
| 0x52 | 充电桩工作参数设置 | 平台→桩 |
| 0x55 | 对时设置应答 | 桩→平台 |
| 0x56 | 对时设置 | 平台→桩 |
| 0x57 | 计费模型应答 | 桩→平台 |
| 0x58 | 计费模型设置 | 平台→桩 |
| 0x61 | 地锁数据上送 | 桩→平台 |
| 0x62 | 遥控地锁升降命令 | 平台→桩 |
| 0x91 | 远程重启应答 | 桩→平台 |
| 0x92 | 远程重启 | 平台→桩 |
| 0x93 | 远程更新应答 | 桩→平台 |
| 0x94 | 远程更新 | 平台→桩 |
| 0xA1 | 并充充电申请 | 桩→平台 |
| 0xA2 | 并充启动确认 | 平台→桩 |
| 0xA3 | 并充启机回复 | 桩→平台 |
| 0xA4 | 并充远程启机 | 平台→桩 |

## Additional Resources

- Detailed field definitions: [protocol-reference.md](protocol-reference.md)
- Parsing examples: [examples.md](examples.md)
- Parser script: [scripts/parse_ykc.py](scripts/parse_ykc.py) — self-contained, zero dependencies, Python 3.6+
