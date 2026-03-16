# 云快充协议报文解析示例

## Example 1: 上传实时监测数据 (0x13) — 完整帧

**Input hex:**
```
6840FB0000132026030400100102260316123842560020260304001001020302017D1960094900000000000000005A48010010003296000032960000F8C0000000007961
```

**Step 1: Run script**
```bash
python scripts/parse_ykc.py "6840FB00001320260304..."
```

**Script JSON output (key fields):**
```json
{
  "header": { "frame_type": "0x13", "frame_name": "上传实时监测数据", "crc_ok": true },
  "fields": [
    { "name": "桩编号", "display": "20260304001001" },
    { "name": "枪号", "display": "02" },
    { "name": "状态", "display": "充电" },
    { "name": "输出电压", "display": "652.5V" },
    { "name": "输出电流", "display": "240.0A" },
    { "name": "SOC", "display": "90%" },
    { "name": "充电度数", "display": "3.8450kWh" },
    { "name": "已充金额", "display": "4.9400元" },
    { "name": "硬件故障", "display": "无故障" }
  ]
}
```

**Step 2: Business interpretation**
桩20260304001001的2号枪正在大功率快充，652.5V×240.0A≈156.6kW。SOC 90%，已充3.85kWh/4.94元，无故障。

---

## Example 2: 充电阶段充电机中止 (0x21) — Bit位解码

**Input hex:**
```
68205024002120250412010002012511081008320082202504120100020104000000DA8C
```

**Script output (key fields):**
```json
{
  "header": { "frame_type": "0x21", "frame_name": "充电阶段充电机中止", "crc_ok": true },
  "fields": [
    { "name": "充电机中止充电原因", "display": "人工中止(b3-4)=1", "active_bits": ["人工中止(b3-4)=1"] },
    { "name": "充电机中止充电故障原因", "display": "无故障" },
    { "name": "充电机中止充电错误原因", "display": "无故障" }
  ]
}
```

**Business interpretation:** 人工停止充电，无故障无错误，正常停机操作。

---

## Example 3: 交易记录 (0x3B) — 完整帧含尖峰平谷

**Input hex:**
```
68A2C6CE003B202504120100010126031612375355982025041201000101A8DE250C30031A4871300D30031A9AF501008C820F008C820F0094EA130000000000000000000000000000000000F49601005826220058262200C6932300545F0100000000000000000000000000D6A8521F00BA51841F00E4A83100E4A83100597E37004C4A56413854414C585354313332303234053075300D30031A45000000000000000030BC
```

**Script output (key fields):**
```json
{
  "header": { "frame_type": "0x3B", "frame_name": "交易记录", "crc_ok": true },
  "fields": [
    { "name": "开始时间", "display": "2026-03-16 12:37:57.000" },
    { "name": "结束时间", "display": "2026-03-16 13:48:29.000" },
    { "name": "尖单价", "display": "1.28410元/kWh" },
    { "name": "尖电量", "display": "101.6460kWh" },
    { "name": "平单价", "display": "1.04180元/kWh" },
    { "name": "平电量", "display": "223.8040kWh" },
    { "name": "总电量", "display": "325.4500kWh" },
    { "name": "消费金额", "display": "363.6825元" },
    { "name": "VIN码", "display": "LJVA8TALXST132024" },
    { "name": "停止原因", "display": "正常结束-手动停止" }
  ]
}
```

**Business interpretation:** 充电70分钟，325.45kWh，363.68元。尖时段101.65kWh(130.52元)+平时段223.80kWh(233.16元)。VIN码启动，手动停止。

---

## Example 4: 交易记录 (0x3B) — 纯消息体(无帧头)

**Input hex (158 bytes body only, no 0x68 header):**
```
320106000192360125092811004900023201060001923601D9C0000BFC0919EF7B080BFC0919...
```

**Script auto-detects body-only input:**
```json
{
  "_auto_detect": "输入为纯消息体(158B), 自动识别为 0x3B 交易记录",
  "header": { "frame_type": "0x3B", "frame_name": "交易记录" },
  "fields": [ ... ]
}
```

---

## Example 5: BMS需求与充电机输出 (0x23) — 偏移量电流

**Input hex:**
```
68306C860023502412040100060125110719591700155024120401000601AD104C0802491058085C013D2F0056104D080300F885
```

**Script output (key fields):**
```json
{
  "fields": [
    { "name": "BMS电压需求", "display": "426.9V" },
    { "name": "BMS电流需求", "raw_int": 2124, "display": "-187.6A" },
    { "name": "BMS充电模式", "display": "恒流充电" },
    { "name": "电桩电压输出值", "display": "418.2V" },
    { "name": "电桩电流输出值", "display": "-187.5A" }
  ]
}
```

**Business interpretation:** 电流值带-400A偏移（GB/T 27930国标约定），负值=充电方向。实际充电电流187.5A，功率≈78.4kW，恒流充电模式，BMS-充电机跟随精度<1A。

---

## Parsing Tips

1. **快速定位帧类型**: 第6字节(偏移5)即帧类型码
2. **BIN小端序**: `8C 0B` → 反转 `0B8C` → 十进制2956
3. **BCD码直读**: `55 03 14` → "550314"
4. **电流偏移量**: 带"-400A偏移"的字段，负值表示充电方向
5. **CRC校验**: poly=0xA001, init=0xFFFF, 范围从序列号到消息体末尾
6. **无帧头输入**: 脚本自动按body长度匹配帧类型
