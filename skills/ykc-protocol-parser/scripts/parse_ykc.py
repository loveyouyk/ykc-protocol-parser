#!/usr/bin/env python3
"""
YunKuaiChong (云快充) Protocol V1.6 Message Parser
Deterministic hex-to-JSON parser for 50+ frame types.

Usage:
    python3 parse_ykc.py <hex_string>
    python3 parse_ykc.py "68 40 FB 00 00 13 ..."
    py -3 parse_ykc.py <hex_string>           # Windows fallback
    python3 parse_ykc.py --frame-type 0x3B "<body_only_hex>"
"""
import sys
import json

# ============================================================
# Core Decoders
# ============================================================

def crc16(data: bytes) -> int:
    """CRC-16/MODBUS: poly=0xA001 (reflected 0x8005), init=0xFFFF.
    Protocol doc states 0x180D but actual implementations use 0xA001."""
    crc = 0xFFFF
    for byte in data:
        crc ^= byte
        for _ in range(8):
            if crc & 0x0001:
                crc = (crc >> 1) ^ 0xA001
            else:
                crc >>= 1
    return crc & 0xFFFF


def decode_bcd(data: bytes) -> str:
    return ''.join(f'{b:02X}' for b in data)


def decode_bin_le(data: bytes) -> int:
    result = 0
    for i, b in enumerate(data):
        result |= b << (8 * i)
    return result


def decode_ascii(data: bytes) -> str:
    return data.decode('ascii', errors='replace').rstrip('\x00')


def decode_cp56time2a(data: bytes) -> str:
    if len(data) != 7:
        return "INVALID_CP56"
    ms = data[0] | (data[1] << 8)
    minute = data[2] & 0x3F
    hour = data[3] & 0x1F
    day = data[4] & 0x1F
    month = data[5] & 0x0F
    year = (data[6] & 0x7F) + 2000
    second = ms // 1000
    millisecond = ms % 1000
    return f"{year:04d}-{month:02d}-{day:02d} {hour:02d}:{minute:02d}:{second:02d}.{millisecond:03d}"


# ============================================================
# Field Type Constants
# ============================================================
BCD = "BCD"
BIN = "BIN"
ASC = "ASCII"
CP56 = "CP56Time2a"

# ============================================================
# Frame Type Definitions
# Each field: (name, type, byte_length, options_dict)
# options: scale, offset, unit, enum, bits, format, array/item_size
# ============================================================

FRAME_DEFS = {
    0x01: ("充电桩登录认证", "桩→平台", [
        ("桩编码", BCD, 7, {}),
        ("桩类型", BIN, 1, {"enum": {0: "直流桩", 1: "交流桩"}}),
        ("充电枪数量", BIN, 1, {}),
        ("通信协议版本", BIN, 1, {"scale": 0.1, "fmt": "V{:.1f}"}),
        ("程序版本", ASC, 8, {}),
        ("网络链接类型", BIN, 1, {"enum": {0: "SIM卡", 1: "LAN", 2: "WAN", 3: "其他"}}),
        ("SIM卡号", BCD, 10, {}),
        ("运营商", BIN, 1, {"enum": {0: "移动", 2: "电信", 3: "联通", 4: "其他"}}),
    ]),
    0x02: ("登录认证应答", "平台→桩", [
        ("桩编码", BCD, 7, {}),
        ("登陆结果", BIN, 1, {"enum": {0: "登陆成功", 1: "登陆失败"}}),
    ]),
    0x03: ("充电桩心跳包", "桩→平台", [
        ("桩编码", BCD, 7, {}),
        ("枪号", BCD, 1, {}),
        ("枪状态", BIN, 1, {"enum": {0: "正常", 1: "故障"}}),
    ]),
    0x04: ("心跳包应答", "平台→桩", [
        ("桩编码", BCD, 7, {}),
        ("枪号", BCD, 1, {}),
        ("心跳应答", BIN, 1, {}),
    ]),
    0x05: ("计费模型验证请求", "桩→平台", [
        ("桩编号", BCD, 7, {}),
        ("计费模型编号", BCD, 2, {}),
    ]),
    0x06: ("计费模型验证请求应答", "平台→桩", [
        ("桩编号", BCD, 7, {}),
        ("计费模型编号", BCD, 2, {}),
        ("验证结果", BIN, 1, {"enum": {0: "与平台一致", 1: "与平台不一致"}}),
    ]),
    0x09: ("充电桩计费模型请求", "桩→平台", [
        ("桩编号", BCD, 7, {}),
    ]),
    0x0A: ("计费模型请求应答", "平台→桩", [
        ("桩编号", BCD, 7, {}),
        ("计费模型编号", BCD, 2, {}),
        ("尖电费费率", BIN, 4, {"scale": 1e-5, "unit": "元/kWh"}),
        ("尖服务费费率", BIN, 4, {"scale": 1e-5, "unit": "元/kWh"}),
        ("峰电费费率", BIN, 4, {"scale": 1e-5, "unit": "元/kWh"}),
        ("峰服务费费率", BIN, 4, {"scale": 1e-5, "unit": "元/kWh"}),
        ("平电费费率", BIN, 4, {"scale": 1e-5, "unit": "元/kWh"}),
        ("平服务费费率", BIN, 4, {"scale": 1e-5, "unit": "元/kWh"}),
        ("谷电费费率", BIN, 4, {"scale": 1e-5, "unit": "元/kWh"}),
        ("谷服务费费率", BIN, 4, {"scale": 1e-5, "unit": "元/kWh"}),
        ("计损比例", BIN, 1, {"unit": "%"}),
        ("时段费率号(48段)", BIN, 48, {"array": 1, "enum": {0: "尖", 1: "峰", 2: "平", 3: "谷"}}),
    ]),
    0x12: ("读取实时监测数据", "平台→桩", [
        ("桩编号", BCD, 7, {}),
        ("枪号", BCD, 1, {}),
    ]),
    0x13: ("上传实时监测数据", "桩→平台", [
        ("交易流水号", BCD, 16, {}),
        ("桩编号", BCD, 7, {}),
        ("枪号", BCD, 1, {}),
        ("状态", BIN, 1, {"enum": {0: "离线", 1: "故障", 2: "空闲", 3: "充电"}}),
        ("枪是否归位", BIN, 1, {"enum": {0: "否", 1: "是", 2: "未知"}}),
        ("是否插枪", BIN, 1, {"enum": {0: "否", 1: "是"}}),
        ("输出电压", BIN, 2, {"scale": 0.1, "unit": "V"}),
        ("输出电流", BIN, 2, {"scale": 0.1, "unit": "A"}),
        ("枪线温度", BIN, 1, {"offset": -50, "unit": "°C"}),
        ("枪线编码", BIN, 8, {}),
        ("SOC", BIN, 1, {"unit": "%"}),
        ("电池组最高温度", BIN, 1, {"offset": -50, "unit": "°C"}),
        ("累计充电时间", BIN, 2, {"unit": "min"}),
        ("剩余时间", BIN, 2, {"unit": "min"}),
        ("充电度数", BIN, 4, {"scale": 1e-4, "unit": "kWh"}),
        ("计损充电度数", BIN, 4, {"scale": 1e-4, "unit": "kWh"}),
        ("已充金额", BIN, 4, {"scale": 1e-4, "unit": "元"}),
        ("硬件故障", BIN, 2, {"single_bits": [
            "急停按钮动作故障", "无可用整流模块", "出风口温度过高", "交流防雷故障",
            "DC20通信中断", "FC08通信中断", "电度表通信中断", "读卡器通信中断",
            "RC10通信中断", "风扇调速板故障", "直流熔断器故障", "高压接触器故障", "门打开"
        ]}),
    ]),
    0x15: ("充电握手", "桩→平台", [
        ("交易流水号", BCD, 16, {}),
        ("桩编号", BCD, 7, {}),
        ("枪号", BCD, 1, {}),
        ("BMS通信协议版本号", BIN, 3, {}),
        ("BMS电池类型", BIN, 1, {"enum": {1: "铅酸电池", 2: "氢电池", 3: "磷酸铁锂电池", 4: "锰酸锂电池", 5: "钴酸锂电池", 6: "三元材料电池", 7: "聚合物锂离子电池", 8: "钛酸锂电池", 0xFF: "其他"}}),
        ("BMS整车蓄电池额定容量", BIN, 2, {"scale": 0.1, "unit": "Ah"}),
        ("BMS整车蓄电池额定总电压", BIN, 2, {"scale": 0.1, "unit": "V"}),
        ("BMS电池生产厂商名称", BIN, 4, {}),
        ("BMS电池组序号", BIN, 4, {}),
        ("BMS电池组生产日期年", BIN, 1, {"offset": 1985}),
        ("BMS电池组生产日期月", BIN, 1, {}),
        ("BMS电池组生产日期日", BIN, 1, {}),
        ("BMS电池组充电次数", BIN, 3, {}),
        ("BMS电池组产权标识", BIN, 1, {"enum": {0: "租赁", 1: "车自有"}}),
        ("预留位", BIN, 1, {}),
        ("BMS车辆识别码VIN", BIN, 17, {}),
        ("BMS软件版本号", BIN, 8, {}),
    ]),
    0x17: ("参数配置", "桩→平台", [
        ("交易流水号", BCD, 16, {}),
        ("桩编号", BCD, 7, {}),
        ("枪号", BCD, 1, {}),
        ("BMS单体最高允许充电电压", BIN, 2, {"scale": 0.01, "unit": "V"}),
        ("BMS最高允许充电电流", BIN, 2, {"scale": 0.1, "offset": -400, "unit": "A"}),
        ("BMS蓄电池标称总能量", BIN, 2, {"scale": 0.1, "unit": "kWh"}),
        ("BMS最高允许充电总电压", BIN, 2, {"scale": 0.1, "unit": "V"}),
        ("BMS最高允许温度", BIN, 1, {"offset": -50, "unit": "°C"}),
        ("BMS荷电状态SOC", BIN, 2, {"scale": 0.1, "unit": "%"}),
        ("BMS当前电池电压", BIN, 2, {"scale": 0.1, "unit": "V"}),
        ("电桩最高输出电压", BIN, 2, {"scale": 0.1, "unit": "V"}),
        ("电桩最低输出电压", BIN, 2, {"scale": 0.1, "unit": "V"}),
        ("电桩最大输出电流", BIN, 2, {"scale": 0.1, "offset": -400, "unit": "A"}),
        ("电桩最小输出电流", BIN, 2, {"scale": 0.1, "offset": -400, "unit": "A"}),
    ]),
    0x19: ("充电结束", "桩→平台", [
        ("交易流水号", BCD, 16, {}),
        ("桩编号", BCD, 7, {}),
        ("枪号", BCD, 1, {}),
        ("BMS中止SOC", BIN, 1, {"unit": "%"}),
        ("BMS单体最低电压", BIN, 2, {"scale": 0.01, "unit": "V"}),
        ("BMS单体最高电压", BIN, 2, {"scale": 0.01, "unit": "V"}),
        ("BMS最低温度", BIN, 1, {"offset": -50, "unit": "°C"}),
        ("BMS最高温度", BIN, 1, {"offset": -50, "unit": "°C"}),
        ("电桩累计充电时间", BIN, 2, {"unit": "min"}),
        ("电桩输出能量", BIN, 2, {"scale": 0.1, "unit": "kWh"}),
        ("电桩充电机编号", BIN, 4, {}),
    ]),
    0x1B: ("错误报文", "桩→平台", [
        ("交易流水号", BCD, 16, {}),
        ("桩编号", BCD, 7, {}),
        ("枪号", BCD, 1, {}),
        ("错误标志位组", BIN, 8, {}),
    ]),
    0x1D: ("充电阶段BMS中止", "桩→平台", [
        ("交易流水号", BCD, 16, {}),
        ("桩编号", BCD, 7, {}),
        ("枪号", BCD, 1, {}),
        ("BMS中止充电原因", BIN, 1, {"bits": ["SOC目标值(b1-2)", "总电压设定值(b3-4)", "单体电压设定值(b5-6)", "充电机主动中止(b7-8)"]}),
        ("BMS中止充电故障原因", BIN, 2, {"bits": ["绝缘故障(b1-2)", "连接器过温(b3-4)", "BMS元件过温(b5-6)", "充电连接器故障(b7-8)", "电池组过温(b9-10)", "高压继电器故障(b11-12)", "电压检测故障(b13-14)", "其他故障(b15-16)"]}),
        ("BMS中止充电错误原因", BIN, 1, {"bits": ["电流过大(b1-2)", "电压异常(b3-4)"]}),
    ]),
    0x21: ("充电阶段充电机中止", "桩→平台", [
        ("交易流水号", BCD, 16, {}),
        ("桩编号", BCD, 7, {}),
        ("枪号", BCD, 1, {}),
        ("充电机中止充电原因", BIN, 1, {"bits": ["达到设定条件(b1-2)", "人工中止(b3-4)", "异常中止(b5-6)", "BMS主动中止(b7-8)"]}),
        ("充电机中止充电故障原因", BIN, 2, {"bits": ["充电机过温(b1-2)", "连接器故障(b3-4)", "内部过温(b5-6)", "电量不能传送(b7-8)", "急停故障(b9-10)", "其他故障(b11-12)"]}),
        ("充电机中止充电错误原因", BIN, 1, {"bits": ["电流不匹配(b1-2)", "电压异常(b3-4)"]}),
    ]),
    0x23: ("充电过程BMS需求与充电机输出", "桩→平台", [
        ("交易流水号", BCD, 16, {}),
        ("桩编号", BCD, 7, {}),
        ("枪号", BCD, 1, {}),
        ("BMS电压需求", BIN, 2, {"scale": 0.1, "unit": "V"}),
        ("BMS电流需求", BIN, 2, {"scale": 0.1, "offset": -400, "unit": "A"}),
        ("BMS充电模式", BIN, 1, {"enum": {1: "恒压充电", 2: "恒流充电"}}),
        ("BMS充电电压测量值", BIN, 2, {"scale": 0.1, "unit": "V"}),
        ("BMS充电电流测量值", BIN, 2, {"scale": 0.1, "offset": -400, "unit": "A"}),
        ("BMS最高单体电压及组号", BIN, 2, {}),
        ("BMS当前SOC", BIN, 1, {"unit": "%"}),
        ("BMS估算剩余充电时间", BIN, 2, {"unit": "min"}),
        ("电桩电压输出值", BIN, 2, {"scale": 0.1, "unit": "V"}),
        ("电桩电流输出值", BIN, 2, {"scale": 0.1, "offset": -400, "unit": "A"}),
        ("累计充电时间", BIN, 2, {"unit": "min"}),
    ]),
    0x25: ("充电过程BMS信息", "桩→平台", [
        ("交易流水号", BCD, 16, {}),
        ("桩编号", BCD, 7, {}),
        ("枪号", BCD, 1, {}),
        ("BMS最高单体电压所在编号", BIN, 1, {}),
        ("BMS最高蓄电池温度", BIN, 1, {"offset": -50, "unit": "°C"}),
        ("最高温度检测点编号", BIN, 1, {}),
        ("最低蓄电池温度", BIN, 1, {"offset": -50, "unit": "°C"}),
        ("最低温度检测点编号", BIN, 1, {}),
        ("BMS状态标志位组", BIN, 2, {}),
    ]),
    0x31: ("充电桩主动申请启动充电", "桩→平台", [
        ("桩编号", BCD, 7, {}),
        ("枪号", BCD, 1, {}),
        ("启动方式", BIN, 1, {"enum": {1: "刷卡启动", 2: "帐号启动", 3: "VIN码启动"}}),
        ("是否需要密码", BIN, 1, {"enum": {0: "不需要", 1: "需要"}}),
        ("账号或物理卡号", BIN, 8, {}),
        ("输入密码", BIN, 16, {}),
        ("VIN码", ASC, 17, {}),
    ]),
    0x32: ("运营平台确认启动充电", "平台→桩", [
        ("交易流水号", BCD, 16, {}),
        ("桩编号", BCD, 7, {}),
        ("枪号", BCD, 1, {}),
        ("逻辑卡号", BCD, 8, {}),
        ("账户余额", BIN, 4, {"scale": 0.01, "unit": "元"}),
        ("鉴权成功标志", BIN, 1, {"enum": {0: "失败", 1: "成功"}}),
        ("失败原因", BIN, 1, {"enum": {0: "无", 1: "账户不存在", 2: "账户冻结", 3: "余额不足", 4: "存在未结账记录", 5: "桩停用", 6: "不能在此桩充电", 7: "密码错误", 8: "电站电容不足", 9: "VIN码不存在", 10: "桩存在未结账记录", 11: "不支持刷卡"}}),
    ]),
    0x33: ("远程启动充电命令回复", "桩→平台", [
        ("交易流水号", BCD, 16, {}),
        ("桩编号", BCD, 7, {}),
        ("枪号", BCD, 1, {}),
        ("启动结果", BIN, 1, {"enum": {0: "失败", 1: "成功"}}),
        ("失败原因", BIN, 1, {"enum": {0: "无", 1: "设备编号不匹配", 2: "枪已在充电", 3: "设备故障", 4: "设备离线", 5: "未插枪"}}),
    ]),
    0x34: ("运营平台远程控制启机", "平台→桩", [
        ("交易流水号", BCD, 16, {}),
        ("桩编号", BCD, 7, {}),
        ("枪号", BCD, 1, {}),
        ("逻辑卡号", BCD, 8, {}),
        ("物理卡号", BIN, 8, {}),
        ("账户余额", BIN, 4, {"scale": 0.01, "unit": "元"}),
    ]),
    0x35: ("远程停机命令回复", "桩→平台", [
        ("桩编号", BCD, 7, {}),
        ("枪号", BCD, 1, {}),
        ("停止结果", BIN, 1, {"enum": {0: "失败", 1: "成功"}}),
        ("失败原因", BIN, 1, {"enum": {0: "无", 1: "设备编号不匹配", 2: "枪未在充电", 3: "其他"}}),
    ]),
    0x36: ("运营平台远程停机", "平台→桩", [
        ("桩编号", BCD, 7, {}),
        ("枪号", BCD, 1, {}),
    ]),
    0x3B: ("交易记录", "桩→平台", [
        ("交易流水号", BCD, 16, {}),
        ("桩编号", BCD, 7, {}),
        ("枪号", BCD, 1, {}),
        ("开始时间", CP56, 7, {}),
        ("结束时间", CP56, 7, {}),
        ("尖单价", BIN, 4, {"scale": 1e-5, "unit": "元/kWh"}),
        ("尖电量", BIN, 4, {"scale": 1e-4, "unit": "kWh"}),
        ("计损尖电量", BIN, 4, {"scale": 1e-4, "unit": "kWh"}),
        ("尖金额", BIN, 4, {"scale": 1e-4, "unit": "元"}),
        ("峰单价", BIN, 4, {"scale": 1e-5, "unit": "元/kWh"}),
        ("峰电量", BIN, 4, {"scale": 1e-4, "unit": "kWh"}),
        ("计损峰电量", BIN, 4, {"scale": 1e-4, "unit": "kWh"}),
        ("峰金额", BIN, 4, {"scale": 1e-4, "unit": "元"}),
        ("平单价", BIN, 4, {"scale": 1e-5, "unit": "元/kWh"}),
        ("平电量", BIN, 4, {"scale": 1e-4, "unit": "kWh"}),
        ("计损平电量", BIN, 4, {"scale": 1e-4, "unit": "kWh"}),
        ("平金额", BIN, 4, {"scale": 1e-4, "unit": "元"}),
        ("谷单价", BIN, 4, {"scale": 1e-5, "unit": "元/kWh"}),
        ("谷电量", BIN, 4, {"scale": 1e-4, "unit": "kWh"}),
        ("计损谷电量", BIN, 4, {"scale": 1e-4, "unit": "kWh"}),
        ("谷金额", BIN, 4, {"scale": 1e-4, "unit": "元"}),
        ("电表总起值", BIN, 5, {"scale": 1e-4, "unit": "kWh"}),
        ("电表总止值", BIN, 5, {"scale": 1e-4, "unit": "kWh"}),
        ("总电量", BIN, 4, {"scale": 1e-4, "unit": "kWh"}),
        ("计损总电量", BIN, 4, {"scale": 1e-4, "unit": "kWh"}),
        ("消费金额", BIN, 4, {"scale": 1e-4, "unit": "元"}),
        ("VIN码", ASC, 17, {}),
        ("交易标识", BIN, 1, {"enum": {1: "APP启动", 2: "卡启动", 4: "离线卡启动", 5: "VIN码启动"}}),
        ("交易日期时间", CP56, 7, {}),
        ("停止原因", BIN, 1, {"stop_reason": True}),
        ("物理卡号", BIN, 8, {}),
    ]),
    0x40: ("交易记录确认", "平台→桩", [
        ("交易流水号", BCD, 16, {}),
        ("确认结果", BIN, 1, {"enum": {0: "上传成功", 1: "非法账单"}}),
    ]),
    0x41: ("余额更新应答", "桩→平台", [
        ("桩编号", BCD, 7, {}),
        ("物理卡号", BIN, 8, {}),
        ("修改结果", BIN, 1, {"enum": {0: "修改成功", 1: "设备编号错误", 2: "卡号错误"}}),
    ]),
    0x42: ("远程账户余额更新", "平台→桩", [
        ("桩编号", BCD, 7, {}),
        ("枪号", BCD, 1, {}),
        ("物理卡号", BIN, 8, {}),
        ("修改后账户金额", BIN, 4, {"scale": 0.01, "unit": "元"}),
    ]),
    0x43: ("离线卡数据同步应答", "桩→平台", [
        ("桩编号", BCD, 7, {}),
        ("保存结果", BIN, 1, {"enum": {0: "失败", 1: "成功"}}),
        ("失败原因", BIN, 1, {"enum": {1: "卡号格式错误", 2: "储存空间不足"}}),
    ]),
    0x44: ("离线卡数据同步", "平台→桩", [
        ("桩编号", BCD, 7, {}),
        ("下发卡个数", BIN, 1, {}),
    ]),
    0x45: ("离线卡数据清除应答", "桩→平台", [
        ("桩编号", BCD, 7, {}),
    ]),
    0x46: ("离线卡数据清除", "平台→桩", [
        ("桩编号", BCD, 7, {}),
        ("清除离线卡个数", BIN, 1, {}),
    ]),
    0x47: ("离线卡数据查询应答", "桩→平台", [
        ("桩编号", BCD, 7, {}),
    ]),
    0x48: ("离线卡数据查询", "平台→桩", [
        ("桩编号", BCD, 7, {}),
        ("查询离线卡个数", BIN, 1, {}),
    ]),
    0x51: ("充电桩工作参数设置应答", "桩→平台", [
        ("桩编号", BCD, 7, {}),
        ("设置结果", BIN, 1, {"enum": {0: "失败", 1: "成功"}}),
    ]),
    0x52: ("充电桩工作参数设置", "平台→桩", [
        ("桩编号", BCD, 7, {}),
        ("是否允许工作", BIN, 1, {"enum": {0: "允许正常工作", 1: "停止使用"}}),
        ("最大允许输出功率", BIN, 1, {"unit": "%"}),
    ]),
    0x55: ("对时设置应答", "桩→平台", [
        ("桩编号", BCD, 7, {}),
        ("当前时间", CP56, 7, {}),
    ]),
    0x56: ("对时设置", "平台→桩", [
        ("桩编号", BCD, 7, {}),
        ("当前时间", CP56, 7, {}),
    ]),
    0x57: ("计费模型应答", "桩→平台", [
        ("桩编号", BCD, 7, {}),
        ("计费模型编号", BCD, 2, {}),
        ("设置结果", BIN, 1, {"enum": {0: "失败", 1: "成功"}}),
    ]),
    0x58: ("计费模型设置", "平台→桩", [
        ("桩编号", BCD, 7, {}),
        ("计费模型编码", BCD, 2, {}),
        ("尖电费费率", BIN, 4, {"scale": 1e-5, "unit": "元/kWh"}),
        ("尖服务费费率", BIN, 4, {"scale": 1e-5, "unit": "元/kWh"}),
        ("峰电费费率", BIN, 4, {"scale": 1e-5, "unit": "元/kWh"}),
        ("峰服务费费率", BIN, 4, {"scale": 1e-5, "unit": "元/kWh"}),
        ("平电费费率", BIN, 4, {"scale": 1e-5, "unit": "元/kWh"}),
        ("平服务费费率", BIN, 4, {"scale": 1e-5, "unit": "元/kWh"}),
        ("谷电费费率", BIN, 4, {"scale": 1e-5, "unit": "元/kWh"}),
        ("谷服务费费率", BIN, 4, {"scale": 1e-5, "unit": "元/kWh"}),
        ("计损比例", BIN, 1, {"unit": "%"}),
        ("时段费率号(48段)", BIN, 48, {"array": 1, "enum": {0: "尖", 1: "峰", 2: "平", 3: "谷"}}),
    ]),
    0x61: ("地锁数据上送", "桩→平台", [
        ("桩编号", BCD, 7, {}),
        ("地锁编号", BIN, 1, {}),
        ("地锁状态", BIN, 1, {"enum": {0: "降下", 1: "升起", 2: "未知"}}),
        ("车辆检测", BIN, 1, {"enum": {0: "无车", 1: "有车"}}),
        ("地锁电量", BIN, 1, {"unit": "%"}),
    ]),
    0x62: ("遥控地锁升锁/降锁命令", "平台→桩", [
        ("桩编号", BCD, 7, {}),
        ("地锁编号", BIN, 1, {}),
        ("控制命令", BIN, 1, {"enum": {0: "降锁", 1: "升锁"}}),
    ]),
    0x63: ("充电桩返回数据(上行)", "桩→平台", [
        ("桩编号", BCD, 7, {}),
        ("地锁编号", BIN, 1, {}),
        ("执行结果", BIN, 1, {"enum": {0: "失败", 1: "成功"}}),
    ]),
    0x91: ("远程重启应答", "桩→平台", [
        ("桩编号", BCD, 7, {}),
        ("执行结果", BIN, 1, {"enum": {0: "失败", 1: "成功"}}),
    ]),
    0x92: ("远程重启", "平台→桩", [
        ("桩编号", BCD, 7, {}),
        ("执行命令", BIN, 1, {}),
    ]),
    0x93: ("远程更新应答", "桩→平台", [
        ("桩编号", BCD, 7, {}),
        ("执行结果", BIN, 1, {"enum": {0: "失败", 1: "成功"}}),
    ]),
    0x94: ("远程更新", "平台→桩", [
        ("桩编号", BCD, 7, {}),
        ("更新地址", ASC, 64, {}),
        ("更新端口", BIN, 2, {}),
        ("用户名", ASC, 16, {}),
        ("密码", ASC, 16, {}),
        ("更新路径", ASC, 64, {}),
    ]),
    0xA1: ("充电桩主动申请并充充电", "桩→平台", [
        ("桩编号", BCD, 7, {}),
        ("枪号", BCD, 1, {}),
        ("启动方式", BIN, 1, {"enum": {1: "刷卡启动", 2: "帐号启动", 3: "VIN码启动"}}),
        ("是否需要密码", BIN, 1, {"enum": {0: "不需要", 1: "需要"}}),
        ("账号或物理卡号", BIN, 8, {}),
        ("输入密码", BIN, 16, {}),
        ("VIN码", ASC, 17, {}),
        ("主辅枪标记", BIN, 1, {"enum": {0: "主枪", 1: "辅枪"}}),
        ("并充序号", BCD, 6, {}),
    ]),
    0xA2: ("运营平台确认并充启动充电", "平台→桩", [
        ("交易流水号", BCD, 16, {}),
        ("桩编号", BCD, 7, {}),
        ("枪号", BCD, 1, {}),
        ("逻辑卡号", BCD, 8, {}),
        ("账户余额", BIN, 4, {"scale": 0.01, "unit": "元"}),
        ("鉴权成功标志", BIN, 1, {"enum": {0: "失败", 1: "成功"}}),
        ("失败原因", BIN, 1, {"enum": {0: "无", 1: "账户不存在", 2: "账户冻结", 3: "余额不足"}}),
        ("并充序号", BCD, 6, {}),
    ]),
    0xA3: ("远程并充启机命令回复", "桩→平台", [
        ("交易流水号", BCD, 16, {}),
        ("桩编号", BCD, 7, {}),
        ("枪号", BCD, 1, {}),
        ("启动结果", BIN, 1, {"enum": {0: "失败", 1: "成功"}}),
        ("失败原因", BIN, 1, {"enum": {0: "无", 1: "设备编号不匹配", 2: "枪已在充电", 3: "设备故障", 4: "设备离线", 5: "未插枪"}}),
        ("主辅枪标记", BIN, 1, {"enum": {0: "主枪", 1: "辅枪"}}),
        ("并充序号", BCD, 6, {}),
    ]),
    0xA4: ("运营平台远程控制并充启机", "平台→桩", [
        ("交易流水号", BCD, 16, {}),
        ("桩编号", BCD, 7, {}),
        ("枪号", BCD, 1, {}),
        ("逻辑卡号", BCD, 8, {}),
        ("物理卡号", BIN, 8, {}),
        ("账户余额", BIN, 4, {"scale": 0.01, "unit": "元"}),
        ("并充序号", BCD, 6, {}),
    ]),
}

VARLEN_DEFS = {
    0x44: [("逻辑卡号", BCD, 8, {}), ("物理卡号", BIN, 8, {})],
    0x45: [("物理卡号", BIN, 8, {}), ("清除标记", BIN, 1, {"enum": {0: "失败", 1: "成功"}}), ("失败原因", BIN, 1, {})],
    0x46: [("物理卡号", BIN, 8, {})],
    0x47: [("物理卡号", BIN, 8, {}), ("查询结果", BIN, 1, {"enum": {0: "不存在", 1: "存在"}})],
    0x48: [("物理卡号", BIN, 8, {})],
}

STOP_REASONS = {
    0x00: "无停止原因", 0x01: "用户手动停止", 0x02: "后台系统停机",
    0x03: "充电完成自动停机", 0x04: "充电桩故障停机", 0x05: "BMS故障停机",
    0x06: "充电连接器断开", 0x07: "充电枪温度过高", 0x08: "充电电压异常",
    0x09: "充电电流异常", 0x0A: "电池温度过高", 0x0B: "电池电压异常",
    0x0C: "绝缘检测故障", 0x0D: "急停按钮触发", 0x0E: "充电时间到达预设值",
    0x0F: "充电金额到达预设值", 0x10: "充电量到达预设值", 0x11: "通信超时",
    0x12: "电表故障", 0x13: "系统内部错误", 0x14: "其他未知原因",
    0x40: "正常结束-APP远程停止", 0x41: "正常结束-SOC达到100%",
    0x42: "正常结束-充电电量满足设定", 0x43: "正常结束-充电金额满足设定",
    0x44: "正常结束-充电时间满足设定", 0x45: "正常结束-手动停止",
    0x4A: "启动失败-控制系统故障", 0x4B: "启动失败-控制导引断开",
    0x4C: "启动失败-断路器跳位", 0x4D: "启动失败-电表通信中断",
    0x4E: "启动失败-余额不足", 0x4F: "启动失败-充电模块故障",
    0x50: "启动失败-急停开入", 0x51: "启动失败-防雷器异常",
    0x52: "启动失败-BMS未就绪", 0x53: "启动失败-温度异常",
    0x54: "启动失败-电池反接", 0x55: "启动失败-电子锁异常",
    0x56: "启动失败-合闸失败", 0x57: "启动失败-绝缘异常",
    0x59: "启动失败-BMS握手BHM超时", 0x5A: "启动失败-BMS辨识BRM超时",
    0x5B: "启动失败-电池参数BCP超时", 0x5C: "启动失败-BMS准备BRO_AA超时",
    0x5D: "启动失败-电池总状态BCS超时", 0x5E: "启动失败-电池要求BCL超时",
    0x5F: "启动失败-电池状态BSM超时", 0x60: "启动失败-BHM阶段电压不允许",
    0x61: "启动失败-BRO_AA电压差>5%", 0x62: "启动失败-预充电BRO_AA→BRO_00",
    0x63: "启动失败-主机配置超时", 0x64: "启动失败-充电机未就绪(老国标)",
    0x6A: "异常中止-系统闭锁", 0x6B: "异常中止-导引断开",
    0x6C: "异常中止-断路器跳位", 0x6D: "异常中止-电表通信中断",
    0x6E: "异常中止-余额不足", 0x6F: "异常中止-交流保护动作",
    0x70: "异常中止-直流保护动作", 0x71: "异常中止-充电模块故障",
    0x72: "异常中止-急停开入", 0x73: "异常中止-防雷器异常",
    0x74: "异常中止-温度异常", 0x75: "异常中止-输出异常",
    0x76: "异常中止-充电无流", 0x77: "异常中止-电子锁异常",
    0x79: "异常中止-总充电电压异常", 0x7A: "异常中止-总充电电流异常",
    0x7B: "异常中止-单体电压异常", 0x7C: "异常中止-电池组过温",
    0x7D: "异常中止-最高单体电压异常", 0x7E: "异常中止-最高电池组过温",
    0x7F: "异常中止-BMV单体电压异常", 0x80: "异常中止-BMT电池组过温",
    0x81: "异常中止-电池状态异常", 0x82: "异常中止-车辆禁止充电",
    0x83: "异常中止-充电桩断电", 0x84: "异常中止-BCS超时",
    0x85: "异常中止-BCL超时", 0x86: "异常中止-BSM超时",
    0x87: "异常中止-BMS中止超时", 0x88: "异常中止-BMS统计超时",
    0x89: "异常中止-对侧CCS超时", 0x90: "未知原因停止",
}

# ============================================================
# Field Decoder
# ============================================================

def decode_field(raw: bytes, ftype: str, opts: dict) -> dict:
    rhex = " ".join(f"{b:02X}" for b in raw)
    r = {"raw_hex": rhex}

    if ftype == BCD:
        r["value"] = decode_bcd(raw)
        r["display"] = r["value"]
        return r

    if ftype == ASC:
        r["value"] = decode_ascii(raw)
        r["display"] = r["value"]
        return r

    if ftype == CP56:
        r["value"] = decode_cp56time2a(raw)
        r["display"] = r["value"]
        return r

    # BIN type
    if opts.get("array"):
        enum_map = opts.get("enum", {})
        items = []
        for i, b in enumerate(raw):
            label = enum_map.get(b, str(b))
            items.append(label)
        r["value"] = items
        summary = {}
        for item in items:
            summary[item] = summary.get(item, 0) + 1
        r["display"] = ", ".join(f"{k}×{v}" for k, v in summary.items())
        return r

    raw_int = decode_bin_le(raw)
    r["raw_int"] = raw_int

    if opts.get("single_bits"):
        bit_names = opts["single_bits"]
        active = []
        for i, name in enumerate(bit_names):
            if (raw_int >> i) & 0x01:
                active.append(name)
        r["value"] = raw_int
        r["display"] = "无故障" if not active else "; ".join(active)
        r["active_bits"] = active
        return r

    if opts.get("bits"):
        bit_names = opts["bits"]
        active = []
        for i, name in enumerate(bit_names):
            val = (raw_int >> (i * 2)) & 0x03
            if val != 0:
                active.append(f"{name}={val}")
        r["value"] = raw_int
        r["display"] = "无故障" if not active else "; ".join(active)
        r["active_bits"] = active
        return r

    if opts.get("stop_reason"):
        r["value"] = raw_int
        r["display"] = STOP_REASONS.get(raw_int, f"未知(0x{raw_int:02X})")
        return r

    scale = opts.get("scale")
    offset = opts.get("offset", 0)
    unit = opts.get("unit", "")
    enum_map = opts.get("enum")

    if enum_map is not None:
        r["value"] = raw_int
        r["display"] = enum_map.get(raw_int, f"未知(0x{raw_int:02X})")
        return r

    if scale:
        val = round(raw_int * scale + offset, 6)
        r["value"] = val
        fmt_str = opts.get("fmt")
        if fmt_str:
            r["display"] = fmt_str.format(val)
        else:
            if scale <= 1e-5:
                r["display"] = f"{val:.5f}{unit}"
            elif scale <= 1e-4:
                r["display"] = f"{val:.4f}{unit}"
            elif scale <= 0.01:
                r["display"] = f"{val:.2f}{unit}"
            else:
                r["display"] = f"{val:.1f}{unit}"
        return r

    if offset:
        val = raw_int + offset
        r["value"] = val
        r["display"] = f"{val}{unit}"
        return r

    r["value"] = raw_int
    if unit:
        r["display"] = f"{raw_int}{unit}"
    else:
        r["display"] = str(raw_int) if raw_int < 65536 else f"0x{raw_int:X}"
    return r


# ============================================================
# Frame Parser
# ============================================================

def normalize_hex(s: str) -> bytes:
    s = s.strip().replace(" ", "").replace("-", "").replace(",", "")
    s = s.replace("0x", "").replace("0X", "")
    if len(s) % 2 != 0:
        s = "0" + s
    return bytes.fromhex(s)


def parse_frame_type_arg(text: str):
    """Parse frame-type argument, supports decimal or hex like 0x3B."""
    try:
        return int(text, 0)
    except ValueError:
        return None


def parse_cli_args(argv):
    """Parse optional flags and remaining hex input."""
    frame_type_hint = None
    hex_parts = []
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg in ("--frame-type", "-t"):
            if i + 1 >= len(argv):
                return None, None, "参数错误: --frame-type 缺少值"
            ft_value = parse_frame_type_arg(argv[i + 1])
            if ft_value is None:
                return None, None, f"参数错误: 无法解析帧类型 '{argv[i + 1]}'"
            frame_type_hint = ft_value
            i += 2
            continue
        if arg.startswith("-"):
            return None, None, f"参数错误: 未知选项 '{arg}'"
        hex_parts.append(arg)
        i += 1

    if not hex_parts:
        return None, None, "参数错误: 缺少HEX报文"
    return frame_type_hint, " ".join(hex_parts), None


def parse_frame(data: bytes) -> dict:
    result = {"success": True, "warnings": []}

    if len(data) < 8:
        return {"success": False, "error": f"报文过短: {len(data)}字节"}

    if data[0] != 0x68:
        result["warnings"].append(f"起始标志异常: 0x{data[0]:02X}")

    data_len = data[1]
    seq = data[2] | (data[3] << 8)
    enc = data[4]
    ft = data[5]
    expected_total = 2 + data_len + 2

    header = {
        "frame_type": f"0x{ft:02X}",
        "data_length": data_len,
        "seq_num": seq,
        "encrypt": "不加密" if enc == 0 else ("3DES" if enc == 1 else f"0x{enc:02X}"),
    }

    # CRC
    if len(data) >= expected_total:
        crc_input = data[2:2 + data_len]
        calc_crc = crc16(crc_input)
        frame_crc = data[2 + data_len] | (data[3 + data_len] << 8)
        header["crc_calculated"] = f"0x{calc_crc:04X}"
        header["crc_frame"] = f"0x{frame_crc:04X}"
        header["crc_ok"] = calc_crc == frame_crc
        if not header["crc_ok"]:
            result["success"] = False
            result["warnings"].append(f"CRC校验失败: 计算值0x{calc_crc:04X} ≠ 报文值0x{frame_crc:04X}, 数据可能损坏")
    elif len(data) < expected_total:
        result["warnings"].append(f"报文长度不足: 实际{len(data)}, 期望{expected_total}")

    fdef = FRAME_DEFS.get(ft)
    if fdef:
        header["frame_name"] = fdef[0]
        header["direction"] = fdef[1]
    else:
        header["frame_name"] = "未知帧类型"
        header["direction"] = "未知"
        result["warnings"].append(f"未识别帧类型: 0x{ft:02X}")

    result["header"] = header

    body = data[6:2 + data_len]
    fields = []
    offset = 0

    if fdef:
        for i, (fname, ftype, flen, fopts) in enumerate(fdef[2], 1):
            if offset + flen > len(body):
                result["warnings"].append(f"字段#{i} '{fname}' 越界(需{flen}B, 剩{len(body) - offset}B)")
                break
            chunk = body[offset:offset + flen]
            decoded = decode_field(chunk, ftype, fopts)
            fields.append({
                "index": i,
                "name": fname,
                "type": ftype,
                "length": flen,
                **decoded,
            })
            offset += flen
    else:
        fields.append({
            "index": 1, "name": "消息体(RAW)", "type": "RAW",
            "length": len(body),
            "raw_hex": " ".join(f"{b:02X}" for b in body),
            "display": f"{len(body)}字节原始数据",
        })

    if offset < len(body) and fdef:
        varlen = VARLEN_DEFS.get(ft)
        if varlen:
            item_size = sum(f[2] for f in varlen)
            remaining = len(body) - offset
            item_count = remaining // item_size if item_size > 0 else 0
            field_idx = len(fields) + 1
            for n in range(item_count):
                for fname, ftype, flen, fopts in varlen:
                    if offset + flen > len(body):
                        break
                    chunk = body[offset:offset + flen]
                    decoded = decode_field(chunk, ftype, fopts)
                    fields.append({
                        "index": field_idx,
                        "name": f"[卡{n+1}]{fname}",
                        "type": ftype,
                        "length": flen,
                        **decoded,
                    })
                    field_idx += 1
                    offset += flen
        if offset < len(body):
            remain = body[offset:]
            result["warnings"].append(f"末尾{len(remain)}字节未解析")
            result["remaining_hex"] = " ".join(f"{b:02X}" for b in remain)

    result["fields"] = fields
    return result


def try_body_only(data: bytes, frame_type_hint=None):
    """Auto-detect body-only input (no 0x68 header) by matching body length to known frame types."""
    body_len = len(data)
    candidates = []
    for ft_code, (ft_name, ft_dir, ft_fields) in FRAME_DEFS.items():
        expected = sum(f[2] for f in ft_fields)
        if expected == body_len:
            candidates.append((ft_code, ft_name, ft_dir, ft_fields))

    if frame_type_hint is not None:
        hinted = FRAME_DEFS.get(frame_type_hint)
        if hinted is None:
            return {
                "success": False,
                "error": f"指定帧类型不存在: 0x{frame_type_hint:02X}",
                "_body_only": True,
            }
        hinted_len = sum(f[2] for f in hinted[2])
        if hinted_len != body_len:
            return {
                "success": False,
                "error": (
                    f"指定帧类型长度不匹配: 0x{frame_type_hint:02X} 期望消息体{hinted_len}B, "
                    f"实际{body_len}B"
                ),
                "expected_body_length": hinted_len,
                "actual_body_length": body_len,
                "_body_only": True,
            }
        ft_code, ft_name, ft_dir, ft_fields = frame_type_hint, hinted[0], hinted[1], hinted[2]
        ambiguous = len(candidates) > 1
    else:
        if not candidates:
            return None
        if len(candidates) > 1:
            return {
                "success": False,
                "error": "body-only识别存在歧义, 请使用 --frame-type 指定帧类型",
                "candidates": [
                    {"frame_type": f"0x{ft_code:02X}", "frame_name": ft_name}
                    for ft_code, ft_name, _, _ in candidates
                ],
                "_body_only": True,
            }
        ft_code, ft_name, ft_dir, ft_fields = candidates[0]
        ambiguous = False

    body = data
    fields = []
    offset = 0
    warnings = []
    for i, (fname, ftype, flen, fopts) in enumerate(ft_fields, 1):
        if offset + flen > len(body):
            warnings.append(f"字段#{i} '{fname}' 越界(需{flen}B, 剩{len(body) - offset}B)")
            break
        chunk = body[offset:offset + flen]
        decoded = decode_field(chunk, ftype, fopts)
        fields.append({"index": i, "name": fname, "type": ftype, "length": flen, **decoded})
        offset += flen

    if offset < len(body):
        remain = body[offset:]
        warnings.append(f"末尾{len(remain)}字节未解析")

    header = {
        "frame_type": f"0x{ft_code:02X}",
        "frame_name": ft_name,
        "direction": ft_dir,
        "data_length": body_len + 4,
        "seq_num": "N/A",
        "encrypt": "N/A",
        "crc_ok": "N/A-无帧头无法校验",
    }

    detect_msg = f"输入为纯消息体({body_len}B), 识别为 0x{ft_code:02X} {ft_name}"
    if frame_type_hint is not None:
        detect_msg = f"输入为纯消息体({body_len}B), 按指定帧类型解析为 0x{ft_code:02X} {ft_name}"
    if ambiguous:
        other_candidates = [c for c in candidates if c[0] != ft_code]
        if other_candidates:
            others = ", ".join(f"0x{c[0]:02X} {c[1]}" for c in other_candidates)
            detect_msg += f" [⚠歧义: 同长度帧类型还有 {others}]"
        warnings.append(
            f"body-only长度存在歧义, 已按指定帧类型0x{ft_code:02X}解析(候选数={len(candidates)})"
        )

    return {
        "success": True,
        "warnings": warnings,
        "header": header,
        "fields": fields,
        "_auto_detect": detect_msg,
        "_body_only": True,
    }


def main():
    if len(sys.argv) < 2:
        print(json.dumps({"success": False, "error": "用法: python parse_ykc.py [--frame-type 0xXX] <hex报文>"}, ensure_ascii=False, indent=2))
        sys.exit(1)

    frame_type_hint, hex_input, arg_error = parse_cli_args(sys.argv[1:])
    if arg_error:
        print(json.dumps({
            "success": False,
            "error": arg_error,
            "usage": "python parse_ykc.py [--frame-type 0xXX] <hex报文>",
        }, ensure_ascii=False, indent=2))
        sys.exit(1)

    try:
        data = normalize_hex(hex_input)
    except ValueError as e:
        print(json.dumps({"success": False, "error": f"HEX解析错误: {e}"}, ensure_ascii=False, indent=2))
        sys.exit(1)

    if len(data) == 0:
        print(json.dumps({"success": False, "error": "输入为空, 请提供有效的HEX报文"}, ensure_ascii=False, indent=2))
        sys.exit(1)

    # Try body-only auto-detection if input doesn't start with 0x68
    if data[0] != 0x68:
        result = try_body_only(data, frame_type_hint=frame_type_hint)
        if result:
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return

    # Split multiple concatenated frames
    frames_data = []
    skipped_bytes = bytearray()
    i = 0
    while i < len(data):
        if data[i] == 0x68 and i + 1 < len(data):
            flen = 2 + data[i + 1] + 2
            if i + flen <= len(data):
                frames_data.append(data[i:i + flen])
                i += flen
                continue
        skipped_bytes.append(data[i])
        i += 1

    if not frames_data:
        frames_data = [data]
        skipped_bytes = bytearray()

    results = []
    for fd in frames_data:
        results.append(parse_frame(fd))

    out = results[0] if len(results) == 1 else {"frame_count": len(results), "frames": results}
    if skipped_bytes:
        skipped_hex = " ".join(f"{b:02X}" for b in skipped_bytes)
        warn_msg = f"检测到{len(skipped_bytes)}字节未归属任何完整帧"
        if len(results) == 1:
            out.setdefault("warnings", []).append(warn_msg)
            out["tail_unparsed_hex"] = skipped_hex
        else:
            out.setdefault("warnings", []).append(warn_msg)
            out["tail_unparsed_hex"] = skipped_hex
    print(json.dumps(out, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
