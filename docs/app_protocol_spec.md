# App 蓝牙协议对接文档

**版本**: v1.0  
**更新**: 2026-05-31  
**适用**: iOS / Android App 蓝牙模块开发

---

## 1. 概述

设备使用自定义 BLE 数据加密协议，基于 **AES-128-ECB** 对称加密。连接后需先完成四步认证握手，认证成功后方可收发业务数据。

### 密钥规则（重要）

> ⚠️ 密钥字节 = **字符串的 ASCII 值**，不是十六进制解析！
>
> 例如公钥字符串 `"0000a8595f462e9f"`:
> ```
> byte[0] = 0x30 ('0')
> byte[1] = 0x30 ('0')
> byte[2] = 0x30 ('0')
> byte[3] = 0x30 ('0')
> byte[4] = 0x61 ('a')
> ...
> ```

---

## 2. 数据包格式

### 2.1 协议包（TCP Demo / 无 ATT 头）

```
┌──────┬──────┬────────┬────────┬────────────────────┬──────┐
│ HEAD1│ HEAD2│ LEN_H  │ LEN_L  │  AES-ECB 密文      │ CRC  │
│ 0xCC │ 0xDD │ (High) │ (Low)  │  (N字节, N%16==0)  │ 1byte│
└──────┴──────┴────────┴────────┴────────────────────┴──────┘
```

| 字段 | 大小 | 说明 |
|------|------|------|
| HEAD1 | 1B | 固定 `0xCC` |
| HEAD2 | 1B | 固定 `0xDD` |
| LEN | 2B | 密文长度（大端序），**必须是 16 的倍数** |
| 密文 | N B | AES-128-ECB 加密后的数据 |
| CRC | 1B | 密文所有字节累加，取低 8 位 |

### 2.2 真实 BLE 传输（含 ATT 头）

```
┌──────┬──────────┬──────────┬──────────────────────────────┐
│ 0x1B │ HANDLE_L │ HANDLE_H │  上面的协议包（CC DD ...）    │
└──────┴──────────┴──────────┴──────────────────────────────┘
```

| 字段 | 大小 | 说明 |
|------|------|------|
| 0x1B | 1B | ATT Handle Value Notification 操作码 |
| HANDLE | 2B | GATT 特征句柄（小端序），默认 `0x1A 0x00`（=0x001A） |

> 📌 **TCP Demo 测试时无需 ATT 头**，直接发送协议包即可。

### 2.3 明文格式（加密前）

```
┌────────┬──────────────────────────┬──────────────────┐
│ MSG_ID │  JSON 数据               │  PADDING (0x00)  │
│ 1 byte │  UTF-8 字符串            │  补齐到 16字节倍数│
└────────┴──────────────────────────┴──────────────────┘
```

| 字段 | 说明 |
|------|------|
| MSG_ID | 命令字节（见下表） |
| JSON 数据 | 业务载荷，UTF-8 编码 |
| PADDING | `0x00` 填充，使总长度为 16 的倍数 |

---

## 3. 命令字节表

| 命令 | 值 | 方向 | 加密密钥 | 说明 |
|------|----|------|----------|------|
| `AUTH_REQ`     | `0x01` | App → Device | 公钥 | 认证请求 |
| `AUTH_RSP`     | `0x02` | Device → App | 公钥 | 认证响应（含私钥） |
| `AUTH_ACK`     | `0x03` | App → Device | 私钥 | 认证确认（含设备标识） |
| `AUTH_CONFIRM` | `0x04` | Device → App | 私钥 | 认证完成确认 |
| `DATA`         | `0x05` | 双向        | 私钥 | 业务数据（JSON） |
| `APP_SYSTEM`   | `0x06` | App → Device | 私钥 | 系统命令（上报 AppType） |
| `APP_SYS_ACK`  | `0x07` | Device → App | 私钥 | 系统命令确认（含MTU） |

---

## 4. 认证流程（四步握手）

```
App (手机)                              Device (设备)
   │                                       │
   │  ①  AUTH_REQ (0x01)                  │
   │  ─── 公钥加密，payload=空 ───────────▶│
   │                                       │ 生成随机私钥
   │  ②  AUTH_RSP (0x02)                  │
   │◀─── 公钥加密，payload=私钥字符串 ──────│
   │                                       │
   │  ③  AUTH_ACK (0x03)                  │
   │  ─── 私钥加密，payload=设备标识 ──────▶│ 验证设备标识
   │                                       │
   │  ④  AUTH_CONFIRM (0x04)              │
   │◀─── 私钥加密，payload=0x00(成功) ─────│
   │                                       │
   │  ⑤  正常数据交互 (0x05)              │
   │  ◀─────────── 私钥加密 ─────────────▶│
```

---

## 5. 步骤详解

### 步骤① App 发送 AUTH_REQ

**加密密钥**：公钥（`"0000" + 设备标识`，16字符，ASCII 字节）

**明文**：

```
[0x01]    ← MSG_ID = AUTH_REQ
[0x00 × N] ← 填充到 16 字节
```

**示例（公钥 = "0000a8595f462e9f"）**：

```
明文(16B): 01 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
AES-ECB 加密后 → 密文(16B): XX XX XX ... XX
协议包: CC DD 00 10 [16字节密文] CRC
```

---

### 步骤② Device 回复 AUTH_RSP

**加密密钥**：公钥

**明文**：

```
[0x02]                      ← MSG_ID = AUTH_RSP
[私钥字符串 16字节 ASCII]    ← 例如 "3a4f8b2c1e9d7f05"
[填充到 32 字节]
```

**App 收到后**：
- 取出 payload 前 16 字节 = 私钥字符串
- 后续所有通信改用此私钥加密/解密

---

### 步骤③ App 发送 AUTH_ACK

**加密密钥**：私钥（步骤② 获得）

**明文**：

```
[0x03]                        ← MSG_ID = AUTH_ACK
[设备标识 12字节 ASCII]        ← 公钥的后 12 字符（去掉 "0000" 前缀）
[填充到 16 字节]
```

**示例**（公钥 = `"0000a8595f462e9f"`）：

```
设备标识 = "a8595f462e9f"（12字节）
明文(16B): 03 61 38 35 39 35 66 34 36 32 65 39 66 00 00 00
```

---

### 步骤④ Device 回复 AUTH_CONFIRM

**加密密钥**：私钥

**明文**：

```
[0x04]    ← MSG_ID = AUTH_CONFIRM
[0x00]    ← 成功标志
[填充]
```

App 收到 `0x04` 且 payload[0] == `0x00` → **认证成功**，后续使用私钥收发数据。

---

## 6. 数据交互（认证后）

### App → Device

```json
{"cmd": "start_mowing", "area": 1}
```

明文：

```
[0x05][JSON字节][填充]
```

### Device → App（推送状态）

```json
{"type": "status", "battery": 87, "state": "mowing", "signal": -65}
```

### APP_SYSTEM 命令（可选，上报 App 类型）

App 连接后可发送 `0x06`，通知设备 App 类型（影响 MTU 分包大小）：

```
明文: [0x06][app_type: 0x00=iOS / 0x01=Android][填充]
```

Device 回复 `0x07`，payload = MTU 大小（2字节，大端序）：

| AppType | MTU |
|---------|-----|
| iOS (0x00) | 143 字节 |
| Android (0x01) | 207 字节 |

---

## 7. 公钥获取方式

公钥通过以下方式之一提供给 App：

| 方式 | 说明 |
|------|------|
| 蓝牙广播包 | 设备在广播数据中携带设备标识（12字符） |
| 二维码 / 条码 | 设备标签上印刷，App 扫码获取 |
| 固定配置 | 调试阶段写死 `"a8595f462e9f"` |

App 收到设备标识后：

```
public_key = "0000" + device_id   // 共16字符
key_bytes[i] = ASCII(public_key[i])  // 直接用字符的 ASCII 值作为密钥字节
```

---

## 8. 错误处理

| 场景 | 处理建议 |
|------|----------|
| 5 秒内未完成认证 | 设备自动重置，App 重新发 AUTH_REQ |
| CRC 校验失败 | 丢弃此包，重发 |
| 解密后 CMD 不识别 | 丢弃，继续等待 |
| AUTH_CONFIRM payload[0] != 0x00 | 认证失败，断开重连 |

---

## 9. 快速测试（TCP Demo）

1. **启动设备模拟器**：

```bash
cd build && ./demo_tcp_device a8595f462e9f 8888
```

2. **查看公钥**：终端会打印 `public_key: 0000a8595f462e9f`

3. **App 连接** `127.0.0.1:8888`，按上述协议发送认证包

4. **运行自测**（不需要网络）：

```bash
./demo_encrypt_test
```

---

## 10. 加密示例代码（伪代码）

```python
import pyaes  # 或任意 AES 库

DEVICE_ID  = "a8595f462e9f"
PUBLIC_KEY = "0000" + DEVICE_ID  # "0000a8595f462e9f"
key_bytes  = [ord(c) for c in PUBLIC_KEY]  # ASCII 值作为密钥

def make_packet(cmd_byte, json_str, key_bytes):
    # 1. 构造明文
    plaintext = bytes([cmd_byte]) + json_str.encode('utf-8')
    # 2. 零填充到 16 字节对齐
    pad_len = (16 - len(plaintext) % 16) % 16
    plaintext += b'\x00' * pad_len
    # 3. AES-128-ECB 加密
    aes = pyaes.AESModeOfOperationECB(bytes(key_bytes))
    ciphertext = b''.join(aes.encrypt(plaintext[i:i+16]) for i in range(0, len(plaintext), 16))
    # 4. CRC
    crc = sum(ciphertext) & 0xFF
    # 5. 组包
    packet = bytes([0xCC, 0xDD, len(ciphertext) >> 8, len(ciphertext) & 0xFF])
    packet += ciphertext + bytes([crc])
    return packet

# 发送 AUTH_REQ (0x01)
pkt = make_packet(0x01, "", key_bytes)
sock.send(pkt)
```

---

*文档由 bt_encrypt_sdk 自动生成，如有问题请联系设备端开发。*
