#pragma once

#include <cstdint>
#include <string>
#include <vector>

/**
 * @file protocol_types.h
 * @brief 蓝牙加密协议常量、枚举定义
 *
 * 协议格式（两层）：
 *
 * 外层（自定义协议层）：
 *   [CC][DD][LEN_H][LEN_L][...AES-ECB 密文...][CRC]
 *   - CC DD      : 魔数，用于识别协议包
 *   - LEN_H/L    : 密文长度（大端），必须是 16 的倍数
 *   - AES-ECB    : AES-128-ECB 加密后的数据块
 *   - CRC        : 所有密文字节求和取低 8 位
 *
 * 内层（明文，加密前）：
 *   [MSG_ID][...JSON_DATA...][PADDING 0x00]
 *   - MSG_ID     : ProtocolCommand 枚举值（1字节）
 *   - JSON_DATA  : UTF-8 JSON 字符串
 *   - PADDING    : 零填充，补齐至 16 字节对齐
 *
 * 可选 ATT 包头（真实 BLE 传输时）：
 *   [0x1B][HANDLE_L][HANDLE_H][...自定义协议层...]
 *   - 0x1B       : ATT Handle Value Notification 操作码
 *   - HANDLE     : GATT 特征句柄（小端序）
 *   - 后续数据   : 完整的自定义协议层
 */

// ─── 协议魔数 ───────────────────────────────────────────────
constexpr uint8_t PROTO_HEAD1 = 0xCC;
constexpr uint8_t PROTO_HEAD2 = 0xDD;

// ─── AES 参数 ────────────────────────────────────────────────
constexpr int AES_BLOCK_SIZE  = 16;   ///< AES 块大小（字节）
constexpr int AES_KEY_SIZE    = 16;   ///< AES-128 密钥长度
constexpr int BREEZE_IV_SIZE  = 16;   ///< CBC IV 长度
constexpr const char* BREEZE_FIXED_IV = "123aqwed#*$!(4ju"; ///< Breeze CBC 固定 IV（TODO: 改为随机）

// ─── 协议命令字节 ─────────────────────────────────────────────
enum class ProtocolCommand : uint8_t {
    AUTH_REQ_CMD        = 0x01,  ///< App → Device: 认证请求
    AUTH_RSP_CMD        = 0x02,  ///< Device → App: 认证响应（含私钥）
    AUTH_ACK_CMD        = 0x03,  ///< App → Device: 认证确认（含设备标识）
    AUTH_ACK_CONFIRM    = 0x04,  ///< Device → App: 认证完成确认
    DATA_CMD            = 0x05,  ///< 双向: 业务数据（JSON）
    APP_SYSTEM_CMD      = 0x06,  ///< App → Device: 系统命令（如上报AppType）
    APP_SYSTEM_ACK_CMD  = 0x07,  ///< Device → App: 系统命令确认（含MTU）
};

// ─── 认证状态机 ───────────────────────────────────────────────
enum class AuthState : int {
    NONE   = 0,  ///< 未认证，使用公钥加密
    REQ_OK = 1,  ///< 已收到认证请求，等待确认
    OK     = 2,  ///< 认证完成，使用私钥加密
};

// ─── App 类型（影响 MTU/分包大小）────────────────────────────
enum class AppType : uint8_t {
    IOS     = 0,
    ANDROID = 1,
};

// ─── MTU / 分包大小 ───────────────────────────────────────────
constexpr uint16_t MTU_IOS     = 143;  ///< iOS 分包字节数
constexpr uint16_t MTU_ANDROID = 207;  ///< Android 分包字节数

// ─── ATT 包头相关 ─────────────────────────────────────────────
constexpr uint8_t  ATT_NOTIFY_OPCODE    = 0x1B;   ///< ATT Handle Value Notification
constexpr uint16_t GATT_AUTH_HANDLE     = 0x001A; ///< 认证特征句柄（小端：0x1A 0x00）
constexpr uint16_t GATT_DATA_HANDLE     = 0x001D; ///< 数据传输特征句柄

// ─── 辅助函数 ─────────────────────────────────────────────────
inline std::string bytes_to_hex(const uint8_t* data, size_t len) {
    std::string out;
    out.reserve(len * 3);
    char buf[4];
    for (size_t i = 0; i < len; ++i) {
        snprintf(buf, sizeof(buf), "%02x ", data[i]);
        out += buf;
    }
    return out;
}

inline std::string bytes_to_hex(const std::vector<uint8_t>& v) {
    return bytes_to_hex(v.data(), v.size());
}
