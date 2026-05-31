#pragma once

#include <cstdint>
#include <string>
#include <vector>
#include <mutex>
#include "protocol_types.h"

/**
 * @file aes_manager.h
 * @brief AES 加密管理器
 *
 * 职责：
 *  1. 管理公钥 / 私钥（密钥字节 = ASCII 字符值，非十六进制解析）
 *  2. 管理认证状态机（NONE → REQ_OK → OK）
 *  3. AES-128-ECB 加密/解密（自定义协议层）
 *  4. 协议包的组装与解析
 *  5. AES-128-CBC 加密/解密（Breeze 协议，可选）
 *
 * ⚠️ 注意：密钥是 16 字节的 ASCII 字符串，不是十六进制字节！
 *   例如公钥 "0000aabbccddee11" → key bytes = {0x30,0x30,0x30,0x30,0x61,0x61,...}
 */
class AesManager {
public:
    AesManager();
    ~AesManager();

    // ─── 初始化 ──────────────────────────────────────────────────
    /**
     * @brief 初始化，用 device_id 生成公钥
     * @param device_id 设备唯一标识（12字符，例如 WiFi MAC "a8595f462e9f"）
     *                  公钥 = "0000" + device_id（共16字符）
     * @return true 成功
     *
     * TODO: 如果没有 WiFi 网卡，可以传入任意唯一标识（SN、BT MAC 等）
     */
    bool initialize(const std::string& device_id);

    // ─── 密钥管理 ────────────────────────────────────────────────
    bool        generate_random_private_key();   ///< 生成随机私钥（使用 /dev/urandom）
    void        reset_private_key();             ///< 重置私钥为全零
    void        set_public_key(const std::string& key);
    void        set_private_key(const std::string& key);  ///< 直接设置私钥（App侧收到AUTH_RSP后使用）

    const std::string& get_public_key()  const { return public_key_; }
    const std::string& get_private_key() const { return private_key_; }

    // ─── 认证状态 ────────────────────────────────────────────────
    AuthState   get_auth_state();
    void        set_auth_state(AuthState state);
    void        reset_auth();   ///< 重置为未认证状态（断连时调用）

    // ─── 底层 AES-128-ECB ────────────────────────────────────────
    /**
     * @brief ECB 加密（输入输出长度必须是 16 的倍数）
     * @return 0 成功，-1 失败
     */
    int encrypt_data(const uint8_t* input, uint8_t* output,
                     const uint8_t* key, uint32_t length);

    int decrypt_data(const uint8_t* input, uint8_t* output,
                     const uint8_t* key, uint32_t length);

    // ─── 协议包操作 ──────────────────────────────────────────────
    /**
     * @brief 创建协议数据包
     *   输出格式: [CC][DD][LEN_H][LEN_L][AES密文][CRC]
     *
     * @param use_private_key true=用私钥, false=用公钥
     * @param cmd             协议命令
     * @param data            payload（JSON 字节，不含命令字节）
     * @param data_len        payload 长度
     * @param output          输出协议包
     */
    bool create_packet(bool use_private_key,
                       ProtocolCommand cmd,
                       const uint8_t* data, uint32_t data_len,
                       std::vector<uint8_t>& output);

    /**
     * @brief 解析协议数据包（自动根据认证状态选择解密密钥）
     *   输入格式: [CC][DD][LEN_H][LEN_L][AES密文][CRC]
     *
     * @param packet    完整协议包字节
     * @param cmd       输出：解析出的命令
     * @param payload   输出：解密后的 payload（JSON 字节，不含命令字节）
     * @return true 解析成功
     */
    bool parse_packet(const std::vector<uint8_t>& packet,
                      ProtocolCommand& cmd,
                      std::vector<uint8_t>& payload);

    // ─── 便捷接口 ────────────────────────────────────────────────
    /**
     * @brief 创建协议包（根据当前认证状态自动选择密钥）
     */
    bool create_packet_auto(ProtocolCommand cmd,
                            const uint8_t* data, uint32_t data_len,
                            std::vector<uint8_t>& output);

    // ─── CRC 计算 ────────────────────────────────────────────────
    static uint8_t  calculate_checksum(const uint8_t* data, uint32_t length);
    static uint32_t align_to_block(uint32_t length);

    // ─── Breeze 协议支持（TODO: 按需实现）────────────────────────
    /**
     * @brief 派生 Breeze 认证密钥（SHA256）
     * TODO: 如果新项目需要 Alibaba Breeze 协议则实现，否则留空
     */
    bool derive_breeze_key(const std::vector<uint8_t>& random_data,
                           const std::string& product_id,
                           const std::string& device_name,
                           const std::string& device_secret,
                           std::vector<uint8_t>& derived_key);

    // ─── 工具 ────────────────────────────────────────────────────
    static bool get_random_bytes(uint8_t* buffer, uint32_t size);

private:
    bool decrypt_with_current_key(const std::vector<uint8_t>& encrypted,
                                  std::vector<uint8_t>& decrypted);

    bool create_packet_with_raw_key(const uint8_t* key_bytes,
                                    ProtocolCommand cmd,
                                    const uint8_t* data, uint32_t data_len,
                                    std::vector<uint8_t>& output);

private:
    std::string public_key_;      ///< 16 字节 ASCII 字符串
    std::string private_key_;     ///< 16 字节 ASCII 字符串
    AuthState   auth_state_;
    mutable std::mutex auth_mutex_;
};
