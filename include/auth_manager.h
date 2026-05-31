#pragma once

#include <cstdint>
#include <functional>
#include <memory>
#include <vector>
#include "protocol_types.h"
#include "aes_manager.h"
#include "bt_transport.h"

/**
 * @file auth_manager.h
 * @brief 蓝牙认证状态机管理器
 *
 * 负责处理四步握手认证流程：
 *
 *   App                          Device
 *    │──[0x01 AUTH_REQ, 公钥加密]──▶│  App 发送认证请求
 *    │◀─[0x02 AUTH_RSP, 公钥加密]───│  Device 回应：包含私钥(16字节)
 *    │──[0x03 AUTH_ACK, 私钥加密]──▶│  App 确认：包含设备标识(12字节)
 *    │◀─[0x04 AUTH_CONFIRM, 私钥]───│  Device 最终确认（0x00=成功）
 *    │                              │
 *    │──[0x05 DATA_CMD, 私钥加密]──▶│  后续正常数据交互
 *
 * 认证成功后的 OnAuthSuccess 回调会触发，通知上层可以开始发数据。
 */
class AuthManager {
public:
    // ─── 回调类型 ────────────────────────────────────────────────
    using OnAuthSuccess = std::function<void()>;
    using OnAuthFailed  = std::function<void(const std::string& reason)>;
    using OnDataReceived = std::function<void(const std::vector<uint8_t>& json_bytes)>;
    using OnAppSystemCmd = std::function<void(AppType app_type)>;

    AuthManager();
    ~AuthManager();

    /**
     * @brief 初始化
     * @param aes_mgr  AES 管理器
     * @param transport 传输层
     */
    bool init(std::shared_ptr<AesManager> aes_mgr,
              std::shared_ptr<IBluetoothTransport> transport);

    // ─── 回调注册 ────────────────────────────────────────────────
    void set_on_auth_success(OnAuthSuccess cb)    { on_auth_success_ = std::move(cb); }
    void set_on_auth_failed(OnAuthFailed cb)      { on_auth_failed_  = std::move(cb); }
    void set_on_data_received(OnDataReceived cb)  { on_data_recv_    = std::move(cb); }
    void set_on_app_system_cmd(OnAppSystemCmd cb) { on_app_sys_cmd_  = std::move(cb); }

    // ─── 数据入口 ────────────────────────────────────────────────
    /**
     * @brief 处理收到的原始数据（由传输层回调触发）
     * @param data 原始字节（已去掉 ATT 头，从 CC DD 开始）
     * @param len  数据长度
     */
    void on_raw_data(const uint8_t* data, uint32_t len);

    // ─── 主动发送 ────────────────────────────────────────────────
    /**
     * @brief 发送业务数据（需先完成认证）
     * @param json_str JSON 字符串
     * @return true 发送成功
     */
    bool send_data(const std::string& json_str);

    /**
     * @brief 发送原始 payload（自动加密）
     */
    bool send_data(const uint8_t* payload, uint32_t len);

    // ─── 状态 ────────────────────────────────────────────────────
    bool is_authenticated() const;
    void reset();

private:
    // ─── 协议处理 ────────────────────────────────────────────────
    bool handle_auth_req(const std::vector<uint8_t>& payload);
    bool handle_auth_ack(const std::vector<uint8_t>& payload);
    bool handle_data_cmd(const std::vector<uint8_t>& payload);
    bool handle_app_system_cmd(const std::vector<uint8_t>& payload);

    // ─── 发送辅助 ────────────────────────────────────────────────
    bool send_packet(bool use_private_key, ProtocolCommand cmd,
                     const uint8_t* data, uint32_t len);

private:
    std::shared_ptr<AesManager>           aes_;
    std::shared_ptr<IBluetoothTransport>  transport_;
    bool initialized_ = false;

    OnAuthSuccess  on_auth_success_;
    OnAuthFailed   on_auth_failed_;
    OnDataReceived on_data_recv_;
    OnAppSystemCmd on_app_sys_cmd_;
};
