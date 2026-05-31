#include "auth_manager.h"
#include "logger.h"
#include <thread>
#include <chrono>
#include <cstring>

// ─────────────────────────────────────────────────────────────────────────────
// 构造/析构
// ─────────────────────────────────────────────────────────────────────────────

AuthManager::AuthManager() {}
AuthManager::~AuthManager() {}

bool AuthManager::init(std::shared_ptr<AesManager> aes_mgr,
                       std::shared_ptr<IBluetoothTransport> transport) {
    if (!aes_mgr || !transport) {
        BT_LOG_ERROR("AuthManager::init: null aes_mgr or transport");
        return false;
    }
    aes_       = aes_mgr;
    transport_ = transport;
    initialized_ = true;
    BT_LOG_INFO("AuthManager initialized");
    return true;
}

// ─────────────────────────────────────────────────────────────────────────────
// 数据入口（传输层回调调用此函数）
// ─────────────────────────────────────────────────────────────────────────────

void AuthManager::on_raw_data(const uint8_t* data, uint32_t len) {
    if (!initialized_) {
        BT_LOG_ERROR("AuthManager not initialized");
        return;
    }

    // 将原始数据组装成 vector 交给 parse_packet
    std::vector<uint8_t> packet(data, data + len);

    ProtocolCommand cmd;
    std::vector<uint8_t> payload;

    if (!aes_->parse_packet(packet, cmd, payload)) {
        BT_LOG_ERROR("on_raw_data: parse_packet failed, len=%u", len);
        return;
    }

    BT_LOG_INFO("▶ Received cmd=0x%02x payload_len=%zu", static_cast<uint8_t>(cmd), payload.size());

    switch (cmd) {
        case ProtocolCommand::AUTH_REQ_CMD:
            handle_auth_req(payload);
            break;
        case ProtocolCommand::AUTH_ACK_CMD:
            handle_auth_ack(payload);
            break;
        case ProtocolCommand::DATA_CMD:
            handle_data_cmd(payload);
            break;
        case ProtocolCommand::APP_SYSTEM_CMD:
            handle_app_system_cmd(payload);
            break;
        default:
            BT_LOG_WARN("on_raw_data: unknown cmd=0x%02x", static_cast<uint8_t>(cmd));
            break;
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// 认证步骤处理
// ─────────────────────────────────────────────────────────────────────────────

/**
 * 步骤 1：收到 App 的认证请求（0x01），用公钥解密
 *         → 生成随机私钥
 *         → 回复认证响应（0x02），用公钥加密，payload = 私钥字符串(16字节)
 */
bool AuthManager::handle_auth_req(const std::vector<uint8_t>& /*payload*/) {
    BT_LOG_INFO("─── Step 1: AUTH_REQ received ───");

    // 生成随机私钥
    if (!aes_->generate_random_private_key()) {
        BT_LOG_ERROR("handle_auth_req: failed to generate private key");
        if (on_auth_failed_) on_auth_failed_("key generation failed");
        return false;
    }
    aes_->set_auth_state(AuthState::REQ_OK);

    // 发送私钥（用公钥加密，16字节字符串）
    const std::string& priv = aes_->get_private_key();
    std::vector<uint8_t> priv_bytes(priv.begin(), priv.end());

    if (!send_packet(/*use_private=*/false,
                     ProtocolCommand::AUTH_RSP_CMD,
                     priv_bytes.data(), static_cast<uint32_t>(priv_bytes.size()))) {
        BT_LOG_ERROR("handle_auth_req: failed to send AUTH_RSP");
        return false;
    }

    BT_LOG_INFO("─── Step 2: AUTH_RSP sent (private_key='%s') ───", priv.c_str());

    // 超时保护：1 秒内未完成认证则重置
    auto aes_weak = std::weak_ptr<AesManager>(aes_);
    std::thread([aes_weak]() {
        std::this_thread::sleep_for(std::chrono::seconds(5));
        auto aes = aes_weak.lock();
        if (aes && aes->get_auth_state() != AuthState::OK) {
            BT_LOG_WARN("Auth timeout (5s), resetting to NONE");
            aes->reset_auth();
        }
    }).detach();

    return true;
}

/**
 * 步骤 2：收到 App 的认证确认（0x03），用私钥解密
 *         payload = 设备标识（12字节，App 已知的公钥后12字符）
 *         → 验证标识 → 回复确认（0x04）
 */
bool AuthManager::handle_auth_ack(const std::vector<uint8_t>& payload) {
    BT_LOG_INFO("─── Step 3: AUTH_ACK received, payload_len=%zu ───", payload.size());

    if (payload.size() < 12) {
        BT_LOG_ERROR("handle_auth_ack: payload too short %zu (need 12)", payload.size());
        if (on_auth_failed_) on_auth_failed_("auth_ack payload too short");
        return false;
    }

    // 提取设备标识（前12字节）
    std::string recv_id(reinterpret_cast<const char*>(payload.data()), 12);

    // 构造期望值: App 应该发回 public_key 的后12字符
    const std::string& pub_key = aes_->get_public_key();
    std::string expected_id    = pub_key.substr(4, 12);  // "0000XXXXXXXX" → "XXXXXXXX"

    BT_LOG_INFO("AUTH_ACK verify: recv='%s' expected='%s'", recv_id.c_str(), expected_id.c_str());

    if (recv_id != expected_id) {
        BT_LOG_ERROR("AUTH_ACK: verification FAILED");
        if (on_auth_failed_) on_auth_failed_("device_id mismatch");
        return false;
    }

    // 认证成功
    aes_->set_auth_state(AuthState::OK);

    // 发送确认（0x04），用私钥加密，payload = {0x00}（成功标志）
    uint8_t ok = 0x00;
    if (!send_packet(/*use_private=*/true, ProtocolCommand::AUTH_ACK_CONFIRM, &ok, 1)) {
        BT_LOG_ERROR("handle_auth_ack: failed to send AUTH_ACK_CONFIRM");
        return false;
    }

    BT_LOG_INFO("─── Step 4: AUTH_ACK_CONFIRM sent → Auth SUCCESS ───");

    if (on_auth_success_) on_auth_success_();
    return true;
}

/**
 * 正常数据（0x05），认证成功后才处理
 */
bool AuthManager::handle_data_cmd(const std::vector<uint8_t>& payload) {
    if (aes_->get_auth_state() != AuthState::OK) {
        BT_LOG_WARN("handle_data_cmd: not authenticated, drop packet");
        return false;
    }
    BT_LOG_INFO("DATA_CMD: %zu bytes", payload.size());
    if (on_data_recv_) on_data_recv_(payload);
    return true;
}

/**
 * 系统命令（0x06）：App 上报 AppType（iOS/Android）
 * 设备回应 MTU 大小
 */
bool AuthManager::handle_app_system_cmd(const std::vector<uint8_t>& payload) {
    if (payload.empty()) return false;

    AppType app_type = static_cast<AppType>(payload[0]);
    BT_LOG_INFO("APP_SYSTEM_CMD: app_type=%d", static_cast<int>(app_type));

    uint16_t mtu = (app_type == AppType::ANDROID) ? MTU_ANDROID : MTU_IOS;

    uint8_t mtu_buf[2];
    mtu_buf[0] = (mtu >> 8) & 0xFF;
    mtu_buf[1] = mtu & 0xFF;

    send_packet(/*use_private=*/true, ProtocolCommand::APP_SYSTEM_ACK_CMD, mtu_buf, 2);

    if (on_app_sys_cmd_) on_app_sys_cmd_(app_type);
    return true;
}

// ─────────────────────────────────────────────────────────────────────────────
// 主动发送
// ─────────────────────────────────────────────────────────────────────────────

bool AuthManager::send_data(const std::string& json_str) {
    return send_data(reinterpret_cast<const uint8_t*>(json_str.c_str()),
                     static_cast<uint32_t>(json_str.size()));
}

bool AuthManager::send_data(const uint8_t* payload, uint32_t len) {
    if (aes_->get_auth_state() != AuthState::OK) {
        BT_LOG_ERROR("send_data: not authenticated");
        return false;
    }
    return send_packet(/*use_private=*/true, ProtocolCommand::DATA_CMD, payload, len);
}

// ─────────────────────────────────────────────────────────────────────────────
// 内部发送
// ─────────────────────────────────────────────────────────────────────────────

bool AuthManager::send_packet(bool use_private_key, ProtocolCommand cmd,
                               const uint8_t* data, uint32_t len) {
    std::vector<uint8_t> packet;
    if (!aes_->create_packet(use_private_key, cmd, data, len, packet)) {
        BT_LOG_ERROR("send_packet: create_packet failed for cmd=0x%02x", static_cast<uint8_t>(cmd));
        return false;
    }
    if (!transport_->send(packet)) {
        BT_LOG_ERROR("send_packet: transport send failed for cmd=0x%02x", static_cast<uint8_t>(cmd));
        return false;
    }
    BT_LOG_INFO("◀ Sent cmd=0x%02x %zu bytes", static_cast<uint8_t>(cmd), packet.size());
    return true;
}

// ─────────────────────────────────────────────────────────────────────────────
// 状态 & 重置
// ─────────────────────────────────────────────────────────────────────────────

bool AuthManager::is_authenticated() const {
    return aes_->get_auth_state() == AuthState::OK;
}

void AuthManager::reset() {
    aes_->reset_auth();
    BT_LOG_INFO("AuthManager reset");
}
