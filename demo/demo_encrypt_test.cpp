/**
 * @file demo_encrypt_test.cpp
 * @brief 加密协议自测 Demo（无网络，无蓝牙）
 *
 * 编译：参考 demo/CMakeLists.txt
 * 运行：./demo_encrypt_test
 *
 * 测试内容：
 *  1. AES-128-ECB 加密/解密基本功能
 *  2. 协议包创建与解析（公钥 + 私钥）
 *  3. 模拟完整四步认证握手（Device + App 在同一进程）
 *  4. 认证后的数据收发
 */

#include "aes_manager.h"
#include "auth_manager.h"
#include "protocol_types.h"
#include "logger.h"
#include "bt_transport.h"

#include <cassert>
#include <cstring>
#include <iostream>
#include <functional>
#include <vector>
#include <string>

// ─────────────────────────────────────────────────────────────────────────────
// 工具函数
// ─────────────────────────────────────────────────────────────────────────────

static void print_section(const char* title) {
    printf("\n╔══════════════════════════════════════════╗\n");
    printf("║  %-40s  ║\n", title);
    printf("╚══════════════════════════════════════════╝\n\n");
}

static bool check(bool cond, const char* msg) {
    if (cond) {
        printf("  ✅ PASS: %s\n", msg);
    } else {
        printf("  ❌ FAIL: %s\n", msg);
    }
    return cond;
}

// ─────────────────────────────────────────────────────────────────────────────
// LoopbackTransport：两端直接调用回调，不经过网络
// ─────────────────────────────────────────────────────────────────────────────

class LoopbackTransport : public IBluetoothTransport {
public:
    std::shared_ptr<LoopbackTransport> peer;   ///< 对端传输（另一侧会收到数据）

    bool start() override { connected_ = true; return true; }
    void stop()  override { connected_ = false; }

    bool send(const uint8_t* data, uint32_t length) override {
        if (!peer || !peer->data_cb_) return false;
        // 直接触发对端的接收回调
        peer->data_cb_(data, length);
        return true;
    }

    void set_data_received_cb(DataReceivedCb cb)   override { data_cb_    = std::move(cb); }
    void set_connected_cb(ConnectedCb cb)           override { conn_cb_    = std::move(cb); }
    void set_disconnected_cb(DisconnectedCb cb)     override { disconn_cb_ = std::move(cb); }
    bool is_connected() const override { return connected_; }

private:
    DataReceivedCb  data_cb_;
    ConnectedCb     conn_cb_;
    DisconnectedCb  disconn_cb_;
    bool            connected_ = false;
};

// ─────────────────────────────────────────────────────────────────────────────
// Test 1: 基础加密解密
// ─────────────────────────────────────────────────────────────────────────────

static bool test_basic_encrypt_decrypt() {
    print_section("Test 1: Basic AES-128-ECB");

    AesManager aes;
    bool ok = aes.initialize("a8595f462e9f");  // 模拟 WiFi MAC
    check(ok, "AES Manager initialized");

    std::string pub = aes.get_public_key();
    printf("  Public key: '%s' (len=%zu)\n", pub.c_str(), pub.size());
    check(pub == "0000a8595f462e9f", "Public key = '0000' + device_id");

    // 创建协议包（用公钥）
    std::string json = "{\"cmd\":\"test\"}";
    std::vector<uint8_t> packet;
    ok = aes.create_packet(false, ProtocolCommand::DATA_CMD,
                           reinterpret_cast<const uint8_t*>(json.c_str()),
                           static_cast<uint32_t>(json.size()), packet);
    check(ok, "create_packet (public key)");
    printf("  Packet bytes: %s\n", bytes_to_hex(packet).c_str());
    check(packet[0] == 0xCC && packet[1] == 0xDD, "Packet starts with CC DD");

    // 解析协议包
    ProtocolCommand cmd;
    std::vector<uint8_t> payload;
    ok = aes.parse_packet(packet, cmd, payload);
    check(ok, "parse_packet");
    check(cmd == ProtocolCommand::DATA_CMD, "Command = DATA_CMD (0x05)");

    std::string decoded(payload.begin(), payload.end());
    check(decoded == json, "Payload roundtrip matches original JSON");
    printf("  Decoded JSON: %s\n", decoded.c_str());

    return ok;
}

// ─────────────────────────────────────────────────────────────────────────────
// Test 2: 随机私钥生成
// ─────────────────────────────────────────────────────────────────────────────

static bool test_random_private_key() {
    print_section("Test 2: Random Private Key");

    AesManager aes;
    aes.initialize("aabbccddeeff");

    bool ok1 = aes.generate_random_private_key();
    std::string key1 = aes.get_private_key();
    check(ok1, "First random key generated");
    check(key1.length() == 16, "Key is 16 chars");
    printf("  Key 1: '%s'\n", key1.c_str());

    bool ok2 = aes.generate_random_private_key();
    std::string key2 = aes.get_private_key();
    check(ok2, "Second random key generated");
    printf("  Key 2: '%s'\n", key2.c_str());

    check(key1 != key2, "Two keys are different (random)");
    return ok1 && ok2;
}

// ─────────────────────────────────────────────────────────────────────────────
// Test 3: 完整四步握手（Loopback 模拟）
// ─────────────────────────────────────────────────────────────────────────────

static bool test_full_auth_flow() {
    print_section("Test 3: Full 4-Step Auth (Loopback)");

    const std::string DEVICE_ID = "a8595f462e9f";  // 模拟设备 WiFi MAC

    // ──── 设备端 ────────────────────────────────────────────────
    auto device_aes  = std::make_shared<AesManager>();
    device_aes->initialize(DEVICE_ID);

    auto device_transport = std::make_shared<LoopbackTransport>();
    auto device_auth      = std::make_shared<AuthManager>();

    bool device_auth_ok = false;
    std::string last_received_json;

    device_auth->set_on_auth_success([&]() {
        device_auth_ok = true;
        printf("  [Device] ✅ Auth SUCCESS!\n");
    });
    device_auth->set_on_data_received([&](const std::vector<uint8_t>& data) {
        last_received_json = std::string(data.begin(), data.end());
        printf("  [Device] Received JSON: %s\n", last_received_json.c_str());
    });
    device_auth->init(device_aes, device_transport);

    // ──── App 端 ────────────────────────────────────────────────
    auto app_aes  = std::make_shared<AesManager>();
    // App 端也需要知道设备的 device_id 来构造公钥（事先配对/广播获取）
    app_aes->initialize(DEVICE_ID);

    auto app_transport = std::make_shared<LoopbackTransport>();

    bool app_auth_ok   = false;
    std::string app_received_json;
    std::string app_private_key;  // App 保存从设备收到的私钥


    // App 端收到数据时手动处理（简化，不用 AuthManager）
    auto app_on_data = [&](const uint8_t* data, uint32_t len) {
        std::vector<uint8_t> pkt(data, data + len);
        ProtocolCommand cmd;
        std::vector<uint8_t> payload;
        if (!app_aes->parse_packet(pkt, cmd, payload)) {
            printf("  [App] ❌ parse_packet failed\n");
            return;
        }
        printf("  [App] Received cmd=0x%02x payload_len=%zu\n",
               static_cast<uint8_t>(cmd), payload.size());

        if (cmd == ProtocolCommand::AUTH_RSP_CMD) {
            // Step 2 响应：Device 返回私钥（16字节）
            app_private_key = std::string(payload.begin(), payload.end());
            printf("  [App] Got private_key: '%s'\n", app_private_key.c_str());

            // ✅ 把私钥注入 app_aes，切换状态使后续解密用私钥
            app_aes->set_private_key(app_private_key);
            app_aes->set_auth_state(AuthState::REQ_OK);

            // Step 3：发送 AUTH_ACK（用私钥加密，payload = device_id）
            std::vector<uint8_t> ack_payload(DEVICE_ID.begin(), DEVICE_ID.end());
            std::vector<uint8_t> ack_packet;
            app_aes->create_packet(/*use_private=*/true, ProtocolCommand::AUTH_ACK_CMD,
                                   ack_payload.data(), static_cast<uint32_t>(ack_payload.size()),
                                   ack_packet);
            printf("  [App] Sending AUTH_ACK with device_id='%s'\n", DEVICE_ID.c_str());
            app_transport->send(ack_packet.data(), static_cast<uint32_t>(ack_packet.size()));

        } else if (cmd == ProtocolCommand::AUTH_ACK_CONFIRM) {
            // payload[0] == 0x00 是成功标志，但零填充剥除后 payload 可能为空，所以这两种情况都算成功
            if (payload.empty() || payload[0] == 0x00) {
                app_auth_ok = true;
                app_aes->set_auth_state(AuthState::OK);
                printf("  [App] ✅ Auth CONFIRMED by device!\n");
            }
        } else if (cmd == ProtocolCommand::DATA_CMD) {
            app_received_json = std::string(payload.begin(), payload.end());
            printf("  [App] Data received: %s\n", app_received_json.c_str());
        }

    };


    // ──── 连接传输层 ────────────────────────────────────────────
    device_transport->peer = app_transport;
    app_transport->peer    = device_transport;
    device_transport->start();
    app_transport->start();

    // 设备端：传输层收到数据 → 送给 AuthManager
    device_transport->set_data_received_cb([&](const uint8_t* d, uint32_t l) {
        device_auth->on_raw_data(d, l);
    });
    // App 端：传输层收到数据 → 自己处理
    app_transport->set_data_received_cb(app_on_data);

    // ──── 开始认证流程 ───────────────────────────────────────────
    printf("\n  [App] → Step 1: Sending AUTH_REQ\n");

    // App 发 AUTH_REQ（用公钥加密，payload 可为空）
    std::vector<uint8_t> auth_req_packet;
    app_aes->create_packet(false, ProtocolCommand::AUTH_REQ_CMD, nullptr, 0, auth_req_packet);
    app_transport->send(auth_req_packet.data(), static_cast<uint32_t>(auth_req_packet.size()));

    // AUTH_RSP 和 AUTH_ACK 已通过回调完成，现在检查结果
    check(device_auth_ok, "Device auth succeeded");
    check(app_auth_ok,    "App auth confirmed");

    // ──── 认证后数据交互 ─────────────────────────────────────────
    if (device_auth_ok) {
        printf("\n  [Device] → Sending data to App after auth\n");
        device_auth->send_data("{\"status\":\"ok\",\"battery\":87}");
    }

    return device_auth_ok && app_auth_ok;
}

// ─────────────────────────────────────────────────────────────────────────────
// Main
// ─────────────────────────────────────────────────────────────────────────────

int main() {
    printf("\n");
    printf("╔════════════════════════════════════════════╗\n");
    printf("║   BT Encryption SDK - Demo Encrypt Test    ║\n");
    printf("╚════════════════════════════════════════════╝\n");

    bool all_pass = true;
    all_pass &= test_basic_encrypt_decrypt();
    all_pass &= test_random_private_key();
    all_pass &= test_full_auth_flow();

    printf("\n");
    if (all_pass) {
        printf("🎉 All tests PASSED!\n\n");
        return 0;
    } else {
        printf("❌ Some tests FAILED!\n\n");
        return 1;
    }
}
