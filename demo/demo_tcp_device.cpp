/**
 * @file demo_tcp_device.cpp
 * @brief TCP 设备端 Demo（模拟蓝牙设备，供 App 对接测试）
 *
 * 编译：参考 demo/CMakeLists.txt
 * 运行：./demo_tcp_device [device_id] [port]
 *        device_id 默认: "a8595f462e9f"（12字符）
 *        port      默认: 8888
 *
 * App 侧测试方法：
 *   1. 运行本程序
 *   2. App 连接 TCP 127.0.0.1:8888
 *   3. 按协议文档发送加密数据包
 *   4. 观察日志确认认证和数据交互流程
 *
 * 数据格式（无 ATT 头，裸协议包）：
 *   [CC][DD][LEN_H][LEN_L][AES-ECB 密文][CRC]
 */

#include "aes_manager.h"
#include "auth_manager.h"
#include "protocol_types.h"
#include "logger.h"
#include "bt_transport.h"

#include <arpa/inet.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <unistd.h>
#include <fcntl.h>

#include <atomic>
#include <memory>
#include <thread>
#include <cstring>
#include <cstdlib>
#include <csignal>
#include <iostream>
#include <string>
#include <vector>
#include <functional>
#include <mutex>

// ─────────────────────────────────────────────────────────────────────────────
// TcpTransport：将 IBluetoothTransport 适配到 TCP Socket
// ─────────────────────────────────────────────────────────────────────────────

class TcpTransport : public IBluetoothTransport {
public:
    explicit TcpTransport(int port) : port_(port) {}

    ~TcpTransport() { stop(); }

    bool start() override {
        listen_fd_ = socket(AF_INET, SOCK_STREAM, 0);
        if (listen_fd_ < 0) {
            BT_LOG_ERROR("TcpTransport: socket() failed");
            return false;
        }
        int opt = 1;
        setsockopt(listen_fd_, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

        sockaddr_in addr{};
        addr.sin_family      = AF_INET;
        addr.sin_addr.s_addr = INADDR_ANY;
        addr.sin_port        = htons(static_cast<uint16_t>(port_));

        if (bind(listen_fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
            BT_LOG_ERROR("TcpTransport: bind() failed on port %d", port_);
            close(listen_fd_); listen_fd_ = -1;
            return false;
        }
        if (listen(listen_fd_, 1) < 0) {
            BT_LOG_ERROR("TcpTransport: listen() failed");
            close(listen_fd_); listen_fd_ = -1;
            return false;
        }

        running_ = true;
        accept_thread_ = std::thread(&TcpTransport::accept_loop, this);
        BT_LOG_INFO("TcpTransport listening on port %d", port_);
        return true;
    }

    void stop() override {
        running_ = false;
        if (listen_fd_ >= 0) { close(listen_fd_); listen_fd_ = -1; }
        if (client_fd_ >= 0) { close(client_fd_); client_fd_ = -1; }
        if (accept_thread_.joinable()) accept_thread_.join();
        if (recv_thread_.joinable())   recv_thread_.join();
    }

    bool send(const uint8_t* data, uint32_t length) override {
        std::lock_guard<std::mutex> lk(send_mutex_);
        if (client_fd_ < 0) {
            BT_LOG_ERROR("TcpTransport::send: no client connected");
            return false;
        }
        ssize_t n = ::send(client_fd_, data, length, MSG_NOSIGNAL);
        if (n != static_cast<ssize_t>(length)) {
            BT_LOG_ERROR("TcpTransport::send: sent %zd/%u bytes", n, length);
            return false;
        }
        BT_LOG_DEBUG("TcpTransport: sent %u bytes", length);
        return true;
    }

    void set_data_received_cb(DataReceivedCb cb)  override { data_cb_    = std::move(cb); }
    void set_connected_cb(ConnectedCb cb)          override { conn_cb_    = std::move(cb); }
    void set_disconnected_cb(DisconnectedCb cb)    override { disconn_cb_ = std::move(cb); }
    bool is_connected() const override { return client_fd_ >= 0; }

private:
    void accept_loop() {
        while (running_) {
            sockaddr_in caddr{};
            socklen_t clen = sizeof(caddr);
            int cfd = accept(listen_fd_, reinterpret_cast<sockaddr*>(&caddr), &clen);
            if (cfd < 0) {
                if (running_) BT_LOG_WARN("TcpTransport: accept() returned %d", cfd);
                continue;
            }

            char ip[INET_ADDRSTRLEN];
            inet_ntop(AF_INET, &caddr.sin_addr, ip, sizeof(ip));
            BT_LOG_INFO("TcpTransport: client connected from %s:%d", ip, ntohs(caddr.sin_port));

            client_fd_ = cfd;
            if (conn_cb_) conn_cb_();

            // 启动接收线程
            if (recv_thread_.joinable()) recv_thread_.join();
            recv_thread_ = std::thread(&TcpTransport::recv_loop, this, cfd);
        }
    }

    void recv_loop(int fd) {
        uint8_t buf[4096];
        while (running_ && fd >= 0) {
            ssize_t n = recv(fd, buf, sizeof(buf), 0);
            if (n <= 0) {
                BT_LOG_INFO("TcpTransport: client disconnected (recv=%zd)", n);
                client_fd_ = -1;
                if (disconn_cb_) disconn_cb_();
                break;
            }
            if (data_cb_) data_cb_(buf, static_cast<uint32_t>(n));
        }
    }

private:
    int          port_;
    int          listen_fd_ = -1;
    std::atomic<int> client_fd_{-1};
    std::atomic<bool> running_{false};
    std::thread  accept_thread_;
    std::thread  recv_thread_;
    std::mutex   send_mutex_;

    DataReceivedCb  data_cb_;
    ConnectedCb     conn_cb_;
    DisconnectedCb  disconn_cb_;
};

// ─────────────────────────────────────────────────────────────────────────────
// Main
// ─────────────────────────────────────────────────────────────────────────────

static std::atomic<bool> g_running{true};

static void signal_handler(int) {
    printf("\n[Signal] Shutting down...\n");
    g_running = false;
}

int main(int argc, char* argv[]) {
    signal(SIGINT,  signal_handler);
    signal(SIGTERM, signal_handler);

    // ─── 参数解析 ──────────────────────────────────────────────
    std::string device_id = (argc >= 2) ? argv[1] : "a8595f462e9f";
    int         port      = (argc >= 3) ? std::atoi(argv[2]) : 8888;

    printf("\n");
    printf("╔═══════════════════════════════════════════════════╗\n");
    printf("║   BT Encryption SDK - TCP Device Demo Server      ║\n");
    printf("╠═══════════════════════════════════════════════════╣\n");
    printf("║  device_id : %-36s║\n", device_id.c_str());
    printf("║  port      : %-36d║\n", port);
    printf("║  public_key: %-36s║\n", ("0000" + device_id).c_str());
    printf("╚═══════════════════════════════════════════════════╝\n\n");

    // ─── 初始化 ────────────────────────────────────────────────
    auto aes       = std::make_shared<AesManager>();
    auto transport = std::make_shared<TcpTransport>(port);
    auto auth      = std::make_shared<AuthManager>();

    if (!aes->initialize(device_id)) {
        fprintf(stderr, "[Error] AES init failed. device_id must be 12 chars.\n");
        return 1;
    }

    auth->set_on_auth_success([&]() {
        BT_LOG_INFO("════════════════════════════════════════");
        BT_LOG_INFO("  ✅ Authentication COMPLETE!");
        BT_LOG_INFO("  Device is now ready to exchange data.");
        BT_LOG_INFO("════════════════════════════════════════");

        // 认证成功后，主动推送一条设备状态给 App
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        std::string status_json = R"({"type":"status","battery":87,"state":"idle","signal":-65})";
        auth->send_data(status_json);
        BT_LOG_INFO("Pushed initial status: %s", status_json.c_str());
    });

    auth->set_on_auth_failed([](const std::string& reason) {
        BT_LOG_ERROR("❌ Authentication FAILED: %s", reason.c_str());
    });

    auth->set_on_data_received([&](const std::vector<uint8_t>& data) {
        std::string json(data.begin(), data.end());
        BT_LOG_INFO("════ [App → Device] Data CMD ════");
        BT_LOG_INFO("  JSON: %s", json.c_str());

        // Echo back with wrapped response
        std::string response = R"({"type":"ack","echo":)" + json + "}";
        auth->send_data(response);
        BT_LOG_INFO("  Echoed: %s", response.c_str());
    });

    // 传输层回调 → AuthManager
    transport->set_data_received_cb([&](const uint8_t* d, uint32_t l) {
        BT_LOG_DEBUG("Transport received %u bytes", l);
        auth->on_raw_data(d, l);
    });

    transport->set_connected_cb([&]() {
        BT_LOG_INFO("────────────────────────────────────────");
        BT_LOG_INFO("  App connected! Waiting for AUTH_REQ...");
        BT_LOG_INFO("────────────────────────────────────────");
        auth->reset();
    });

    transport->set_disconnected_cb([&]() {
        BT_LOG_INFO("  App disconnected, resetting auth state.");
        auth->reset();
    });

    if (!auth->init(aes, transport)) {
        fprintf(stderr, "[Error] AuthManager init failed.\n");
        return 1;
    }

    if (!transport->start()) {
        fprintf(stderr, "[Error] Transport start failed.\n");
        return 1;
    }

    BT_LOG_INFO("Server started. Connect with:");
    BT_LOG_INFO("  nc 127.0.0.1 %d   (raw bytes)", port);
    BT_LOG_INFO("  or use the demo_client (TODO)");
    BT_LOG_INFO("Waiting for connections... (Ctrl+C to quit)");

    // ─── 主循环：等待退出 ──────────────────────────────────────
    while (g_running) {
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
    }

    transport->stop();
    BT_LOG_INFO("Server stopped. Goodbye!");
    return 0;
}
