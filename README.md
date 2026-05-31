# bt_encrypt_sdk

> 纯 C++17 蓝牙加密协议 SDK，无 ROS 依赖。

## 项目结构

```
bt_encrypt_sdk/
├── include/
│   ├── logger.h            # 日志抽象（支持切换到 ROS）
│   ├── protocol_types.h    # 协议常量、命令枚举
│   ├── aes_manager.h       # AES 加密管理
│   ├── bt_transport.h      # 传输层抽象接口
│   └── auth_manager.h      # 四步认证状态机
├── src/
│   ├── aes_manager.cpp
│   └── auth_manager.cpp
├── demo/
│   ├── demo_encrypt_test.cpp   # 纯逻辑自测（无网络）
│   └── demo_tcp_device.cpp     # TCP 设备服务器（供 App 测试对接）
└── docs/
    └── app_protocol_spec.md    # App 对接协议文档（中文）
```

## 快速开始

### 依赖

```bash
sudo apt install libssl-dev   # Ubuntu / Debian
brew install openssl          # macOS
```

### 编译

```bash
cd bt_encrypt_sdk
mkdir build && cd build
cmake ..
make -j4
```

### 运行自测

```bash
./demo/demo_encrypt_test
```

### 运行 TCP 设备服务器（供 App 对接）

```bash
# 参数1: device_id (12字符，模拟 WiFi MAC)
# 参数2: TCP 端口
./demo/demo_tcp_device a8595f462e9f 8888
```

App 连接 `127.0.0.1:8888`，按 `docs/app_protocol_spec.md` 协议发送数据。

## 接入新的蓝牙驱动

实现 `IBluetoothTransport` 接口：

```cpp
class VendorTransport : public IBluetoothTransport {
public:
    bool send(const uint8_t* data, uint32_t len) override {
        return vendor_api_send(data, len);  // 调用厂家 API
    }
    void set_data_received_cb(DataReceivedCb cb) override {
        // 在厂家驱动的数据回调中调用 cb(data, len)
    }
    // ... 其他接口
};
```

然后替换 demo 中的 `TcpTransport`：

```cpp
auto transport = std::make_shared<VendorTransport>();
auto auth      = std::make_shared<AuthManager>();
auth->init(aes, transport);
```

## 切换到 ROS 日志

编译时加 `-DUSE_ROS_LOG`：

```cmake
target_compile_definitions(your_target PRIVATE USE_ROS_LOG)
```

## 待办

- [ ] 厂家驱动适配层（`VendorTransport`）
- [ ] 公钥来源配置（WiFi MAC / SN / BT MAC）
- [ ] Breeze 协议支持（`derive_breeze_key` / AES-CBC）
- [ ] 大数据分包处理（SEQNO / SEQNO_MAX）
- [ ] CBC IV 随机化（当前 Breeze IV 硬编码）
