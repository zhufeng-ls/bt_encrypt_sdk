#pragma once

#include <cstdint>
#include <functional>
#include <vector>

/**
 * @file bt_transport.h
 * @brief 蓝牙传输层抽象接口
 *
 * 使用方式：
 *   1. 厂家驱动 → 实现 IBluetoothTransport，把收发桥接到厂家 API
 *   2. Demo    → TcpTransport 实现（TCP Socket 模拟 BLE 通道）
 *   3. BlueZ  → L2capTransport 实现（原有方案，可继续复用）
 *
 * 数据格式约定（ATT 包头模式由 use_att_header 控制）：
 *   - use_att_header = true : [0x1B][handle_L][handle_H][CC DD ...]
 *   - use_att_header = false: [CC DD LEN_H LEN_L ...] 裸协议包
 */
class IBluetoothTransport {
public:
    // ─── 回调类型 ────────────────────────────────────────────────
    using DataReceivedCb  = std::function<void(const uint8_t* data, uint32_t len)>;
    using ConnectedCb     = std::function<void()>;
    using DisconnectedCb  = std::function<void()>;

    virtual ~IBluetoothTransport() = default;

    // ─── 生命周期 ────────────────────────────────────────────────
    virtual bool start() = 0;
    virtual void stop()  = 0;

    // ─── 数据发送 ────────────────────────────────────────────────
    /**
     * @brief 发送数据
     * @param data   数据指针
     * @param length 数据长度
     * @return true 发送成功
     */
    virtual bool send(const uint8_t* data, uint32_t length) = 0;

    bool send(const std::vector<uint8_t>& data) {
        return send(data.data(), static_cast<uint32_t>(data.size()));
    }

    // ─── 回调设置 ────────────────────────────────────────────────
    virtual void set_data_received_cb(DataReceivedCb cb)  = 0;
    virtual void set_connected_cb(ConnectedCb cb)         = 0;
    virtual void set_disconnected_cb(DisconnectedCb cb)   = 0;

    // ─── 状态查询 ────────────────────────────────────────────────
    virtual bool is_connected() const = 0;
};
