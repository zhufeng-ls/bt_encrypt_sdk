#include "aes_manager.h"
#include "logger.h"

#include <openssl/aes.h>
#include <openssl/evp.h>
#include <openssl/sha.h>
#include <fcntl.h>
#include <unistd.h>
#include <cstring>
#include <cstdio>
#include <algorithm>
#include <sstream>
#include <iomanip>

// ─────────────────────────────────────────────────────────────────────────────
// 构造/析构
// ─────────────────────────────────────────────────────────────────────────────

AesManager::AesManager()
    : auth_state_(AuthState::NONE) {}

AesManager::~AesManager() {}

// ─────────────────────────────────────────────────────────────────────────────
// 初始化
// ─────────────────────────────────────────────────────────────────────────────

bool AesManager::initialize(const std::string& device_id) {
    if (device_id.length() != 12) {
        BT_LOG_ERROR("device_id must be exactly 12 chars (e.g. WiFi MAC without colons), got %zu",
                     device_id.length());
        return false;
    }

    // 公钥 = "0000" + device_id（共16字符）
    public_key_ = "0000" + device_id;

    // 转为小写
    for (char& c : public_key_) {
        if (c >= 'A' && c <= 'Z') c += 32;
    }

    reset_private_key();
    set_auth_state(AuthState::NONE);

    BT_LOG_INFO("Initialized. public_key='%s' (len=%zu)", public_key_.c_str(), public_key_.length());
    return true;
}

// ─────────────────────────────────────────────────────────────────────────────
// 密钥管理
// ─────────────────────────────────────────────────────────────────────────────

bool AesManager::generate_random_private_key() {
    uint32_t rnd[2] = {0, 0};

    // ✅ 修复原代码 Bug：实际使用 /dev/urandom 生成随机数
    if (!get_random_bytes(reinterpret_cast<uint8_t*>(rnd), sizeof(rnd))) {
        BT_LOG_ERROR("Failed to generate random bytes for private key");
        return false;
    }

    char buf[17];
    snprintf(buf, sizeof(buf), "%08x%08x", rnd[0], rnd[1]);
    private_key_ = buf;

    BT_LOG_INFO("Generated private_key='%s'", private_key_.c_str());
    return true;
}

void AesManager::reset_private_key() {
    private_key_ = "0000000000000000";
    BT_LOG_DEBUG("Private key reset to zeros");
}

void AesManager::set_public_key(const std::string& key) {
    if (key.length() != 16) {
        BT_LOG_WARN("set_public_key: invalid length %zu (expected 16)", key.length());
        return;
    }
    public_key_ = key;
    BT_LOG_INFO("Public key set to '%s'", public_key_.c_str());
}

void AesManager::set_private_key(const std::string& key) {
    if (key.length() != 16) {
        BT_LOG_WARN("set_private_key: invalid length %zu (expected 16)", key.length());
        return;
    }
    private_key_ = key;
    BT_LOG_INFO("Private key set to '%s'", private_key_.c_str());
}

// ─────────────────────────────────────────────────────────────────────────────
// 认证状态

// ─────────────────────────────────────────────────────────────────────────────

AuthState AesManager::get_auth_state() {
    std::lock_guard<std::mutex> lk(auth_mutex_);
    return auth_state_;
}

void AesManager::set_auth_state(AuthState state) {
    static const char* names[] = {"NONE", "REQ_OK", "OK"};
    std::lock_guard<std::mutex> lk(auth_mutex_);
    if (auth_state_ != state) {
        BT_LOG_INFO("AuthState: %s → %s",
                    names[static_cast<int>(auth_state_)],
                    names[static_cast<int>(state)]);
        auth_state_ = state;
    }
}

void AesManager::reset_auth() {
    reset_private_key();
    set_auth_state(AuthState::NONE);
    BT_LOG_INFO("Auth state reset (client disconnected)");
}

// ─────────────────────────────────────────────────────────────────────────────
// 底层 AES-128-ECB
// ─────────────────────────────────────────────────────────────────────────────

int AesManager::encrypt_data(const uint8_t* input, uint8_t* output,
                              const uint8_t* key, uint32_t length) {
    if (!input || !output || !key || length == 0) {
        BT_LOG_ERROR("encrypt_data: null pointer or zero length");
        return -1;
    }
    if (length % AES_BLOCK_SIZE != 0) {
        BT_LOG_ERROR("encrypt_data: length %u not aligned to %d", length, AES_BLOCK_SIZE);
        return -1;
    }

    AES_KEY aes_key;
    if (AES_set_encrypt_key(key, 128, &aes_key) != 0) {
        BT_LOG_ERROR("encrypt_data: AES_set_encrypt_key failed");
        return -1;
    }

    uint32_t blocks = length >> 4;
    for (uint32_t i = 0; i < blocks; ++i) {
        AES_ecb_encrypt(&input[i << 4], &output[i << 4], &aes_key, AES_ENCRYPT);
    }
    return 0;
}

int AesManager::decrypt_data(const uint8_t* input, uint8_t* output,
                              const uint8_t* key, uint32_t length) {
    if (!input || !output || !key || length == 0) {
        BT_LOG_ERROR("decrypt_data: null pointer or zero length");
        return -1;
    }
    if (length % AES_BLOCK_SIZE != 0) {
        BT_LOG_ERROR("decrypt_data: length %u not aligned to %d", length, AES_BLOCK_SIZE);
        return -1;
    }

    AES_KEY aes_key;
    if (AES_set_decrypt_key(key, 128, &aes_key) != 0) {
        BT_LOG_ERROR("decrypt_data: AES_set_decrypt_key failed");
        return -1;
    }

    uint32_t blocks = length >> 4;
    for (uint32_t i = 0; i < blocks; ++i) {
        AES_ecb_encrypt(&input[i << 4], &output[i << 4], &aes_key, AES_DECRYPT);
    }
    return 0;
}

// ─────────────────────────────────────────────────────────────────────────────
// 协议包组装
// ─────────────────────────────────────────────────────────────────────────────

bool AesManager::create_packet_with_raw_key(const uint8_t* key_bytes,
                                             ProtocolCommand cmd,
                                             const uint8_t* data, uint32_t data_len,
                                             std::vector<uint8_t>& output) {
    // 1. 构造明文：[CMD][payload][padding 0x00]
    uint32_t total     = data_len + 1;          // +1 for cmd byte
    uint32_t aligned   = align_to_block(total);

    std::vector<uint8_t> plaintext(aligned, 0x00);
    plaintext[0] = static_cast<uint8_t>(cmd);
    if (data && data_len > 0) {
        memcpy(&plaintext[1], data, data_len);
    }

    // 2. AES-ECB 加密
    std::vector<uint8_t> ciphertext(aligned);
    if (encrypt_data(plaintext.data(), ciphertext.data(), key_bytes, aligned) != 0) {
        BT_LOG_ERROR("create_packet: encrypt failed");
        return false;
    }

    // 3. 计算 CRC（密文所有字节累加取低8位）
    uint8_t crc = calculate_checksum(ciphertext.data(), aligned);

    // 4. 组装：[CC][DD][LEN_H][LEN_L][ciphertext][CRC]
    output.clear();
    output.reserve(4 + aligned + 1);
    output.push_back(PROTO_HEAD1);
    output.push_back(PROTO_HEAD2);
    output.push_back((aligned >> 8) & 0xFF);
    output.push_back(aligned & 0xFF);
    output.insert(output.end(), ciphertext.begin(), ciphertext.end());
    output.push_back(crc);

    BT_LOG_DEBUG("create_packet: cmd=0x%02x payload=%u aligned=%u total_packet=%zu",
                 static_cast<uint8_t>(cmd), data_len, aligned, output.size());
    return true;
}

bool AesManager::create_packet(bool use_private_key,
                                ProtocolCommand cmd,
                                const uint8_t* data, uint32_t data_len,
                                std::vector<uint8_t>& output) {
    const std::string& key = use_private_key ? private_key_ : public_key_;
    return create_packet_with_raw_key(
        reinterpret_cast<const uint8_t*>(key.c_str()), cmd, data, data_len, output);
}

bool AesManager::create_packet_auto(ProtocolCommand cmd,
                                     const uint8_t* data, uint32_t data_len,
                                     std::vector<uint8_t>& output) {
    bool use_priv = (get_auth_state() != AuthState::NONE);
    return create_packet(use_priv, cmd, data, data_len, output);
}

// ─────────────────────────────────────────────────────────────────────────────
// 协议包解析
// ─────────────────────────────────────────────────────────────────────────────

bool AesManager::decrypt_with_current_key(const std::vector<uint8_t>& encrypted,
                                           std::vector<uint8_t>& decrypted) {
    AuthState state = get_auth_state();
    const std::string& key = (state == AuthState::NONE) ? public_key_ : private_key_;
    const uint8_t* key_bytes = reinterpret_cast<const uint8_t*>(key.c_str());

    BT_LOG_INFO("Decrypt using %s key '%s'",
                state == AuthState::NONE ? "PUBLIC" : "PRIVATE", key.c_str());

    decrypted.resize(encrypted.size());
    return decrypt_data(encrypted.data(), decrypted.data(),
                        key_bytes, static_cast<uint32_t>(encrypted.size())) == 0;
}

bool AesManager::parse_packet(const std::vector<uint8_t>& packet,
                               ProtocolCommand& cmd,
                               std::vector<uint8_t>& payload) {
    // 最小包：4(头) + 16(最小密文) + 1(CRC) = 21字节
    if (packet.size() < 21) {
        BT_LOG_ERROR("parse_packet: too short %zu bytes", packet.size());
        return false;
    }

    // 检查魔数
    if (packet[0] != PROTO_HEAD1 || packet[1] != PROTO_HEAD2) {
        BT_LOG_ERROR("parse_packet: bad header 0x%02x 0x%02x", packet[0], packet[1]);
        return false;
    }

    // 解析密文长度
    uint16_t cipher_len = (static_cast<uint16_t>(packet[2]) << 8) | packet[3];
    if (cipher_len % AES_BLOCK_SIZE != 0) {
        BT_LOG_ERROR("parse_packet: cipher_len %u not aligned to %d", cipher_len, AES_BLOCK_SIZE);
        return false;
    }
    if (packet.size() != static_cast<size_t>(4 + cipher_len + 1)) {
        BT_LOG_ERROR("parse_packet: size mismatch expect=%d got=%zu",
                     4 + cipher_len + 1, packet.size());
        return false;
    }

    // CRC 验证
    const uint8_t* cipher_ptr = packet.data() + 4;
    uint8_t expected_crc = calculate_checksum(cipher_ptr, cipher_len);
    uint8_t received_crc = packet[4 + cipher_len];
    if (expected_crc != received_crc) {
        BT_LOG_ERROR("parse_packet: CRC mismatch expect=0x%02x got=0x%02x",
                     expected_crc, received_crc);
        return false;
    }

    // 解密
    std::vector<uint8_t> cipher(cipher_ptr, cipher_ptr + cipher_len);
    std::vector<uint8_t> plain;
    if (!decrypt_with_current_key(cipher, plain)) {
        BT_LOG_ERROR("parse_packet: decryption failed");
        return false;
    }

    // 提取命令 + payload
    cmd = static_cast<ProtocolCommand>(plain[0]);
    payload.assign(plain.begin() + 1, plain.end());

    // 去掉尾部零填充
    while (!payload.empty() && payload.back() == 0x00) {
        payload.pop_back();
    }

    BT_LOG_INFO("parse_packet: cmd=0x%02x payload_len=%zu", static_cast<uint8_t>(cmd), payload.size());
    return true;
}

// ─────────────────────────────────────────────────────────────────────────────
// CRC & 对齐
// ─────────────────────────────────────────────────────────────────────────────

uint8_t AesManager::calculate_checksum(const uint8_t* data, uint32_t length) {
    uint8_t sum = 0;
    for (uint32_t i = 0; i < length; ++i) sum += data[i];
    return sum;
}

uint32_t AesManager::align_to_block(uint32_t length) {
    return ((length + AES_BLOCK_SIZE - 1) / AES_BLOCK_SIZE) * AES_BLOCK_SIZE;
}

// ─────────────────────────────────────────────────────────────────────────────
// 随机数
// ─────────────────────────────────────────────────────────────────────────────

bool AesManager::get_random_bytes(uint8_t* buffer, uint32_t size) {
    if (!buffer || size == 0) return false;
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) {
        BT_LOG_ERROR("get_random_bytes: cannot open /dev/urandom");
        return false;
    }
    ssize_t n = read(fd, buffer, size);
    close(fd);
    if (n != static_cast<ssize_t>(size)) {
        BT_LOG_ERROR("get_random_bytes: read %zd/%u bytes", n, size);
        return false;
    }
    return true;
}

// ─────────────────────────────────────────────────────────────────────────────
// Breeze 密钥派生（可选，TODO: 按需实现）
// ─────────────────────────────────────────────────────────────────────────────

bool AesManager::derive_breeze_key(const std::vector<uint8_t>& random_data,
                                    const std::string& product_id,
                                    const std::string& device_name,
                                    const std::string& device_secret,
                                    std::vector<uint8_t>& derived_key) {
    // TODO: 如果新项目需要 Alibaba Breeze 协议，在此实现
    // 算法: SHA256(random_16B + "," + hex(pid) + "," + device_name + "," + device_secret)
    // 取前 16 字节作为 AES-128 密钥
    BT_LOG_WARN("derive_breeze_key: not implemented yet (TODO)");
    (void)random_data; (void)product_id; (void)device_name; (void)device_secret;
    derived_key.clear();
    return false;
}
