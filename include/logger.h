#pragma once

/**
 * @file logger.h
 * @brief 平台无关日志抽象层
 *
 * 通过宏切换 ROS 日志 / 标准 printf 日志。
 * 编译时加 -DUSE_ROS_LOG 即可切换到 ROS。
 */

#ifdef USE_ROS_LOG
  #include <ros/console.h>
  #define BT_LOG_INFO(fmt, ...)  ROS_INFO("[BtEncrypt] " fmt, ##__VA_ARGS__)
  #define BT_LOG_WARN(fmt, ...)  ROS_WARN("[BtEncrypt] " fmt, ##__VA_ARGS__)
  #define BT_LOG_ERROR(fmt, ...) ROS_ERROR("[BtEncrypt] " fmt, ##__VA_ARGS__)
  #define BT_LOG_DEBUG(fmt, ...) ROS_DEBUG("[BtEncrypt] " fmt, ##__VA_ARGS__)
#else
  #include <cstdio>
  #include <ctime>

  namespace bt_log_detail {
    inline const char* level_str(int lvl) {
      switch (lvl) {
        case 0: return "DEBUG";
        case 1: return "INFO ";
        case 2: return "WARN ";
        case 3: return "ERROR";
        default: return "?????";
      }
    }
  }

  #define BT_LOG_IMPL(lvl, fmt, ...) \
    do { \
      std::time_t t = std::time(nullptr); \
      char ts[20]; \
      std::strftime(ts, sizeof(ts), "%H:%M:%S", std::localtime(&t)); \
      std::printf("[%s][%s][BtEncrypt] " fmt "\n", \
                  ts, bt_log_detail::level_str(lvl), ##__VA_ARGS__); \
      std::fflush(stdout); \
    } while (0)

  #define BT_LOG_DEBUG(fmt, ...) BT_LOG_IMPL(0, fmt, ##__VA_ARGS__)
  #define BT_LOG_INFO(fmt, ...)  BT_LOG_IMPL(1, fmt, ##__VA_ARGS__)
  #define BT_LOG_WARN(fmt, ...)  BT_LOG_IMPL(2, fmt, ##__VA_ARGS__)
  #define BT_LOG_ERROR(fmt, ...) BT_LOG_IMPL(3, fmt, ##__VA_ARGS__)
#endif
