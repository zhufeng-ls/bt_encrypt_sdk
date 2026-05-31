# Demo 可执行文件

# demo_encrypt_test：纯逻辑测试，无网络
add_executable(demo_encrypt_test demo_encrypt_test.cpp)
target_link_libraries(demo_encrypt_test PRIVATE bt_encrypt)

# demo_tcp_device：TCP 设备服务器
add_executable(demo_tcp_device demo_tcp_device.cpp)
target_link_libraries(demo_tcp_device PRIVATE bt_encrypt)
