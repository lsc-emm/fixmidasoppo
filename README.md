有bug别用，但是能跑起来
ai给的示例

# 默认静默加载
insmod ghost_midas.ko

# 带调试日志加载（只在命中目标模块时打印）
insmod ghost_midas.ko debug=1

# 运行时切换调试
echo 0 > /sys/module/ghost_midas/parameters/debug
echo 1 > /sys/module/ghost_midas/parameters/debug

# 查看统计
dmesg | grep ghost_midas
rmmod ghost_midas   # 卸载时会打印 intercepted/replaced/nmissed 汇总
