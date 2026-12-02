# ZN - Audit Patch

把 AOSP 的改动
[c/3725346](https://android-review.googlesource.com/c/platform/system/logging/+/3725346)
搬到了原厂 ROM 上：涉及 procfs 的 SELinux 拒绝记录不再进入日志缓冲区，logcat
因此无法被用来反查其他域的 SELinux 上下文。

## 原理

`logd` 在 `LogAudit::logPrint()` 里用 `vasprintf()` 格式化每一条审计记录，
并且只要这次调用失败就放弃整条记录。模块 hook 掉 `logd` 里的 `vasprintf()`，
对满足下面条件的记录返回 `-1`：

    uid >= AID_APP_START(10000) && strstr(str, "dev=\"proc\"")

也就是说只丢弃「应用进程访问 procfs」产生的记录，系统自身的 avc
（`u:r:kernel:s0`、keystore 之类）照常保留。

AOSP 里的 `uid` 来自 `pidToUid()`；这里没有那个函数，改为从记录自身的
` pid=` 字段解析出 pid，再去 `stat("/proc/<pid>")` 取属主 uid——内核给
`/proc/<pid>` 目录设的属主就是进程的 euid，两者结论一致。
