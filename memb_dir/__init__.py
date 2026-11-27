"""敏感成员目录离线模拟 —— 仅使用 Python 3.12 标准库。

模块总览
========
errors    统一错误分类（两台服务器必须逐字节一致地返回同一分类）
model     成员 / 读者 / 查询请求 / 分页响应与确定性 JSON
synthetic 两种合成目录（对抗性小目录、六万条多机构）与 A/B 隐藏差异
storage   带访问量与字节计量的角色索引存储
server    硬化目录服务器（视图版本 + keyset 游标 + 幂等刷新）与泄漏变体
transport 可控读取屏障（前置/后置、可按调用序号丢失响应）
client    三个可重放场景脚本
checker   独立检查器：只用可见结果生成参考游标，定位最早差异
explorer  小模型穷举（页长 / 并列 / 过滤 / 重试）
run_demo  命令行编排与六万条实验
"""

from .errors import DirectoryError, ErrorClass

__all__ = ["DirectoryError", "ErrorClass"]
