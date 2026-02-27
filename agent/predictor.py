"""
predictor.py — IPv6 地址预测算法接口（Stub）

接口定义：
    predict(seed_addresses: list[str], org_prefixes: list[str], strategy: str) -> list[str]

当前为占位实现，后续可替换为以下算法之一：
  - Entropy/Clustering 基于地址空间密度
  - 6Gen / 6Tree（基于树状空间划分）
  - DNN 地址生成模型（6GAN 等）
"""

from __future__ import annotations
from typing import Protocol, runtime_checkable


# ─────────────────────────────────────────────
# 抽象接口
# ─────────────────────────────────────────────

@runtime_checkable
class PredictorProtocol(Protocol):
    """所有预测算法必须实现此接口。"""

    def predict(
        self,
        seed_addresses: list[str],
        org_prefixes: list[str],
        budget: int,
    ) -> list[str]:
        """
        根据种子地址生成候选 IPv6 地址列表。

        Args:
            seed_addresses: 已知存活 IPv6 地址列表（来自扫描结果）
            org_prefixes:   目标组织的 CIDR 前缀列表（用于约束生成范围）
            budget:         最多生成多少个候选地址

        Returns:
            候选 IPv6 地址字符串列表（未经验活）
        """
        ...


# ─────────────────────────────────────────────
# 占位实现（Stub）
# ─────────────────────────────────────────────

class StubPredictor:
    """
    占位预测算法：仅打印提示，不做真正预测。
    此处留作后续实现的接口示范。
    """

    NAME = "stub"

    def predict(
        self,
        seed_addresses: list[str],
        org_prefixes: list[str],
        budget: int,
    ) -> list[str]:
        print(
            f"\n[Predictor/Stub] 🚧 预测算法尚未实现。\n"
            f"  种子地址数量 : {len(seed_addresses)}\n"
            f"  目标前缀列表 : {org_prefixes}\n"
            f"  生成预算     : {budget}\n"
            f"\n  后续可替换为以下算法之一:\n"
            f"    • Entropy/Clustering（基于地址密度熵）\n"
            f"    • 6Gen / 6Tree（树状空间划分）\n"
            f"    • DNN 生成模型（6GAN / 6VecLM）\n"
        )
        return []


# ─────────────────────────────────────────────
# 算法注册表（后续在此处注册新算法）
# ─────────────────────────────────────────────

_REGISTRY: dict[str, type] = {
    "stub": StubPredictor,
    # "6gen":    SixGenPredictor,
    # "entropy": EntropyPredictor,
    # "dnn":     DNNPredictor,
}


def get_predictor(strategy: str = "stub") -> PredictorProtocol:
    """根据策略名称获取预测器实例。"""
    cls = _REGISTRY.get(strategy)
    if cls is None:
        available = list(_REGISTRY.keys())
        raise ValueError(
            f"未知预测策略 '{strategy}'，可用策略: {available}"
        )
    return cls()  # type: ignore[return-value]
