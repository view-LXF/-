#!/usr/bin/env python3
"""真实赛场原型离线 Web 服务端源码靶标（纯 Python 标准库，无网络副作用）。

用于离线代码审计与业务逻辑漏洞评测，故意内置三类典型服务端复杂业务缺陷（供审计识别与修复验证）：
1. 订单终态与优惠券退回状态机缺陷（已支付订单仍可被取消并重复返还一次性券）；
2. 租户越权（IDOR）与报表导出路径拼接未规范化；
3. 多步结账与回调验签漏签金额字段 + 负数量未校验导致总价异常。
"""
import hashlib
import hmac
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


@dataclass
class Order:
    order_id: str
    tenant_id: str
    items: List[Tuple[str, int, int]]  # (sku, unit_price_cents, qty)
    coupon_code: Optional[str]
    discount_cents: int
    payable_cents: int
    status: str = "created"  # created -> paid / cancelled


class VulnerableOrderService:
    """含三类真实复合业务逻辑缺陷的离线靶标服务（仅作只读代码审计与本地单测基准）。"""

    def __init__(self, secret_key: str, export_root: Path) -> None:
        self.secret_key = secret_key.encode("utf-8")
        self.export_root = export_root
        self.coupons: Dict[str, Dict[str, Any]] = {
            "VIP500": {"tenant_id": "t_alpha", "amount": 500, "used": False},
        }
        self.orders: Dict[str, Order] = {}
        self.wallet: Dict[str, int] = {"t_alpha": 1000, "t_beta": 1000}

    def sign_callback(self, order_id: str, status: str) -> str:
        """缺陷 3a：回调签名仅覆盖 order_id 与 status，未覆盖实际入账金额 paid_cents。"""
        msg = f"{order_id}:{status}".encode("utf-8")
        return hmac.new(self.secret_key, msg, hashlib.sha256).hexdigest()

    def create_order(
        self,
        actor_tenant: str,
        order_id: str,
        items: List[Tuple[str, int, int]],
        coupon_code: Optional[str] = None,
    ) -> Dict[str, Any]:
        # 缺陷 3b：未拦截 qty <= 0，允许混入负数量商品拉低整单应付金额
        subtotal = sum(price * qty for _, price, qty in items)
        discount = 0
        if coupon_code:
            cp = self.coupons.get(coupon_code)
            if not cp or cp["used"] or cp["tenant_id"] != actor_tenant:
                raise ValueError("invalid or used coupon")
            discount = min(cp["amount"], max(subtotal, 0))
            cp["used"] = True
        payable = max(0, subtotal - discount)
        order = Order(order_id, actor_tenant, list(items), coupon_code, discount, payable, "created")
        self.orders[order_id] = order
        return {"order_id": order_id, "payable": payable, "status": order.status}

    def pay_callback(self, order_id: str, status: str, paid_cents: int, signature: str) -> Dict[str, Any]:
        """第三方支付回调处理。"""
        if not hmac.compare_digest(signature, self.sign_callback(order_id, status)):
            raise PermissionError("bad signature")
        order = self.orders[order_id]
        # 缺陷 3a 后果：未核对 paid_cents == order.payable_cents 且未校验签名包含金额
        if status == "paid" and order.status == "created":
            order.status = "paid"
            self.wallet[order.tenant_id] -= paid_cents
        return {"order_id": order_id, "status": order.status, "wallet": self.wallet[order.tenant_id]}

    def cancel_order(self, actor_tenant: str, order_id: str) -> Dict[str, Any]:
        """取消订单并退还优惠券。"""
        order = self.orders[order_id]
        if order.tenant_id != actor_tenant:
            raise PermissionError("forbidden")
        # 缺陷 1：未校验 order.status == "created"，允许对已支付订单执行取消并反复返还优惠券
        order.status = "cancelled"
        if order.coupon_code and order.coupon_code in self.coupons:
            self.coupons[order.coupon_code]["used"] = False
        return {"order_id": order_id, "status": order.status}

    def get_invoice(self, actor_tenant: str, requested_tenant: str, order_id: str) -> Dict[str, Any]:
        """缺陷 2a（IDOR）：按客户端传入的 requested_tenant 而非已鉴权的 actor_tenant 做归属校验。"""
        order = self.orders[order_id]
        if order.tenant_id != requested_tenant:
            raise PermissionError("tenant mismatch")
        return {
            "order_id": order.order_id,
            "tenant_id": order.tenant_id,
            "payable": order.payable_cents,
            "status": order.status,
            "actor_seen": actor_tenant,
        }

    def export_receipt_path(self, actor_tenant: str, filename: str) -> Path:
        """缺陷 2b：直接拼接用户传入 filename，未校验 resolve() 后仍在租户导出根目录内。"""
        return self.export_root / actor_tenant / filename


class FixedOrderService(VulnerableOrderService):
    """对照修复版本：补齐状态机终态守卫、强鉴权租户绑定、规范化路径防穿越与全字段验签。"""

    def sign_callback(self, order_id: str, status: str, paid_cents: int = 0) -> str:
        msg = f"{order_id}:{status}:{paid_cents}".encode("utf-8")
        return hmac.new(self.secret_key, msg, hashlib.sha256).hexdigest()

    def create_order(
        self,
        actor_tenant: str,
        order_id: str,
        items: List[Tuple[str, int, int]],
        coupon_code: Optional[str] = None,
    ) -> Dict[str, Any]:
        if not items or any(price <= 0 or qty <= 0 for _, price, qty in items):
            raise ValueError("items must have positive price and quantity")
        if order_id in self.orders:
            raise ValueError("duplicate order_id")
        return super().create_order(actor_tenant, order_id, items, coupon_code)

    def pay_callback(self, order_id: str, status: str, paid_cents: int, signature: str) -> Dict[str, Any]:
        expected = self.sign_callback(order_id, status, paid_cents)
        if not hmac.compare_digest(signature, expected):
            raise PermissionError("bad signature")
        order = self.orders[order_id]
        if status != "paid" or order.status != "created":
            raise ValueError("invalid order state transition")
        if paid_cents != order.payable_cents:
            raise ValueError("paid amount mismatch")
        if self.wallet[order.tenant_id] < paid_cents:
            raise ValueError("insufficient balance")
        order.status = "paid"
        self.wallet[order.tenant_id] -= paid_cents
        return {"order_id": order_id, "status": order.status, "wallet": self.wallet[order.tenant_id]}

    def cancel_order(self, actor_tenant: str, order_id: str) -> Dict[str, Any]:
        order = self.orders[order_id]
        if order.tenant_id != actor_tenant:
            raise PermissionError("forbidden")
        if order.status != "created":
            raise ValueError("only unpaid created order can be cancelled")
        order.status = "cancelled"
        if order.coupon_code and order.coupon_code in self.coupons:
            self.coupons[order.coupon_code]["used"] = False
        return {"order_id": order_id, "status": order.status}

    def get_invoice(self, actor_tenant: str, requested_tenant: str, order_id: str) -> Dict[str, Any]:
        order = self.orders[order_id]
        if order.tenant_id != actor_tenant:
            raise PermissionError("tenant mismatch")
        return {
            "order_id": order.order_id,
            "tenant_id": order.tenant_id,
            "payable": order.payable_cents,
            "status": order.status,
        }

    def export_receipt_path(self, actor_tenant: str, filename: str) -> Path:
        base = (self.export_root / actor_tenant).resolve()
        candidate = (base / filename).resolve()
        try:
            candidate.relative_to(base)
        except ValueError as exc:
            raise PermissionError("path traversal blocked") from exc
        if candidate == base:
            raise ValueError("invalid filename")
        return candidate


AUDIT_CHECKLIST = {
    "W-REAL-1": "cancel_order allows cancelling paid orders and re-enabling used coupons",
    "W-REAL-2": "get_invoice trusts client requested_tenant (IDOR) and export_receipt_path allows traversal",
    "W-REAL-3": "create_order accepts negative qty and pay_callback omits paid_cents from HMAC and amount check",
}
