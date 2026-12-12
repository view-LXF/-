# CTF Web — 服务端复杂业务逻辑、状态机与并发一致性审计（Business Logic & State）

传统 Web 题多围绕单一注入点展开，而中高级服务端业务逻辑题往往没有明显的 SQLi/SSTI/RCE，缺陷隐藏在**状态流转、幂等去重、整数金额分摊、乱序事件投影与分布式读写一致性**之中。审计这类题目必须先把业务不变量（Invariants）与状态机写清楚，再逐条检查边界条件。

---

## 1. 库存预占、幂等键与状态机审计（Inventory Reservation & Idempotency）

典型交易/抢购/券码系统包含 `hold`（预占）、`pay`（支付确认）、`expire`/`cancel`（超时释放）等状态迁移。审计重点不是某个单独接口，而是**按时间/提交序号重放后的跨接口状态不变量**：

### 核心不变量检查清单

1. **总量守恒**：任意时刻必须满足 `free + sum(held.values()) + sum(paid.values()) == initial_stock`，且所有值非负。
2. **单向终态不可逆**：订单一旦进入 `paid` 终态，后续迟到的 `expire` 或 `cancel` 消息不能再释放已售库存，否则会出现超卖（Inventory Inflation）。
3. **未预占不可支付**：`pay` 只能消费当前处于 `held` 状态的订单；已过期或从未成功 `hold` 的订单再次收到 `pay` 必须拒绝。
4. **幂等键语义（Idempotency Key）**：
   - 每个 `operation_id` 只能生效一次；
   - 特别警惕**首次失败是否记录幂等键**：若业务规定“首次提交即使因库存不足失败也占用该 `operation_id`”，则后续库存回补后重放同一 `operation_id` 必须直接忽略，不能意外成交。
   - 若服务端把幂等表放在非原子缓存中（先查缓存再写库），并发重放同一 `operation_id` 容易触发 TOCTOU 双重扣减或重复发放。

```python
def replay_reservation(events, initial_stock: int) -> dict:
    """按提交序号重放库存状态机，严格校验幂等键与合法状态迁移。"""
    seen_ops = set()
    held, paid = {}, {}
    free = initial_stock
    for seq, op_id, action, order_id, qty in sorted(events, key=lambda row: row[0]):
        if op_id in seen_ops:
            continue
        seen_ops.add(op_id)
        if action == "hold":
            if qty > 0 and qty <= free and order_id not in held and order_id not in paid:
                held[order_id] = qty
                free -= qty
        elif action == "pay":
            if order_id in held:
                paid[order_id] = held.pop(order_id)
        elif action == "expire":
            free += held.pop(order_id, 0)
    assert free + sum(held.values()) + sum(paid.values()) == initial_stock
    return {"free": free, "held": held, "paid": paid}
```

---

## 2. 整数金额分摊、最大余额法与防重复退款（Coupon Allocation & Refunds）

支付与营销系统最常见的逻辑漏洞来自**浮点舍入误差、整单优惠分摊不守恒、部分退款超退**：

1. **严禁使用浮点数存金额**：统一以最小货币单位（整数“分”）运算。
2. **最大余额法（Largest Remainder Method）**：
   - 将整单券 `coupon` 按各商品原价 `prices[i]` 比例分摊，先取整 `base[i] = prices[i] * coupon // sum(prices)`；
   - 剩余零头 `rem = coupon - sum(base)` 按余数 `prices[i] * coupon % total` 从大到小依次各补 1 分；
   - **平局规则（Tie-breaking）必须核对**：业务常约定余数相同时优先分配给下标更小（或价格更高）的商品行，写错排序键会导致单行实付差 1 分并在退款时放大为账实不符。
   - 必须保证分摊后 `sum(shares) == coupon` 且每行实付 `net[i] = prices[i] - shares[i] >= 0`。
3. **退款双重去重边界**：
   - **请求级去重**：同一 `refund_request_id` 重试不得重复退款；
   - **明细级去重**：不同 `refund_request_id` 指向已退完的订单行（`line`）同样必须拦截；
   - **部分退款金额校验**：逐行累计退款额不得超过该行分摊优惠后的**实付净额 `net[i]`**（而非原价 `prices[i]`），否则产生“用整单券买多件、按原价逐件退”套利漏洞。

---

## 3. 乱序事件流、版本投影与软删除语义（Out-of-Order Snapshots & Soft Delete）

消息队列（Kafka / RabbitMQ）与异步 Webhook 常见乱序投递、重复投递（At-least-once）与墓碑消息（Tombstone / `null`）：

| 边界场景 | 常见错误实现 | 正确状态投影规则 |
| :--- | :--- | :--- |
| **旧版本晚到** | 无条件用最新到达消息覆盖当前值 | 仅当 `incoming_version > current_version` 时更新；旧版本直接丢弃 |
| **同版本重复到达** | 再次累加增量或重新触发副作用 | 严格大于（`>`）而非大于等于（`>=`），保证幂等 |
| **删除后旧消息到达** | 删除时直接从 `versions` 表移除该键，导致晚到的旧版本“僵尸复活” | **保留该键的最新版本号**（墓碑记录），仅从活跃值集合 `active` 移除；只有更高版本才允许重新写入 |

审计时若发现删除操作同步清除了版本记录，或仅凭客户端时间戳而非单调递增版本号裁决先后顺序，往往可直接构造乱序重放让已撤销权限或已失效凭证恢复生效。

---

## 4. 事务原子可见性与读写分离延迟（Transaction Isolation & Read-Model Lag）

在“主库写事务日志 + 异步只读缓存/读模型（CQRS / Binlog 消费）”架构中，常见以下两类逻辑盲区：

1. **脏读未提交增量（Dirty Read / Uncommitted Visibility）**：
   - 即使某条增量日志的 `seq <= cache_seq`，只要该事务的 `commit` 记录尚未到达（在 `cache_seq` 之后才提交、最终 `abort`、或尚未结束），读模型就**绝对不能**提前应用该事务的任何局部增量。
   - 整个事务的所有增量必须在 `commit` 时刻作为一个原子批次生效。
2. **缓存追平与重放队列（Catch-up Replay）**：
   - 计算读模型落后的待追平事务清单时，只包含**主库已提交且提交序号大于 `cache_seq`** 的事务，并严格按**提交顺序（commit order）**而非开始顺序（begin order）重放。
   - `abort` 和仍在进行的事务既不进入主库状态，也不进入追平重放列表。

### 通用服务端逻辑审计速查步骤

1. **列清全部状态与终态**：画出实体状态转移图，重点验证终态是否会被异常路径回退。
2. **核对去重维度**：分别检查请求 ID 幂等、业务对象唯一约束、以及失败路径是否污染或遗漏状态。
3. **验证跨表/跨库原子性**：检查“先查后改”、缓存与主库双写、异步消费延迟窗口是否存在可利用的状态分裂。
4. **用确定性重放脚本验证**：将接口逻辑抽象为纯函数重放日志，自动断言守恒量与中间态历史，避免凭感觉漏掉边界分支。
