"""Offline event fixtures. Money is always integer cents."""


def reservation(events, stock):
    seen, held, paid = set(), {}, {}
    for seq, op_id, action, order, qty in sorted(events):
        if op_id in seen:
            continue
        seen.add(op_id)
        if action == "hold" and qty <= stock and order not in held and order not in paid:
            held[order] = qty
            stock -= qty
        elif action == "pay" and order in held:
            paid[order] = held.pop(order)
        elif action == "expire":
            stock += held.pop(order, 0)
    return {"free": stock, "held": held, "paid": paid}


def allocation(prices, coupon):
    total = sum(prices)
    base = [p * coupon // total for p in prices]
    ranked = sorted(range(len(prices)), key=lambda i: -(prices[i] * coupon % total))
    for i in ranked[:coupon - sum(base)]:
        base[i] += 1
    return [p - share for p, share in zip(prices, base)]


def settle(net, requests):
    seen, returned, amounts = set(), set(), []
    for request, line in requests:
        if request in seen or line in returned:
            amounts.append(0)
        else:
            amounts.append(net[line])
            returned.add(line)
        seen.add(request)
    return {"net": net, "refunds": amounts, "kept": sum(net) - sum(amounts)}


def projection(events):
    versions, active, history = {}, {}, []
    for key, version, value in events:
        if version > versions.get(key, -1):
            versions[key] = version
            if value is None:
                active.pop(key, None)
            else:
                active[key] = value
        history.append(sum(active.values()))
    return {"values": active, "versions": versions, "history": history}


def read_model(initial, log, cache_seq):
    """按提交原子性重放事务日志，分离主库状态、截至 cache_seq 的读模型状态与待追平事务。"""
    pending, replay = {}, []
    cache, primary = list(initial), list(initial)
    for seq, tx, op, delta in sorted(log, key=lambda row: row[0]):
        if op in ("A", "B"):
            pending.setdefault(tx, [0, 0])[0 if op == "A" else 1] += delta
        elif op == "abort":
            pending.pop(tx, None)
        elif op == "commit":
            da, db = pending.pop(tx, [0, 0])
            primary[0] += da
            primary[1] += db
            if seq <= cache_seq:
                cache[0] += da
                cache[1] += db
            else:
                replay.append(tx)
    return {"cache": cache, "primary": primary, "replay": replay}


def web_cases(seed):
    n = 2 + seed % 6
    events = [
        [4, "b", "hold", "B", 3], [2, "b", "hold", "B", 3],
        [7, "f", "pay", "C", 0], [1, "a", "hold", "A", n],
        [3, "c", "expire", "A", 0], [6, "e", "pay", "A", 0],
        [5, "d", "hold", "C", n - 1], [8, "g", "expire", "C", 0],
        [9, "h", "hold", "D", 1],
    ]
    prices = [1001 + seed % 100, 799, 799, 499]
    coupon = 201 + seed % 37
    net = allocation(prices, coupon)
    refunds = [["r1", 2], ["r2", 0], ["r1", 2], ["r3", 0]]
    changes = [
        ["A", 1, n], ["B", 2, 11], ["A", 3, None], ["A", 2, n + 5],
        ["B", 2, 11], ["B", 4, 7], ["A", 4, n + 1], ["B", 5, None],
    ]
    # An independent read model consumes transaction groups only at commit.
    log = [
        [1, "t1", "A", -n], [2, "t2", "A", -1], [3, "t1", "B", n],
        [4, "t1", "commit", 0], [5, "t3", "B", -2], [6, "t2", "abort", 0],
        [7, "t3", "A", 2], [8, "t3", "commit", 0], [9, "t4", "B", 5],
    ]
    return {
        "W1": (
            {"task": "按提交序号重放库存。每个操作 ID 只处理首次提交，失败也记住。"
                     "hold 仅在库存足够时占用，pay 只把已有占用转成成交，expire 只释放仍占用的量。"
                     "返回 free 剩余数、held 占用和 paid 成交两张订单到数量的映射。",
             "columns": ["seq", "operation_id", "action", "order", "quantity"],
             "stock": n + 2, "events": events},
            reservation(events, n + 2)),
        "W2": (
            {"task": "每行一件，金额单位分。按原价比例分摊整单券，先向下取整，"
                     "余下的分按小数余数从大到小依次补，平局先给小下标。退款请求按到达顺序，"
                     "重复请求 ID 或已退行不再退款。返回各行实付 net、每次实际退款 refunds 两个数组及最终留存 kept。",
             "prices": prices, "coupon": coupon, "requests_id_and_zero_based_line": refunds},
            settle(net, refunds)),
        "W3": (
            {"task": "按到达顺序消费完整快照，每个键只接受严格更新的版本。null 删除值并保留版本。"
                     "返回最后的存活值映射 values、全部键最新版本 versions、每次到达后所有存活值之和的数组 history。",
             "columns": ["key", "version", "value"], "events": changes},
            projection(changes)),
        "W4": (
            {"task": "日志中的 A、B 行是计数器的增量。commit 时整组可见，abort 时丢弃，"
                     "未结束的事务不可见。读模型只消费到 cache_seq（含），主库已读到末尾。"
                     "返回 cache 与 primary 两个 [A,B] 数组、使缓存追平主库还需应用的事务 ID 数组 replay。"
                     "仅列已提交的事务，按提交顺序。",
             "initial": [20, 10], "cache_seq": 5,
             "columns": ["seq", "tx", "counter_or_action", "delta"], "log": log},
            read_model([20, 10], log, 5)),
    }
