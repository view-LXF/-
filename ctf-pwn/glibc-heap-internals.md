# CTF Pwn — glibc `ptmalloc2` 堆分配器内部结构与生命周期审计（glibc Heap Internals）

glibc 默认堆分配器 `ptmalloc2` 是 Linux 二进制安全审计中最复杂的用户态子系统之一。面对堆菜单题或真实 C/C++ 内存管理代码时，切忌死背版本过时的套路——**必须先确认目标 glibc 精确版本，再结合数据结构、链表校验规则与对象状态机做严谨分析**。

---

## 1. Chunk 物理布局与标志位详解（Chunk Layout & Flags）

在 64 位（`SIZE_SZ = 8`，`MALLOC_ALIGNMENT = 16`）环境下，堆块按 16 字节对齐，最小分配单元（`MINSIZE`）为 `0x20` 字节：

```text
已分配状态 (Allocated Chunk)                 空闲状态 (Free Chunk in Bin)
+-----------------------------+              +-----------------------------+
| prev_size (若前块空闲才有效) | +0x00        | prev_size                   | +0x00
+-----------------------------+              +-----------------------------+
| size               | A|M|P  | +0x08        | size               | A|M|P  | +0x08
+-----------------------------+              +-----------------------------+
| 用户数据区 (malloc 返回 ptr) | +0x10 (mem)  | fd (tcache: next / 加密指针) | +0x10
| ...                         |              | bk (tcache: key / 校验指针)  | +0x18
| (末尾 8B 可被后块 prev_size |              | fd_nextsize (仅 large bin)  | +0x20
|  复用，减少元数据开销)       |              | bk_nextsize (仅 large bin)  | +0x28
+-----------------------------+              +-----------------------------+
```

### 尺寸换算与低 3 位标志
- 申请字节数 `req` 对应的实际 chunk 大小（64 位）：
  - 若 `req <= 0x18`，分配 `0x20`；
  - 一般地：`chunk_size = ((req + 8 + 15) & ~15)`（即 `req + 0x8` 向上对齐到 `0x10` 倍数，因为后一个 chunk 的 `prev_size` 字段在当前块在用时可复用为当前块最后 8 字节用户数据）。
- `size` 字段低 3 位恒作标志位，解析真实大小时须先 `& ~0x7`：
  - **P（bit 0, `PREV_INUSE`）**：前一个物理相邻 chunk 是否处于使用中；为 `0` 时，`prev_size` 记录前块尺寸并允许触发向后合并（Backward Consolidation）。
  - **M（bit 1, `IS_MMAPPED`）**：该块由 `mmap` 独立映射（超大请求，如超过默认 128KB 阈值），释放时直接 `munmap`，不进入普通 bin。
  - **A（bit 2, `NON_MAIN_ARENA`）**：属于非主线程分配区。

---

## 2. 五类空闲链表（Bins）管理机制与分配优先级

释放一块内存时，`ptmalloc2` 按大小与上限依次决定归属（64 位默认配置）：

| Bin 类型 | Chunk 尺寸范围（64 位） | 链表结构 | 合并行为 | 核心特征 |
| :--- | :--- | :--- | :--- | :--- |
| **Tcache**（glibc 2.27+） | `0x20` – `0x410`（共 64 槽） | 单链表 LIFO（每槽上限 7 块） | **不合并**（保持下块 P=1） | 分配和释放优先级最高；元数据位于堆首页 `tcache_perthread_struct` |
| **Fastbin** | `0x20` – `0x80`（默认 `global_max_fast`） | 单链表 LIFO | **不合并**（保持下块 P=1） | Tcache 满后进入；`fd` 直接指向 chunk 头（而 Tcache 指向 `mem` 用户区！） |
| **Unsorted Bin** | `> 0x80` 或合并后产生（Tcache 满后） | 双向循环链表（FIFO） | **前后物理合并** | 仅 1 条链表；空堆块首次进入时 `fd`/`bk` 指向 `main_arena + offset`，是经典 libc 地址残留来源 |
| **Small Bin** | `0x20` – `0x3f0`（步长 `0x10`） | 双向循环链表（FIFO） | 物理合并 | 从 Unsorted Bin 整理归类后精确匹配 |
| **Large Bin** | `>= 0x400`（按区间分桶） | 双层双向链表（`fd/bk` + `fd_nextsize/bk_nextsize`） | 物理合并 | 同桶内按尺寸降序排列；`fd_nextsize` 链接不同大小的头节点 |

> **关键细节差异**：`tcache` 链表的指针指向用户区 **`mem`（chunk + 0x10）**，而 `fastbin`/`unsorted`/`small`/`large bin` 的 `fd`/`bk` 指针均指向 **`chunk` 头部（+0x00）**！在 GDB 中观察内存转储时务必分清这两类地址偏移。

---

## 3. 内存生命周期缺陷状态机审计（Lifecycle Defect Audit）

审计菜单式堆管理程序（`Create` / `Read` / `Edit` / `Delete`）时，先用表格梳理每个操作对全局指针表、长度表与释放状态的变更：

1. **悬垂指针（UAF / Use-After-Free）**：
   - 检查 `Delete` 路径在调用 `free(table[i])` 后是否立即置 `table[i] = NULL` 且同步清零 `size[i]`；
   - 核对是否存在别名指针（多槽指向同一堆块）或异常分支跳过清零。
2. **重复释放（Double Free）**：
   - 未置空指针时，同一槽位可二次调用 `free`；
   - 核对目标 glibc 版本对 Tcache `key` 字段校验（2.29+）及 Fastbin 顶部块检查（`old == p`）。
3. **堆块越界写与单字节置零（Heap Overflow / Off-by-Null）**：
   - 核对 `Edit` 允许写入的长度是否大于申请的 `req`；
   - 特别留意字符串末尾补 `\x00` 恰好覆盖下一相邻物理块 `size` 字段的最低字节（将 `PREV_INUSE` 清零），在满足后向合并前置校验时可能引发前后块重叠（Chunk Overlapping）。
4. **未初始化残留读取（Uninitialized Heap Read）**：
   - `malloc` 与 `realloc` 不会清零复用内存（仅 `calloc` 会清零非 `IS_MMAPPED` 块）；
   - 若程序申请复用曾进入 Unsorted Bin 或 Tcache 的块，且未覆盖前 8～16 字节便直接输出，就会泄露 `main_arena` 或堆页地址。

---

## 4. glibc 2.23 – 2.39 核心安全检查演进速查（Allocator Checks Timeline）

| glibc 版本 | 新增/强化的内部一致性校验 | 审计排查直接表现 |
| :--- | :--- | :--- |
| **2.23** | Fastbin 仅查表头防相邻重复释放；Unsorted/Small Bin `unlink` 检查 `P->fd->bk == P && P->bk->fd == P` | 经典 `corrupted double-linked list` / `double free or corruption (fasttop)` |
| **2.27** | 引入 Tcache（每类 7 块）；`prev_size` 合并时加强与当前块 `size` 一致性核对 | 需先填满 7 块同尺寸 Tcache 才能观察 Unsorted/Fastbin 行为 |
| **2.29** | Tcache 引入 `key` 字段防二次释放；后向合并检查 `chunksize(p) != prev_size(next_chunk(p))` | 触发 `free(): double free detected in tcache 2` 或 `corrupted size vs. prev_size` |
| **2.32** | 引入 **Safe-Linking**（Tcache/Fastbin `fd` 存 `next ^ (pos >> 12)`）与 16 字节对齐检查 | 触发 `malloc(): unaligned tcache chunk detected`；所有单链表指针解读必须先还原页基址 |
| **2.34** | **彻底移除 `__malloc_hook` / `__free_hook` / `__realloc_hook`**；`tcache->key` 改为随机值 `tcache_key` | 任何依赖旧版 malloc/free hook 的分析路径不再适用 |
| **2.35 – 2.39** | 强化 `_IO_vtable_check`、`exit_funcs` `PTR_MANGLE`、以及更严格的 `tcache_perthread_struct` 与 Large Bin 指针检查 | 审计重心转向业务对象函数指针、栈指针核对（如 `environ`）与标准库内部流结构体字段约束 |

---

## 5. 隔离环境 GDB 堆状态诊断工作流（Heap Debugging Workflow）

在获准的 Linux/容器隔离环境中分析堆状态，遵循“**每次操作后打断点核对真实堆图，不靠纸面推演**”原则：

```gdb
# 1. 确认实际加载的 glibc 版本与符号可用性
info sharedlibrary libc
p (char *)gnu_get_libc_version()

# 2. 查看全量堆块布局、标志位与相邻关系（pwndbg）
heap
vis_heap_chunks 12

# 3. 检查全部空闲链表与 Tcache 计数数组
bins
tcachebins
p *(struct tcache_perthread_struct *)<heap_base + 0x10>

# 4. 检查 main_arena 与 top chunk 剩余尺寸
p main_arena.top
x/4gx main_arena.top

# 5. 检查 _IO_FILE 结构体偏移（glibc 2.35+ 跨版本必核）
ptype /o struct _IO_FILE
ptype /o struct _IO_wide_data
```

### Safe-Linking 与对齐核对辅助检查
```python
def check_tcache_slot(mangled_fd: int, slot_addr: int) -> dict:
    """解码 Safe-Linking 混淆指针并核对 glibc 2.32+ 强制 16 字节对齐约束。"""
    target = mangled_fd ^ (slot_addr >> 12)
    return {
        "slot_addr": hex(slot_addr),
        "decoded_target": hex(target),
        "aligned_16": (target & 0xF) == 0,
    }
```
