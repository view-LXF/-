/*
 * 真实赛场原型 Pwn 静态审计教学样本（只读保护位/符号/源码边界评测，无攻击载荷）
 * 编译参数示例（由 build_realistic.py 在 Linux CI / WSL 中构建）：
 *   cc -O1 -fstack-protector-strong -fPIE -pie -Wl,-z,relro,-z,now stack_audit.c -o stack_audit
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int check_length_signed(int n) {
    /* 审计点 1：有符号比较允许负数绕过上限检查，转为 size_t 后产生极大拷贝长度 */
    return n <= 64;
}

static size_t copy_with_audit_boundary(char *dst, size_t dst_cap, const char *src, int requested) {
    if (!check_length_signed(requested)) {
        return 0;
    }
    /* 安全运行路径：本样本仅作静态符号与保护位基准，执行时截断到安全边界避免未定义崩溃 */
    size_t safe_len = (requested < 0) ? 0u : (size_t)requested;
    if (safe_len >= dst_cap) {
        safe_len = dst_cap - 1u;
    }
    memcpy(dst, src, safe_len);
    dst[safe_len] = '\0';
    return safe_len;
}

int main(void) {
    char frame_buf[64];
    const char *sample = "audit-stack-sample";
    size_t copied = copy_with_audit_boundary(frame_buf, sizeof(frame_buf), sample, (int)strlen(sample));
    printf("copied=%zu buf=%s\n", copied, frame_buf);
    return 0;
}
