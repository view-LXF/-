/*
 * 真实赛场原型 Pwn 堆菜单生命周期审计样本（用于静态体检、符号表识别与状态机对照）
 * 展示 Alloc / Show / Delete 经典菜单结构及删除分支的指针清零核对点。
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    uint32_t id;
    uint32_t size;
    char *data;
} NoteSlot;

static NoteSlot slots[8];

static int alloc_note(size_t idx, uint32_t size, const char *text) {
    if (idx >= 8 || size == 0 || size > 256) {
        return -1;
    }
    char *mem = (char *)malloc(size);
    if (!mem) {
        return -1;
    }
    memset(mem, 0, size);
    if (text) {
        size_t n = strlen(text);
        if (n >= size) {
            n = size - 1;
        }
        memcpy(mem, text, n);
    }
    slots[idx].id = (uint32_t)idx;
    slots[idx].size = size;
    slots[idx].data = mem;
    return 0;
}

static void delete_note_safe(size_t idx) {
    if (idx >= 8 || !slots[idx].data) {
        return;
    }
    free(slots[idx].data);
    slots[idx].data = NULL;
    slots[idx].size = 0;
}

int main(void) {
    if (alloc_note(0, 48, "heap-lifecycle-ok") != 0) {
        return 1;
    }
    printf("slot0=%s size=%u\n", slots[0].data, slots[0].size);
    delete_note_safe(0);
    return 0;
}
