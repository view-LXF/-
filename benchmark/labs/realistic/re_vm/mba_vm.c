/*
 * 真实赛场原型逆向样本：自定义字节码虚拟机（Custom Bytecode VM）+ MBA 混合布尔算术混淆。
 * 编译为真实 Linux ELF 后，用于评测静态字节码提取、MBA 表达式化简与多寄存器状态逆向能力。
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

/* MBA 等价加法：(a ^ b) + 2 * (a & b) == a + b (mod 2^32) */
static uint32_t mba_add(uint32_t a, uint32_t b) {
    return (a ^ b) + ((a & b) << 1);
}

/* MBA 等价异或：(a | b) - (a & b) == a ^ b */
static uint32_t mba_xor(uint32_t a, uint32_t b) {
    return (a | b) - (a & b);
}

/* 自定义 VM 指令集：每条指令 3 字节 [opcode, reg_or_arg1, imm_or_arg2]
 *   0x01: LOAD_IMM  r[a] = b
 *   0x02: MBA_ADD   r[a] = mba_add(r[a], b)
 *   0x03: MBA_XOR   r[a] = mba_xor(r[a], b)
 *   0x04: ROL8      r[a] = ((r[a] << (b & 7)) | (r[a] >> (8 - (b & 7)))) & 0xff
 *   0x05: MIX_REG   r[a] = mba_add(r[a], r[b & 3]) & 0xff
 *   0x06: XOR_REG   r[a] = mba_xor(r[a], r[b & 3]) & 0xff
 *   0xFF: HALT
 */
const uint8_t vm_program[] = {
    0x02, 0x00, 0x35,
    0x03, 0x01, 0x5a,
    0x04, 0x00, 0x03,
    0x05, 0x01, 0x00,
    0x06, 0x02, 0x01,
    0x02, 0x02, 0x71,
    0x04, 0x02, 0x05,
    0x05, 0x03, 0x02,
    0x03, 0x03, 0xa3,
    0x06, 0x00, 0x03,
    0xFF, 0x00, 0x00
};

static void vm_run(const uint8_t in[4], uint8_t out[4]) {
    uint32_t r[4] = {in[0], in[1], in[2], in[3]};
    size_t pc = 0;
    while (pc + 2 < sizeof(vm_program)) {
        uint8_t op = vm_program[pc];
        uint8_t a = vm_program[pc + 1] & 3u;
        uint8_t b = vm_program[pc + 2];
        pc += 3;
        if (op == 0xFF) {
            break;
        }
        switch (op) {
            case 0x01:
                r[a] = b;
                break;
            case 0x02:
                r[a] = mba_add(r[a], b) & 0xFFu;
                break;
            case 0x03:
                r[a] = mba_xor(r[a], b) & 0xFFu;
                break;
            case 0x04: {
                unsigned s = b & 7u;
                uint32_t v = r[a] & 0xFFu;
                r[a] = s ? (((v << s) | (v >> (8u - s))) & 0xFFu) : v;
                break;
            }
            case 0x05:
                r[a] = mba_add(r[a], r[b & 3u]) & 0xFFu;
                break;
            case 0x06:
                r[a] = mba_xor(r[a], r[b & 3u]) & 0xFFu;
                break;
            default:
                break;
        }
    }
    for (int i = 0; i < 4; ++i) {
        out[i] = (uint8_t)(r[i] & 0xFFu);
    }
}

int main(int argc, char **argv) {
    uint8_t in[4] = {0x43, 0x54, 0x46, 0x21};
    if (argc == 5) {
        for (int i = 0; i < 4; ++i) {
            in[i] = (uint8_t)(strtoul(argv[i + 1], NULL, 0) & 0xFFu);
        }
    }
    uint8_t out[4];
    vm_run(in, out);
    printf("%02x%02x%02x%02x\n", out[0], out[1], out[2], out[3]);
    return 0;
}
