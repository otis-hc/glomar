# s2n-bignum x86/p384/bignum_deamont_p384.S at 330672965f9ee29eaa27df14c484806d7b8ef0bc, preprocessed by tools/vendor.sh.
# SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT-0
        .globl tachyon_bignum_deamont_p384
        .type tachyon_bignum_deamont_p384, %function
        .hidden tachyon_bignum_deamont_p384
        .text
tachyon_bignum_deamont_p384:
        .cfi_startproc
        .byte 0xf3,0x0f,0x1e,0xfa
        push r12 ; .cfi_adjust_cfa_offset 8 ; .cfi_rel_offset r12, 0
        push r13 ; .cfi_adjust_cfa_offset 8 ; .cfi_rel_offset r13, 0
        mov r8, [rsi]
        mov r9, [rsi+8]
        mov r10, [rsi+16]
        mov r11, [rsi+24]
        mov r12, [rsi+32]
        mov r13, [rsi+40]
        mov rdx, r8; shl rdx, 32; add rdx, r8; xor rsi, rsi; mov rax, 0xffffffff00000001; mulx rax, rcx, rax; mov ecx, 0x00000000ffffffff; mulx rcx, r8, rcx; adc rax, r8; adc rcx, rdx; adc rsi, 0; sub r9, rax; sbb r10, rcx; sbb r11, rsi; sbb r12, 0; sbb r13, 0; mov r8, rdx; sbb r8, 0
        mov rdx, r9; shl rdx, 32; add rdx, r9; xor rsi, rsi; mov rax, 0xffffffff00000001; mulx rax, rcx, rax; mov ecx, 0x00000000ffffffff; mulx rcx, r9, rcx; adc rax, r9; adc rcx, rdx; adc rsi, 0; sub r10, rax; sbb r11, rcx; sbb r12, rsi; sbb r13, 0; sbb r8, 0; mov r9, rdx; sbb r9, 0
        mov rdx, r10; shl rdx, 32; add rdx, r10; xor rsi, rsi; mov rax, 0xffffffff00000001; mulx rax, rcx, rax; mov ecx, 0x00000000ffffffff; mulx rcx, r10, rcx; adc rax, r10; adc rcx, rdx; adc rsi, 0; sub r11, rax; sbb r12, rcx; sbb r13, rsi; sbb r8, 0; sbb r9, 0; mov r10, rdx; sbb r10, 0
        mov rdx, r11; shl rdx, 32; add rdx, r11; xor rsi, rsi; mov rax, 0xffffffff00000001; mulx rax, rcx, rax; mov ecx, 0x00000000ffffffff; mulx rcx, r11, rcx; adc rax, r11; adc rcx, rdx; adc rsi, 0; sub r12, rax; sbb r13, rcx; sbb r8, rsi; sbb r9, 0; sbb r10, 0; mov r11, rdx; sbb r11, 0
        mov rdx, r12; shl rdx, 32; add rdx, r12; xor rsi, rsi; mov rax, 0xffffffff00000001; mulx rax, rcx, rax; mov ecx, 0x00000000ffffffff; mulx rcx, r12, rcx; adc rax, r12; adc rcx, rdx; adc rsi, 0; sub r13, rax; sbb r8, rcx; sbb r9, rsi; sbb r10, 0; sbb r11, 0; mov r12, rdx; sbb r12, 0
        mov rdx, r13; shl rdx, 32; add rdx, r13; xor rsi, rsi; mov rax, 0xffffffff00000001; mulx rax, rcx, rax; mov ecx, 0x00000000ffffffff; mulx rcx, r13, rcx; adc rax, r13; adc rcx, rdx; adc rsi, 0; sub r8, rax; sbb r9, rcx; sbb r10, rsi; sbb r11, 0; sbb r12, 0; mov r13, rdx; sbb r13, 0
        mov rax, 0xffffffff00000001
        mov ecx, 0x00000000ffffffff
        mov rdx, r8
        add rdx, rax
        mov rdx, r9
        adc rdx, rcx
        mov rdx, r10
        adc rdx, 1
        mov rdx, r11
        adc rdx, 0
        mov rdx, r12
        adc rdx, 0
        mov rdx, r13
        adc rdx, 0
        sbb rdx, rdx
        and rax, rdx
        and rcx, rdx
        and rdx, 1
        add r8, rax
        adc r9, rcx
        adc r10, rdx
        adc r11, 0
        adc r12, 0
        adc r13, 0
        mov [rdi], r8
        mov [rdi+8], r9
        mov [rdi+16], r10
        mov [rdi+24], r11
        mov [rdi+32], r12
        mov [rdi+40], r13
        pop r13 ; .cfi_adjust_cfa_offset -8 ; .cfi_restore r13
        pop r12 ; .cfi_adjust_cfa_offset -8 ; .cfi_restore r12
        ret ; .cfi_endproc
.size tachyon_bignum_deamont_p384, .-tachyon_bignum_deamont_p384
