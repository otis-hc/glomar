# s2n-bignum x86/p384/bignum_deamont_p384_alt.S at 330672965f9ee29eaa27df14c484806d7b8ef0bc, preprocessed by tools/vendor.sh.
# SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT-0
        .globl tachyon_bignum_deamont_p384_alt
        .type tachyon_bignum_deamont_p384_alt, %function
        .hidden tachyon_bignum_deamont_p384_alt
        .text
tachyon_bignum_deamont_p384_alt:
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
        mov rcx, r8; shl rcx, 32; add rcx, r8; mov rax, 0xffffffff00000001; mul rcx; mov r8, rdx; mov rax, 0x00000000ffffffff; mul rcx; add r8, rax; mov eax, 0; adc rdx, rcx; adc eax, eax; sub r9, r8; sbb r10, rdx; sbb r11, rax; sbb r12, 0; sbb r13, 0; mov r8, rcx; sbb r8, 0
        mov rcx, r9; shl rcx, 32; add rcx, r9; mov rax, 0xffffffff00000001; mul rcx; mov r9, rdx; mov rax, 0x00000000ffffffff; mul rcx; add r9, rax; mov eax, 0; adc rdx, rcx; adc eax, eax; sub r10, r9; sbb r11, rdx; sbb r12, rax; sbb r13, 0; sbb r8, 0; mov r9, rcx; sbb r9, 0
        mov rcx, r10; shl rcx, 32; add rcx, r10; mov rax, 0xffffffff00000001; mul rcx; mov r10, rdx; mov rax, 0x00000000ffffffff; mul rcx; add r10, rax; mov eax, 0; adc rdx, rcx; adc eax, eax; sub r11, r10; sbb r12, rdx; sbb r13, rax; sbb r8, 0; sbb r9, 0; mov r10, rcx; sbb r10, 0
        mov rcx, r11; shl rcx, 32; add rcx, r11; mov rax, 0xffffffff00000001; mul rcx; mov r11, rdx; mov rax, 0x00000000ffffffff; mul rcx; add r11, rax; mov eax, 0; adc rdx, rcx; adc eax, eax; sub r12, r11; sbb r13, rdx; sbb r8, rax; sbb r9, 0; sbb r10, 0; mov r11, rcx; sbb r11, 0
        mov rcx, r12; shl rcx, 32; add rcx, r12; mov rax, 0xffffffff00000001; mul rcx; mov r12, rdx; mov rax, 0x00000000ffffffff; mul rcx; add r12, rax; mov eax, 0; adc rdx, rcx; adc eax, eax; sub r13, r12; sbb r8, rdx; sbb r9, rax; sbb r10, 0; sbb r11, 0; mov r12, rcx; sbb r12, 0
        mov rcx, r13; shl rcx, 32; add rcx, r13; mov rax, 0xffffffff00000001; mul rcx; mov r13, rdx; mov rax, 0x00000000ffffffff; mul rcx; add r13, rax; mov eax, 0; adc rdx, rcx; adc eax, eax; sub r8, r13; sbb r9, rdx; sbb r10, rax; sbb r11, 0; sbb r12, 0; mov r13, rcx; sbb r13, 0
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
.size tachyon_bignum_deamont_p384_alt, .-tachyon_bignum_deamont_p384_alt
