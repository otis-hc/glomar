# s2n-bignum x86/p384/bignum_tomont_p384_alt.S at 330672965f9ee29eaa27df14c484806d7b8ef0bc, preprocessed by tools/vendor.sh.
# SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT-0
        .globl tachyon_bignum_tomont_p384_alt
        .type tachyon_bignum_tomont_p384_alt, %function
        .hidden tachyon_bignum_tomont_p384_alt
        .text
tachyon_bignum_tomont_p384_alt:
        .cfi_startproc
        .byte 0xf3,0x0f,0x1e,0xfa
        push rbx ; .cfi_adjust_cfa_offset 8 ; .cfi_rel_offset rbx, 0
        push r12 ; .cfi_adjust_cfa_offset 8 ; .cfi_rel_offset r12, 0
        push r13 ; .cfi_adjust_cfa_offset 8 ; .cfi_rel_offset r13, 0
        push r14 ; .cfi_adjust_cfa_offset 8 ; .cfi_rel_offset r14, 0
        push r15 ; .cfi_adjust_cfa_offset 8 ; .cfi_rel_offset r15, 0
        mov rbx, 0xfffffffe00000001
        mov rax, [rsi]
        mul rbx
        mov r8, rax
        mov r9, rdx
        mov rax, [rsi+8]
        mul rbx
        xor r10d, r10d
        add r9, rax
        adc r10, rdx
        mov rax, [rsi+16]
        mul rbx
        xor r11d, r11d
        add r10, rax
        adc r11, rdx
        mov rax, [rsi+24]
        mul rbx
        xor r12d, r12d
        add r11, rax
        adc r12, rdx
        mov rax, [rsi+32]
        mul rbx
        xor r13d, r13d
        add r12, rax
        adc r13, rdx
        mov rax, [rsi+40]
        mul rbx
        xor r14d, r14d
        add r13, rax
        adc r14, rdx
        xor r15d, r15d
        mov rbx, r8; shl rbx, 32; add rbx, r8; xor ecx, ecx; mov rax, 0xffffffff00000001; mul rbx; mov r8, rdx; mov rax, 0x00000000ffffffff; mul rbx; add rax, r8; adc rdx, rbx; adc ecx, ecx; sub r9, rax; sbb r10, rdx; sbb r11, rcx; sbb r12, 0; sbb r13, 0; sbb rbx, 0; add r14, rbx; adc r15, 0
        mov rbx, 0x0000000200000000
        mov rax, [rsi]; mul rbx; add r9, rax; adc r10, rdx; sbb r8, r8
        mov rax, [rsi+8]; mul rbx; sub rdx, r8; add r10, rax; adc r11, rdx; sbb r8, r8
        mov rax, [rsi+16]; mul rbx; sub rdx, r8; add r11, rax; adc r12, rdx; sbb r8, r8
        mov rax, [rsi+24]; mul rbx; sub rdx, r8; add r12, rax; adc r13, rdx; sbb r8, r8
        mov rax, [rsi+32]; mul rbx; sub rdx, r8; add r13, rax; adc r14, rdx; sbb r8, r8
        mov rax, [rsi+40]; mul rbx; sub rdx, r8; add r14, rax; adc r15, rdx; sbb r8, r8
        neg r8
        mov rbx, r9; shl rbx, 32; add rbx, r9; xor ecx, ecx; mov rax, 0xffffffff00000001; mul rbx; mov r9, rdx; mov rax, 0x00000000ffffffff; mul rbx; add rax, r9; adc rdx, rbx; adc ecx, ecx; sub r10, rax; sbb r11, rdx; sbb r12, rcx; sbb r13, 0; sbb r14, 0; sbb rbx, 0; add r15, rbx; adc r8, 0
        mov rbx, 0xfffffffe00000000
        mov rax, [rsi]; mul rbx; add r10, rax; adc r11, rdx; sbb r9, r9
        mov rax, [rsi+8]; mul rbx; sub rdx, r9; add r11, rax; adc r12, rdx; sbb r9, r9
        mov rax, [rsi+16]; mul rbx; sub rdx, r9; add r12, rax; adc r13, rdx; sbb r9, r9
        mov rax, [rsi+24]; mul rbx; sub rdx, r9; add r13, rax; adc r14, rdx; sbb r9, r9
        mov rax, [rsi+32]; mul rbx; sub rdx, r9; add r14, rax; adc r15, rdx; sbb r9, r9
        mov rax, [rsi+40]; mul rbx; sub rdx, r9; add r15, rax; adc r8, rdx; sbb r9, r9
        neg r9
        mov rbx, r10; shl rbx, 32; add rbx, r10; xor ecx, ecx; mov rax, 0xffffffff00000001; mul rbx; mov r10, rdx; mov rax, 0x00000000ffffffff; mul rbx; add rax, r10; adc rdx, rbx; adc ecx, ecx; sub r11, rax; sbb r12, rdx; sbb r13, rcx; sbb r14, 0; sbb r15, 0; sbb rbx, 0; add r8, rbx; adc r9, 0
        mov rbx, 0x0000000200000000
        mov rax, [rsi]; mul rbx; add r11, rax; adc r12, rdx; sbb r10, r10
        mov rax, [rsi+8]; mul rbx; sub rdx, r10; add r12, rax; adc r13, rdx; sbb r10, r10
        mov rax, [rsi+16]; mul rbx; sub rdx, r10; add r13, rax; adc r14, rdx; sbb r10, r10
        mov rax, [rsi+24]; mul rbx; sub rdx, r10; add r14, rax; adc r15, rdx; sbb r10, r10
        mov rax, [rsi+32]; mul rbx; sub rdx, r10; add r15, rax; adc r8, rdx; sbb r10, r10
        mov rax, [rsi+40]; mul rbx; sub rdx, r10; add r8, rax; adc r9, rdx; sbb r10, r10
        neg r10
        mov rbx, r11; shl rbx, 32; add rbx, r11; xor ecx, ecx; mov rax, 0xffffffff00000001; mul rbx; mov r11, rdx; mov rax, 0x00000000ffffffff; mul rbx; add rax, r11; adc rdx, rbx; adc ecx, ecx; sub r12, rax; sbb r13, rdx; sbb r14, rcx; sbb r15, 0; sbb r8, 0; sbb rbx, 0; add r9, rbx; adc r10, 0
        xor r11, r11
        add r12, [rsi]
        adc r13, [rsi+8]
        adc r14, [rsi+16]
        adc r15, [rsi+24]
        adc r8, [rsi+32]
        adc r9, [rsi+40]
        adc r10, r11
        adc r11, r11
        mov rbx, r12; shl rbx, 32; add rbx, r12; xor ecx, ecx; mov rax, 0xffffffff00000001; mul rbx; mov r12, rdx; mov rax, 0x00000000ffffffff; mul rbx; add rax, r12; adc rdx, rbx; adc ecx, ecx; sub r13, rax; sbb r14, rdx; sbb r15, rcx; sbb r8, 0; sbb r9, 0; sbb rbx, 0; add r10, rbx; adc r11, 0
        xor r12, r12
        mov rbx, r13; shl rbx, 32; add rbx, r13; xor ecx, ecx; mov rax, 0xffffffff00000001; mul rbx; mov r13, rdx; mov rax, 0x00000000ffffffff; mul rbx; add rax, r13; adc rdx, rbx; adc ecx, ecx; sub r14, rax; sbb r15, rdx; sbb r8, rcx; sbb r9, 0; sbb r10, 0; sbb rbx, 0; add r11, rbx; adc r12, 0
        mov rdx, 0xffffffff00000001
        mov ecx, 0x00000000ffffffff
        mov esi, 0x0000000000000001
        mov rax, r14
        add rax, rdx
        mov rax, r15
        adc rax, rcx
        mov rax, r8
        adc rax, rsi
        mov rax, r9
        adc rax, 0
        mov rax, r10
        adc rax, 0
        mov rax, r11
        adc rax, 0
        adc r12, 0
        neg r12
        and rdx, r12
        and rcx, r12
        and rsi, r12
        add r14, rdx
        adc r15, rcx
        adc r8, rsi
        adc r9, 0
        adc r10, 0
        adc r11, 0
        mov [rdi], r14
        mov [rdi+8], r15
        mov [rdi+16], r8
        mov [rdi+24], r9
        mov [rdi+32], r10
        mov [rdi+40], r11
        pop r15 ; .cfi_adjust_cfa_offset -8 ; .cfi_restore r15
        pop r14 ; .cfi_adjust_cfa_offset -8 ; .cfi_restore r14
        pop r13 ; .cfi_adjust_cfa_offset -8 ; .cfi_restore r13
        pop r12 ; .cfi_adjust_cfa_offset -8 ; .cfi_restore r12
        pop rbx ; .cfi_adjust_cfa_offset -8 ; .cfi_restore rbx
        ret ; .cfi_endproc
.size tachyon_bignum_tomont_p384_alt, .-tachyon_bignum_tomont_p384_alt
