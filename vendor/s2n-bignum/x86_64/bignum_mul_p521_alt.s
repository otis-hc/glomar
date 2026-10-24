# s2n-bignum x86/p521/bignum_mul_p521_alt.S at 330672965f9ee29eaa27df14c484806d7b8ef0bc, preprocessed by tools/vendor.sh.
# SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT-0
        .globl tachyon_bignum_mul_p521_alt
        .type tachyon_bignum_mul_p521_alt, %function
        .hidden tachyon_bignum_mul_p521_alt
        .text
tachyon_bignum_mul_p521_alt:
        .cfi_startproc
        .byte 0xf3,0x0f,0x1e,0xfa
        push r12 ; .cfi_adjust_cfa_offset 8 ; .cfi_rel_offset r12, 0
        push r13 ; .cfi_adjust_cfa_offset 8 ; .cfi_rel_offset r13, 0
        push r14 ; .cfi_adjust_cfa_offset 8 ; .cfi_rel_offset r14, 0
        push r15 ; .cfi_adjust_cfa_offset 8 ; .cfi_rel_offset r15, 0
        sub rsp, 72 ; .cfi_adjust_cfa_offset 72
        mov rcx, rdx
        mov rax, [rsi]
        mul QWORD PTR [rcx]
        mov [rsp], rax
        mov r9, rdx
        xor r10, r10
        xor r11, r11
        mov rax, [rsi]; mul QWORD PTR [rcx+8]; add r9, rax; adc r10, rdx
        mov rax, [rsi+8]; mul QWORD PTR [rcx]; add r9, rax; adc r10, rdx; adc r11, r11
        mov [rsp+8], r9
        xor r12, r12
        mov rax, [rsi]; mul QWORD PTR [rcx+16]; add r10, rax; adc r11, rdx; adc r12, r12
        mov rax, [rsi+8]; mul QWORD PTR [rcx+8]; add r10, rax; adc r11, rdx; adc r12, 0
        mov rax, [rsi+16]; mul QWORD PTR [rcx]; add r10, rax; adc r11, rdx; adc r12, 0
        mov [rsp+16], r10
        xor r13, r13
        mov rax, [rsi]; mul QWORD PTR [rcx+24]; add r11, rax; adc r12, rdx; adc r13, r13
        mov rax, [rsi+8]; mul QWORD PTR [rcx+16]; add r11, rax; adc r12, rdx; adc r13, 0
        mov rax, [rsi+16]; mul QWORD PTR [rcx+8]; add r11, rax; adc r12, rdx; adc r13, 0
        mov rax, [rsi+24]; mul QWORD PTR [rcx]; add r11, rax; adc r12, rdx; adc r13, 0
        mov [rsp+24], r11
        xor r14, r14
        mov rax, [rsi]; mul QWORD PTR [rcx+32]; add r12, rax; adc r13, rdx; adc r14, r14
        mov rax, [rsi+8]; mul QWORD PTR [rcx+24]; add r12, rax; adc r13, rdx; adc r14, 0
        mov rax, [rsi+16]; mul QWORD PTR [rcx+16]; add r12, rax; adc r13, rdx; adc r14, 0
        mov rax, [rsi+24]; mul QWORD PTR [rcx+8]; add r12, rax; adc r13, rdx; adc r14, 0
        mov rax, [rsi+32]; mul QWORD PTR [rcx]; add r12, rax; adc r13, rdx; adc r14, 0
        mov [rsp+32], r12
        xor r15, r15
        mov rax, [rsi]; mul QWORD PTR [rcx+40]; add r13, rax; adc r14, rdx; adc r15, r15
        mov rax, [rsi+8]; mul QWORD PTR [rcx+32]; add r13, rax; adc r14, rdx; adc r15, 0
        mov rax, [rsi+16]; mul QWORD PTR [rcx+24]; add r13, rax; adc r14, rdx; adc r15, 0
        mov rax, [rsi+24]; mul QWORD PTR [rcx+16]; add r13, rax; adc r14, rdx; adc r15, 0
        mov rax, [rsi+32]; mul QWORD PTR [rcx+8]; add r13, rax; adc r14, rdx; adc r15, 0
        mov rax, [rsi+40]; mul QWORD PTR [rcx]; add r13, rax; adc r14, rdx; adc r15, 0
        mov [rsp+40], r13
        xor r8, r8
        mov rax, [rsi]; mul QWORD PTR [rcx+48]; add r14, rax; adc r15, rdx; adc r8, r8
        mov rax, [rsi+8]; mul QWORD PTR [rcx+40]; add r14, rax; adc r15, rdx; adc r8, 0
        mov rax, [rsi+16]; mul QWORD PTR [rcx+32]; add r14, rax; adc r15, rdx; adc r8, 0
        mov rax, [rsi+24]; mul QWORD PTR [rcx+24]; add r14, rax; adc r15, rdx; adc r8, 0
        mov rax, [rsi+32]; mul QWORD PTR [rcx+16]; add r14, rax; adc r15, rdx; adc r8, 0
        mov rax, [rsi+40]; mul QWORD PTR [rcx+8]; add r14, rax; adc r15, rdx; adc r8, 0
        mov rax, [rsi+48]; mul QWORD PTR [rcx]; add r14, rax; adc r15, rdx; adc r8, 0
        mov [rsp+48], r14
        xor r9, r9
        mov rax, [rsi]; mul QWORD PTR [rcx+56]; add r15, rax; adc r8, rdx; adc r9, r9
        mov rax, [rsi+8]; mul QWORD PTR [rcx+48]; add r15, rax; adc r8, rdx; adc r9, 0
        mov rax, [rsi+16]; mul QWORD PTR [rcx+40]; add r15, rax; adc r8, rdx; adc r9, 0
        mov rax, [rsi+24]; mul QWORD PTR [rcx+32]; add r15, rax; adc r8, rdx; adc r9, 0
        mov rax, [rsi+32]; mul QWORD PTR [rcx+24]; add r15, rax; adc r8, rdx; adc r9, 0
        mov rax, [rsi+40]; mul QWORD PTR [rcx+16]; add r15, rax; adc r8, rdx; adc r9, 0
        mov rax, [rsi+48]; mul QWORD PTR [rcx+8]; add r15, rax; adc r8, rdx; adc r9, 0
        mov rax, [rsi+56]; mul QWORD PTR [rcx]; add r15, rax; adc r8, rdx; adc r9, 0
        mov [rsp+56], r15
        xor r10, r10
        mov rax, [rsi]; mul QWORD PTR [rcx+64]; add r8, rax; adc r9, rdx; adc r10, r10
        mov rax, [rsi+8]; mul QWORD PTR [rcx+56]; add r8, rax; adc r9, rdx; adc r10, 0
        mov rax, [rsi+16]; mul QWORD PTR [rcx+48]; add r8, rax; adc r9, rdx; adc r10, 0
        mov rax, [rsi+24]; mul QWORD PTR [rcx+40]; add r8, rax; adc r9, rdx; adc r10, 0
        mov rax, [rsi+32]; mul QWORD PTR [rcx+32]; add r8, rax; adc r9, rdx; adc r10, 0
        mov rax, [rsi+40]; mul QWORD PTR [rcx+24]; add r8, rax; adc r9, rdx; adc r10, 0
        mov rax, [rsi+48]; mul QWORD PTR [rcx+16]; add r8, rax; adc r9, rdx; adc r10, 0
        mov rax, [rsi+56]; mul QWORD PTR [rcx+8]; add r8, rax; adc r9, rdx; adc r10, 0
        mov rax, [rsi+64]; mul QWORD PTR [rcx]; add r8, rax; adc r9, rdx; adc r10, 0
        mov [rsp+64], r8
        xor r11, r11
        mov rax, [rsi+8]; mul QWORD PTR [rcx+64]; add r9, rax; adc r10, rdx; adc r11, r11
        mov rax, [rsi+16]; mul QWORD PTR [rcx+56]; add r9, rax; adc r10, rdx; adc r11, 0
        mov rax, [rsi+24]; mul QWORD PTR [rcx+48]; add r9, rax; adc r10, rdx; adc r11, 0
        mov rax, [rsi+32]; mul QWORD PTR [rcx+40]; add r9, rax; adc r10, rdx; adc r11, 0
        mov rax, [rsi+40]; mul QWORD PTR [rcx+32]; add r9, rax; adc r10, rdx; adc r11, 0
        mov rax, [rsi+48]; mul QWORD PTR [rcx+24]; add r9, rax; adc r10, rdx; adc r11, 0
        mov rax, [rsi+56]; mul QWORD PTR [rcx+16]; add r9, rax; adc r10, rdx; adc r11, 0
        mov rax, [rsi+64]; mul QWORD PTR [rcx+8]; add r9, rax; adc r10, rdx; adc r11, 0
        xor r12, r12
        mov rax, [rsi+16]; mul QWORD PTR [rcx+64]; add r10, rax; adc r11, rdx; adc r12, r12
        mov rax, [rsi+24]; mul QWORD PTR [rcx+56]; add r10, rax; adc r11, rdx; adc r12, 0
        mov rax, [rsi+32]; mul QWORD PTR [rcx+48]; add r10, rax; adc r11, rdx; adc r12, 0
        mov rax, [rsi+40]; mul QWORD PTR [rcx+40]; add r10, rax; adc r11, rdx; adc r12, 0
        mov rax, [rsi+48]; mul QWORD PTR [rcx+32]; add r10, rax; adc r11, rdx; adc r12, 0
        mov rax, [rsi+56]; mul QWORD PTR [rcx+24]; add r10, rax; adc r11, rdx; adc r12, 0
        mov rax, [rsi+64]; mul QWORD PTR [rcx+16]; add r10, rax; adc r11, rdx; adc r12, 0
        xor r13, r13
        mov rax, [rsi+24]; mul QWORD PTR [rcx+64]; add r11, rax; adc r12, rdx; adc r13, r13
        mov rax, [rsi+32]; mul QWORD PTR [rcx+56]; add r11, rax; adc r12, rdx; adc r13, 0
        mov rax, [rsi+40]; mul QWORD PTR [rcx+48]; add r11, rax; adc r12, rdx; adc r13, 0
        mov rax, [rsi+48]; mul QWORD PTR [rcx+40]; add r11, rax; adc r12, rdx; adc r13, 0
        mov rax, [rsi+56]; mul QWORD PTR [rcx+32]; add r11, rax; adc r12, rdx; adc r13, 0
        mov rax, [rsi+64]; mul QWORD PTR [rcx+24]; add r11, rax; adc r12, rdx; adc r13, 0
        xor r14, r14
        mov rax, [rsi+32]; mul QWORD PTR [rcx+64]; add r12, rax; adc r13, rdx; adc r14, r14
        mov rax, [rsi+40]; mul QWORD PTR [rcx+56]; add r12, rax; adc r13, rdx; adc r14, 0
        mov rax, [rsi+48]; mul QWORD PTR [rcx+48]; add r12, rax; adc r13, rdx; adc r14, 0
        mov rax, [rsi+56]; mul QWORD PTR [rcx+40]; add r12, rax; adc r13, rdx; adc r14, 0
        mov rax, [rsi+64]; mul QWORD PTR [rcx+32]; add r12, rax; adc r13, rdx; adc r14, 0
        xor r15, r15
        mov rax, [rsi+40]; mul QWORD PTR [rcx+64]; add r13, rax; adc r14, rdx; adc r15, r15
        mov rax, [rsi+48]; mul QWORD PTR [rcx+56]; add r13, rax; adc r14, rdx; adc r15, 0
        mov rax, [rsi+56]; mul QWORD PTR [rcx+48]; add r13, rax; adc r14, rdx; adc r15, 0
        mov rax, [rsi+64]; mul QWORD PTR [rcx+40]; add r13, rax; adc r14, rdx; adc r15, 0
        xor r8, r8
        mov rax, [rsi+48]; mul QWORD PTR [rcx+64]; add r14, rax; adc r15, rdx; adc r8, r8
        mov rax, [rsi+56]; mul QWORD PTR [rcx+56]; add r14, rax; adc r15, rdx; adc r8, 0
        mov rax, [rsi+64]; mul QWORD PTR [rcx+48]; add r14, rax; adc r15, rdx; adc r8, 0
        mov rax, [rsi+56]; mul QWORD PTR [rcx+64]; add r15, rax; adc r8, rdx
        mov rax, [rsi+64]; mul QWORD PTR [rcx+56]; add r15, rax; adc r8, rdx
        mov rax, [rsi+64]
        imul rax, [rcx+64]
        add rax, r8
        mov r8, [rsp+64]
        mov rdx, r8
        and rdx, 0x1FF
        shrd r8, r9, 9
        shrd r9, r10, 9
        shrd r10, r11, 9
        shrd r11, r12, 9
        shrd r12, r13, 9
        shrd r13, r14, 9
        shrd r14, r15, 9
        shrd r15, rax, 9
        shr rax, 9
        add rdx, rax
        stc
        adc r8, [rsp]
        adc r9, [rsp+8]
        adc r10,[rsp+16]
        adc r11,[rsp+24]
        adc r12,[rsp+32]
        adc r13,[rsp+40]
        adc r14,[rsp+48]
        adc r15,[rsp+56]
        adc rdx, ~0x1FF
        cmc
        sbb r8, 0
        mov [rdi], r8
        sbb r9, 0
        mov [rdi+8], r9
        sbb r10, 0
        mov [rdi+16], r10
        sbb r11, 0
        mov [rdi+24], r11
        sbb r12, 0
        mov [rdi+32], r12
        sbb r13, 0
        mov [rdi+40], r13
        sbb r14, 0
        mov [rdi+48], r14
        sbb r15, 0
        mov [rdi+56], r15
        sbb rdx, 0
        and rdx, 0x1FF
        mov [rdi+64], rdx
        add rsp, 72 ; .cfi_adjust_cfa_offset -72
        pop r15 ; .cfi_adjust_cfa_offset -8 ; .cfi_restore r15
        pop r14 ; .cfi_adjust_cfa_offset -8 ; .cfi_restore r14
        pop r13 ; .cfi_adjust_cfa_offset -8 ; .cfi_restore r13
        pop r12 ; .cfi_adjust_cfa_offset -8 ; .cfi_restore r12
        ret ; .cfi_endproc
.size tachyon_bignum_mul_p521_alt, .-tachyon_bignum_mul_p521_alt
