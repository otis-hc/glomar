# s2n-bignum x86/curve25519/edwards25519_scalarmuldouble_alt.S at 330672965f9ee29eaa27df14c484806d7b8ef0bc, preprocessed by tools/vendor.sh.
# SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT-0
        .globl tachyon_edwards25519_scalarmuldouble_alt
        .type tachyon_edwards25519_scalarmuldouble_alt, %function
        .hidden tachyon_edwards25519_scalarmuldouble_alt
        .text
        .balign 32
tachyon_edwards25519_scalarmuldouble_alt:
        .cfi_startproc
        .byte 0xf3,0x0f,0x1e,0xfa
        push rbx ; .cfi_adjust_cfa_offset 8 ; .cfi_rel_offset rbx, 0
        push rbp ; .cfi_adjust_cfa_offset 8 ; .cfi_rel_offset rbp, 0
        push r12 ; .cfi_adjust_cfa_offset 8 ; .cfi_rel_offset r12, 0
        push r13 ; .cfi_adjust_cfa_offset 8 ; .cfi_rel_offset r13, 0
        push r14 ; .cfi_adjust_cfa_offset 8 ; .cfi_rel_offset r14, 0
        push r15 ; .cfi_adjust_cfa_offset 8 ; .cfi_rel_offset r15, 0
        sub rsp, 46*32 ; .cfi_adjust_cfa_offset 46*32
        mov QWORD PTR [rsp+45*32 +24], rdi
        mov r8, [rcx]
        mov r9, [rcx+8]
        mov r10, [rcx+16]
        mov r11, [rcx+24]
        mov r12, 0xc7f56fb5a0d9e920
        mov r13, 0xe190b99370cba1d5
        mov r14, 0x8888888888888887
        mov r15, 0x8888888888888888
        mov rax, 0x8000000000000000
        mov rbx, 0x0888888888888888
        cmp rax, r11
        cmovnc r12, r15
        cmovnc r13, r15
        cmovnc r14, r15
        cmovnc r15, rbx
        add r8, r12
        adc r9, r13
        adc r10, r14
        adc r11, r15
        mov [rsp+(1*32)], r8
        mov [rsp+(1*32)+8], r9
        mov [rsp+(1*32)+16], r10
        mov [rsp+(1*32)+24], r11
        mov r8, [rsi]
        mov r9, [rsi+8]
        mov r10, [rsi+16]
        mov r11, [rsi+24]
        mov r12, 0xc7f56fb5a0d9e920
        mov r13, 0xe190b99370cba1d5
        mov r14, 0x8888888888888887
        mov r15, 0x8888888888888888
        mov rax, 0x8000000000000000
        mov rbx, 0x0888888888888888
        cmp rax, r11
        cmovnc r12, r15
        cmovnc r13, r15
        cmovnc r14, r15
        cmovnc r15, rbx
        add r8, r12
        adc r9, r13
        adc r10, r14
        adc r11, r15
        mov [rsp+(0*32)], r8
        mov [rsp+(0*32)+8], r9
        mov [rsp+(0*32)+16], r10
        mov [rsp+(0*32)+24], r11
        mov eax, 38
        mov r8, [rdx]
        xor ebx, ebx
        mov r9, [rdx+8]
        xor ecx, ecx
        mov r10, [rdx+16]
        xor esi, esi
        mov r11, [rdx+24]
        add rax, r8
        adc rbx, r9
        adc rcx, r10
        adc rsi, r11
        cmovnc rax, r8
        mov [rsp+(13*32)], rax
        cmovnc rbx, r9
        mov [rsp+(13*32)+8], rbx
        cmovnc rcx, r10
        mov [rsp+(13*32)+16], rcx
        cmovnc rsi, r11
        mov [rsp+(13*32)+24], rsi
        mov eax, 38
        mov r8, [rdx+32]
        xor ebx, ebx
        mov r9, [rdx+40]
        xor ecx, ecx
        mov r10, [rdx+48]
        xor esi, esi
        mov r11, [rdx+56]
        add rax, r8
        adc rbx, r9
        adc rcx, r10
        adc rsi, r11
        cmovnc rax, r8
        mov [rsp+(13*32)+32], rax
        cmovnc rbx, r9
        mov [rsp+(13*32)+40], rbx
        cmovnc rcx, r10
        mov [rsp+(13*32)+48], rcx
        cmovnc rsi, r11
        mov [rsp+(13*32)+56], rsi
        mov eax, 1
        mov [rsp+(13*32)+64], rax
        xor eax, eax
        mov [rsp+(13*32)+72], rax
        mov [rsp+(13*32)+80], rax
        mov [rsp+(13*32)+88], rax
        lea rdi, [rsp+(13*32)+96]
        lea rsi, [rsp+(13*32)]
        lea rbp, [rsp+(13*32)+32]
        mov rax, [rsi+0]; mul QWORD PTR [rbp+0]; mov r8,rax; mov r9,rdx; xor r10,r10; xor r11,r11; mov rax, [rsi+0]; mul QWORD PTR [rbp+0 +0x8]; add r9,rax; adc r10,rdx; mov rax, [rsi+0 +0x8]; mul QWORD PTR [rbp+0]; add r9,rax; adc r10,rdx; adc r11,0x0; xor r12,r12; mov rax, [rsi+0]; mul QWORD PTR [rbp+0 +0x10]; add r10,rax; adc r11,rdx; adc r12,r12; mov rax, [rsi+0 +0x8]; mul QWORD PTR [rbp+0 +0x8]; add r10,rax; adc r11,rdx; adc r12,0x0; mov rax, [rsi+0 +0x10]; mul QWORD PTR [rbp+0]; add r10,rax; adc r11,rdx; adc r12,0x0; xor r13,r13; mov rax, [rsi+0]; mul QWORD PTR [rbp+0 +0x18]; add r11,rax; adc r12,rdx; adc r13,r13; mov rax, [rsi+0 +0x8]; mul QWORD PTR [rbp+0 +0x10]; add r11,rax; adc r12,rdx; adc r13,0x0; mov rax, [rsi+0 +0x10]; mul QWORD PTR [rbp+0 +0x8]; add r11,rax; adc r12,rdx; adc r13,0x0; mov rax, [rsi+0 +0x18]; mul QWORD PTR [rbp+0]; add r11,rax; adc r12,rdx; adc r13,0x0; xor r14,r14; mov rax, [rsi+0 +0x8]; mul QWORD PTR [rbp+0 +0x18]; add r12,rax; adc r13,rdx; adc r14,r14; mov rax, [rsi+0 +0x10]; mul QWORD PTR [rbp+0 +0x10]; add r12,rax; adc r13,rdx; adc r14,0x0; mov rax, [rsi+0 +0x18]; mul QWORD PTR [rbp+0 +0x8]; add r12,rax; adc r13,rdx; adc r14,0x0; xor r15,r15; mov rax, [rsi+0 +0x10]; mul QWORD PTR [rbp+0 +0x18]; add r13,rax; adc r14,rdx; adc r15,r15; mov rax, [rsi+0 +0x18]; mul QWORD PTR [rbp+0 +0x10]; add r13,rax; adc r14,rdx; adc r15,0x0; mov rax, [rsi+0 +0x18]; mul QWORD PTR [rbp+0 +0x18]; add r14,rax; adc r15,rdx; mov ebx,0x26; mov rax,r12; mul rbx; add r8,rax; adc r9,rdx; sbb rcx,rcx; mov rax,r13; mul rbx; sub rdx,rcx; add r9,rax; adc r10,rdx; sbb rcx,rcx; mov rax,r14; mul rbx; sub rdx,rcx; add r10,rax; adc r11,rdx; sbb rcx,rcx; mov rax,r15; mul rbx; sub rdx,rcx; xor rcx,rcx; add r11,rax; mov r12,rdx; adc r12,rcx; shld r12,r11,0x1; btr r11, 0x3f; mov edx, 0x13; imul rdx, r12; add r8, rdx; adc r9, rcx; adc r10, rcx; adc r11, rcx; mov [rdi+0], r8; mov [rdi+0 +0x8], r9; mov [rdi+0 +0x10], r10; mov [rdi+0 +0x18], r11
        lea rdi, [rsp+(13*32)+1*128]
        lea rsi, [rsp+(13*32)]
        call Ledwards25519_scalarmuldouble_alt_epdouble
        lea rdi, [rsp+(13*32)+2*128]
        lea rsi, [rsp+(13*32)]
        lea rbp, [rsp+(13*32)+1*128]
        call Ledwards25519_scalarmuldouble_alt_epadd
        lea rdi, [rsp+(13*32)+3*128]
        lea rsi, [rsp+(13*32)+1*128]
        call Ledwards25519_scalarmuldouble_alt_epdouble
        lea rdi, [rsp+(13*32)+4*128]
        lea rsi, [rsp+(13*32)]
        lea rbp, [rsp+(13*32)+3*128]
        call Ledwards25519_scalarmuldouble_alt_epadd
        lea rdi, [rsp+(13*32)+5*128]
        lea rsi, [rsp+(13*32)+2*128]
        call Ledwards25519_scalarmuldouble_alt_epdouble
        lea rdi, [rsp+(13*32)+6*128]
        lea rsi, [rsp+(13*32)]
        lea rbp, [rsp+(13*32)+5*128]
        call Ledwards25519_scalarmuldouble_alt_epadd
        lea rdi, [rsp+(13*32)+7*128]
        lea rsi, [rsp+(13*32)+3*128]
        call Ledwards25519_scalarmuldouble_alt_epdouble
        mov rax, 252
        mov QWORD PTR [rsp+45*32 +16], rax
        mov rax, [rsp+(1*32)+24]
        shr rax, 60
        mov QWORD PTR [rsp+45*32], rax
        mov eax, 1
        xor ebx, ebx
        xor ecx, ecx
        xor edx, edx
        mov r8d, 1
        xor r9d, r9d
        xor r10d, r10d
        xor r11d, r11d
        xor r12d, r12d
        xor r13d, r13d
        xor r14d, r14d
        xor r15d, r15d
        lea rbp, [rip+edwards25519_scalarmuldouble_alt_constant]
        cmp QWORD PTR [rsp+45*32], 1
        mov rsi, [rbp]
        cmovz rax, rsi
        mov rsi, [rbp+8]
        cmovz rbx, rsi
        mov rsi, [rbp+16]
        cmovz rcx, rsi
        mov rsi, [rbp+24]
        cmovz rdx, rsi
        mov rsi, [rbp+32]
        cmovz r8, rsi
        mov rsi, [rbp+40]
        cmovz r9, rsi
        mov rsi, [rbp+48]
        cmovz r10, rsi
        mov rsi, [rbp+56]
        cmovz r11, rsi
        mov rsi, [rbp+64]
        cmovz r12, rsi
        mov rsi, [rbp+72]
        cmovz r13, rsi
        mov rsi, [rbp+80]
        cmovz r14, rsi
        mov rsi, [rbp+88]
        cmovz r15, rsi
        add rbp, 96
        cmp QWORD PTR [rsp+45*32], 2
        mov rsi, [rbp]
        cmovz rax, rsi
        mov rsi, [rbp+8]
        cmovz rbx, rsi
        mov rsi, [rbp+16]
        cmovz rcx, rsi
        mov rsi, [rbp+24]
        cmovz rdx, rsi
        mov rsi, [rbp+32]
        cmovz r8, rsi
        mov rsi, [rbp+40]
        cmovz r9, rsi
        mov rsi, [rbp+48]
        cmovz r10, rsi
        mov rsi, [rbp+56]
        cmovz r11, rsi
        mov rsi, [rbp+64]
        cmovz r12, rsi
        mov rsi, [rbp+72]
        cmovz r13, rsi
        mov rsi, [rbp+80]
        cmovz r14, rsi
        mov rsi, [rbp+88]
        cmovz r15, rsi
        add rbp, 96
        cmp QWORD PTR [rsp+45*32], 3
        mov rsi, [rbp]
        cmovz rax, rsi
        mov rsi, [rbp+8]
        cmovz rbx, rsi
        mov rsi, [rbp+16]
        cmovz rcx, rsi
        mov rsi, [rbp+24]
        cmovz rdx, rsi
        mov rsi, [rbp+32]
        cmovz r8, rsi
        mov rsi, [rbp+40]
        cmovz r9, rsi
        mov rsi, [rbp+48]
        cmovz r10, rsi
        mov rsi, [rbp+56]
        cmovz r11, rsi
        mov rsi, [rbp+64]
        cmovz r12, rsi
        mov rsi, [rbp+72]
        cmovz r13, rsi
        mov rsi, [rbp+80]
        cmovz r14, rsi
        mov rsi, [rbp+88]
        cmovz r15, rsi
        add rbp, 96
        cmp QWORD PTR [rsp+45*32], 4
        mov rsi, [rbp]
        cmovz rax, rsi
        mov rsi, [rbp+8]
        cmovz rbx, rsi
        mov rsi, [rbp+16]
        cmovz rcx, rsi
        mov rsi, [rbp+24]
        cmovz rdx, rsi
        mov rsi, [rbp+32]
        cmovz r8, rsi
        mov rsi, [rbp+40]
        cmovz r9, rsi
        mov rsi, [rbp+48]
        cmovz r10, rsi
        mov rsi, [rbp+56]
        cmovz r11, rsi
        mov rsi, [rbp+64]
        cmovz r12, rsi
        mov rsi, [rbp+72]
        cmovz r13, rsi
        mov rsi, [rbp+80]
        cmovz r14, rsi
        mov rsi, [rbp+88]
        cmovz r15, rsi
        add rbp, 96
        cmp QWORD PTR [rsp+45*32], 5
        mov rsi, [rbp]
        cmovz rax, rsi
        mov rsi, [rbp+8]
        cmovz rbx, rsi
        mov rsi, [rbp+16]
        cmovz rcx, rsi
        mov rsi, [rbp+24]
        cmovz rdx, rsi
        mov rsi, [rbp+32]
        cmovz r8, rsi
        mov rsi, [rbp+40]
        cmovz r9, rsi
        mov rsi, [rbp+48]
        cmovz r10, rsi
        mov rsi, [rbp+56]
        cmovz r11, rsi
        mov rsi, [rbp+64]
        cmovz r12, rsi
        mov rsi, [rbp+72]
        cmovz r13, rsi
        mov rsi, [rbp+80]
        cmovz r14, rsi
        mov rsi, [rbp+88]
        cmovz r15, rsi
        add rbp, 96
        cmp QWORD PTR [rsp+45*32], 6
        mov rsi, [rbp]
        cmovz rax, rsi
        mov rsi, [rbp+8]
        cmovz rbx, rsi
        mov rsi, [rbp+16]
        cmovz rcx, rsi
        mov rsi, [rbp+24]
        cmovz rdx, rsi
        mov rsi, [rbp+32]
        cmovz r8, rsi
        mov rsi, [rbp+40]
        cmovz r9, rsi
        mov rsi, [rbp+48]
        cmovz r10, rsi
        mov rsi, [rbp+56]
        cmovz r11, rsi
        mov rsi, [rbp+64]
        cmovz r12, rsi
        mov rsi, [rbp+72]
        cmovz r13, rsi
        mov rsi, [rbp+80]
        cmovz r14, rsi
        mov rsi, [rbp+88]
        cmovz r15, rsi
        add rbp, 96
        cmp QWORD PTR [rsp+45*32], 7
        mov rsi, [rbp]
        cmovz rax, rsi
        mov rsi, [rbp+8]
        cmovz rbx, rsi
        mov rsi, [rbp+16]
        cmovz rcx, rsi
        mov rsi, [rbp+24]
        cmovz rdx, rsi
        mov rsi, [rbp+32]
        cmovz r8, rsi
        mov rsi, [rbp+40]
        cmovz r9, rsi
        mov rsi, [rbp+48]
        cmovz r10, rsi
        mov rsi, [rbp+56]
        cmovz r11, rsi
        mov rsi, [rbp+64]
        cmovz r12, rsi
        mov rsi, [rbp+72]
        cmovz r13, rsi
        mov rsi, [rbp+80]
        cmovz r14, rsi
        mov rsi, [rbp+88]
        cmovz r15, rsi
        add rbp, 96
        cmp QWORD PTR [rsp+45*32], 8
        mov rsi, [rbp]
        cmovz rax, rsi
        mov rsi, [rbp+8]
        cmovz rbx, rsi
        mov rsi, [rbp+16]
        cmovz rcx, rsi
        mov rsi, [rbp+24]
        cmovz rdx, rsi
        mov rsi, [rbp+32]
        cmovz r8, rsi
        mov rsi, [rbp+40]
        cmovz r9, rsi
        mov rsi, [rbp+48]
        cmovz r10, rsi
        mov rsi, [rbp+56]
        cmovz r11, rsi
        mov rsi, [rbp+64]
        cmovz r12, rsi
        mov rsi, [rbp+72]
        cmovz r13, rsi
        mov rsi, [rbp+80]
        cmovz r14, rsi
        mov rsi, [rbp+88]
        cmovz r15, rsi
        mov [rsp+(6*32)], rax
        mov [rsp+(6*32)+8], rbx
        mov [rsp+(6*32)+16], rcx
        mov [rsp+(6*32)+24], rdx
        mov [rsp+(6*32)+32], r8
        mov [rsp+(6*32)+40], r9
        mov [rsp+(6*32)+48], r10
        mov [rsp+(6*32)+56], r11
        mov [rsp+(6*32)+64], r12
        mov [rsp+(6*32)+72], r13
        mov [rsp+(6*32)+80], r14
        mov [rsp+(6*32)+88], r15
        mov rax, [rsp+(0*32)+24]
        shr rax, 60
        mov QWORD PTR [rsp+45*32], rax
        mov eax, 1
        xor ebx, ebx
        xor ecx, ecx
        xor edx, edx
        mov r8d, 1
        xor r9d, r9d
        xor r10d, r10d
        xor r11d, r11d
        lea rbp, [rsp+(13*32)+32]
        cmp QWORD PTR [rsp+45*32], 1
        mov rsi, [rbp]
        cmovz rax, rsi
        mov rsi, [rbp+8]
        cmovz rbx, rsi
        mov rsi, [rbp+16]
        cmovz rcx, rsi
        mov rsi, [rbp+24]
        cmovz rdx, rsi
        mov rsi, [rbp+32]
        cmovz r8, rsi
        mov rsi, [rbp+40]
        cmovz r9, rsi
        mov rsi, [rbp+48]
        cmovz r10, rsi
        mov rsi, [rbp+56]
        cmovz r11, rsi
        add rbp, 128
        cmp QWORD PTR [rsp+45*32], 2
        mov rsi, [rbp]
        cmovz rax, rsi
        mov rsi, [rbp+8]
        cmovz rbx, rsi
        mov rsi, [rbp+16]
        cmovz rcx, rsi
        mov rsi, [rbp+24]
        cmovz rdx, rsi
        mov rsi, [rbp+32]
        cmovz r8, rsi
        mov rsi, [rbp+40]
        cmovz r9, rsi
        mov rsi, [rbp+48]
        cmovz r10, rsi
        mov rsi, [rbp+56]
        cmovz r11, rsi
        add rbp, 128
        cmp QWORD PTR [rsp+45*32], 3
        mov rsi, [rbp]
        cmovz rax, rsi
        mov rsi, [rbp+8]
        cmovz rbx, rsi
        mov rsi, [rbp+16]
        cmovz rcx, rsi
        mov rsi, [rbp+24]
        cmovz rdx, rsi
        mov rsi, [rbp+32]
        cmovz r8, rsi
        mov rsi, [rbp+40]
        cmovz r9, rsi
        mov rsi, [rbp+48]
        cmovz r10, rsi
        mov rsi, [rbp+56]
        cmovz r11, rsi
        add rbp, 128
        cmp QWORD PTR [rsp+45*32], 4
        mov rsi, [rbp]
        cmovz rax, rsi
        mov rsi, [rbp+8]
        cmovz rbx, rsi
        mov rsi, [rbp+16]
        cmovz rcx, rsi
        mov rsi, [rbp+24]
        cmovz rdx, rsi
        mov rsi, [rbp+32]
        cmovz r8, rsi
        mov rsi, [rbp+40]
        cmovz r9, rsi
        mov rsi, [rbp+48]
        cmovz r10, rsi
        mov rsi, [rbp+56]
        cmovz r11, rsi
        add rbp, 128
        cmp QWORD PTR [rsp+45*32], 5
        mov rsi, [rbp]
        cmovz rax, rsi
        mov rsi, [rbp+8]
        cmovz rbx, rsi
        mov rsi, [rbp+16]
        cmovz rcx, rsi
        mov rsi, [rbp+24]
        cmovz rdx, rsi
        mov rsi, [rbp+32]
        cmovz r8, rsi
        mov rsi, [rbp+40]
        cmovz r9, rsi
        mov rsi, [rbp+48]
        cmovz r10, rsi
        mov rsi, [rbp+56]
        cmovz r11, rsi
        add rbp, 128
        cmp QWORD PTR [rsp+45*32], 6
        mov rsi, [rbp]
        cmovz rax, rsi
        mov rsi, [rbp+8]
        cmovz rbx, rsi
        mov rsi, [rbp+16]
        cmovz rcx, rsi
        mov rsi, [rbp+24]
        cmovz rdx, rsi
        mov rsi, [rbp+32]
        cmovz r8, rsi
        mov rsi, [rbp+40]
        cmovz r9, rsi
        mov rsi, [rbp+48]
        cmovz r10, rsi
        mov rsi, [rbp+56]
        cmovz r11, rsi
        add rbp, 128
        cmp QWORD PTR [rsp+45*32], 7
        mov rsi, [rbp]
        cmovz rax, rsi
        mov rsi, [rbp+8]
        cmovz rbx, rsi
        mov rsi, [rbp+16]
        cmovz rcx, rsi
        mov rsi, [rbp+24]
        cmovz rdx, rsi
        mov rsi, [rbp+32]
        cmovz r8, rsi
        mov rsi, [rbp+40]
        cmovz r9, rsi
        mov rsi, [rbp+48]
        cmovz r10, rsi
        mov rsi, [rbp+56]
        cmovz r11, rsi
        add rbp, 128
        cmp QWORD PTR [rsp+45*32], 8
        mov rsi, [rbp]
        cmovz rax, rsi
        mov rsi, [rbp+8]
        cmovz rbx, rsi
        mov rsi, [rbp+16]
        cmovz rcx, rsi
        mov rsi, [rbp+24]
        cmovz rdx, rsi
        mov rsi, [rbp+32]
        cmovz r8, rsi
        mov rsi, [rbp+40]
        cmovz r9, rsi
        mov rsi, [rbp+48]
        cmovz r10, rsi
        mov rsi, [rbp+56]
        cmovz r11, rsi
        mov [rsp+(2*32)+32], rax
        mov [rsp+(2*32)+40], rbx
        mov [rsp+(2*32)+48], rcx
        mov [rsp+(2*32)+56], rdx
        mov [rsp+(2*32)+64], r8
        mov [rsp+(2*32)+72], r9
        mov [rsp+(2*32)+80], r10
        mov [rsp+(2*32)+88], r11
        lea rbp, [rsp+(13*32)]
        xor eax, eax
        xor ebx, ebx
        xor ecx, ecx
        xor edx, edx
        xor r8d, r8d
        xor r9d, r9d
        xor r10d, r10d
        xor r11d, r11d
        cmp QWORD PTR [rsp+45*32], 1
        mov rsi, [rbp]
        cmovz rax, rsi
        mov rsi, [rbp+8]
        cmovz rbx, rsi
        mov rsi, [rbp+16]
        cmovz rcx, rsi
        mov rsi, [rbp+24]
        cmovz rdx, rsi
        mov rsi, [rbp+96]
        cmovz r8, rsi
        mov rsi, [rbp+104]
        cmovz r9, rsi
        mov rsi, [rbp+112]
        cmovz r10, rsi
        mov rsi, [rbp+120]
        cmovz r11, rsi
        add rbp, 128
        cmp QWORD PTR [rsp+45*32], 2
        mov rsi, [rbp]
        cmovz rax, rsi
        mov rsi, [rbp+8]
        cmovz rbx, rsi
        mov rsi, [rbp+16]
        cmovz rcx, rsi
        mov rsi, [rbp+24]
        cmovz rdx, rsi
        mov rsi, [rbp+96]
        cmovz r8, rsi
        mov rsi, [rbp+104]
        cmovz r9, rsi
        mov rsi, [rbp+112]
        cmovz r10, rsi
        mov rsi, [rbp+120]
        cmovz r11, rsi
        add rbp, 128
        cmp QWORD PTR [rsp+45*32], 3
        mov rsi, [rbp]
        cmovz rax, rsi
        mov rsi, [rbp+8]
        cmovz rbx, rsi
        mov rsi, [rbp+16]
        cmovz rcx, rsi
        mov rsi, [rbp+24]
        cmovz rdx, rsi
        mov rsi, [rbp+96]
        cmovz r8, rsi
        mov rsi, [rbp+104]
        cmovz r9, rsi
        mov rsi, [rbp+112]
        cmovz r10, rsi
        mov rsi, [rbp+120]
        cmovz r11, rsi
        add rbp, 128
        cmp QWORD PTR [rsp+45*32], 4
        mov rsi, [rbp]
        cmovz rax, rsi
        mov rsi, [rbp+8]
        cmovz rbx, rsi
        mov rsi, [rbp+16]
        cmovz rcx, rsi
        mov rsi, [rbp+24]
        cmovz rdx, rsi
        mov rsi, [rbp+96]
        cmovz r8, rsi
        mov rsi, [rbp+104]
        cmovz r9, rsi
        mov rsi, [rbp+112]
        cmovz r10, rsi
        mov rsi, [rbp+120]
        cmovz r11, rsi
        add rbp, 128
        cmp QWORD PTR [rsp+45*32], 5
        mov rsi, [rbp]
        cmovz rax, rsi
        mov rsi, [rbp+8]
        cmovz rbx, rsi
        mov rsi, [rbp+16]
        cmovz rcx, rsi
        mov rsi, [rbp+24]
        cmovz rdx, rsi
        mov rsi, [rbp+96]
        cmovz r8, rsi
        mov rsi, [rbp+104]
        cmovz r9, rsi
        mov rsi, [rbp+112]
        cmovz r10, rsi
        mov rsi, [rbp+120]
        cmovz r11, rsi
        add rbp, 128
        cmp QWORD PTR [rsp+45*32], 6
        mov rsi, [rbp]
        cmovz rax, rsi
        mov rsi, [rbp+8]
        cmovz rbx, rsi
        mov rsi, [rbp+16]
        cmovz rcx, rsi
        mov rsi, [rbp+24]
        cmovz rdx, rsi
        mov rsi, [rbp+96]
        cmovz r8, rsi
        mov rsi, [rbp+104]
        cmovz r9, rsi
        mov rsi, [rbp+112]
        cmovz r10, rsi
        mov rsi, [rbp+120]
        cmovz r11, rsi
        add rbp, 128
        cmp QWORD PTR [rsp+45*32], 7
        mov rsi, [rbp]
        cmovz rax, rsi
        mov rsi, [rbp+8]
        cmovz rbx, rsi
        mov rsi, [rbp+16]
        cmovz rcx, rsi
        mov rsi, [rbp+24]
        cmovz rdx, rsi
        mov rsi, [rbp+96]
        cmovz r8, rsi
        mov rsi, [rbp+104]
        cmovz r9, rsi
        mov rsi, [rbp+112]
        cmovz r10, rsi
        mov rsi, [rbp+120]
        cmovz r11, rsi
        add rbp, 128
        cmp QWORD PTR [rsp+45*32], 8
        mov rsi, [rbp]
        cmovz rax, rsi
        mov rsi, [rbp+8]
        cmovz rbx, rsi
        mov rsi, [rbp+16]
        cmovz rcx, rsi
        mov rsi, [rbp+24]
        cmovz rdx, rsi
        mov rsi, [rbp+96]
        cmovz r8, rsi
        mov rsi, [rbp+104]
        cmovz r9, rsi
        mov rsi, [rbp+112]
        cmovz r10, rsi
        mov rsi, [rbp+120]
        cmovz r11, rsi
        mov [rsp+(2*32)], rax
        mov [rsp+(2*32)+8], rbx
        mov [rsp+(2*32)+16], rcx
        mov [rsp+(2*32)+24], rdx
        mov [rsp+(2*32)+96], r8
        mov [rsp+(2*32)+104], r9
        mov [rsp+(2*32)+112], r10
        mov [rsp+(2*32)+120], r11
        lea rdi, [rsp+(9*32)]
        lea rsi, [rsp+(2*32)]
        lea rbp, [rsp+(6*32)]
        call Ledwards25519_scalarmuldouble_alt_pepadd
Ledwards25519_scalarmuldouble_alt_loop:
        mov rax, QWORD PTR [rsp+45*32 +16]
        sub rax, 4
        mov QWORD PTR [rsp+45*32 +16], rax
        lea rdi, [rsp+(9*32)]
        lea rsi, [rsp+(9*32)]
        call Ledwards25519_scalarmuldouble_alt_pdouble
        mov rax, QWORD PTR [rsp+45*32 +16]
        mov rcx, rax
        shr rax, 6
        mov rax, [rsp+8*rax+32]
        shr rax, cl
        and rax, 15
        sub rax, 8
        sbb rcx, rcx
        xor rax, rcx
        sub rax, rcx
        mov QWORD PTR [rsp+45*32 +8], rcx
        mov QWORD PTR [rsp+45*32], rax
        mov eax, 1
        xor ebx, ebx
        xor ecx, ecx
        xor edx, edx
        mov r8d, 1
        xor r9d, r9d
        xor r10d, r10d
        xor r11d, r11d
        xor r12d, r12d
        xor r13d, r13d
        xor r14d, r14d
        xor r15d, r15d
        lea rbp, [rip+edwards25519_scalarmuldouble_alt_constant]
        cmp QWORD PTR [rsp+45*32], 1
        mov rsi, [rbp]
        cmovz rax, rsi
        mov rsi, [rbp+8]
        cmovz rbx, rsi
        mov rsi, [rbp+16]
        cmovz rcx, rsi
        mov rsi, [rbp+24]
        cmovz rdx, rsi
        mov rsi, [rbp+32]
        cmovz r8, rsi
        mov rsi, [rbp+40]
        cmovz r9, rsi
        mov rsi, [rbp+48]
        cmovz r10, rsi
        mov rsi, [rbp+56]
        cmovz r11, rsi
        mov rsi, [rbp+64]
        cmovz r12, rsi
        mov rsi, [rbp+72]
        cmovz r13, rsi
        mov rsi, [rbp+80]
        cmovz r14, rsi
        mov rsi, [rbp+88]
        cmovz r15, rsi
        add rbp, 96
        cmp QWORD PTR [rsp+45*32], 2
        mov rsi, [rbp]
        cmovz rax, rsi
        mov rsi, [rbp+8]
        cmovz rbx, rsi
        mov rsi, [rbp+16]
        cmovz rcx, rsi
        mov rsi, [rbp+24]
        cmovz rdx, rsi
        mov rsi, [rbp+32]
        cmovz r8, rsi
        mov rsi, [rbp+40]
        cmovz r9, rsi
        mov rsi, [rbp+48]
        cmovz r10, rsi
        mov rsi, [rbp+56]
        cmovz r11, rsi
        mov rsi, [rbp+64]
        cmovz r12, rsi
        mov rsi, [rbp+72]
        cmovz r13, rsi
        mov rsi, [rbp+80]
        cmovz r14, rsi
        mov rsi, [rbp+88]
        cmovz r15, rsi
        add rbp, 96
        cmp QWORD PTR [rsp+45*32], 3
        mov rsi, [rbp]
        cmovz rax, rsi
        mov rsi, [rbp+8]
        cmovz rbx, rsi
        mov rsi, [rbp+16]
        cmovz rcx, rsi
        mov rsi, [rbp+24]
        cmovz rdx, rsi
        mov rsi, [rbp+32]
        cmovz r8, rsi
        mov rsi, [rbp+40]
        cmovz r9, rsi
        mov rsi, [rbp+48]
        cmovz r10, rsi
        mov rsi, [rbp+56]
        cmovz r11, rsi
        mov rsi, [rbp+64]
        cmovz r12, rsi
        mov rsi, [rbp+72]
        cmovz r13, rsi
        mov rsi, [rbp+80]
        cmovz r14, rsi
        mov rsi, [rbp+88]
        cmovz r15, rsi
        add rbp, 96
        cmp QWORD PTR [rsp+45*32], 4
        mov rsi, [rbp]
        cmovz rax, rsi
        mov rsi, [rbp+8]
        cmovz rbx, rsi
        mov rsi, [rbp+16]
        cmovz rcx, rsi
        mov rsi, [rbp+24]
        cmovz rdx, rsi
        mov rsi, [rbp+32]
        cmovz r8, rsi
        mov rsi, [rbp+40]
        cmovz r9, rsi
        mov rsi, [rbp+48]
        cmovz r10, rsi
        mov rsi, [rbp+56]
        cmovz r11, rsi
        mov rsi, [rbp+64]
        cmovz r12, rsi
        mov rsi, [rbp+72]
        cmovz r13, rsi
        mov rsi, [rbp+80]
        cmovz r14, rsi
        mov rsi, [rbp+88]
        cmovz r15, rsi
        add rbp, 96
        cmp QWORD PTR [rsp+45*32], 5
        mov rsi, [rbp]
        cmovz rax, rsi
        mov rsi, [rbp+8]
        cmovz rbx, rsi
        mov rsi, [rbp+16]
        cmovz rcx, rsi
        mov rsi, [rbp+24]
        cmovz rdx, rsi
        mov rsi, [rbp+32]
        cmovz r8, rsi
        mov rsi, [rbp+40]
        cmovz r9, rsi
        mov rsi, [rbp+48]
        cmovz r10, rsi
        mov rsi, [rbp+56]
        cmovz r11, rsi
        mov rsi, [rbp+64]
        cmovz r12, rsi
        mov rsi, [rbp+72]
        cmovz r13, rsi
        mov rsi, [rbp+80]
        cmovz r14, rsi
        mov rsi, [rbp+88]
        cmovz r15, rsi
        add rbp, 96
        cmp QWORD PTR [rsp+45*32], 6
        mov rsi, [rbp]
        cmovz rax, rsi
        mov rsi, [rbp+8]
        cmovz rbx, rsi
        mov rsi, [rbp+16]
        cmovz rcx, rsi
        mov rsi, [rbp+24]
        cmovz rdx, rsi
        mov rsi, [rbp+32]
        cmovz r8, rsi
        mov rsi, [rbp+40]
        cmovz r9, rsi
        mov rsi, [rbp+48]
        cmovz r10, rsi
        mov rsi, [rbp+56]
        cmovz r11, rsi
        mov rsi, [rbp+64]
        cmovz r12, rsi
        mov rsi, [rbp+72]
        cmovz r13, rsi
        mov rsi, [rbp+80]
        cmovz r14, rsi
        mov rsi, [rbp+88]
        cmovz r15, rsi
        add rbp, 96
        cmp QWORD PTR [rsp+45*32], 7
        mov rsi, [rbp]
        cmovz rax, rsi
        mov rsi, [rbp+8]
        cmovz rbx, rsi
        mov rsi, [rbp+16]
        cmovz rcx, rsi
        mov rsi, [rbp+24]
        cmovz rdx, rsi
        mov rsi, [rbp+32]
        cmovz r8, rsi
        mov rsi, [rbp+40]
        cmovz r9, rsi
        mov rsi, [rbp+48]
        cmovz r10, rsi
        mov rsi, [rbp+56]
        cmovz r11, rsi
        mov rsi, [rbp+64]
        cmovz r12, rsi
        mov rsi, [rbp+72]
        cmovz r13, rsi
        mov rsi, [rbp+80]
        cmovz r14, rsi
        mov rsi, [rbp+88]
        cmovz r15, rsi
        add rbp, 96
        cmp QWORD PTR [rsp+45*32], 8
        mov rsi, [rbp]
        cmovz rax, rsi
        mov rsi, [rbp+8]
        cmovz rbx, rsi
        mov rsi, [rbp+16]
        cmovz rcx, rsi
        mov rsi, [rbp+24]
        cmovz rdx, rsi
        mov rsi, [rbp+32]
        cmovz r8, rsi
        mov rsi, [rbp+40]
        cmovz r9, rsi
        mov rsi, [rbp+48]
        cmovz r10, rsi
        mov rsi, [rbp+56]
        cmovz r11, rsi
        mov rsi, [rbp+64]
        cmovz r12, rsi
        mov rsi, [rbp+72]
        cmovz r13, rsi
        mov rsi, [rbp+80]
        cmovz r14, rsi
        mov rsi, [rbp+88]
        cmovz r15, rsi
        mov rdi, QWORD PTR [rsp+45*32 +8]
        test rdi, rdi
        mov rsi, rax
        cmovnz rsi, r8
        cmovnz r8, rax
        mov [rsp+(6*32)], rsi
        mov [rsp+(6*32)+32], r8
        mov rsi, rbx
        cmovnz rsi, r9
        cmovnz r9, rbx
        mov [rsp+(6*32)+8], rsi
        mov [rsp+(6*32)+40], r9
        mov rsi, rcx
        cmovnz rsi, r10
        cmovnz r10, rcx
        mov [rsp+(6*32)+16], rsi
        mov [rsp+(6*32)+48], r10
        mov rsi, rdx
        cmovnz rsi, r11
        cmovnz r11, rdx
        mov [rsp+(6*32)+24], rsi
        mov [rsp+(6*32)+56], r11
        xor r12, rdi
        xor r13, rdi
        xor r14, rdi
        xor r15, rdi
        and rdi, 37
        sub r12, rdi
        sbb r13, 0
        sbb r14, 0
        sbb r15, 0
        mov [rsp+(6*32)+64], r12
        mov [rsp+(6*32)+72], r13
        mov [rsp+(6*32)+80], r14
        mov [rsp+(6*32)+88], r15
        mov rax, QWORD PTR [rsp+45*32 +16]
        mov rcx, rax
        shr rax, 6
        mov rax, [rsp+8*rax]
        shr rax, cl
        and rax, 15
        sub rax, 8
        sbb rcx, rcx
        xor rax, rcx
        sub rax, rcx
        mov QWORD PTR [rsp+45*32 +8], rcx
        mov QWORD PTR [rsp+45*32], rax
        mov eax, 1
        xor ebx, ebx
        xor ecx, ecx
        xor edx, edx
        mov r8d, 1
        xor r9d, r9d
        xor r10d, r10d
        xor r11d, r11d
        lea rbp, [rsp+(13*32)+32]
        cmp QWORD PTR [rsp+45*32], 1
        mov rsi, [rbp]
        cmovz rax, rsi
        mov rsi, [rbp+8]
        cmovz rbx, rsi
        mov rsi, [rbp+16]
        cmovz rcx, rsi
        mov rsi, [rbp+24]
        cmovz rdx, rsi
        mov rsi, [rbp+32]
        cmovz r8, rsi
        mov rsi, [rbp+40]
        cmovz r9, rsi
        mov rsi, [rbp+48]
        cmovz r10, rsi
        mov rsi, [rbp+56]
        cmovz r11, rsi
        add rbp, 128
        cmp QWORD PTR [rsp+45*32], 2
        mov rsi, [rbp]
        cmovz rax, rsi
        mov rsi, [rbp+8]
        cmovz rbx, rsi
        mov rsi, [rbp+16]
        cmovz rcx, rsi
        mov rsi, [rbp+24]
        cmovz rdx, rsi
        mov rsi, [rbp+32]
        cmovz r8, rsi
        mov rsi, [rbp+40]
        cmovz r9, rsi
        mov rsi, [rbp+48]
        cmovz r10, rsi
        mov rsi, [rbp+56]
        cmovz r11, rsi
        add rbp, 128
        cmp QWORD PTR [rsp+45*32], 3
        mov rsi, [rbp]
        cmovz rax, rsi
        mov rsi, [rbp+8]
        cmovz rbx, rsi
        mov rsi, [rbp+16]
        cmovz rcx, rsi
        mov rsi, [rbp+24]
        cmovz rdx, rsi
        mov rsi, [rbp+32]
        cmovz r8, rsi
        mov rsi, [rbp+40]
        cmovz r9, rsi
        mov rsi, [rbp+48]
        cmovz r10, rsi
        mov rsi, [rbp+56]
        cmovz r11, rsi
        add rbp, 128
        cmp QWORD PTR [rsp+45*32], 4
        mov rsi, [rbp]
        cmovz rax, rsi
        mov rsi, [rbp+8]
        cmovz rbx, rsi
        mov rsi, [rbp+16]
        cmovz rcx, rsi
        mov rsi, [rbp+24]
        cmovz rdx, rsi
        mov rsi, [rbp+32]
        cmovz r8, rsi
        mov rsi, [rbp+40]
        cmovz r9, rsi
        mov rsi, [rbp+48]
        cmovz r10, rsi
        mov rsi, [rbp+56]
        cmovz r11, rsi
        add rbp, 128
        cmp QWORD PTR [rsp+45*32], 5
        mov rsi, [rbp]
        cmovz rax, rsi
        mov rsi, [rbp+8]
        cmovz rbx, rsi
        mov rsi, [rbp+16]
        cmovz rcx, rsi
        mov rsi, [rbp+24]
        cmovz rdx, rsi
        mov rsi, [rbp+32]
        cmovz r8, rsi
        mov rsi, [rbp+40]
        cmovz r9, rsi
        mov rsi, [rbp+48]
        cmovz r10, rsi
        mov rsi, [rbp+56]
        cmovz r11, rsi
        add rbp, 128
        cmp QWORD PTR [rsp+45*32], 6
        mov rsi, [rbp]
        cmovz rax, rsi
        mov rsi, [rbp+8]
        cmovz rbx, rsi
        mov rsi, [rbp+16]
        cmovz rcx, rsi
        mov rsi, [rbp+24]
        cmovz rdx, rsi
        mov rsi, [rbp+32]
        cmovz r8, rsi
        mov rsi, [rbp+40]
        cmovz r9, rsi
        mov rsi, [rbp+48]
        cmovz r10, rsi
        mov rsi, [rbp+56]
        cmovz r11, rsi
        add rbp, 128
        cmp QWORD PTR [rsp+45*32], 7
        mov rsi, [rbp]
        cmovz rax, rsi
        mov rsi, [rbp+8]
        cmovz rbx, rsi
        mov rsi, [rbp+16]
        cmovz rcx, rsi
        mov rsi, [rbp+24]
        cmovz rdx, rsi
        mov rsi, [rbp+32]
        cmovz r8, rsi
        mov rsi, [rbp+40]
        cmovz r9, rsi
        mov rsi, [rbp+48]
        cmovz r10, rsi
        mov rsi, [rbp+56]
        cmovz r11, rsi
        add rbp, 128
        cmp QWORD PTR [rsp+45*32], 8
        mov rsi, [rbp]
        cmovz rax, rsi
        mov rsi, [rbp+8]
        cmovz rbx, rsi
        mov rsi, [rbp+16]
        cmovz rcx, rsi
        mov rsi, [rbp+24]
        cmovz rdx, rsi
        mov rsi, [rbp+32]
        cmovz r8, rsi
        mov rsi, [rbp+40]
        cmovz r9, rsi
        mov rsi, [rbp+48]
        cmovz r10, rsi
        mov rsi, [rbp+56]
        cmovz r11, rsi
        mov [rsp+(2*32)+32], rax
        mov [rsp+(2*32)+40], rbx
        mov [rsp+(2*32)+48], rcx
        mov [rsp+(2*32)+56], rdx
        mov [rsp+(2*32)+64], r8
        mov [rsp+(2*32)+72], r9
        mov [rsp+(2*32)+80], r10
        mov [rsp+(2*32)+88], r11
        lea rbp, [rsp+(13*32)]
        xor eax, eax
        xor ebx, ebx
        xor ecx, ecx
        xor edx, edx
        xor r8d, r8d
        xor r9d, r9d
        xor r10d, r10d
        xor r11d, r11d
        cmp QWORD PTR [rsp+45*32], 1
        mov rsi, [rbp]
        cmovz rax, rsi
        mov rsi, [rbp+8]
        cmovz rbx, rsi
        mov rsi, [rbp+16]
        cmovz rcx, rsi
        mov rsi, [rbp+24]
        cmovz rdx, rsi
        mov rsi, [rbp+96]
        cmovz r8, rsi
        mov rsi, [rbp+104]
        cmovz r9, rsi
        mov rsi, [rbp+112]
        cmovz r10, rsi
        mov rsi, [rbp+120]
        cmovz r11, rsi
        add rbp, 128
        cmp QWORD PTR [rsp+45*32], 2
        mov rsi, [rbp]
        cmovz rax, rsi
        mov rsi, [rbp+8]
        cmovz rbx, rsi
        mov rsi, [rbp+16]
        cmovz rcx, rsi
        mov rsi, [rbp+24]
        cmovz rdx, rsi
        mov rsi, [rbp+96]
        cmovz r8, rsi
        mov rsi, [rbp+104]
        cmovz r9, rsi
        mov rsi, [rbp+112]
        cmovz r10, rsi
        mov rsi, [rbp+120]
        cmovz r11, rsi
        add rbp, 128
        cmp QWORD PTR [rsp+45*32], 3
        mov rsi, [rbp]
        cmovz rax, rsi
        mov rsi, [rbp+8]
        cmovz rbx, rsi
        mov rsi, [rbp+16]
        cmovz rcx, rsi
        mov rsi, [rbp+24]
        cmovz rdx, rsi
        mov rsi, [rbp+96]
        cmovz r8, rsi
        mov rsi, [rbp+104]
        cmovz r9, rsi
        mov rsi, [rbp+112]
        cmovz r10, rsi
        mov rsi, [rbp+120]
        cmovz r11, rsi
        add rbp, 128
        cmp QWORD PTR [rsp+45*32], 4
        mov rsi, [rbp]
        cmovz rax, rsi
        mov rsi, [rbp+8]
        cmovz rbx, rsi
        mov rsi, [rbp+16]
        cmovz rcx, rsi
        mov rsi, [rbp+24]
        cmovz rdx, rsi
        mov rsi, [rbp+96]
        cmovz r8, rsi
        mov rsi, [rbp+104]
        cmovz r9, rsi
        mov rsi, [rbp+112]
        cmovz r10, rsi
        mov rsi, [rbp+120]
        cmovz r11, rsi
        add rbp, 128
        cmp QWORD PTR [rsp+45*32], 5
        mov rsi, [rbp]
        cmovz rax, rsi
        mov rsi, [rbp+8]
        cmovz rbx, rsi
        mov rsi, [rbp+16]
        cmovz rcx, rsi
        mov rsi, [rbp+24]
        cmovz rdx, rsi
        mov rsi, [rbp+96]
        cmovz r8, rsi
        mov rsi, [rbp+104]
        cmovz r9, rsi
        mov rsi, [rbp+112]
        cmovz r10, rsi
        mov rsi, [rbp+120]
        cmovz r11, rsi
        add rbp, 128
        cmp QWORD PTR [rsp+45*32], 6
        mov rsi, [rbp]
        cmovz rax, rsi
        mov rsi, [rbp+8]
        cmovz rbx, rsi
        mov rsi, [rbp+16]
        cmovz rcx, rsi
        mov rsi, [rbp+24]
        cmovz rdx, rsi
        mov rsi, [rbp+96]
        cmovz r8, rsi
        mov rsi, [rbp+104]
        cmovz r9, rsi
        mov rsi, [rbp+112]
        cmovz r10, rsi
        mov rsi, [rbp+120]
        cmovz r11, rsi
        add rbp, 128
        cmp QWORD PTR [rsp+45*32], 7
        mov rsi, [rbp]
        cmovz rax, rsi
        mov rsi, [rbp+8]
        cmovz rbx, rsi
        mov rsi, [rbp+16]
        cmovz rcx, rsi
        mov rsi, [rbp+24]
        cmovz rdx, rsi
        mov rsi, [rbp+96]
        cmovz r8, rsi
        mov rsi, [rbp+104]
        cmovz r9, rsi
        mov rsi, [rbp+112]
        cmovz r10, rsi
        mov rsi, [rbp+120]
        cmovz r11, rsi
        add rbp, 128
        cmp QWORD PTR [rsp+45*32], 8
        mov rsi, [rbp]
        cmovz rax, rsi
        mov rsi, [rbp+8]
        cmovz rbx, rsi
        mov rsi, [rbp+16]
        cmovz rcx, rsi
        mov rsi, [rbp+24]
        cmovz rdx, rsi
        mov rsi, [rbp+96]
        cmovz r8, rsi
        mov rsi, [rbp+104]
        cmovz r9, rsi
        mov rsi, [rbp+112]
        cmovz r10, rsi
        mov rsi, [rbp+120]
        cmovz r11, rsi
        mov rdi, QWORD PTR [rsp+45*32 +8]
        xor rax, rdi
        xor rbx, rdi
        xor rcx, rdi
        xor rdx, rdi
        xor r8, rdi
        xor r9, rdi
        xor r10, rdi
        xor r11, rdi
        and rdi, 37
        sub rax, rdi
        sbb rbx, 0
        sbb rcx, 0
        sbb rdx, 0
        mov [rsp+(2*32)], rax
        mov [rsp+(2*32)+8], rbx
        mov [rsp+(2*32)+16], rcx
        mov [rsp+(2*32)+24], rdx
        sub r8, rdi
        sbb r9, 0
        sbb r10, 0
        sbb r11, 0
        mov [rsp+(2*32)+96], r8
        mov [rsp+(2*32)+104], r9
        mov [rsp+(2*32)+112], r10
        mov [rsp+(2*32)+120], r11
        lea rdi, [rsp+(9*32)]
        lea rsi, [rsp+(9*32)]
        call Ledwards25519_scalarmuldouble_alt_pdouble
        lea rdi, [rsp+(2*32)]
        lea rsi, [rsp+(2*32)]
        lea rbp, [rsp+(6*32)]
        call Ledwards25519_scalarmuldouble_alt_pepadd
        lea rdi, [rsp+(9*32)]
        lea rsi, [rsp+(9*32)]
        call Ledwards25519_scalarmuldouble_alt_pdouble
        lea rdi, [rsp+(9*32)]
        lea rsi, [rsp+(9*32)]
        call Ledwards25519_scalarmuldouble_alt_epdouble
        lea rdi, [rsp+(9*32)]
        lea rsi, [rsp+(9*32)]
        lea rbp, [rsp+(2*32)]
        call Ledwards25519_scalarmuldouble_alt_epadd
        mov rax, QWORD PTR [rsp+45*32 +16]
        test rax, rax
        jnz Ledwards25519_scalarmuldouble_alt_loop
        lea rdi, [rsp+(13*32)]
        lea rsi, [rsp+(9*32)+64]
        mov [rsp+0xc0], rdi
        xor eax, eax
        lea rcx, [rax-0x13]
        not rax
        mov [rsp], rcx
        mov [rsp+0x8], rax
        mov [rsp+0x10], rax
        btr rax, 0x3f
        mov [rsp+0x18], rax
        mov rdx, [rsi]
        mov rcx, [rsi+0x8]
        mov r8, [rsi+0x10]
        mov r9, [rsi+0x18]
        mov eax, 0x1
        xor r10d, r10d
        bts r9, 0x3f
        adc rax, r10
        imul rax, rax, 0x13
        add rdx, rax
        adc rcx, r10
        adc r8, r10
        adc r9, r10
        mov eax, 0x13
        cmovb rax, r10
        sub rdx, rax
        sbb rcx, r10
        sbb r8, r10
        sbb r9, r10
        btr r9, 0x3f
        mov [rsp+0x20], rdx
        mov [rsp+0x28], rcx
        mov [rsp+0x30], r8
        mov [rsp+0x38], r9
        xor eax, eax
        mov [rsp+0x40], rax
        mov [rsp+0x48], rax
        mov [rsp+0x50], rax
        mov [rsp+0x58], rax
        movabs rax, 0xa0f99e2375022099
        mov [rsp+0x60], rax
        movabs rax, 0xa8c68f3f1d132595
        mov [rsp+0x68], rax
        movabs rax, 0x6c6c893805ac5242
        mov [rsp+0x70], rax
        movabs rax, 0x276508b241770615
        mov [rsp+0x78], rax
        mov QWORD PTR [rsp+0x90], 0xa
        mov QWORD PTR [rsp+0x98], 0x1
        jmp Ledwards25519_scalarmuldouble_alt_midloop
Ledwards25519_scalarmuldouble_alt_inverseloop:
        mov r9, r8
        sar r9, 0x3f
        xor r8, r9
        sub r8, r9
        mov r11, r10
        sar r11, 0x3f
        xor r10, r11
        sub r10, r11
        mov r13, r12
        sar r13, 0x3f
        xor r12, r13
        sub r12, r13
        mov r15, r14
        sar r15, 0x3f
        xor r14, r15
        sub r14, r15
        mov rax, r8
        and rax, r9
        mov rdi, r10
        and rdi, r11
        add rdi, rax
        mov [rsp+0x80], rdi
        mov rax, r12
        and rax, r13
        mov rsi, r14
        and rsi, r15
        add rsi, rax
        mov [rsp+0x88], rsi
        xor ebx, ebx
        mov rax, [rsp]
        xor rax, r9
        mul r8
        add rdi, rax
        adc rbx, rdx
        mov rax, [rsp+0x20]
        xor rax, r11
        mul r10
        add rdi, rax
        adc rbx, rdx
        xor ebp, ebp
        mov rax, [rsp]
        xor rax, r13
        mul r12
        add rsi, rax
        adc rbp, rdx
        mov rax, [rsp+0x20]
        xor rax, r15
        mul r14
        add rsi, rax
        adc rbp, rdx
        xor ecx, ecx
        mov rax, [rsp+0x8]
        xor rax, r9
        mul r8
        add rbx, rax
        adc rcx, rdx
        mov rax, [rsp+0x28]
        xor rax, r11
        mul r10
        add rbx, rax
        adc rcx, rdx
        shrd rdi, rbx, 0x3b
        mov [rsp], rdi
        xor edi, edi
        mov rax, [rsp+0x8]
        xor rax, r13
        mul r12
        add rbp, rax
        adc rdi, rdx
        mov rax, [rsp+0x28]
        xor rax, r15
        mul r14
        add rbp, rax
        adc rdi, rdx
        shrd rsi, rbp, 0x3b
        mov [rsp+0x20], rsi
        xor esi, esi
        mov rax, [rsp+0x10]
        xor rax, r9
        mul r8
        add rcx, rax
        adc rsi, rdx
        mov rax, [rsp+0x30]
        xor rax, r11
        mul r10
        add rcx, rax
        adc rsi, rdx
        shrd rbx, rcx, 0x3b
        mov [rsp+0x8], rbx
        xor ebx, ebx
        mov rax, [rsp+0x10]
        xor rax, r13
        mul r12
        add rdi, rax
        adc rbx, rdx
        mov rax, [rsp+0x30]
        xor rax, r15
        mul r14
        add rdi, rax
        adc rbx, rdx
        shrd rbp, rdi, 0x3b
        mov [rsp+0x28], rbp
        mov rax, [rsp+0x18]
        xor rax, r9
        mov rbp, rax
        sar rbp, 0x3f
        and rbp, r8
        neg rbp
        mul r8
        add rsi, rax
        adc rbp, rdx
        mov rax, [rsp+0x38]
        xor rax, r11
        mov rdx, rax
        sar rdx, 0x3f
        and rdx, r10
        sub rbp, rdx
        mul r10
        add rsi, rax
        adc rbp, rdx
        shrd rcx, rsi, 0x3b
        mov [rsp+0x10], rcx
        shrd rsi, rbp, 0x3b
        mov rax, [rsp+0x18]
        mov [rsp+0x18], rsi
        xor rax, r13
        mov rsi, rax
        sar rsi, 0x3f
        and rsi, r12
        neg rsi
        mul r12
        add rbx, rax
        adc rsi, rdx
        mov rax, [rsp+0x38]
        xor rax, r15
        mov rdx, rax
        sar rdx, 0x3f
        and rdx, r14
        sub rsi, rdx
        mul r14
        add rbx, rax
        adc rsi, rdx
        shrd rdi, rbx, 0x3b
        mov [rsp+0x30], rdi
        shrd rbx, rsi, 0x3b
        mov [rsp+0x38], rbx
        mov rbx, [rsp+0x80]
        mov rbp, [rsp+0x88]
        xor ecx, ecx
        mov rax, [rsp+0x40]
        xor rax, r9
        mul r8
        add rbx, rax
        adc rcx, rdx
        mov rax, [rsp+0x60]
        xor rax, r11
        mul r10
        add rbx, rax
        adc rcx, rdx
        xor esi, esi
        mov rax, [rsp+0x40]
        xor rax, r13
        mul r12
        mov [rsp+0x40], rbx
        add rbp, rax
        adc rsi, rdx
        mov rax, [rsp+0x60]
        xor rax, r15
        mul r14
        add rbp, rax
        adc rsi, rdx
        mov [rsp+0x60], rbp
        xor ebx, ebx
        mov rax, [rsp+0x48]
        xor rax, r9
        mul r8
        add rcx, rax
        adc rbx, rdx
        mov rax, [rsp+0x68]
        xor rax, r11
        mul r10
        add rcx, rax
        adc rbx, rdx
        xor ebp, ebp
        mov rax, [rsp+0x48]
        xor rax, r13
        mul r12
        mov [rsp+0x48], rcx
        add rsi, rax
        adc rbp, rdx
        mov rax, [rsp+0x68]
        xor rax, r15
        mul r14
        add rsi, rax
        adc rbp, rdx
        mov [rsp+0x68], rsi
        xor ecx, ecx
        mov rax, [rsp+0x50]
        xor rax, r9
        mul r8
        add rbx, rax
        adc rcx, rdx
        mov rax, [rsp+0x70]
        xor rax, r11
        mul r10
        add rbx, rax
        adc rcx, rdx
        xor esi, esi
        mov rax, [rsp+0x50]
        xor rax, r13
        mul r12
        mov [rsp+0x50], rbx
        add rbp, rax
        adc rsi, rdx
        mov rax, [rsp+0x70]
        xor rax, r15
        mul r14
        add rbp, rax
        adc rsi, rdx
        mov [rsp+0x70], rbp
        mov rax, [rsp+0x58]
        xor rax, r9
        mov rbx, r9
        and rbx, r8
        neg rbx
        mul r8
        add rcx, rax
        adc rbx, rdx
        mov rax, [rsp+0x78]
        xor rax, r11
        mov rdx, r11
        and rdx, r10
        sub rbx, rdx
        mul r10
        add rcx, rax
        adc rdx, rbx
        mov rbx, rdx
        shld rdx, rcx, 0x1
        sar rbx, 0x3f
        add rdx, rbx
        mov eax, 0x13
        imul rdx
        mov r8, [rsp+0x40]
        add r8, rax
        mov [rsp+0x40], r8
        mov r8, [rsp+0x48]
        adc r8, rdx
        mov [rsp+0x48], r8
        mov r8, [rsp+0x50]
        adc r8, rbx
        mov [rsp+0x50], r8
        adc rcx, rbx
        shl rax, 0x3f
        add rcx, rax
        mov rax, [rsp+0x58]
        mov [rsp+0x58], rcx
        xor rax, r13
        mov rcx, r13
        and rcx, r12
        neg rcx
        mul r12
        add rsi, rax
        adc rcx, rdx
        mov rax, [rsp+0x78]
        xor rax, r15
        mov rdx, r15
        and rdx, r14
        sub rcx, rdx
        mul r14
        add rsi, rax
        adc rdx, rcx
        mov rcx, rdx
        shld rdx, rsi, 0x1
        sar rcx, 0x3f
        mov eax, 0x13
        add rdx, rcx
        imul rdx
        mov r8, [rsp+0x60]
        add r8, rax
        mov [rsp+0x60], r8
        mov r8, [rsp+0x68]
        adc r8, rdx
        mov [rsp+0x68], r8
        mov r8, [rsp+0x70]
        adc r8, rcx
        mov [rsp+0x70], r8
        adc rsi, rcx
        shl rax, 0x3f
        add rsi, rax
        mov [rsp+0x78], rsi
Ledwards25519_scalarmuldouble_alt_midloop:
        mov rsi, [rsp+0x98]
        mov rdx, [rsp]
        mov rcx, [rsp+0x20]
        mov rbx, rdx
        and rbx, 0xfffff
        movabs rax, 0xfffffe0000000000
        or rbx, rax
        and rcx, 0xfffff
        movabs rax, 0xc000000000000000
        or rcx, rax
        mov rax, 0xfffffffffffffffe
        xor ebp, ebp
        mov edx, 0x2
        mov rdi, rbx
        mov r8, rax
        test rsi, rsi
        cmovs r8, rbp
        test rcx, 0x1
        cmove r8, rbp
        cmove rdi, rbp
        xor rdi, r8
        xor rsi, r8
        bt r8, 0x3f
        cmovb rbx, rcx
        mov r8, rax
        sub rsi, rax
        lea rcx, [rcx+rdi]
        cmovs r8, rbp
        mov rdi, rbx
        test rcx, rdx
        cmove r8, rbp
        cmove rdi, rbp
        sar rcx, 1
        xor rdi, r8
        xor rsi, r8
        bt r8, 0x3f
        cmovb rbx, rcx
        mov r8, rax
        sub rsi, rax
        lea rcx, [rcx+rdi]
        cmovs r8, rbp
        mov rdi, rbx
        test rcx, rdx
        cmove r8, rbp
        cmove rdi, rbp
        sar rcx, 1
        xor rdi, r8
        xor rsi, r8
        bt r8, 0x3f
        cmovb rbx, rcx
        mov r8, rax
        sub rsi, rax
        lea rcx, [rcx+rdi]
        cmovs r8, rbp
        mov rdi, rbx
        test rcx, rdx
        cmove r8, rbp
        cmove rdi, rbp
        sar rcx, 1
        xor rdi, r8
        xor rsi, r8
        bt r8, 0x3f
        cmovb rbx, rcx
        mov r8, rax
        sub rsi, rax
        lea rcx, [rcx+rdi]
        cmovs r8, rbp
        mov rdi, rbx
        test rcx, rdx
        cmove r8, rbp
        cmove rdi, rbp
        sar rcx, 1
        xor rdi, r8
        xor rsi, r8
        bt r8, 0x3f
        cmovb rbx, rcx
        mov r8, rax
        sub rsi, rax
        lea rcx, [rcx+rdi]
        cmovs r8, rbp
        mov rdi, rbx
        test rcx, rdx
        cmove r8, rbp
        cmove rdi, rbp
        sar rcx, 1
        xor rdi, r8
        xor rsi, r8
        bt r8, 0x3f
        cmovb rbx, rcx
        mov r8, rax
        sub rsi, rax
        lea rcx, [rcx+rdi]
        cmovs r8, rbp
        mov rdi, rbx
        test rcx, rdx
        cmove r8, rbp
        cmove rdi, rbp
        sar rcx, 1
        xor rdi, r8
        xor rsi, r8
        bt r8, 0x3f
        cmovb rbx, rcx
        mov r8, rax
        sub rsi, rax
        lea rcx, [rcx+rdi]
        cmovs r8, rbp
        mov rdi, rbx
        test rcx, rdx
        cmove r8, rbp
        cmove rdi, rbp
        sar rcx, 1
        xor rdi, r8
        xor rsi, r8
        bt r8, 0x3f
        cmovb rbx, rcx
        mov r8, rax
        sub rsi, rax
        lea rcx, [rcx+rdi]
        cmovs r8, rbp
        mov rdi, rbx
        test rcx, rdx
        cmove r8, rbp
        cmove rdi, rbp
        sar rcx, 1
        xor rdi, r8
        xor rsi, r8
        bt r8, 0x3f
        cmovb rbx, rcx
        mov r8, rax
        sub rsi, rax
        lea rcx, [rcx+rdi]
        cmovs r8, rbp
        mov rdi, rbx
        test rcx, rdx
        cmove r8, rbp
        cmove rdi, rbp
        sar rcx, 1
        xor rdi, r8
        xor rsi, r8
        bt r8, 0x3f
        cmovb rbx, rcx
        mov r8, rax
        sub rsi, rax
        lea rcx, [rcx+rdi]
        cmovs r8, rbp
        mov rdi, rbx
        test rcx, rdx
        cmove r8, rbp
        cmove rdi, rbp
        sar rcx, 1
        xor rdi, r8
        xor rsi, r8
        bt r8, 0x3f
        cmovb rbx, rcx
        mov r8, rax
        sub rsi, rax
        lea rcx, [rcx+rdi]
        cmovs r8, rbp
        mov rdi, rbx
        test rcx, rdx
        cmove r8, rbp
        cmove rdi, rbp
        sar rcx, 1
        xor rdi, r8
        xor rsi, r8
        bt r8, 0x3f
        cmovb rbx, rcx
        mov r8, rax
        sub rsi, rax
        lea rcx, [rcx+rdi]
        cmovs r8, rbp
        mov rdi, rbx
        test rcx, rdx
        cmove r8, rbp
        cmove rdi, rbp
        sar rcx, 1
        xor rdi, r8
        xor rsi, r8
        bt r8, 0x3f
        cmovb rbx, rcx
        mov r8, rax
        sub rsi, rax
        lea rcx, [rcx+rdi]
        cmovs r8, rbp
        mov rdi, rbx
        test rcx, rdx
        cmove r8, rbp
        cmove rdi, rbp
        sar rcx, 1
        xor rdi, r8
        xor rsi, r8
        bt r8, 0x3f
        cmovb rbx, rcx
        mov r8, rax
        sub rsi, rax
        lea rcx, [rcx+rdi]
        cmovs r8, rbp
        mov rdi, rbx
        test rcx, rdx
        cmove r8, rbp
        cmove rdi, rbp
        sar rcx, 1
        xor rdi, r8
        xor rsi, r8
        bt r8, 0x3f
        cmovb rbx, rcx
        mov r8, rax
        sub rsi, rax
        lea rcx, [rcx+rdi]
        cmovs r8, rbp
        mov rdi, rbx
        test rcx, rdx
        cmove r8, rbp
        cmove rdi, rbp
        sar rcx, 1
        xor rdi, r8
        xor rsi, r8
        bt r8, 0x3f
        cmovb rbx, rcx
        mov r8, rax
        sub rsi, rax
        lea rcx, [rcx+rdi]
        cmovs r8, rbp
        mov rdi, rbx
        test rcx, rdx
        cmove r8, rbp
        cmove rdi, rbp
        sar rcx, 1
        xor rdi, r8
        xor rsi, r8
        bt r8, 0x3f
        cmovb rbx, rcx
        mov r8, rax
        sub rsi, rax
        lea rcx, [rcx+rdi]
        cmovs r8, rbp
        mov rdi, rbx
        test rcx, rdx
        cmove r8, rbp
        cmove rdi, rbp
        sar rcx, 1
        xor rdi, r8
        xor rsi, r8
        bt r8, 0x3f
        cmovb rbx, rcx
        mov r8, rax
        sub rsi, rax
        lea rcx, [rcx+rdi]
        cmovs r8, rbp
        mov rdi, rbx
        test rcx, rdx
        cmove r8, rbp
        cmove rdi, rbp
        sar rcx, 1
        xor rdi, r8
        xor rsi, r8
        bt r8, 0x3f
        cmovb rbx, rcx
        mov r8, rax
        sub rsi, rax
        lea rcx, [rcx+rdi]
        cmovs r8, rbp
        mov rdi, rbx
        test rcx, rdx
        cmove r8, rbp
        cmove rdi, rbp
        sar rcx, 1
        xor rdi, r8
        xor rsi, r8
        bt r8, 0x3f
        cmovb rbx, rcx
        mov r8, rax
        sub rsi, rax
        lea rcx, [rcx+rdi]
        sar rcx, 1
        mov eax, 0x100000
        lea rdx, [rbx+rax]
        lea rdi, [rcx+rax]
        shl rdx, 0x16
        shl rdi, 0x16
        sar rdx, 0x2b
        sar rdi, 0x2b
        movabs rax, 0x20000100000
        lea rbx, [rbx+rax]
        lea rcx, [rcx+rax]
        sar rbx, 0x2a
        sar rcx, 0x2a
        mov [rsp+0xa0], rdx
        mov [rsp+0xa8], rbx
        mov [rsp+0xb0], rdi
        mov [rsp+0xb8], rcx
        mov r12, [rsp]
        imul rdi, r12
        imul r12, rdx
        mov r13, [rsp+0x20]
        imul rbx, r13
        imul r13, rcx
        add r12, rbx
        add r13, rdi
        sar r12, 0x14
        sar r13, 0x14
        mov rbx, r12
        and rbx, 0xfffff
        movabs rax, 0xfffffe0000000000
        or rbx, rax
        mov rcx, r13
        and rcx, 0xfffff
        movabs rax, 0xc000000000000000
        or rcx, rax
        mov rax, 0xfffffffffffffffe
        mov edx, 0x2
        mov rdi, rbx
        mov r8, rax
        test rsi, rsi
        cmovs r8, rbp
        test rcx, 0x1
        cmove r8, rbp
        cmove rdi, rbp
        xor rdi, r8
        xor rsi, r8
        bt r8, 0x3f
        cmovb rbx, rcx
        mov r8, rax
        sub rsi, rax
        lea rcx, [rcx+rdi]
        cmovs r8, rbp
        mov rdi, rbx
        test rcx, rdx
        cmove r8, rbp
        cmove rdi, rbp
        sar rcx, 1
        xor rdi, r8
        xor rsi, r8
        bt r8, 0x3f
        cmovb rbx, rcx
        mov r8, rax
        sub rsi, rax
        lea rcx, [rcx+rdi]
        cmovs r8, rbp
        mov rdi, rbx
        test rcx, rdx
        cmove r8, rbp
        cmove rdi, rbp
        sar rcx, 1
        xor rdi, r8
        xor rsi, r8
        bt r8, 0x3f
        cmovb rbx, rcx
        mov r8, rax
        sub rsi, rax
        lea rcx, [rcx+rdi]
        cmovs r8, rbp
        mov rdi, rbx
        test rcx, rdx
        cmove r8, rbp
        cmove rdi, rbp
        sar rcx, 1
        xor rdi, r8
        xor rsi, r8
        bt r8, 0x3f
        cmovb rbx, rcx
        mov r8, rax
        sub rsi, rax
        lea rcx, [rcx+rdi]
        cmovs r8, rbp
        mov rdi, rbx
        test rcx, rdx
        cmove r8, rbp
        cmove rdi, rbp
        sar rcx, 1
        xor rdi, r8
        xor rsi, r8
        bt r8, 0x3f
        cmovb rbx, rcx
        mov r8, rax
        sub rsi, rax
        lea rcx, [rcx+rdi]
        cmovs r8, rbp
        mov rdi, rbx
        test rcx, rdx
        cmove r8, rbp
        cmove rdi, rbp
        sar rcx, 1
        xor rdi, r8
        xor rsi, r8
        bt r8, 0x3f
        cmovb rbx, rcx
        mov r8, rax
        sub rsi, rax
        lea rcx, [rcx+rdi]
        cmovs r8, rbp
        mov rdi, rbx
        test rcx, rdx
        cmove r8, rbp
        cmove rdi, rbp
        sar rcx, 1
        xor rdi, r8
        xor rsi, r8
        bt r8, 0x3f
        cmovb rbx, rcx
        mov r8, rax
        sub rsi, rax
        lea rcx, [rcx+rdi]
        cmovs r8, rbp
        mov rdi, rbx
        test rcx, rdx
        cmove r8, rbp
        cmove rdi, rbp
        sar rcx, 1
        xor rdi, r8
        xor rsi, r8
        bt r8, 0x3f
        cmovb rbx, rcx
        mov r8, rax
        sub rsi, rax
        lea rcx, [rcx+rdi]
        cmovs r8, rbp
        mov rdi, rbx
        test rcx, rdx
        cmove r8, rbp
        cmove rdi, rbp
        sar rcx, 1
        xor rdi, r8
        xor rsi, r8
        bt r8, 0x3f
        cmovb rbx, rcx
        mov r8, rax
        sub rsi, rax
        lea rcx, [rcx+rdi]
        cmovs r8, rbp
        mov rdi, rbx
        test rcx, rdx
        cmove r8, rbp
        cmove rdi, rbp
        sar rcx, 1
        xor rdi, r8
        xor rsi, r8
        bt r8, 0x3f
        cmovb rbx, rcx
        mov r8, rax
        sub rsi, rax
        lea rcx, [rcx+rdi]
        cmovs r8, rbp
        mov rdi, rbx
        test rcx, rdx
        cmove r8, rbp
        cmove rdi, rbp
        sar rcx, 1
        xor rdi, r8
        xor rsi, r8
        bt r8, 0x3f
        cmovb rbx, rcx
        mov r8, rax
        sub rsi, rax
        lea rcx, [rcx+rdi]
        cmovs r8, rbp
        mov rdi, rbx
        test rcx, rdx
        cmove r8, rbp
        cmove rdi, rbp
        sar rcx, 1
        xor rdi, r8
        xor rsi, r8
        bt r8, 0x3f
        cmovb rbx, rcx
        mov r8, rax
        sub rsi, rax
        lea rcx, [rcx+rdi]
        cmovs r8, rbp
        mov rdi, rbx
        test rcx, rdx
        cmove r8, rbp
        cmove rdi, rbp
        sar rcx, 1
        xor rdi, r8
        xor rsi, r8
        bt r8, 0x3f
        cmovb rbx, rcx
        mov r8, rax
        sub rsi, rax
        lea rcx, [rcx+rdi]
        cmovs r8, rbp
        mov rdi, rbx
        test rcx, rdx
        cmove r8, rbp
        cmove rdi, rbp
        sar rcx, 1
        xor rdi, r8
        xor rsi, r8
        bt r8, 0x3f
        cmovb rbx, rcx
        mov r8, rax
        sub rsi, rax
        lea rcx, [rcx+rdi]
        cmovs r8, rbp
        mov rdi, rbx
        test rcx, rdx
        cmove r8, rbp
        cmove rdi, rbp
        sar rcx, 1
        xor rdi, r8
        xor rsi, r8
        bt r8, 0x3f
        cmovb rbx, rcx
        mov r8, rax
        sub rsi, rax
        lea rcx, [rcx+rdi]
        cmovs r8, rbp
        mov rdi, rbx
        test rcx, rdx
        cmove r8, rbp
        cmove rdi, rbp
        sar rcx, 1
        xor rdi, r8
        xor rsi, r8
        bt r8, 0x3f
        cmovb rbx, rcx
        mov r8, rax
        sub rsi, rax
        lea rcx, [rcx+rdi]
        cmovs r8, rbp
        mov rdi, rbx
        test rcx, rdx
        cmove r8, rbp
        cmove rdi, rbp
        sar rcx, 1
        xor rdi, r8
        xor rsi, r8
        bt r8, 0x3f
        cmovb rbx, rcx
        mov r8, rax
        sub rsi, rax
        lea rcx, [rcx+rdi]
        cmovs r8, rbp
        mov rdi, rbx
        test rcx, rdx
        cmove r8, rbp
        cmove rdi, rbp
        sar rcx, 1
        xor rdi, r8
        xor rsi, r8
        bt r8, 0x3f
        cmovb rbx, rcx
        mov r8, rax
        sub rsi, rax
        lea rcx, [rcx+rdi]
        cmovs r8, rbp
        mov rdi, rbx
        test rcx, rdx
        cmove r8, rbp
        cmove rdi, rbp
        sar rcx, 1
        xor rdi, r8
        xor rsi, r8
        bt r8, 0x3f
        cmovb rbx, rcx
        mov r8, rax
        sub rsi, rax
        lea rcx, [rcx+rdi]
        cmovs r8, rbp
        mov rdi, rbx
        test rcx, rdx
        cmove r8, rbp
        cmove rdi, rbp
        sar rcx, 1
        xor rdi, r8
        xor rsi, r8
        bt r8, 0x3f
        cmovb rbx, rcx
        mov r8, rax
        sub rsi, rax
        lea rcx, [rcx+rdi]
        sar rcx, 1
        mov eax, 0x100000
        lea r8, [rbx+rax]
        lea r10, [rcx+rax]
        shl r8, 0x16
        shl r10, 0x16
        sar r8, 0x2b
        sar r10, 0x2b
        movabs rax, 0x20000100000
        lea r15, [rbx+rax]
        lea r11, [rcx+rax]
        sar r15, 0x2a
        sar r11, 0x2a
        mov rbx, r13
        mov rcx, r12
        imul r12, r8
        imul rbx, r15
        add r12, rbx
        imul r13, r11
        imul rcx, r10
        add r13, rcx
        sar r12, 0x14
        sar r13, 0x14
        mov rbx, r12
        and rbx, 0xfffff
        movabs rax, 0xfffffe0000000000
        or rbx, rax
        mov rcx, r13
        and rcx, 0xfffff
        movabs rax, 0xc000000000000000
        or rcx, rax
        mov rax, [rsp+0xa0]
        imul rax, r8
        mov rdx, [rsp+0xb0]
        imul rdx, r15
        imul r8, [rsp+0xa8]
        imul r15, [rsp+0xb8]
        add r15, r8
        lea r9, [rax+rdx]
        mov rax, [rsp+0xa0]
        imul rax, r10
        mov rdx, [rsp+0xb0]
        imul rdx, r11
        imul r10, [rsp+0xa8]
        imul r11, [rsp+0xb8]
        add r11, r10
        lea r13, [rax+rdx]
        mov rax, 0xfffffffffffffffe
        mov edx, 0x2
        mov rdi, rbx
        mov r8, rax
        test rsi, rsi
        cmovs r8, rbp
        test rcx, 0x1
        cmove r8, rbp
        cmove rdi, rbp
        xor rdi, r8
        xor rsi, r8
        bt r8, 0x3f
        cmovb rbx, rcx
        mov r8, rax
        sub rsi, rax
        lea rcx, [rcx+rdi]
        cmovs r8, rbp
        mov rdi, rbx
        test rcx, rdx
        cmove r8, rbp
        cmove rdi, rbp
        sar rcx, 1
        xor rdi, r8
        xor rsi, r8
        bt r8, 0x3f
        cmovb rbx, rcx
        mov r8, rax
        sub rsi, rax
        lea rcx, [rcx+rdi]
        cmovs r8, rbp
        mov rdi, rbx
        test rcx, rdx
        cmove r8, rbp
        cmove rdi, rbp
        sar rcx, 1
        xor rdi, r8
        xor rsi, r8
        bt r8, 0x3f
        cmovb rbx, rcx
        mov r8, rax
        sub rsi, rax
        lea rcx, [rcx+rdi]
        cmovs r8, rbp
        mov rdi, rbx
        test rcx, rdx
        cmove r8, rbp
        cmove rdi, rbp
        sar rcx, 1
        xor rdi, r8
        xor rsi, r8
        bt r8, 0x3f
        cmovb rbx, rcx
        mov r8, rax
        sub rsi, rax
        lea rcx, [rcx+rdi]
        cmovs r8, rbp
        mov rdi, rbx
        test rcx, rdx
        cmove r8, rbp
        cmove rdi, rbp
        sar rcx, 1
        xor rdi, r8
        xor rsi, r8
        bt r8, 0x3f
        cmovb rbx, rcx
        mov r8, rax
        sub rsi, rax
        lea rcx, [rcx+rdi]
        cmovs r8, rbp
        mov rdi, rbx
        test rcx, rdx
        cmove r8, rbp
        cmove rdi, rbp
        sar rcx, 1
        xor rdi, r8
        xor rsi, r8
        bt r8, 0x3f
        cmovb rbx, rcx
        mov r8, rax
        sub rsi, rax
        lea rcx, [rcx+rdi]
        cmovs r8, rbp
        mov rdi, rbx
        test rcx, rdx
        cmove r8, rbp
        cmove rdi, rbp
        sar rcx, 1
        xor rdi, r8
        xor rsi, r8
        bt r8, 0x3f
        cmovb rbx, rcx
        mov r8, rax
        sub rsi, rax
        lea rcx, [rcx+rdi]
        cmovs r8, rbp
        mov rdi, rbx
        test rcx, rdx
        cmove r8, rbp
        cmove rdi, rbp
        sar rcx, 1
        xor rdi, r8
        xor rsi, r8
        bt r8, 0x3f
        cmovb rbx, rcx
        mov r8, rax
        sub rsi, rax
        lea rcx, [rcx+rdi]
        cmovs r8, rbp
        mov rdi, rbx
        test rcx, rdx
        cmove r8, rbp
        cmove rdi, rbp
        sar rcx, 1
        xor rdi, r8
        xor rsi, r8
        bt r8, 0x3f
        cmovb rbx, rcx
        mov r8, rax
        sub rsi, rax
        lea rcx, [rcx+rdi]
        cmovs r8, rbp
        mov rdi, rbx
        test rcx, rdx
        cmove r8, rbp
        cmove rdi, rbp
        sar rcx, 1
        xor rdi, r8
        xor rsi, r8
        bt r8, 0x3f
        cmovb rbx, rcx
        mov r8, rax
        sub rsi, rax
        lea rcx, [rcx+rdi]
        cmovs r8, rbp
        mov rdi, rbx
        test rcx, rdx
        cmove r8, rbp
        cmove rdi, rbp
        sar rcx, 1
        xor rdi, r8
        xor rsi, r8
        bt r8, 0x3f
        cmovb rbx, rcx
        mov r8, rax
        sub rsi, rax
        lea rcx, [rcx+rdi]
        cmovs r8, rbp
        mov rdi, rbx
        test rcx, rdx
        cmove r8, rbp
        cmove rdi, rbp
        sar rcx, 1
        xor rdi, r8
        xor rsi, r8
        bt r8, 0x3f
        cmovb rbx, rcx
        mov r8, rax
        sub rsi, rax
        lea rcx, [rcx+rdi]
        cmovs r8, rbp
        mov rdi, rbx
        test rcx, rdx
        cmove r8, rbp
        cmove rdi, rbp
        sar rcx, 1
        xor rdi, r8
        xor rsi, r8
        bt r8, 0x3f
        cmovb rbx, rcx
        mov r8, rax
        sub rsi, rax
        lea rcx, [rcx+rdi]
        cmovs r8, rbp
        mov rdi, rbx
        test rcx, rdx
        cmove r8, rbp
        cmove rdi, rbp
        sar rcx, 1
        xor rdi, r8
        xor rsi, r8
        bt r8, 0x3f
        cmovb rbx, rcx
        mov r8, rax
        sub rsi, rax
        lea rcx, [rcx+rdi]
        cmovs r8, rbp
        mov rdi, rbx
        test rcx, rdx
        cmove r8, rbp
        cmove rdi, rbp
        sar rcx, 1
        xor rdi, r8
        xor rsi, r8
        bt r8, 0x3f
        cmovb rbx, rcx
        mov r8, rax
        sub rsi, rax
        lea rcx, [rcx+rdi]
        cmovs r8, rbp
        mov rdi, rbx
        test rcx, rdx
        cmove r8, rbp
        cmove rdi, rbp
        sar rcx, 1
        xor rdi, r8
        xor rsi, r8
        bt r8, 0x3f
        cmovb rbx, rcx
        mov r8, rax
        sub rsi, rax
        lea rcx, [rcx+rdi]
        cmovs r8, rbp
        mov rdi, rbx
        test rcx, rdx
        cmove r8, rbp
        cmove rdi, rbp
        sar rcx, 1
        xor rdi, r8
        xor rsi, r8
        bt r8, 0x3f
        cmovb rbx, rcx
        mov r8, rax
        sub rsi, rax
        lea rcx, [rcx+rdi]
        cmovs r8, rbp
        mov rdi, rbx
        test rcx, rdx
        cmove r8, rbp
        cmove rdi, rbp
        sar rcx, 1
        xor rdi, r8
        xor rsi, r8
        bt r8, 0x3f
        cmovb rbx, rcx
        mov r8, rax
        sub rsi, rax
        lea rcx, [rcx+rdi]
        cmovs r8, rbp
        mov rdi, rbx
        test rcx, rdx
        cmove r8, rbp
        cmove rdi, rbp
        sar rcx, 1
        xor rdi, r8
        xor rsi, r8
        bt r8, 0x3f
        cmovb rbx, rcx
        mov r8, rax
        sub rsi, rax
        lea rcx, [rcx+rdi]
        sar rcx, 1
        mov eax, 0x100000
        lea r8, [rbx+rax]
        lea r12, [rcx+rax]
        shl r8, 0x15
        shl r12, 0x15
        sar r8, 0x2b
        sar r12, 0x2b
        movabs rax, 0x20000100000
        lea r10, [rbx+rax]
        lea r14, [rcx+rax]
        sar r10, 0x2b
        sar r14, 0x2b
        mov rax, r9
        imul rax, r8
        mov rdx, r13
        imul rdx, r10
        imul r8, r15
        imul r10, r11
        add r10, r8
        lea r8, [rax+rdx]
        mov rax, r9
        imul rax, r12
        mov rdx, r13
        imul rdx, r14
        imul r12, r15
        imul r14, r11
        add r14, r12
        lea r12, [rax+rdx]
        mov [rsp+0x98], rsi
        dec QWORD PTR [rsp+0x90]
        jne Ledwards25519_scalarmuldouble_alt_inverseloop
        mov rax, [rsp]
        mov rcx, [rsp+0x20]
        imul rax, r8
        imul rcx, r10
        add rax, rcx
        sar rax, 0x3f
        mov r9, r8
        sar r9, 0x3f
        xor r8, r9
        sub r8, r9
        xor r9, rax
        mov r11, r10
        sar r11, 0x3f
        xor r10, r11
        sub r10, r11
        xor r11, rax
        mov r13, r12
        sar r13, 0x3f
        xor r12, r13
        sub r12, r13
        xor r13, rax
        mov r15, r14
        sar r15, 0x3f
        xor r14, r15
        sub r14, r15
        xor r15, rax
        mov rax, r8
        and rax, r9
        mov r12, r10
        and r12, r11
        add r12, rax
        xor r13d, r13d
        mov rax, [rsp+0x40]
        xor rax, r9
        mul r8
        add r12, rax
        adc r13, rdx
        mov rax, [rsp+0x60]
        xor rax, r11
        mul r10
        add r12, rax
        adc r13, rdx
        xor r14d, r14d
        mov rax, [rsp+0x48]
        xor rax, r9
        mul r8
        add r13, rax
        adc r14, rdx
        mov rax, [rsp+0x68]
        xor rax, r11
        mul r10
        add r13, rax
        adc r14, rdx
        xor r15d, r15d
        mov rax, [rsp+0x50]
        xor rax, r9
        mul r8
        add r14, rax
        adc r15, rdx
        mov rax, [rsp+0x70]
        xor rax, r11
        mul r10
        add r14, rax
        adc r15, rdx
        mov rax, [rsp+0x58]
        xor rax, r9
        and r9, r8
        neg r9
        mul r8
        add r15, rax
        adc r9, rdx
        mov rax, [rsp+0x78]
        xor rax, r11
        mov rdx, r11
        and rdx, r10
        sub r9, rdx
        mul r10
        add r15, rax
        adc r9, rdx
        mov rax, r9
        shld rax, r15, 0x1
        sar r9, 0x3f
        mov ebx, 0x13
        lea rax, [rax+r9+0x1]
        imul rbx
        xor ebp, ebp
        add r12, rax
        adc r13, rdx
        adc r14, r9
        adc r15, r9
        shl rax, 0x3f
        add r15, rax
        cmovns rbx, rbp
        sub r12, rbx
        sbb r13, rbp
        sbb r14, rbp
        sbb r15, rbp
        btr r15, 0x3f
        mov rdi, [rsp+0xc0]
        mov [rdi], r12
        mov [rdi+0x8], r13
        mov [rdi+0x10], r14
        mov [rdi+0x18], r15
        mov rdi, QWORD PTR [rsp+45*32 +24]
        lea rsi, [rsp+(9*32)]
        lea rbp, [rsp+(13*32)]
        mov rax, [rsi+0]; mul QWORD PTR [rbp+0]; mov r8,rax; mov r9,rdx; xor r10,r10; xor r11,r11; mov rax, [rsi+0]; mul QWORD PTR [rbp+0 +0x8]; add r9,rax; adc r10,rdx; mov rax, [rsi+0 +0x8]; mul QWORD PTR [rbp+0]; add r9,rax; adc r10,rdx; adc r11,0x0; xor r12,r12; mov rax, [rsi+0]; mul QWORD PTR [rbp+0 +0x10]; add r10,rax; adc r11,rdx; adc r12,r12; mov rax, [rsi+0 +0x8]; mul QWORD PTR [rbp+0 +0x8]; add r10,rax; adc r11,rdx; adc r12,0x0; mov rax, [rsi+0 +0x10]; mul QWORD PTR [rbp+0]; add r10,rax; adc r11,rdx; adc r12,0x0; xor r13,r13; mov rax, [rsi+0]; mul QWORD PTR [rbp+0 +0x18]; add r11,rax; adc r12,rdx; adc r13,r13; mov rax, [rsi+0 +0x8]; mul QWORD PTR [rbp+0 +0x10]; add r11,rax; adc r12,rdx; adc r13,0x0; mov rax, [rsi+0 +0x10]; mul QWORD PTR [rbp+0 +0x8]; add r11,rax; adc r12,rdx; adc r13,0x0; mov rax, [rsi+0 +0x18]; mul QWORD PTR [rbp+0]; add r11,rax; adc r12,rdx; adc r13,0x0; xor r14,r14; mov rax, [rsi+0 +0x8]; mul QWORD PTR [rbp+0 +0x18]; add r12,rax; adc r13,rdx; adc r14,r14; mov rax, [rsi+0 +0x10]; mul QWORD PTR [rbp+0 +0x10]; add r12,rax; adc r13,rdx; adc r14,0x0; mov rax, [rsi+0 +0x18]; mul QWORD PTR [rbp+0 +0x8]; add r12,rax; adc r13,rdx; adc r14,0x0; xor r15,r15; mov rax, [rsi+0 +0x10]; mul QWORD PTR [rbp+0 +0x18]; add r13,rax; adc r14,rdx; adc r15,r15; mov rax, [rsi+0 +0x18]; mul QWORD PTR [rbp+0 +0x10]; add r13,rax; adc r14,rdx; adc r15,0x0; mov rax, [rsi+0 +0x18]; mul QWORD PTR [rbp+0 +0x18]; add r14,rax; adc r15,rdx; mov esi,0x26; mov rax,r12; mul rsi; add r8,rax; adc r9,rdx; sbb rcx,rcx; mov rax,r13; mul rsi; sub rdx,rcx; add r9,rax; adc r10,rdx; sbb rcx,rcx; mov rax,r14; mul rsi; sub rdx,rcx; add r10,rax; adc r11,rdx; sbb rcx,rcx; mov rax,r15; mul rsi; sub rdx,rcx; xor rcx,rcx; add r11,rax; mov r12,rdx; adc r12,rcx; shld r12,r11,0x1; lea rax,[r12+0x1]; mov esi,0x13; bts r11,63; imul rax,rsi; add r8,rax; adc r9,rcx; adc r10,rcx; adc r11,rcx; sbb rax,rax; not rax; and rax,rsi; sub r8,rax; sbb r9,rcx; sbb r10,rcx; sbb r11,rcx; btr r11,63; mov [rdi+0],r8; mov [rdi+0 +0x8],r9; mov [rdi+0 +0x10],r10; mov [rdi+0 +0x18],r11
        mov rdi, QWORD PTR [rsp+45*32 +24]
        add rdi, 32
        lea rsi, [rsp+(9*32)+32]
        lea rbp, [rsp+(13*32)]
        mov rax, [rsi+0]; mul QWORD PTR [rbp+0]; mov r8,rax; mov r9,rdx; xor r10,r10; xor r11,r11; mov rax, [rsi+0]; mul QWORD PTR [rbp+0 +0x8]; add r9,rax; adc r10,rdx; mov rax, [rsi+0 +0x8]; mul QWORD PTR [rbp+0]; add r9,rax; adc r10,rdx; adc r11,0x0; xor r12,r12; mov rax, [rsi+0]; mul QWORD PTR [rbp+0 +0x10]; add r10,rax; adc r11,rdx; adc r12,r12; mov rax, [rsi+0 +0x8]; mul QWORD PTR [rbp+0 +0x8]; add r10,rax; adc r11,rdx; adc r12,0x0; mov rax, [rsi+0 +0x10]; mul QWORD PTR [rbp+0]; add r10,rax; adc r11,rdx; adc r12,0x0; xor r13,r13; mov rax, [rsi+0]; mul QWORD PTR [rbp+0 +0x18]; add r11,rax; adc r12,rdx; adc r13,r13; mov rax, [rsi+0 +0x8]; mul QWORD PTR [rbp+0 +0x10]; add r11,rax; adc r12,rdx; adc r13,0x0; mov rax, [rsi+0 +0x10]; mul QWORD PTR [rbp+0 +0x8]; add r11,rax; adc r12,rdx; adc r13,0x0; mov rax, [rsi+0 +0x18]; mul QWORD PTR [rbp+0]; add r11,rax; adc r12,rdx; adc r13,0x0; xor r14,r14; mov rax, [rsi+0 +0x8]; mul QWORD PTR [rbp+0 +0x18]; add r12,rax; adc r13,rdx; adc r14,r14; mov rax, [rsi+0 +0x10]; mul QWORD PTR [rbp+0 +0x10]; add r12,rax; adc r13,rdx; adc r14,0x0; mov rax, [rsi+0 +0x18]; mul QWORD PTR [rbp+0 +0x8]; add r12,rax; adc r13,rdx; adc r14,0x0; xor r15,r15; mov rax, [rsi+0 +0x10]; mul QWORD PTR [rbp+0 +0x18]; add r13,rax; adc r14,rdx; adc r15,r15; mov rax, [rsi+0 +0x18]; mul QWORD PTR [rbp+0 +0x10]; add r13,rax; adc r14,rdx; adc r15,0x0; mov rax, [rsi+0 +0x18]; mul QWORD PTR [rbp+0 +0x18]; add r14,rax; adc r15,rdx; mov esi,0x26; mov rax,r12; mul rsi; add r8,rax; adc r9,rdx; sbb rcx,rcx; mov rax,r13; mul rsi; sub rdx,rcx; add r9,rax; adc r10,rdx; sbb rcx,rcx; mov rax,r14; mul rsi; sub rdx,rcx; add r10,rax; adc r11,rdx; sbb rcx,rcx; mov rax,r15; mul rsi; sub rdx,rcx; xor rcx,rcx; add r11,rax; mov r12,rdx; adc r12,rcx; shld r12,r11,0x1; lea rax,[r12+0x1]; mov esi,0x13; bts r11,63; imul rax,rsi; add r8,rax; adc r9,rcx; adc r10,rcx; adc r11,rcx; sbb rax,rax; not rax; and rax,rsi; sub r8,rax; sbb r9,rcx; sbb r10,rcx; sbb r11,rcx; btr r11,63; mov [rdi+0],r8; mov [rdi+0 +0x8],r9; mov [rdi+0 +0x10],r10; mov [rdi+0 +0x18],r11
        add rsp, 46*32 ; .cfi_adjust_cfa_offset -46*32
        pop r15 ; .cfi_adjust_cfa_offset -8 ; .cfi_restore r15
        pop r14 ; .cfi_adjust_cfa_offset -8 ; .cfi_restore r14
        pop r13 ; .cfi_adjust_cfa_offset -8 ; .cfi_restore r13
        pop r12 ; .cfi_adjust_cfa_offset -8 ; .cfi_restore r12
        pop rbp ; .cfi_adjust_cfa_offset -8 ; .cfi_restore rbp
        pop rbx ; .cfi_adjust_cfa_offset -8 ; .cfi_restore rbx
        ret ; .cfi_endproc
.size tachyon_edwards25519_scalarmuldouble_alt, .-tachyon_edwards25519_scalarmuldouble_alt
.type Ledwards25519_scalarmuldouble_alt_epdouble, %function
Ledwards25519_scalarmuldouble_alt_epdouble:
        .cfi_startproc
        sub rsp, 5*32 ; .cfi_adjust_cfa_offset 5*32
        mov r8, [rsi+0]; xor ecx, ecx; add r8, [rsi+32]; mov r9, [rsi+0 +0x8]; adc r9, [rsi+32 +0x8]; mov r10, [rsi+0 +0x10]; adc r10, [rsi+32 +0x10]; mov r11, [rsi+0 +0x18]; adc r11, [rsi+32 +0x18]; mov eax, 38; cmovnc rax, rcx; add r8, rax; adc r9, rcx; adc r10, rcx; adc r11, rcx; mov [rsp+(0*32)], r8; mov [rsp+(0*32)+0x8], r9; mov [rsp+(0*32)+0x10], r10; mov [rsp+(0*32)+0x18], r11
        mov rax, [rsi+(2*32)]; mul rax; mov r8,rax; mov r9,rdx; xor r10,r10; xor r11,r11; mov rax, [rsi+(2*32)]; mul QWORD PTR [rsi+(2*32)+0x8]; add rax,rax; adc rdx,rdx; adc r11,0x0; add r9,rax; adc r10,rdx; adc r11,0x0; xor r12,r12; mov rax, [rsi+(2*32)+0x8]; mul rax; add r10,rax; adc r11,rdx; adc r12,0x0; mov rax, [rsi+(2*32)]; mul QWORD PTR [rsi+(2*32)+0x10]; add rax,rax; adc rdx,rdx; adc r12,0x0; add r10,rax; adc r11,rdx; adc r12,0x0; xor r13,r13; mov rax, [rsi+(2*32)]; mul QWORD PTR [rsi+(2*32)+0x18]; add rax,rax; adc rdx,rdx; adc r13,0x0; add r11,rax; adc r12,rdx; adc r13,0x0; mov rax, [rsi+(2*32)+0x8]; mul QWORD PTR [rsi+(2*32)+0x10]; add rax,rax; adc rdx,rdx; adc r13,0x0; add r11,rax; adc r12,rdx; adc r13,0x0; xor r14,r14; mov rax, [rsi+(2*32)+0x8]; mul QWORD PTR [rsi+(2*32)+0x18]; add rax,rax; adc rdx,rdx; adc r14,0x0; add r12,rax; adc r13,rdx; adc r14,0x0; mov rax, [rsi+(2*32)+0x10]; mul rax; add r12,rax; adc r13,rdx; adc r14,0x0; xor r15,r15; mov rax, [rsi+(2*32)+0x10]; mul QWORD PTR [rsi+(2*32)+0x18]; add rax,rax; adc rdx,rdx; adc r15,0x0; add r13,rax; adc r14,rdx; adc r15,0x0; mov rax, [rsi+(2*32)+0x18]; mul rax; add r14,rax; adc r15,rdx; mov ebx,0x26; mov rax,r12; mul rbx; add r8,rax; adc r9,rdx; sbb rcx,rcx; mov rax,r13; mul rbx; sub rdx,rcx; add r9,rax; adc r10,rdx; sbb rcx,rcx; mov rax,r14; mul rbx; sub rdx,rcx; add r10,rax; adc r11,rdx; sbb rcx,rcx; mov rax,r15; mul rbx; sub rdx,rcx; xor rcx,rcx; add r11,rax; mov r12,rdx; adc r12,rcx; shld r12, r11, 0x1; btr r11, 0x3f; mov edx, 0x13; imul rdx, r12; add r8, rdx; adc r9, rcx; adc r10, rcx; adc r11, rcx; mov [rsp+(1*32)], r8; mov [rsp+(1*32)+0x8], r9; mov [rsp+(1*32)+0x10], r10; mov [rsp+(1*32)+0x18], r11
        mov rax, [rsi+0]; mul rax; mov r8,rax; mov r9,rdx; xor r10,r10; xor r11,r11; mov rax, [rsi+0]; mul QWORD PTR [rsi+0 +0x8]; add rax,rax; adc rdx,rdx; adc r11,0x0; add r9,rax; adc r10,rdx; adc r11,0x0; xor r12,r12; mov rax, [rsi+0 +0x8]; mul rax; add r10,rax; adc r11,rdx; adc r12,0x0; mov rax, [rsi+0]; mul QWORD PTR [rsi+0 +0x10]; add rax,rax; adc rdx,rdx; adc r12,0x0; add r10,rax; adc r11,rdx; adc r12,0x0; xor r13,r13; mov rax, [rsi+0]; mul QWORD PTR [rsi+0 +0x18]; add rax,rax; adc rdx,rdx; adc r13,0x0; add r11,rax; adc r12,rdx; adc r13,0x0; mov rax, [rsi+0 +0x8]; mul QWORD PTR [rsi+0 +0x10]; add rax,rax; adc rdx,rdx; adc r13,0x0; add r11,rax; adc r12,rdx; adc r13,0x0; xor r14,r14; mov rax, [rsi+0 +0x8]; mul QWORD PTR [rsi+0 +0x18]; add rax,rax; adc rdx,rdx; adc r14,0x0; add r12,rax; adc r13,rdx; adc r14,0x0; mov rax, [rsi+0 +0x10]; mul rax; add r12,rax; adc r13,rdx; adc r14,0x0; xor r15,r15; mov rax, [rsi+0 +0x10]; mul QWORD PTR [rsi+0 +0x18]; add rax,rax; adc rdx,rdx; adc r15,0x0; add r13,rax; adc r14,rdx; adc r15,0x0; mov rax, [rsi+0 +0x18]; mul rax; add r14,rax; adc r15,rdx; mov ebx,0x26; mov rax,r12; mul rbx; add r8,rax; adc r9,rdx; sbb rcx,rcx; mov rax,r13; mul rbx; sub rdx,rcx; add r9,rax; adc r10,rdx; sbb rcx,rcx; mov rax,r14; mul rbx; sub rdx,rcx; add r10,rax; adc r11,rdx; sbb rcx,rcx; mov rax,r15; mul rbx; sub rdx,rcx; xor rcx,rcx; add r11,rax; mov r12,rdx; adc r12,rcx; shld r12, r11, 0x1; btr r11, 0x3f; mov edx, 0x13; imul rdx, r12; add r8, rdx; adc r9, rcx; adc r10, rcx; adc r11, rcx; mov [rsp+(2*32)], r8; mov [rsp+(2*32)+0x8], r9; mov [rsp+(2*32)+0x10], r10; mov [rsp+(2*32)+0x18], r11
        mov rax, [rsi+32]; mul rax; mov r8,rax; mov r9,rdx; xor r10,r10; xor r11,r11; mov rax, [rsi+32]; mul QWORD PTR [rsi+32 +0x8]; add rax,rax; adc rdx,rdx; adc r11,0x0; add r9,rax; adc r10,rdx; adc r11,0x0; xor r12,r12; mov rax, [rsi+32 +0x8]; mul rax; add r10,rax; adc r11,rdx; adc r12,0x0; mov rax, [rsi+32]; mul QWORD PTR [rsi+32 +0x10]; add rax,rax; adc rdx,rdx; adc r12,0x0; add r10,rax; adc r11,rdx; adc r12,0x0; xor r13,r13; mov rax, [rsi+32]; mul QWORD PTR [rsi+32 +0x18]; add rax,rax; adc rdx,rdx; adc r13,0x0; add r11,rax; adc r12,rdx; adc r13,0x0; mov rax, [rsi+32 +0x8]; mul QWORD PTR [rsi+32 +0x10]; add rax,rax; adc rdx,rdx; adc r13,0x0; add r11,rax; adc r12,rdx; adc r13,0x0; xor r14,r14; mov rax, [rsi+32 +0x8]; mul QWORD PTR [rsi+32 +0x18]; add rax,rax; adc rdx,rdx; adc r14,0x0; add r12,rax; adc r13,rdx; adc r14,0x0; mov rax, [rsi+32 +0x10]; mul rax; add r12,rax; adc r13,rdx; adc r14,0x0; xor r15,r15; mov rax, [rsi+32 +0x10]; mul QWORD PTR [rsi+32 +0x18]; add rax,rax; adc rdx,rdx; adc r15,0x0; add r13,rax; adc r14,rdx; adc r15,0x0; mov rax, [rsi+32 +0x18]; mul rax; add r14,rax; adc r15,rdx; mov ebx,0x26; mov rax,r12; mul rbx; add r8,rax; adc r9,rdx; sbb rcx,rcx; mov rax,r13; mul rbx; sub rdx,rcx; add r9,rax; adc r10,rdx; sbb rcx,rcx; mov rax,r14; mul rbx; sub rdx,rcx; add r10,rax; adc r11,rdx; sbb rcx,rcx; mov rax,r15; mul rbx; sub rdx,rcx; xor rcx,rcx; add r11,rax; mov r12,rdx; adc r12,rcx; shld r12, r11, 0x1; btr r11, 0x3f; mov edx, 0x13; imul rdx, r12; add r8, rdx; adc r9, rcx; adc r10, rcx; adc r11, rcx; mov [rsp+(3*32)], r8; mov [rsp+(3*32)+0x8], r9; mov [rsp+(3*32)+0x10], r10; mov [rsp+(3*32)+0x18], r11
        mov r8, [rsp+(1*32)]; xor ecx, ecx; add r8, r8; mov r9, [rsp+(1*32)+0x8]; adc r9, r9; mov r10, [rsp+(1*32)+0x10]; adc r10, r10; mov r11, [rsp+(1*32)+0x18]; adc r11, r11; mov eax, 38; cmovnc rax, rcx; add r8, rax; adc r9, rcx; adc r10, rcx; adc r11, rcx; mov [rsp+(1*32)], r8; mov [rsp+(1*32)+0x8], r9; mov [rsp+(1*32)+0x10], r10; mov [rsp+(1*32)+0x18], r11
        mov rax, [rsp+(0*32)]; mul rax; mov r8,rax; mov r9,rdx; xor r10,r10; xor r11,r11; mov rax, [rsp+(0*32)]; mul QWORD PTR [rsp+(0*32)+0x8]; add rax,rax; adc rdx,rdx; adc r11,0x0; add r9,rax; adc r10,rdx; adc r11,0x0; xor r12,r12; mov rax, [rsp+(0*32)+0x8]; mul rax; add r10,rax; adc r11,rdx; adc r12,0x0; mov rax, [rsp+(0*32)]; mul QWORD PTR [rsp+(0*32)+0x10]; add rax,rax; adc rdx,rdx; adc r12,0x0; add r10,rax; adc r11,rdx; adc r12,0x0; xor r13,r13; mov rax, [rsp+(0*32)]; mul QWORD PTR [rsp+(0*32)+0x18]; add rax,rax; adc rdx,rdx; adc r13,0x0; add r11,rax; adc r12,rdx; adc r13,0x0; mov rax, [rsp+(0*32)+0x8]; mul QWORD PTR [rsp+(0*32)+0x10]; add rax,rax; adc rdx,rdx; adc r13,0x0; add r11,rax; adc r12,rdx; adc r13,0x0; xor r14,r14; mov rax, [rsp+(0*32)+0x8]; mul QWORD PTR [rsp+(0*32)+0x18]; add rax,rax; adc rdx,rdx; adc r14,0x0; add r12,rax; adc r13,rdx; adc r14,0x0; mov rax, [rsp+(0*32)+0x10]; mul rax; add r12,rax; adc r13,rdx; adc r14,0x0; xor r15,r15; mov rax, [rsp+(0*32)+0x10]; mul QWORD PTR [rsp+(0*32)+0x18]; add rax,rax; adc rdx,rdx; adc r15,0x0; add r13,rax; adc r14,rdx; adc r15,0x0; mov rax, [rsp+(0*32)+0x18]; mul rax; add r14,rax; adc r15,rdx; mov ebx,0x26; mov rax,r12; mul rbx; add r8,rax; adc r9,rdx; sbb rcx,rcx; mov rax,r13; mul rbx; sub rdx,rcx; add r9,rax; adc r10,rdx; sbb rcx,rcx; mov rax,r14; mul rbx; sub rdx,rcx; add r10,rax; adc r11,rdx; sbb rcx,rcx; mov rax,r15; mul rbx; sub rdx,rcx; xor rcx,rcx; add r11,rax; mov r12,rdx; adc r12,rcx; shld r12, r11, 0x1; btr r11, 0x3f; mov edx, 0x13; imul rdx, r12; add r8, rdx; adc r9, rcx; adc r10, rcx; adc r11, rcx; mov [rsp+(0*32)], r8; mov [rsp+(0*32)+0x8], r9; mov [rsp+(0*32)+0x10], r10; mov [rsp+(0*32)+0x18], r11
        mov r8, [rsp+(2*32)]; xor ecx, ecx; add r8, [rsp+(3*32)]; mov r9, [rsp+(2*32)+0x8]; adc r9, [rsp+(3*32)+0x8]; mov r10, [rsp+(2*32)+0x10]; adc r10, [rsp+(3*32)+0x10]; mov r11, [rsp+(2*32)+0x18]; adc r11, [rsp+(3*32)+0x18]; mov eax, 38; cmovnc rax, rcx; add r8, rax; adc r9, rcx; adc r10, rcx; adc r11, rcx; mov [rsp+(4*32)], r8; mov [rsp+(4*32)+0x8], r9; mov [rsp+(4*32)+0x10], r10; mov [rsp+(4*32)+0x18], r11
        mov r8, [rsp+(2*32)]; xor ebx, ebx; sub r8, [rsp+(3*32)]; mov r9, [rsp+(2*32)+8]; sbb r9, [rsp+(3*32)+8]; mov ecx, 38; mov r10, [rsp+(2*32)+16]; sbb r10, [rsp+(3*32)+16]; mov rax, [rsp+(2*32)+24]; sbb rax, [rsp+(3*32)+24]; cmovnc rcx, rbx; sub r8, rcx; sbb r9, rbx; sbb r10, rbx; sbb rax, rbx; mov [rsp+(2*32)], r8; mov [rsp+(2*32)+8], r9; mov [rsp+(2*32)+16], r10; mov [rsp+(2*32)+24], rax
        mov r8, [rsp+(1*32)]; xor ecx, ecx; add r8, [rsp+(2*32)]; mov r9, [rsp+(1*32)+0x8]; adc r9, [rsp+(2*32)+0x8]; mov r10, [rsp+(1*32)+0x10]; adc r10, [rsp+(2*32)+0x10]; mov r11, [rsp+(1*32)+0x18]; adc r11, [rsp+(2*32)+0x18]; mov eax, 38; cmovnc rax, rcx; add r8, rax; adc r9, rcx; adc r10, rcx; adc r11, rcx; mov [rsp+(3*32)], r8; mov [rsp+(3*32)+0x8], r9; mov [rsp+(3*32)+0x10], r10; mov [rsp+(3*32)+0x18], r11
        mov r8, [rsp+(4*32)]; xor ebx, ebx; sub r8, [rsp+(0*32)]; mov r9, [rsp+(4*32)+8]; sbb r9, [rsp+(0*32)+8]; mov ecx, 38; mov r10, [rsp+(4*32)+16]; sbb r10, [rsp+(0*32)+16]; mov rax, [rsp+(4*32)+24]; sbb rax, [rsp+(0*32)+24]; cmovnc rcx, rbx; sub r8, rcx; sbb r9, rbx; sbb r10, rbx; sbb rax, rbx; mov [rsp+(1*32)], r8; mov [rsp+(1*32)+8], r9; mov [rsp+(1*32)+16], r10; mov [rsp+(1*32)+24], rax
        mov rax, [rsp+(2*32)]; mul QWORD PTR [rsp+(4*32)]; mov r8,rax; mov r9,rdx; xor r10,r10; xor r11,r11; mov rax, [rsp+(2*32)]; mul QWORD PTR [rsp+(4*32)+0x8]; add r9,rax; adc r10,rdx; mov rax, [rsp+(2*32)+0x8]; mul QWORD PTR [rsp+(4*32)]; add r9,rax; adc r10,rdx; adc r11,0x0; xor r12,r12; mov rax, [rsp+(2*32)]; mul QWORD PTR [rsp+(4*32)+0x10]; add r10,rax; adc r11,rdx; adc r12,r12; mov rax, [rsp+(2*32)+0x8]; mul QWORD PTR [rsp+(4*32)+0x8]; add r10,rax; adc r11,rdx; adc r12,0x0; mov rax, [rsp+(2*32)+0x10]; mul QWORD PTR [rsp+(4*32)]; add r10,rax; adc r11,rdx; adc r12,0x0; xor r13,r13; mov rax, [rsp+(2*32)]; mul QWORD PTR [rsp+(4*32)+0x18]; add r11,rax; adc r12,rdx; adc r13,r13; mov rax, [rsp+(2*32)+0x8]; mul QWORD PTR [rsp+(4*32)+0x10]; add r11,rax; adc r12,rdx; adc r13,0x0; mov rax, [rsp+(2*32)+0x10]; mul QWORD PTR [rsp+(4*32)+0x8]; add r11,rax; adc r12,rdx; adc r13,0x0; mov rax, [rsp+(2*32)+0x18]; mul QWORD PTR [rsp+(4*32)]; add r11,rax; adc r12,rdx; adc r13,0x0; xor r14,r14; mov rax, [rsp+(2*32)+0x8]; mul QWORD PTR [rsp+(4*32)+0x18]; add r12,rax; adc r13,rdx; adc r14,r14; mov rax, [rsp+(2*32)+0x10]; mul QWORD PTR [rsp+(4*32)+0x10]; add r12,rax; adc r13,rdx; adc r14,0x0; mov rax, [rsp+(2*32)+0x18]; mul QWORD PTR [rsp+(4*32)+0x8]; add r12,rax; adc r13,rdx; adc r14,0x0; xor r15,r15; mov rax, [rsp+(2*32)+0x10]; mul QWORD PTR [rsp+(4*32)+0x18]; add r13,rax; adc r14,rdx; adc r15,r15; mov rax, [rsp+(2*32)+0x18]; mul QWORD PTR [rsp+(4*32)+0x10]; add r13,rax; adc r14,rdx; adc r15,0x0; mov rax, [rsp+(2*32)+0x18]; mul QWORD PTR [rsp+(4*32)+0x18]; add r14,rax; adc r15,rdx; mov ebx,0x26; mov rax,r12; mul rbx; add r8,rax; adc r9,rdx; sbb rcx,rcx; mov rax,r13; mul rbx; sub rdx,rcx; add r9,rax; adc r10,rdx; sbb rcx,rcx; mov rax,r14; mul rbx; sub rdx,rcx; add r10,rax; adc r11,rdx; sbb rcx,rcx; mov rax,r15; mul rbx; sub rdx,rcx; xor rcx,rcx; add r11,rax; mov r12,rdx; adc r12,rcx; shld r12,r11,0x1; btr r11, 0x3f; mov edx, 0x13; imul rdx, r12; add r8, rdx; adc r9, rcx; adc r10, rcx; adc r11, rcx; mov [rdi+32], r8; mov [rdi+32 +0x8], r9; mov [rdi+32 +0x10], r10; mov [rdi+32 +0x18], r11
        mov rax, [rsp+(3*32)]; mul QWORD PTR [rsp+(2*32)]; mov r8,rax; mov r9,rdx; xor r10,r10; xor r11,r11; mov rax, [rsp+(3*32)]; mul QWORD PTR [rsp+(2*32)+0x8]; add r9,rax; adc r10,rdx; mov rax, [rsp+(3*32)+0x8]; mul QWORD PTR [rsp+(2*32)]; add r9,rax; adc r10,rdx; adc r11,0x0; xor r12,r12; mov rax, [rsp+(3*32)]; mul QWORD PTR [rsp+(2*32)+0x10]; add r10,rax; adc r11,rdx; adc r12,r12; mov rax, [rsp+(3*32)+0x8]; mul QWORD PTR [rsp+(2*32)+0x8]; add r10,rax; adc r11,rdx; adc r12,0x0; mov rax, [rsp+(3*32)+0x10]; mul QWORD PTR [rsp+(2*32)]; add r10,rax; adc r11,rdx; adc r12,0x0; xor r13,r13; mov rax, [rsp+(3*32)]; mul QWORD PTR [rsp+(2*32)+0x18]; add r11,rax; adc r12,rdx; adc r13,r13; mov rax, [rsp+(3*32)+0x8]; mul QWORD PTR [rsp+(2*32)+0x10]; add r11,rax; adc r12,rdx; adc r13,0x0; mov rax, [rsp+(3*32)+0x10]; mul QWORD PTR [rsp+(2*32)+0x8]; add r11,rax; adc r12,rdx; adc r13,0x0; mov rax, [rsp+(3*32)+0x18]; mul QWORD PTR [rsp+(2*32)]; add r11,rax; adc r12,rdx; adc r13,0x0; xor r14,r14; mov rax, [rsp+(3*32)+0x8]; mul QWORD PTR [rsp+(2*32)+0x18]; add r12,rax; adc r13,rdx; adc r14,r14; mov rax, [rsp+(3*32)+0x10]; mul QWORD PTR [rsp+(2*32)+0x10]; add r12,rax; adc r13,rdx; adc r14,0x0; mov rax, [rsp+(3*32)+0x18]; mul QWORD PTR [rsp+(2*32)+0x8]; add r12,rax; adc r13,rdx; adc r14,0x0; xor r15,r15; mov rax, [rsp+(3*32)+0x10]; mul QWORD PTR [rsp+(2*32)+0x18]; add r13,rax; adc r14,rdx; adc r15,r15; mov rax, [rsp+(3*32)+0x18]; mul QWORD PTR [rsp+(2*32)+0x10]; add r13,rax; adc r14,rdx; adc r15,0x0; mov rax, [rsp+(3*32)+0x18]; mul QWORD PTR [rsp+(2*32)+0x18]; add r14,rax; adc r15,rdx; mov ebx,0x26; mov rax,r12; mul rbx; add r8,rax; adc r9,rdx; sbb rcx,rcx; mov rax,r13; mul rbx; sub rdx,rcx; add r9,rax; adc r10,rdx; sbb rcx,rcx; mov rax,r14; mul rbx; sub rdx,rcx; add r10,rax; adc r11,rdx; sbb rcx,rcx; mov rax,r15; mul rbx; sub rdx,rcx; xor rcx,rcx; add r11,rax; mov r12,rdx; adc r12,rcx; shld r12,r11,0x1; btr r11, 0x3f; mov edx, 0x13; imul rdx, r12; add r8, rdx; adc r9, rcx; adc r10, rcx; adc r11, rcx; mov [rdi+(2*32)], r8; mov [rdi+(2*32)+0x8], r9; mov [rdi+(2*32)+0x10], r10; mov [rdi+(2*32)+0x18], r11
        mov rax, [rsp+(1*32)]; mul QWORD PTR [rsp+(4*32)]; mov r8,rax; mov r9,rdx; xor r10,r10; xor r11,r11; mov rax, [rsp+(1*32)]; mul QWORD PTR [rsp+(4*32)+0x8]; add r9,rax; adc r10,rdx; mov rax, [rsp+(1*32)+0x8]; mul QWORD PTR [rsp+(4*32)]; add r9,rax; adc r10,rdx; adc r11,0x0; xor r12,r12; mov rax, [rsp+(1*32)]; mul QWORD PTR [rsp+(4*32)+0x10]; add r10,rax; adc r11,rdx; adc r12,r12; mov rax, [rsp+(1*32)+0x8]; mul QWORD PTR [rsp+(4*32)+0x8]; add r10,rax; adc r11,rdx; adc r12,0x0; mov rax, [rsp+(1*32)+0x10]; mul QWORD PTR [rsp+(4*32)]; add r10,rax; adc r11,rdx; adc r12,0x0; xor r13,r13; mov rax, [rsp+(1*32)]; mul QWORD PTR [rsp+(4*32)+0x18]; add r11,rax; adc r12,rdx; adc r13,r13; mov rax, [rsp+(1*32)+0x8]; mul QWORD PTR [rsp+(4*32)+0x10]; add r11,rax; adc r12,rdx; adc r13,0x0; mov rax, [rsp+(1*32)+0x10]; mul QWORD PTR [rsp+(4*32)+0x8]; add r11,rax; adc r12,rdx; adc r13,0x0; mov rax, [rsp+(1*32)+0x18]; mul QWORD PTR [rsp+(4*32)]; add r11,rax; adc r12,rdx; adc r13,0x0; xor r14,r14; mov rax, [rsp+(1*32)+0x8]; mul QWORD PTR [rsp+(4*32)+0x18]; add r12,rax; adc r13,rdx; adc r14,r14; mov rax, [rsp+(1*32)+0x10]; mul QWORD PTR [rsp+(4*32)+0x10]; add r12,rax; adc r13,rdx; adc r14,0x0; mov rax, [rsp+(1*32)+0x18]; mul QWORD PTR [rsp+(4*32)+0x8]; add r12,rax; adc r13,rdx; adc r14,0x0; xor r15,r15; mov rax, [rsp+(1*32)+0x10]; mul QWORD PTR [rsp+(4*32)+0x18]; add r13,rax; adc r14,rdx; adc r15,r15; mov rax, [rsp+(1*32)+0x18]; mul QWORD PTR [rsp+(4*32)+0x10]; add r13,rax; adc r14,rdx; adc r15,0x0; mov rax, [rsp+(1*32)+0x18]; mul QWORD PTR [rsp+(4*32)+0x18]; add r14,rax; adc r15,rdx; mov ebx,0x26; mov rax,r12; mul rbx; add r8,rax; adc r9,rdx; sbb rcx,rcx; mov rax,r13; mul rbx; sub rdx,rcx; add r9,rax; adc r10,rdx; sbb rcx,rcx; mov rax,r14; mul rbx; sub rdx,rcx; add r10,rax; adc r11,rdx; sbb rcx,rcx; mov rax,r15; mul rbx; sub rdx,rcx; xor rcx,rcx; add r11,rax; mov r12,rdx; adc r12,rcx; shld r12,r11,0x1; btr r11, 0x3f; mov edx, 0x13; imul rdx, r12; add r8, rdx; adc r9, rcx; adc r10, rcx; adc r11, rcx; mov [rdi+(3*32)], r8; mov [rdi+(3*32)+0x8], r9; mov [rdi+(3*32)+0x10], r10; mov [rdi+(3*32)+0x18], r11
        mov rax, [rsp+(1*32)]; mul QWORD PTR [rsp+(3*32)]; mov r8,rax; mov r9,rdx; xor r10,r10; xor r11,r11; mov rax, [rsp+(1*32)]; mul QWORD PTR [rsp+(3*32)+0x8]; add r9,rax; adc r10,rdx; mov rax, [rsp+(1*32)+0x8]; mul QWORD PTR [rsp+(3*32)]; add r9,rax; adc r10,rdx; adc r11,0x0; xor r12,r12; mov rax, [rsp+(1*32)]; mul QWORD PTR [rsp+(3*32)+0x10]; add r10,rax; adc r11,rdx; adc r12,r12; mov rax, [rsp+(1*32)+0x8]; mul QWORD PTR [rsp+(3*32)+0x8]; add r10,rax; adc r11,rdx; adc r12,0x0; mov rax, [rsp+(1*32)+0x10]; mul QWORD PTR [rsp+(3*32)]; add r10,rax; adc r11,rdx; adc r12,0x0; xor r13,r13; mov rax, [rsp+(1*32)]; mul QWORD PTR [rsp+(3*32)+0x18]; add r11,rax; adc r12,rdx; adc r13,r13; mov rax, [rsp+(1*32)+0x8]; mul QWORD PTR [rsp+(3*32)+0x10]; add r11,rax; adc r12,rdx; adc r13,0x0; mov rax, [rsp+(1*32)+0x10]; mul QWORD PTR [rsp+(3*32)+0x8]; add r11,rax; adc r12,rdx; adc r13,0x0; mov rax, [rsp+(1*32)+0x18]; mul QWORD PTR [rsp+(3*32)]; add r11,rax; adc r12,rdx; adc r13,0x0; xor r14,r14; mov rax, [rsp+(1*32)+0x8]; mul QWORD PTR [rsp+(3*32)+0x18]; add r12,rax; adc r13,rdx; adc r14,r14; mov rax, [rsp+(1*32)+0x10]; mul QWORD PTR [rsp+(3*32)+0x10]; add r12,rax; adc r13,rdx; adc r14,0x0; mov rax, [rsp+(1*32)+0x18]; mul QWORD PTR [rsp+(3*32)+0x8]; add r12,rax; adc r13,rdx; adc r14,0x0; xor r15,r15; mov rax, [rsp+(1*32)+0x10]; mul QWORD PTR [rsp+(3*32)+0x18]; add r13,rax; adc r14,rdx; adc r15,r15; mov rax, [rsp+(1*32)+0x18]; mul QWORD PTR [rsp+(3*32)+0x10]; add r13,rax; adc r14,rdx; adc r15,0x0; mov rax, [rsp+(1*32)+0x18]; mul QWORD PTR [rsp+(3*32)+0x18]; add r14,rax; adc r15,rdx; mov ebx,0x26; mov rax,r12; mul rbx; add r8,rax; adc r9,rdx; sbb rcx,rcx; mov rax,r13; mul rbx; sub rdx,rcx; add r9,rax; adc r10,rdx; sbb rcx,rcx; mov rax,r14; mul rbx; sub rdx,rcx; add r10,rax; adc r11,rdx; sbb rcx,rcx; mov rax,r15; mul rbx; sub rdx,rcx; xor rcx,rcx; add r11,rax; mov r12,rdx; adc r12,rcx; shld r12,r11,0x1; btr r11, 0x3f; mov edx, 0x13; imul rdx, r12; add r8, rdx; adc r9, rcx; adc r10, rcx; adc r11, rcx; mov [rdi+0], r8; mov [rdi+0 +0x8], r9; mov [rdi+0 +0x10], r10; mov [rdi+0 +0x18], r11
        add rsp, 5*32 ; .cfi_adjust_cfa_offset -5*32
        ret ; .cfi_endproc
.size Ledwards25519_scalarmuldouble_alt_epdouble, .-Ledwards25519_scalarmuldouble_alt_epdouble
.type Ledwards25519_scalarmuldouble_alt_pdouble, %function
Ledwards25519_scalarmuldouble_alt_pdouble:
        .cfi_startproc
        sub rsp, 5*32 ; .cfi_adjust_cfa_offset 5*32
        mov r8, [rsi+0]; xor ecx, ecx; add r8, [rsi+32]; mov r9, [rsi+0 +0x8]; adc r9, [rsi+32 +0x8]; mov r10, [rsi+0 +0x10]; adc r10, [rsi+32 +0x10]; mov r11, [rsi+0 +0x18]; adc r11, [rsi+32 +0x18]; mov eax, 38; cmovnc rax, rcx; add r8, rax; adc r9, rcx; adc r10, rcx; adc r11, rcx; mov [rsp+(0*32)], r8; mov [rsp+(0*32)+0x8], r9; mov [rsp+(0*32)+0x10], r10; mov [rsp+(0*32)+0x18], r11
        mov rax, [rsi+(2*32)]; mul rax; mov r8,rax; mov r9,rdx; xor r10,r10; xor r11,r11; mov rax, [rsi+(2*32)]; mul QWORD PTR [rsi+(2*32)+0x8]; add rax,rax; adc rdx,rdx; adc r11,0x0; add r9,rax; adc r10,rdx; adc r11,0x0; xor r12,r12; mov rax, [rsi+(2*32)+0x8]; mul rax; add r10,rax; adc r11,rdx; adc r12,0x0; mov rax, [rsi+(2*32)]; mul QWORD PTR [rsi+(2*32)+0x10]; add rax,rax; adc rdx,rdx; adc r12,0x0; add r10,rax; adc r11,rdx; adc r12,0x0; xor r13,r13; mov rax, [rsi+(2*32)]; mul QWORD PTR [rsi+(2*32)+0x18]; add rax,rax; adc rdx,rdx; adc r13,0x0; add r11,rax; adc r12,rdx; adc r13,0x0; mov rax, [rsi+(2*32)+0x8]; mul QWORD PTR [rsi+(2*32)+0x10]; add rax,rax; adc rdx,rdx; adc r13,0x0; add r11,rax; adc r12,rdx; adc r13,0x0; xor r14,r14; mov rax, [rsi+(2*32)+0x8]; mul QWORD PTR [rsi+(2*32)+0x18]; add rax,rax; adc rdx,rdx; adc r14,0x0; add r12,rax; adc r13,rdx; adc r14,0x0; mov rax, [rsi+(2*32)+0x10]; mul rax; add r12,rax; adc r13,rdx; adc r14,0x0; xor r15,r15; mov rax, [rsi+(2*32)+0x10]; mul QWORD PTR [rsi+(2*32)+0x18]; add rax,rax; adc rdx,rdx; adc r15,0x0; add r13,rax; adc r14,rdx; adc r15,0x0; mov rax, [rsi+(2*32)+0x18]; mul rax; add r14,rax; adc r15,rdx; mov ebx,0x26; mov rax,r12; mul rbx; add r8,rax; adc r9,rdx; sbb rcx,rcx; mov rax,r13; mul rbx; sub rdx,rcx; add r9,rax; adc r10,rdx; sbb rcx,rcx; mov rax,r14; mul rbx; sub rdx,rcx; add r10,rax; adc r11,rdx; sbb rcx,rcx; mov rax,r15; mul rbx; sub rdx,rcx; xor rcx,rcx; add r11,rax; mov r12,rdx; adc r12,rcx; shld r12, r11, 0x1; btr r11, 0x3f; mov edx, 0x13; imul rdx, r12; add r8, rdx; adc r9, rcx; adc r10, rcx; adc r11, rcx; mov [rsp+(1*32)], r8; mov [rsp+(1*32)+0x8], r9; mov [rsp+(1*32)+0x10], r10; mov [rsp+(1*32)+0x18], r11
        mov rax, [rsi+0]; mul rax; mov r8,rax; mov r9,rdx; xor r10,r10; xor r11,r11; mov rax, [rsi+0]; mul QWORD PTR [rsi+0 +0x8]; add rax,rax; adc rdx,rdx; adc r11,0x0; add r9,rax; adc r10,rdx; adc r11,0x0; xor r12,r12; mov rax, [rsi+0 +0x8]; mul rax; add r10,rax; adc r11,rdx; adc r12,0x0; mov rax, [rsi+0]; mul QWORD PTR [rsi+0 +0x10]; add rax,rax; adc rdx,rdx; adc r12,0x0; add r10,rax; adc r11,rdx; adc r12,0x0; xor r13,r13; mov rax, [rsi+0]; mul QWORD PTR [rsi+0 +0x18]; add rax,rax; adc rdx,rdx; adc r13,0x0; add r11,rax; adc r12,rdx; adc r13,0x0; mov rax, [rsi+0 +0x8]; mul QWORD PTR [rsi+0 +0x10]; add rax,rax; adc rdx,rdx; adc r13,0x0; add r11,rax; adc r12,rdx; adc r13,0x0; xor r14,r14; mov rax, [rsi+0 +0x8]; mul QWORD PTR [rsi+0 +0x18]; add rax,rax; adc rdx,rdx; adc r14,0x0; add r12,rax; adc r13,rdx; adc r14,0x0; mov rax, [rsi+0 +0x10]; mul rax; add r12,rax; adc r13,rdx; adc r14,0x0; xor r15,r15; mov rax, [rsi+0 +0x10]; mul QWORD PTR [rsi+0 +0x18]; add rax,rax; adc rdx,rdx; adc r15,0x0; add r13,rax; adc r14,rdx; adc r15,0x0; mov rax, [rsi+0 +0x18]; mul rax; add r14,rax; adc r15,rdx; mov ebx,0x26; mov rax,r12; mul rbx; add r8,rax; adc r9,rdx; sbb rcx,rcx; mov rax,r13; mul rbx; sub rdx,rcx; add r9,rax; adc r10,rdx; sbb rcx,rcx; mov rax,r14; mul rbx; sub rdx,rcx; add r10,rax; adc r11,rdx; sbb rcx,rcx; mov rax,r15; mul rbx; sub rdx,rcx; xor rcx,rcx; add r11,rax; mov r12,rdx; adc r12,rcx; shld r12, r11, 0x1; btr r11, 0x3f; mov edx, 0x13; imul rdx, r12; add r8, rdx; adc r9, rcx; adc r10, rcx; adc r11, rcx; mov [rsp+(2*32)], r8; mov [rsp+(2*32)+0x8], r9; mov [rsp+(2*32)+0x10], r10; mov [rsp+(2*32)+0x18], r11
        mov rax, [rsi+32]; mul rax; mov r8,rax; mov r9,rdx; xor r10,r10; xor r11,r11; mov rax, [rsi+32]; mul QWORD PTR [rsi+32 +0x8]; add rax,rax; adc rdx,rdx; adc r11,0x0; add r9,rax; adc r10,rdx; adc r11,0x0; xor r12,r12; mov rax, [rsi+32 +0x8]; mul rax; add r10,rax; adc r11,rdx; adc r12,0x0; mov rax, [rsi+32]; mul QWORD PTR [rsi+32 +0x10]; add rax,rax; adc rdx,rdx; adc r12,0x0; add r10,rax; adc r11,rdx; adc r12,0x0; xor r13,r13; mov rax, [rsi+32]; mul QWORD PTR [rsi+32 +0x18]; add rax,rax; adc rdx,rdx; adc r13,0x0; add r11,rax; adc r12,rdx; adc r13,0x0; mov rax, [rsi+32 +0x8]; mul QWORD PTR [rsi+32 +0x10]; add rax,rax; adc rdx,rdx; adc r13,0x0; add r11,rax; adc r12,rdx; adc r13,0x0; xor r14,r14; mov rax, [rsi+32 +0x8]; mul QWORD PTR [rsi+32 +0x18]; add rax,rax; adc rdx,rdx; adc r14,0x0; add r12,rax; adc r13,rdx; adc r14,0x0; mov rax, [rsi+32 +0x10]; mul rax; add r12,rax; adc r13,rdx; adc r14,0x0; xor r15,r15; mov rax, [rsi+32 +0x10]; mul QWORD PTR [rsi+32 +0x18]; add rax,rax; adc rdx,rdx; adc r15,0x0; add r13,rax; adc r14,rdx; adc r15,0x0; mov rax, [rsi+32 +0x18]; mul rax; add r14,rax; adc r15,rdx; mov ebx,0x26; mov rax,r12; mul rbx; add r8,rax; adc r9,rdx; sbb rcx,rcx; mov rax,r13; mul rbx; sub rdx,rcx; add r9,rax; adc r10,rdx; sbb rcx,rcx; mov rax,r14; mul rbx; sub rdx,rcx; add r10,rax; adc r11,rdx; sbb rcx,rcx; mov rax,r15; mul rbx; sub rdx,rcx; xor rcx,rcx; add r11,rax; mov r12,rdx; adc r12,rcx; shld r12, r11, 0x1; btr r11, 0x3f; mov edx, 0x13; imul rdx, r12; add r8, rdx; adc r9, rcx; adc r10, rcx; adc r11, rcx; mov [rsp+(3*32)], r8; mov [rsp+(3*32)+0x8], r9; mov [rsp+(3*32)+0x10], r10; mov [rsp+(3*32)+0x18], r11
        mov r8, [rsp+(1*32)]; xor ecx, ecx; add r8, r8; mov r9, [rsp+(1*32)+0x8]; adc r9, r9; mov r10, [rsp+(1*32)+0x10]; adc r10, r10; mov r11, [rsp+(1*32)+0x18]; adc r11, r11; mov eax, 38; cmovnc rax, rcx; add r8, rax; adc r9, rcx; adc r10, rcx; adc r11, rcx; mov [rsp+(1*32)], r8; mov [rsp+(1*32)+0x8], r9; mov [rsp+(1*32)+0x10], r10; mov [rsp+(1*32)+0x18], r11
        mov rax, [rsp+(0*32)]; mul rax; mov r8,rax; mov r9,rdx; xor r10,r10; xor r11,r11; mov rax, [rsp+(0*32)]; mul QWORD PTR [rsp+(0*32)+0x8]; add rax,rax; adc rdx,rdx; adc r11,0x0; add r9,rax; adc r10,rdx; adc r11,0x0; xor r12,r12; mov rax, [rsp+(0*32)+0x8]; mul rax; add r10,rax; adc r11,rdx; adc r12,0x0; mov rax, [rsp+(0*32)]; mul QWORD PTR [rsp+(0*32)+0x10]; add rax,rax; adc rdx,rdx; adc r12,0x0; add r10,rax; adc r11,rdx; adc r12,0x0; xor r13,r13; mov rax, [rsp+(0*32)]; mul QWORD PTR [rsp+(0*32)+0x18]; add rax,rax; adc rdx,rdx; adc r13,0x0; add r11,rax; adc r12,rdx; adc r13,0x0; mov rax, [rsp+(0*32)+0x8]; mul QWORD PTR [rsp+(0*32)+0x10]; add rax,rax; adc rdx,rdx; adc r13,0x0; add r11,rax; adc r12,rdx; adc r13,0x0; xor r14,r14; mov rax, [rsp+(0*32)+0x8]; mul QWORD PTR [rsp+(0*32)+0x18]; add rax,rax; adc rdx,rdx; adc r14,0x0; add r12,rax; adc r13,rdx; adc r14,0x0; mov rax, [rsp+(0*32)+0x10]; mul rax; add r12,rax; adc r13,rdx; adc r14,0x0; xor r15,r15; mov rax, [rsp+(0*32)+0x10]; mul QWORD PTR [rsp+(0*32)+0x18]; add rax,rax; adc rdx,rdx; adc r15,0x0; add r13,rax; adc r14,rdx; adc r15,0x0; mov rax, [rsp+(0*32)+0x18]; mul rax; add r14,rax; adc r15,rdx; mov ebx,0x26; mov rax,r12; mul rbx; add r8,rax; adc r9,rdx; sbb rcx,rcx; mov rax,r13; mul rbx; sub rdx,rcx; add r9,rax; adc r10,rdx; sbb rcx,rcx; mov rax,r14; mul rbx; sub rdx,rcx; add r10,rax; adc r11,rdx; sbb rcx,rcx; mov rax,r15; mul rbx; sub rdx,rcx; xor rcx,rcx; add r11,rax; mov r12,rdx; adc r12,rcx; shld r12, r11, 0x1; btr r11, 0x3f; mov edx, 0x13; imul rdx, r12; add r8, rdx; adc r9, rcx; adc r10, rcx; adc r11, rcx; mov [rsp+(0*32)], r8; mov [rsp+(0*32)+0x8], r9; mov [rsp+(0*32)+0x10], r10; mov [rsp+(0*32)+0x18], r11
        mov r8, [rsp+(2*32)]; xor ecx, ecx; add r8, [rsp+(3*32)]; mov r9, [rsp+(2*32)+0x8]; adc r9, [rsp+(3*32)+0x8]; mov r10, [rsp+(2*32)+0x10]; adc r10, [rsp+(3*32)+0x10]; mov r11, [rsp+(2*32)+0x18]; adc r11, [rsp+(3*32)+0x18]; mov eax, 38; cmovnc rax, rcx; add r8, rax; adc r9, rcx; adc r10, rcx; adc r11, rcx; mov [rsp+(4*32)], r8; mov [rsp+(4*32)+0x8], r9; mov [rsp+(4*32)+0x10], r10; mov [rsp+(4*32)+0x18], r11
        mov r8, [rsp+(2*32)]; xor ebx, ebx; sub r8, [rsp+(3*32)]; mov r9, [rsp+(2*32)+8]; sbb r9, [rsp+(3*32)+8]; mov ecx, 38; mov r10, [rsp+(2*32)+16]; sbb r10, [rsp+(3*32)+16]; mov rax, [rsp+(2*32)+24]; sbb rax, [rsp+(3*32)+24]; cmovnc rcx, rbx; sub r8, rcx; sbb r9, rbx; sbb r10, rbx; sbb rax, rbx; mov [rsp+(2*32)], r8; mov [rsp+(2*32)+8], r9; mov [rsp+(2*32)+16], r10; mov [rsp+(2*32)+24], rax
        mov r8, [rsp+(1*32)]; xor ecx, ecx; add r8, [rsp+(2*32)]; mov r9, [rsp+(1*32)+0x8]; adc r9, [rsp+(2*32)+0x8]; mov r10, [rsp+(1*32)+0x10]; adc r10, [rsp+(2*32)+0x10]; mov r11, [rsp+(1*32)+0x18]; adc r11, [rsp+(2*32)+0x18]; mov eax, 38; cmovnc rax, rcx; add r8, rax; adc r9, rcx; adc r10, rcx; adc r11, rcx; mov [rsp+(3*32)], r8; mov [rsp+(3*32)+0x8], r9; mov [rsp+(3*32)+0x10], r10; mov [rsp+(3*32)+0x18], r11
        mov r8, [rsp+(4*32)]; xor ebx, ebx; sub r8, [rsp+(0*32)]; mov r9, [rsp+(4*32)+8]; sbb r9, [rsp+(0*32)+8]; mov ecx, 38; mov r10, [rsp+(4*32)+16]; sbb r10, [rsp+(0*32)+16]; mov rax, [rsp+(4*32)+24]; sbb rax, [rsp+(0*32)+24]; cmovnc rcx, rbx; sub r8, rcx; sbb r9, rbx; sbb r10, rbx; sbb rax, rbx; mov [rsp+(1*32)], r8; mov [rsp+(1*32)+8], r9; mov [rsp+(1*32)+16], r10; mov [rsp+(1*32)+24], rax
        mov rax, [rsp+(2*32)]; mul QWORD PTR [rsp+(4*32)]; mov r8,rax; mov r9,rdx; xor r10,r10; xor r11,r11; mov rax, [rsp+(2*32)]; mul QWORD PTR [rsp+(4*32)+0x8]; add r9,rax; adc r10,rdx; mov rax, [rsp+(2*32)+0x8]; mul QWORD PTR [rsp+(4*32)]; add r9,rax; adc r10,rdx; adc r11,0x0; xor r12,r12; mov rax, [rsp+(2*32)]; mul QWORD PTR [rsp+(4*32)+0x10]; add r10,rax; adc r11,rdx; adc r12,r12; mov rax, [rsp+(2*32)+0x8]; mul QWORD PTR [rsp+(4*32)+0x8]; add r10,rax; adc r11,rdx; adc r12,0x0; mov rax, [rsp+(2*32)+0x10]; mul QWORD PTR [rsp+(4*32)]; add r10,rax; adc r11,rdx; adc r12,0x0; xor r13,r13; mov rax, [rsp+(2*32)]; mul QWORD PTR [rsp+(4*32)+0x18]; add r11,rax; adc r12,rdx; adc r13,r13; mov rax, [rsp+(2*32)+0x8]; mul QWORD PTR [rsp+(4*32)+0x10]; add r11,rax; adc r12,rdx; adc r13,0x0; mov rax, [rsp+(2*32)+0x10]; mul QWORD PTR [rsp+(4*32)+0x8]; add r11,rax; adc r12,rdx; adc r13,0x0; mov rax, [rsp+(2*32)+0x18]; mul QWORD PTR [rsp+(4*32)]; add r11,rax; adc r12,rdx; adc r13,0x0; xor r14,r14; mov rax, [rsp+(2*32)+0x8]; mul QWORD PTR [rsp+(4*32)+0x18]; add r12,rax; adc r13,rdx; adc r14,r14; mov rax, [rsp+(2*32)+0x10]; mul QWORD PTR [rsp+(4*32)+0x10]; add r12,rax; adc r13,rdx; adc r14,0x0; mov rax, [rsp+(2*32)+0x18]; mul QWORD PTR [rsp+(4*32)+0x8]; add r12,rax; adc r13,rdx; adc r14,0x0; xor r15,r15; mov rax, [rsp+(2*32)+0x10]; mul QWORD PTR [rsp+(4*32)+0x18]; add r13,rax; adc r14,rdx; adc r15,r15; mov rax, [rsp+(2*32)+0x18]; mul QWORD PTR [rsp+(4*32)+0x10]; add r13,rax; adc r14,rdx; adc r15,0x0; mov rax, [rsp+(2*32)+0x18]; mul QWORD PTR [rsp+(4*32)+0x18]; add r14,rax; adc r15,rdx; mov ebx,0x26; mov rax,r12; mul rbx; add r8,rax; adc r9,rdx; sbb rcx,rcx; mov rax,r13; mul rbx; sub rdx,rcx; add r9,rax; adc r10,rdx; sbb rcx,rcx; mov rax,r14; mul rbx; sub rdx,rcx; add r10,rax; adc r11,rdx; sbb rcx,rcx; mov rax,r15; mul rbx; sub rdx,rcx; xor rcx,rcx; add r11,rax; mov r12,rdx; adc r12,rcx; shld r12,r11,0x1; btr r11, 0x3f; mov edx, 0x13; imul rdx, r12; add r8, rdx; adc r9, rcx; adc r10, rcx; adc r11, rcx; mov [rdi+32], r8; mov [rdi+32 +0x8], r9; mov [rdi+32 +0x10], r10; mov [rdi+32 +0x18], r11
        mov rax, [rsp+(3*32)]; mul QWORD PTR [rsp+(2*32)]; mov r8,rax; mov r9,rdx; xor r10,r10; xor r11,r11; mov rax, [rsp+(3*32)]; mul QWORD PTR [rsp+(2*32)+0x8]; add r9,rax; adc r10,rdx; mov rax, [rsp+(3*32)+0x8]; mul QWORD PTR [rsp+(2*32)]; add r9,rax; adc r10,rdx; adc r11,0x0; xor r12,r12; mov rax, [rsp+(3*32)]; mul QWORD PTR [rsp+(2*32)+0x10]; add r10,rax; adc r11,rdx; adc r12,r12; mov rax, [rsp+(3*32)+0x8]; mul QWORD PTR [rsp+(2*32)+0x8]; add r10,rax; adc r11,rdx; adc r12,0x0; mov rax, [rsp+(3*32)+0x10]; mul QWORD PTR [rsp+(2*32)]; add r10,rax; adc r11,rdx; adc r12,0x0; xor r13,r13; mov rax, [rsp+(3*32)]; mul QWORD PTR [rsp+(2*32)+0x18]; add r11,rax; adc r12,rdx; adc r13,r13; mov rax, [rsp+(3*32)+0x8]; mul QWORD PTR [rsp+(2*32)+0x10]; add r11,rax; adc r12,rdx; adc r13,0x0; mov rax, [rsp+(3*32)+0x10]; mul QWORD PTR [rsp+(2*32)+0x8]; add r11,rax; adc r12,rdx; adc r13,0x0; mov rax, [rsp+(3*32)+0x18]; mul QWORD PTR [rsp+(2*32)]; add r11,rax; adc r12,rdx; adc r13,0x0; xor r14,r14; mov rax, [rsp+(3*32)+0x8]; mul QWORD PTR [rsp+(2*32)+0x18]; add r12,rax; adc r13,rdx; adc r14,r14; mov rax, [rsp+(3*32)+0x10]; mul QWORD PTR [rsp+(2*32)+0x10]; add r12,rax; adc r13,rdx; adc r14,0x0; mov rax, [rsp+(3*32)+0x18]; mul QWORD PTR [rsp+(2*32)+0x8]; add r12,rax; adc r13,rdx; adc r14,0x0; xor r15,r15; mov rax, [rsp+(3*32)+0x10]; mul QWORD PTR [rsp+(2*32)+0x18]; add r13,rax; adc r14,rdx; adc r15,r15; mov rax, [rsp+(3*32)+0x18]; mul QWORD PTR [rsp+(2*32)+0x10]; add r13,rax; adc r14,rdx; adc r15,0x0; mov rax, [rsp+(3*32)+0x18]; mul QWORD PTR [rsp+(2*32)+0x18]; add r14,rax; adc r15,rdx; mov ebx,0x26; mov rax,r12; mul rbx; add r8,rax; adc r9,rdx; sbb rcx,rcx; mov rax,r13; mul rbx; sub rdx,rcx; add r9,rax; adc r10,rdx; sbb rcx,rcx; mov rax,r14; mul rbx; sub rdx,rcx; add r10,rax; adc r11,rdx; sbb rcx,rcx; mov rax,r15; mul rbx; sub rdx,rcx; xor rcx,rcx; add r11,rax; mov r12,rdx; adc r12,rcx; shld r12,r11,0x1; btr r11, 0x3f; mov edx, 0x13; imul rdx, r12; add r8, rdx; adc r9, rcx; adc r10, rcx; adc r11, rcx; mov [rdi+(2*32)], r8; mov [rdi+(2*32)+0x8], r9; mov [rdi+(2*32)+0x10], r10; mov [rdi+(2*32)+0x18], r11
        mov rax, [rsp+(1*32)]; mul QWORD PTR [rsp+(3*32)]; mov r8,rax; mov r9,rdx; xor r10,r10; xor r11,r11; mov rax, [rsp+(1*32)]; mul QWORD PTR [rsp+(3*32)+0x8]; add r9,rax; adc r10,rdx; mov rax, [rsp+(1*32)+0x8]; mul QWORD PTR [rsp+(3*32)]; add r9,rax; adc r10,rdx; adc r11,0x0; xor r12,r12; mov rax, [rsp+(1*32)]; mul QWORD PTR [rsp+(3*32)+0x10]; add r10,rax; adc r11,rdx; adc r12,r12; mov rax, [rsp+(1*32)+0x8]; mul QWORD PTR [rsp+(3*32)+0x8]; add r10,rax; adc r11,rdx; adc r12,0x0; mov rax, [rsp+(1*32)+0x10]; mul QWORD PTR [rsp+(3*32)]; add r10,rax; adc r11,rdx; adc r12,0x0; xor r13,r13; mov rax, [rsp+(1*32)]; mul QWORD PTR [rsp+(3*32)+0x18]; add r11,rax; adc r12,rdx; adc r13,r13; mov rax, [rsp+(1*32)+0x8]; mul QWORD PTR [rsp+(3*32)+0x10]; add r11,rax; adc r12,rdx; adc r13,0x0; mov rax, [rsp+(1*32)+0x10]; mul QWORD PTR [rsp+(3*32)+0x8]; add r11,rax; adc r12,rdx; adc r13,0x0; mov rax, [rsp+(1*32)+0x18]; mul QWORD PTR [rsp+(3*32)]; add r11,rax; adc r12,rdx; adc r13,0x0; xor r14,r14; mov rax, [rsp+(1*32)+0x8]; mul QWORD PTR [rsp+(3*32)+0x18]; add r12,rax; adc r13,rdx; adc r14,r14; mov rax, [rsp+(1*32)+0x10]; mul QWORD PTR [rsp+(3*32)+0x10]; add r12,rax; adc r13,rdx; adc r14,0x0; mov rax, [rsp+(1*32)+0x18]; mul QWORD PTR [rsp+(3*32)+0x8]; add r12,rax; adc r13,rdx; adc r14,0x0; xor r15,r15; mov rax, [rsp+(1*32)+0x10]; mul QWORD PTR [rsp+(3*32)+0x18]; add r13,rax; adc r14,rdx; adc r15,r15; mov rax, [rsp+(1*32)+0x18]; mul QWORD PTR [rsp+(3*32)+0x10]; add r13,rax; adc r14,rdx; adc r15,0x0; mov rax, [rsp+(1*32)+0x18]; mul QWORD PTR [rsp+(3*32)+0x18]; add r14,rax; adc r15,rdx; mov ebx,0x26; mov rax,r12; mul rbx; add r8,rax; adc r9,rdx; sbb rcx,rcx; mov rax,r13; mul rbx; sub rdx,rcx; add r9,rax; adc r10,rdx; sbb rcx,rcx; mov rax,r14; mul rbx; sub rdx,rcx; add r10,rax; adc r11,rdx; sbb rcx,rcx; mov rax,r15; mul rbx; sub rdx,rcx; xor rcx,rcx; add r11,rax; mov r12,rdx; adc r12,rcx; shld r12,r11,0x1; btr r11, 0x3f; mov edx, 0x13; imul rdx, r12; add r8, rdx; adc r9, rcx; adc r10, rcx; adc r11, rcx; mov [rdi+0], r8; mov [rdi+0 +0x8], r9; mov [rdi+0 +0x10], r10; mov [rdi+0 +0x18], r11
        add rsp, 5*32 ; .cfi_adjust_cfa_offset -5*32
        ret ; .cfi_endproc
.size Ledwards25519_scalarmuldouble_alt_pdouble, .-Ledwards25519_scalarmuldouble_alt_pdouble
.type Ledwards25519_scalarmuldouble_alt_epadd, %function
Ledwards25519_scalarmuldouble_alt_epadd:
        .cfi_startproc
        sub rsp, 6*32 ; .cfi_adjust_cfa_offset 6*32
        mov rax, [rsi+(3*32)]; mul QWORD PTR [rbp+(3*32)]; mov r8,rax; mov r9,rdx; xor r10,r10; xor r11,r11; mov rax, [rsi+(3*32)]; mul QWORD PTR [rbp+(3*32)+0x8]; add r9,rax; adc r10,rdx; mov rax, [rsi+(3*32)+0x8]; mul QWORD PTR [rbp+(3*32)]; add r9,rax; adc r10,rdx; adc r11,0x0; xor r12,r12; mov rax, [rsi+(3*32)]; mul QWORD PTR [rbp+(3*32)+0x10]; add r10,rax; adc r11,rdx; adc r12,r12; mov rax, [rsi+(3*32)+0x8]; mul QWORD PTR [rbp+(3*32)+0x8]; add r10,rax; adc r11,rdx; adc r12,0x0; mov rax, [rsi+(3*32)+0x10]; mul QWORD PTR [rbp+(3*32)]; add r10,rax; adc r11,rdx; adc r12,0x0; xor r13,r13; mov rax, [rsi+(3*32)]; mul QWORD PTR [rbp+(3*32)+0x18]; add r11,rax; adc r12,rdx; adc r13,r13; mov rax, [rsi+(3*32)+0x8]; mul QWORD PTR [rbp+(3*32)+0x10]; add r11,rax; adc r12,rdx; adc r13,0x0; mov rax, [rsi+(3*32)+0x10]; mul QWORD PTR [rbp+(3*32)+0x8]; add r11,rax; adc r12,rdx; adc r13,0x0; mov rax, [rsi+(3*32)+0x18]; mul QWORD PTR [rbp+(3*32)]; add r11,rax; adc r12,rdx; adc r13,0x0; xor r14,r14; mov rax, [rsi+(3*32)+0x8]; mul QWORD PTR [rbp+(3*32)+0x18]; add r12,rax; adc r13,rdx; adc r14,r14; mov rax, [rsi+(3*32)+0x10]; mul QWORD PTR [rbp+(3*32)+0x10]; add r12,rax; adc r13,rdx; adc r14,0x0; mov rax, [rsi+(3*32)+0x18]; mul QWORD PTR [rbp+(3*32)+0x8]; add r12,rax; adc r13,rdx; adc r14,0x0; xor r15,r15; mov rax, [rsi+(3*32)+0x10]; mul QWORD PTR [rbp+(3*32)+0x18]; add r13,rax; adc r14,rdx; adc r15,r15; mov rax, [rsi+(3*32)+0x18]; mul QWORD PTR [rbp+(3*32)+0x10]; add r13,rax; adc r14,rdx; adc r15,0x0; mov rax, [rsi+(3*32)+0x18]; mul QWORD PTR [rbp+(3*32)+0x18]; add r14,rax; adc r15,rdx; mov ebx,0x26; mov rax,r12; mul rbx; add r8,rax; adc r9,rdx; sbb rcx,rcx; mov rax,r13; mul rbx; sub rdx,rcx; add r9,rax; adc r10,rdx; sbb rcx,rcx; mov rax,r14; mul rbx; sub rdx,rcx; add r10,rax; adc r11,rdx; sbb rcx,rcx; mov rax,r15; mul rbx; sub rdx,rcx; xor rcx,rcx; add r11,rax; mov r12,rdx; adc r12,rcx; shld r12,r11,0x1; btr r11, 0x3f; mov edx, 0x13; imul rdx, r12; add r8, rdx; adc r9, rcx; adc r10, rcx; adc r11, rcx; mov [rsp+(0*32)], r8; mov [rsp+(0*32)+0x8], r9; mov [rsp+(0*32)+0x10], r10; mov [rsp+(0*32)+0x18], r11
        mov r8, [rsi+32]; xor ebx, ebx; sub r8, [rsi+0]; mov r9, [rsi+32 +8]; sbb r9, [rsi+0 +8]; mov ecx, 38; mov r10, [rsi+32 +16]; sbb r10, [rsi+0 +16]; mov rax, [rsi+32 +24]; sbb rax, [rsi+0 +24]; cmovnc rcx, rbx; sub r8, rcx; sbb r9, rbx; sbb r10, rbx; sbb rax, rbx; mov [rsp+(1*32)], r8; mov [rsp+(1*32)+8], r9; mov [rsp+(1*32)+16], r10; mov [rsp+(1*32)+24], rax
        mov r8, [rbp+32]; xor ebx, ebx; sub r8, [rbp+0]; mov r9, [rbp+32 +8]; sbb r9, [rbp+0 +8]; mov ecx, 38; mov r10, [rbp+32 +16]; sbb r10, [rbp+0 +16]; mov rax, [rbp+32 +24]; sbb rax, [rbp+0 +24]; cmovnc rcx, rbx; sub r8, rcx; sbb r9, rbx; sbb r10, rbx; sbb rax, rbx; mov [rsp+(2*32)], r8; mov [rsp+(2*32)+8], r9; mov [rsp+(2*32)+16], r10; mov [rsp+(2*32)+24], rax
        mov r8, [rsi+32]; xor ecx, ecx; add r8, [rsi+0]; mov r9, [rsi+32 +0x8]; adc r9, [rsi+0 +0x8]; mov r10, [rsi+32 +0x10]; adc r10, [rsi+0 +0x10]; mov r11, [rsi+32 +0x18]; adc r11, [rsi+0 +0x18]; mov eax, 38; cmovnc rax, rcx; add r8, rax; adc r9, rcx; adc r10, rcx; adc r11, rcx; mov [rsp+(3*32)], r8; mov [rsp+(3*32)+0x8], r9; mov [rsp+(3*32)+0x10], r10; mov [rsp+(3*32)+0x18], r11
        mov r8, [rbp+32]; xor ecx, ecx; add r8, [rbp+0]; mov r9, [rbp+32 +0x8]; adc r9, [rbp+0 +0x8]; mov r10, [rbp+32 +0x10]; adc r10, [rbp+0 +0x10]; mov r11, [rbp+32 +0x18]; adc r11, [rbp+0 +0x18]; mov eax, 38; cmovnc rax, rcx; add r8, rax; adc r9, rcx; adc r10, rcx; adc r11, rcx; mov [rsp+(4*32)], r8; mov [rsp+(4*32)+0x8], r9; mov [rsp+(4*32)+0x10], r10; mov [rsp+(4*32)+0x18], r11
        mov r8, [rbp+(2*32)]; xor ecx, ecx; add r8, r8; mov r9, [rbp+(2*32)+0x8]; adc r9, r9; mov r10, [rbp+(2*32)+0x10]; adc r10, r10; mov r11, [rbp+(2*32)+0x18]; adc r11, r11; mov eax, 38; cmovnc rax, rcx; add r8, rax; adc r9, rcx; adc r10, rcx; adc r11, rcx; mov [rsp+(5*32)], r8; mov [rsp+(5*32)+0x8], r9; mov [rsp+(5*32)+0x10], r10; mov [rsp+(5*32)+0x18], r11
        mov rax, [rsp+(1*32)]; mul QWORD PTR [rsp+(2*32)]; mov r8,rax; mov r9,rdx; xor r10,r10; xor r11,r11; mov rax, [rsp+(1*32)]; mul QWORD PTR [rsp+(2*32)+0x8]; add r9,rax; adc r10,rdx; mov rax, [rsp+(1*32)+0x8]; mul QWORD PTR [rsp+(2*32)]; add r9,rax; adc r10,rdx; adc r11,0x0; xor r12,r12; mov rax, [rsp+(1*32)]; mul QWORD PTR [rsp+(2*32)+0x10]; add r10,rax; adc r11,rdx; adc r12,r12; mov rax, [rsp+(1*32)+0x8]; mul QWORD PTR [rsp+(2*32)+0x8]; add r10,rax; adc r11,rdx; adc r12,0x0; mov rax, [rsp+(1*32)+0x10]; mul QWORD PTR [rsp+(2*32)]; add r10,rax; adc r11,rdx; adc r12,0x0; xor r13,r13; mov rax, [rsp+(1*32)]; mul QWORD PTR [rsp+(2*32)+0x18]; add r11,rax; adc r12,rdx; adc r13,r13; mov rax, [rsp+(1*32)+0x8]; mul QWORD PTR [rsp+(2*32)+0x10]; add r11,rax; adc r12,rdx; adc r13,0x0; mov rax, [rsp+(1*32)+0x10]; mul QWORD PTR [rsp+(2*32)+0x8]; add r11,rax; adc r12,rdx; adc r13,0x0; mov rax, [rsp+(1*32)+0x18]; mul QWORD PTR [rsp+(2*32)]; add r11,rax; adc r12,rdx; adc r13,0x0; xor r14,r14; mov rax, [rsp+(1*32)+0x8]; mul QWORD PTR [rsp+(2*32)+0x18]; add r12,rax; adc r13,rdx; adc r14,r14; mov rax, [rsp+(1*32)+0x10]; mul QWORD PTR [rsp+(2*32)+0x10]; add r12,rax; adc r13,rdx; adc r14,0x0; mov rax, [rsp+(1*32)+0x18]; mul QWORD PTR [rsp+(2*32)+0x8]; add r12,rax; adc r13,rdx; adc r14,0x0; xor r15,r15; mov rax, [rsp+(1*32)+0x10]; mul QWORD PTR [rsp+(2*32)+0x18]; add r13,rax; adc r14,rdx; adc r15,r15; mov rax, [rsp+(1*32)+0x18]; mul QWORD PTR [rsp+(2*32)+0x10]; add r13,rax; adc r14,rdx; adc r15,0x0; mov rax, [rsp+(1*32)+0x18]; mul QWORD PTR [rsp+(2*32)+0x18]; add r14,rax; adc r15,rdx; mov ebx,0x26; mov rax,r12; mul rbx; add r8,rax; adc r9,rdx; sbb rcx,rcx; mov rax,r13; mul rbx; sub rdx,rcx; add r9,rax; adc r10,rdx; sbb rcx,rcx; mov rax,r14; mul rbx; sub rdx,rcx; add r10,rax; adc r11,rdx; sbb rcx,rcx; mov rax,r15; mul rbx; sub rdx,rcx; xor rcx,rcx; add r11,rax; mov r12,rdx; adc r12,rcx; shld r12,r11,0x1; btr r11, 0x3f; mov edx, 0x13; imul rdx, r12; add r8, rdx; adc r9, rcx; adc r10, rcx; adc r11, rcx; mov [rsp+(1*32)], r8; mov [rsp+(1*32)+0x8], r9; mov [rsp+(1*32)+0x10], r10; mov [rsp+(1*32)+0x18], r11
        mov rax, [rsp+(3*32)]; mul QWORD PTR [rsp+(4*32)]; mov r8,rax; mov r9,rdx; xor r10,r10; xor r11,r11; mov rax, [rsp+(3*32)]; mul QWORD PTR [rsp+(4*32)+0x8]; add r9,rax; adc r10,rdx; mov rax, [rsp+(3*32)+0x8]; mul QWORD PTR [rsp+(4*32)]; add r9,rax; adc r10,rdx; adc r11,0x0; xor r12,r12; mov rax, [rsp+(3*32)]; mul QWORD PTR [rsp+(4*32)+0x10]; add r10,rax; adc r11,rdx; adc r12,r12; mov rax, [rsp+(3*32)+0x8]; mul QWORD PTR [rsp+(4*32)+0x8]; add r10,rax; adc r11,rdx; adc r12,0x0; mov rax, [rsp+(3*32)+0x10]; mul QWORD PTR [rsp+(4*32)]; add r10,rax; adc r11,rdx; adc r12,0x0; xor r13,r13; mov rax, [rsp+(3*32)]; mul QWORD PTR [rsp+(4*32)+0x18]; add r11,rax; adc r12,rdx; adc r13,r13; mov rax, [rsp+(3*32)+0x8]; mul QWORD PTR [rsp+(4*32)+0x10]; add r11,rax; adc r12,rdx; adc r13,0x0; mov rax, [rsp+(3*32)+0x10]; mul QWORD PTR [rsp+(4*32)+0x8]; add r11,rax; adc r12,rdx; adc r13,0x0; mov rax, [rsp+(3*32)+0x18]; mul QWORD PTR [rsp+(4*32)]; add r11,rax; adc r12,rdx; adc r13,0x0; xor r14,r14; mov rax, [rsp+(3*32)+0x8]; mul QWORD PTR [rsp+(4*32)+0x18]; add r12,rax; adc r13,rdx; adc r14,r14; mov rax, [rsp+(3*32)+0x10]; mul QWORD PTR [rsp+(4*32)+0x10]; add r12,rax; adc r13,rdx; adc r14,0x0; mov rax, [rsp+(3*32)+0x18]; mul QWORD PTR [rsp+(4*32)+0x8]; add r12,rax; adc r13,rdx; adc r14,0x0; xor r15,r15; mov rax, [rsp+(3*32)+0x10]; mul QWORD PTR [rsp+(4*32)+0x18]; add r13,rax; adc r14,rdx; adc r15,r15; mov rax, [rsp+(3*32)+0x18]; mul QWORD PTR [rsp+(4*32)+0x10]; add r13,rax; adc r14,rdx; adc r15,0x0; mov rax, [rsp+(3*32)+0x18]; mul QWORD PTR [rsp+(4*32)+0x18]; add r14,rax; adc r15,rdx; mov ebx,0x26; mov rax,r12; mul rbx; add r8,rax; adc r9,rdx; sbb rcx,rcx; mov rax,r13; mul rbx; sub rdx,rcx; add r9,rax; adc r10,rdx; sbb rcx,rcx; mov rax,r14; mul rbx; sub rdx,rcx; add r10,rax; adc r11,rdx; sbb rcx,rcx; mov rax,r15; mul rbx; sub rdx,rcx; xor rcx,rcx; add r11,rax; mov r12,rdx; adc r12,rcx; shld r12,r11,0x1; btr r11, 0x3f; mov edx, 0x13; imul rdx, r12; add r8, rdx; adc r9, rcx; adc r10, rcx; adc r11, rcx; mov [rsp+(3*32)], r8; mov [rsp+(3*32)+0x8], r9; mov [rsp+(3*32)+0x10], r10; mov [rsp+(3*32)+0x18], r11
        mov rax, 0xebd69b9426b2f159; mov [rsp+(2*32)], rax; mov rax, 0x00e0149a8283b156; mov [rsp+(2*32)+8], rax; mov rax, 0x198e80f2eef3d130; mov [rsp+(2*32)+16], rax; mov rax, 0x2406d9dc56dffce7; mov [rsp+(2*32)+24], rax
        mov rax, [rsp+(2*32)]; mul QWORD PTR [rsp+(0*32)]; mov r8,rax; mov r9,rdx; xor r10,r10; xor r11,r11; mov rax, [rsp+(2*32)]; mul QWORD PTR [rsp+(0*32)+0x8]; add r9,rax; adc r10,rdx; mov rax, [rsp+(2*32)+0x8]; mul QWORD PTR [rsp+(0*32)]; add r9,rax; adc r10,rdx; adc r11,0x0; xor r12,r12; mov rax, [rsp+(2*32)]; mul QWORD PTR [rsp+(0*32)+0x10]; add r10,rax; adc r11,rdx; adc r12,r12; mov rax, [rsp+(2*32)+0x8]; mul QWORD PTR [rsp+(0*32)+0x8]; add r10,rax; adc r11,rdx; adc r12,0x0; mov rax, [rsp+(2*32)+0x10]; mul QWORD PTR [rsp+(0*32)]; add r10,rax; adc r11,rdx; adc r12,0x0; xor r13,r13; mov rax, [rsp+(2*32)]; mul QWORD PTR [rsp+(0*32)+0x18]; add r11,rax; adc r12,rdx; adc r13,r13; mov rax, [rsp+(2*32)+0x8]; mul QWORD PTR [rsp+(0*32)+0x10]; add r11,rax; adc r12,rdx; adc r13,0x0; mov rax, [rsp+(2*32)+0x10]; mul QWORD PTR [rsp+(0*32)+0x8]; add r11,rax; adc r12,rdx; adc r13,0x0; mov rax, [rsp+(2*32)+0x18]; mul QWORD PTR [rsp+(0*32)]; add r11,rax; adc r12,rdx; adc r13,0x0; xor r14,r14; mov rax, [rsp+(2*32)+0x8]; mul QWORD PTR [rsp+(0*32)+0x18]; add r12,rax; adc r13,rdx; adc r14,r14; mov rax, [rsp+(2*32)+0x10]; mul QWORD PTR [rsp+(0*32)+0x10]; add r12,rax; adc r13,rdx; adc r14,0x0; mov rax, [rsp+(2*32)+0x18]; mul QWORD PTR [rsp+(0*32)+0x8]; add r12,rax; adc r13,rdx; adc r14,0x0; xor r15,r15; mov rax, [rsp+(2*32)+0x10]; mul QWORD PTR [rsp+(0*32)+0x18]; add r13,rax; adc r14,rdx; adc r15,r15; mov rax, [rsp+(2*32)+0x18]; mul QWORD PTR [rsp+(0*32)+0x10]; add r13,rax; adc r14,rdx; adc r15,0x0; mov rax, [rsp+(2*32)+0x18]; mul QWORD PTR [rsp+(0*32)+0x18]; add r14,rax; adc r15,rdx; mov ebx,0x26; mov rax,r12; mul rbx; add r8,rax; adc r9,rdx; sbb rcx,rcx; mov rax,r13; mul rbx; sub rdx,rcx; add r9,rax; adc r10,rdx; sbb rcx,rcx; mov rax,r14; mul rbx; sub rdx,rcx; add r10,rax; adc r11,rdx; sbb rcx,rcx; mov rax,r15; mul rbx; sub rdx,rcx; xor rcx,rcx; add r11,rax; mov r12,rdx; adc r12,rcx; shld r12,r11,0x1; btr r11, 0x3f; mov edx, 0x13; imul rdx, r12; add r8, rdx; adc r9, rcx; adc r10, rcx; adc r11, rcx; mov [rsp+(2*32)], r8; mov [rsp+(2*32)+0x8], r9; mov [rsp+(2*32)+0x10], r10; mov [rsp+(2*32)+0x18], r11
        mov rax, [rsi+(2*32)]; mul QWORD PTR [rsp+(5*32)]; mov r8,rax; mov r9,rdx; xor r10,r10; xor r11,r11; mov rax, [rsi+(2*32)]; mul QWORD PTR [rsp+(5*32)+0x8]; add r9,rax; adc r10,rdx; mov rax, [rsi+(2*32)+0x8]; mul QWORD PTR [rsp+(5*32)]; add r9,rax; adc r10,rdx; adc r11,0x0; xor r12,r12; mov rax, [rsi+(2*32)]; mul QWORD PTR [rsp+(5*32)+0x10]; add r10,rax; adc r11,rdx; adc r12,r12; mov rax, [rsi+(2*32)+0x8]; mul QWORD PTR [rsp+(5*32)+0x8]; add r10,rax; adc r11,rdx; adc r12,0x0; mov rax, [rsi+(2*32)+0x10]; mul QWORD PTR [rsp+(5*32)]; add r10,rax; adc r11,rdx; adc r12,0x0; xor r13,r13; mov rax, [rsi+(2*32)]; mul QWORD PTR [rsp+(5*32)+0x18]; add r11,rax; adc r12,rdx; adc r13,r13; mov rax, [rsi+(2*32)+0x8]; mul QWORD PTR [rsp+(5*32)+0x10]; add r11,rax; adc r12,rdx; adc r13,0x0; mov rax, [rsi+(2*32)+0x10]; mul QWORD PTR [rsp+(5*32)+0x8]; add r11,rax; adc r12,rdx; adc r13,0x0; mov rax, [rsi+(2*32)+0x18]; mul QWORD PTR [rsp+(5*32)]; add r11,rax; adc r12,rdx; adc r13,0x0; xor r14,r14; mov rax, [rsi+(2*32)+0x8]; mul QWORD PTR [rsp+(5*32)+0x18]; add r12,rax; adc r13,rdx; adc r14,r14; mov rax, [rsi+(2*32)+0x10]; mul QWORD PTR [rsp+(5*32)+0x10]; add r12,rax; adc r13,rdx; adc r14,0x0; mov rax, [rsi+(2*32)+0x18]; mul QWORD PTR [rsp+(5*32)+0x8]; add r12,rax; adc r13,rdx; adc r14,0x0; xor r15,r15; mov rax, [rsi+(2*32)+0x10]; mul QWORD PTR [rsp+(5*32)+0x18]; add r13,rax; adc r14,rdx; adc r15,r15; mov rax, [rsi+(2*32)+0x18]; mul QWORD PTR [rsp+(5*32)+0x10]; add r13,rax; adc r14,rdx; adc r15,0x0; mov rax, [rsi+(2*32)+0x18]; mul QWORD PTR [rsp+(5*32)+0x18]; add r14,rax; adc r15,rdx; mov ebx,0x26; mov rax,r12; mul rbx; add r8,rax; adc r9,rdx; sbb rcx,rcx; mov rax,r13; mul rbx; sub rdx,rcx; add r9,rax; adc r10,rdx; sbb rcx,rcx; mov rax,r14; mul rbx; sub rdx,rcx; add r10,rax; adc r11,rdx; sbb rcx,rcx; mov rax,r15; mul rbx; sub rdx,rcx; xor rcx,rcx; add r11,rax; mov r12,rdx; adc r12,rcx; shld r12,r11,0x1; btr r11, 0x3f; mov edx, 0x13; imul rdx, r12; add r8, rdx; adc r9, rcx; adc r10, rcx; adc r11, rcx; mov [rsp+(4*32)], r8; mov [rsp+(4*32)+0x8], r9; mov [rsp+(4*32)+0x10], r10; mov [rsp+(4*32)+0x18], r11
        mov r8, [rsp+(3*32)]; xor ebx, ebx; sub r8, [rsp+(1*32)]; mov r9, [rsp+(3*32)+8]; sbb r9, [rsp+(1*32)+8]; mov ecx, 38; mov r10, [rsp+(3*32)+16]; sbb r10, [rsp+(1*32)+16]; mov rax, [rsp+(3*32)+24]; sbb rax, [rsp+(1*32)+24]; cmovnc rcx, rbx; sub r8, rcx; sbb r9, rbx; sbb r10, rbx; sbb rax, rbx; mov [rsp+(0*32)], r8; mov [rsp+(0*32)+8], r9; mov [rsp+(0*32)+16], r10; mov [rsp+(0*32)+24], rax
        mov r8, [rsp+(3*32)]; xor ecx, ecx; add r8, [rsp+(1*32)]; mov r9, [rsp+(3*32)+0x8]; adc r9, [rsp+(1*32)+0x8]; mov r10, [rsp+(3*32)+0x10]; adc r10, [rsp+(1*32)+0x10]; mov r11, [rsp+(3*32)+0x18]; adc r11, [rsp+(1*32)+0x18]; mov eax, 38; cmovnc rax, rcx; add r8, rax; adc r9, rcx; adc r10, rcx; adc r11, rcx; mov [rsp+(5*32)], r8; mov [rsp+(5*32)+0x8], r9; mov [rsp+(5*32)+0x10], r10; mov [rsp+(5*32)+0x18], r11
        mov r8, [rsp+(4*32)]; xor ebx, ebx; sub r8, [rsp+(2*32)]; mov r9, [rsp+(4*32)+8]; sbb r9, [rsp+(2*32)+8]; mov ecx, 38; mov r10, [rsp+(4*32)+16]; sbb r10, [rsp+(2*32)+16]; mov rax, [rsp+(4*32)+24]; sbb rax, [rsp+(2*32)+24]; cmovnc rcx, rbx; sub r8, rcx; sbb r9, rbx; sbb r10, rbx; sbb rax, rbx; mov [rsp+(1*32)], r8; mov [rsp+(1*32)+8], r9; mov [rsp+(1*32)+16], r10; mov [rsp+(1*32)+24], rax
        mov r8, [rsp+(4*32)]; xor ecx, ecx; add r8, [rsp+(2*32)]; mov r9, [rsp+(4*32)+0x8]; adc r9, [rsp+(2*32)+0x8]; mov r10, [rsp+(4*32)+0x10]; adc r10, [rsp+(2*32)+0x10]; mov r11, [rsp+(4*32)+0x18]; adc r11, [rsp+(2*32)+0x18]; mov eax, 38; cmovnc rax, rcx; add r8, rax; adc r9, rcx; adc r10, rcx; adc r11, rcx; mov [rsp+(3*32)], r8; mov [rsp+(3*32)+0x8], r9; mov [rsp+(3*32)+0x10], r10; mov [rsp+(3*32)+0x18], r11
        mov rax, [rsp+(0*32)]; mul QWORD PTR [rsp+(5*32)]; mov r8,rax; mov r9,rdx; xor r10,r10; xor r11,r11; mov rax, [rsp+(0*32)]; mul QWORD PTR [rsp+(5*32)+0x8]; add r9,rax; adc r10,rdx; mov rax, [rsp+(0*32)+0x8]; mul QWORD PTR [rsp+(5*32)]; add r9,rax; adc r10,rdx; adc r11,0x0; xor r12,r12; mov rax, [rsp+(0*32)]; mul QWORD PTR [rsp+(5*32)+0x10]; add r10,rax; adc r11,rdx; adc r12,r12; mov rax, [rsp+(0*32)+0x8]; mul QWORD PTR [rsp+(5*32)+0x8]; add r10,rax; adc r11,rdx; adc r12,0x0; mov rax, [rsp+(0*32)+0x10]; mul QWORD PTR [rsp+(5*32)]; add r10,rax; adc r11,rdx; adc r12,0x0; xor r13,r13; mov rax, [rsp+(0*32)]; mul QWORD PTR [rsp+(5*32)+0x18]; add r11,rax; adc r12,rdx; adc r13,r13; mov rax, [rsp+(0*32)+0x8]; mul QWORD PTR [rsp+(5*32)+0x10]; add r11,rax; adc r12,rdx; adc r13,0x0; mov rax, [rsp+(0*32)+0x10]; mul QWORD PTR [rsp+(5*32)+0x8]; add r11,rax; adc r12,rdx; adc r13,0x0; mov rax, [rsp+(0*32)+0x18]; mul QWORD PTR [rsp+(5*32)]; add r11,rax; adc r12,rdx; adc r13,0x0; xor r14,r14; mov rax, [rsp+(0*32)+0x8]; mul QWORD PTR [rsp+(5*32)+0x18]; add r12,rax; adc r13,rdx; adc r14,r14; mov rax, [rsp+(0*32)+0x10]; mul QWORD PTR [rsp+(5*32)+0x10]; add r12,rax; adc r13,rdx; adc r14,0x0; mov rax, [rsp+(0*32)+0x18]; mul QWORD PTR [rsp+(5*32)+0x8]; add r12,rax; adc r13,rdx; adc r14,0x0; xor r15,r15; mov rax, [rsp+(0*32)+0x10]; mul QWORD PTR [rsp+(5*32)+0x18]; add r13,rax; adc r14,rdx; adc r15,r15; mov rax, [rsp+(0*32)+0x18]; mul QWORD PTR [rsp+(5*32)+0x10]; add r13,rax; adc r14,rdx; adc r15,0x0; mov rax, [rsp+(0*32)+0x18]; mul QWORD PTR [rsp+(5*32)+0x18]; add r14,rax; adc r15,rdx; mov ebx,0x26; mov rax,r12; mul rbx; add r8,rax; adc r9,rdx; sbb rcx,rcx; mov rax,r13; mul rbx; sub rdx,rcx; add r9,rax; adc r10,rdx; sbb rcx,rcx; mov rax,r14; mul rbx; sub rdx,rcx; add r10,rax; adc r11,rdx; sbb rcx,rcx; mov rax,r15; mul rbx; sub rdx,rcx; xor rcx,rcx; add r11,rax; mov r12,rdx; adc r12,rcx; shld r12,r11,0x1; btr r11, 0x3f; mov edx, 0x13; imul rdx, r12; add r8, rdx; adc r9, rcx; adc r10, rcx; adc r11, rcx; mov [rdi+(3*32)], r8; mov [rdi+(3*32)+0x8], r9; mov [rdi+(3*32)+0x10], r10; mov [rdi+(3*32)+0x18], r11
        mov rax, [rsp+(0*32)]; mul QWORD PTR [rsp+(1*32)]; mov r8,rax; mov r9,rdx; xor r10,r10; xor r11,r11; mov rax, [rsp+(0*32)]; mul QWORD PTR [rsp+(1*32)+0x8]; add r9,rax; adc r10,rdx; mov rax, [rsp+(0*32)+0x8]; mul QWORD PTR [rsp+(1*32)]; add r9,rax; adc r10,rdx; adc r11,0x0; xor r12,r12; mov rax, [rsp+(0*32)]; mul QWORD PTR [rsp+(1*32)+0x10]; add r10,rax; adc r11,rdx; adc r12,r12; mov rax, [rsp+(0*32)+0x8]; mul QWORD PTR [rsp+(1*32)+0x8]; add r10,rax; adc r11,rdx; adc r12,0x0; mov rax, [rsp+(0*32)+0x10]; mul QWORD PTR [rsp+(1*32)]; add r10,rax; adc r11,rdx; adc r12,0x0; xor r13,r13; mov rax, [rsp+(0*32)]; mul QWORD PTR [rsp+(1*32)+0x18]; add r11,rax; adc r12,rdx; adc r13,r13; mov rax, [rsp+(0*32)+0x8]; mul QWORD PTR [rsp+(1*32)+0x10]; add r11,rax; adc r12,rdx; adc r13,0x0; mov rax, [rsp+(0*32)+0x10]; mul QWORD PTR [rsp+(1*32)+0x8]; add r11,rax; adc r12,rdx; adc r13,0x0; mov rax, [rsp+(0*32)+0x18]; mul QWORD PTR [rsp+(1*32)]; add r11,rax; adc r12,rdx; adc r13,0x0; xor r14,r14; mov rax, [rsp+(0*32)+0x8]; mul QWORD PTR [rsp+(1*32)+0x18]; add r12,rax; adc r13,rdx; adc r14,r14; mov rax, [rsp+(0*32)+0x10]; mul QWORD PTR [rsp+(1*32)+0x10]; add r12,rax; adc r13,rdx; adc r14,0x0; mov rax, [rsp+(0*32)+0x18]; mul QWORD PTR [rsp+(1*32)+0x8]; add r12,rax; adc r13,rdx; adc r14,0x0; xor r15,r15; mov rax, [rsp+(0*32)+0x10]; mul QWORD PTR [rsp+(1*32)+0x18]; add r13,rax; adc r14,rdx; adc r15,r15; mov rax, [rsp+(0*32)+0x18]; mul QWORD PTR [rsp+(1*32)+0x10]; add r13,rax; adc r14,rdx; adc r15,0x0; mov rax, [rsp+(0*32)+0x18]; mul QWORD PTR [rsp+(1*32)+0x18]; add r14,rax; adc r15,rdx; mov ebx,0x26; mov rax,r12; mul rbx; add r8,rax; adc r9,rdx; sbb rcx,rcx; mov rax,r13; mul rbx; sub rdx,rcx; add r9,rax; adc r10,rdx; sbb rcx,rcx; mov rax,r14; mul rbx; sub rdx,rcx; add r10,rax; adc r11,rdx; sbb rcx,rcx; mov rax,r15; mul rbx; sub rdx,rcx; xor rcx,rcx; add r11,rax; mov r12,rdx; adc r12,rcx; shld r12,r11,0x1; btr r11, 0x3f; mov edx, 0x13; imul rdx, r12; add r8, rdx; adc r9, rcx; adc r10, rcx; adc r11, rcx; mov [rdi+0], r8; mov [rdi+0 +0x8], r9; mov [rdi+0 +0x10], r10; mov [rdi+0 +0x18], r11
        mov rax, [rsp+(3*32)]; mul QWORD PTR [rsp+(5*32)]; mov r8,rax; mov r9,rdx; xor r10,r10; xor r11,r11; mov rax, [rsp+(3*32)]; mul QWORD PTR [rsp+(5*32)+0x8]; add r9,rax; adc r10,rdx; mov rax, [rsp+(3*32)+0x8]; mul QWORD PTR [rsp+(5*32)]; add r9,rax; adc r10,rdx; adc r11,0x0; xor r12,r12; mov rax, [rsp+(3*32)]; mul QWORD PTR [rsp+(5*32)+0x10]; add r10,rax; adc r11,rdx; adc r12,r12; mov rax, [rsp+(3*32)+0x8]; mul QWORD PTR [rsp+(5*32)+0x8]; add r10,rax; adc r11,rdx; adc r12,0x0; mov rax, [rsp+(3*32)+0x10]; mul QWORD PTR [rsp+(5*32)]; add r10,rax; adc r11,rdx; adc r12,0x0; xor r13,r13; mov rax, [rsp+(3*32)]; mul QWORD PTR [rsp+(5*32)+0x18]; add r11,rax; adc r12,rdx; adc r13,r13; mov rax, [rsp+(3*32)+0x8]; mul QWORD PTR [rsp+(5*32)+0x10]; add r11,rax; adc r12,rdx; adc r13,0x0; mov rax, [rsp+(3*32)+0x10]; mul QWORD PTR [rsp+(5*32)+0x8]; add r11,rax; adc r12,rdx; adc r13,0x0; mov rax, [rsp+(3*32)+0x18]; mul QWORD PTR [rsp+(5*32)]; add r11,rax; adc r12,rdx; adc r13,0x0; xor r14,r14; mov rax, [rsp+(3*32)+0x8]; mul QWORD PTR [rsp+(5*32)+0x18]; add r12,rax; adc r13,rdx; adc r14,r14; mov rax, [rsp+(3*32)+0x10]; mul QWORD PTR [rsp+(5*32)+0x10]; add r12,rax; adc r13,rdx; adc r14,0x0; mov rax, [rsp+(3*32)+0x18]; mul QWORD PTR [rsp+(5*32)+0x8]; add r12,rax; adc r13,rdx; adc r14,0x0; xor r15,r15; mov rax, [rsp+(3*32)+0x10]; mul QWORD PTR [rsp+(5*32)+0x18]; add r13,rax; adc r14,rdx; adc r15,r15; mov rax, [rsp+(3*32)+0x18]; mul QWORD PTR [rsp+(5*32)+0x10]; add r13,rax; adc r14,rdx; adc r15,0x0; mov rax, [rsp+(3*32)+0x18]; mul QWORD PTR [rsp+(5*32)+0x18]; add r14,rax; adc r15,rdx; mov ebx,0x26; mov rax,r12; mul rbx; add r8,rax; adc r9,rdx; sbb rcx,rcx; mov rax,r13; mul rbx; sub rdx,rcx; add r9,rax; adc r10,rdx; sbb rcx,rcx; mov rax,r14; mul rbx; sub rdx,rcx; add r10,rax; adc r11,rdx; sbb rcx,rcx; mov rax,r15; mul rbx; sub rdx,rcx; xor rcx,rcx; add r11,rax; mov r12,rdx; adc r12,rcx; shld r12,r11,0x1; btr r11, 0x3f; mov edx, 0x13; imul rdx, r12; add r8, rdx; adc r9, rcx; adc r10, rcx; adc r11, rcx; mov [rdi+32], r8; mov [rdi+32 +0x8], r9; mov [rdi+32 +0x10], r10; mov [rdi+32 +0x18], r11
        mov rax, [rsp+(1*32)]; mul QWORD PTR [rsp+(3*32)]; mov r8,rax; mov r9,rdx; xor r10,r10; xor r11,r11; mov rax, [rsp+(1*32)]; mul QWORD PTR [rsp+(3*32)+0x8]; add r9,rax; adc r10,rdx; mov rax, [rsp+(1*32)+0x8]; mul QWORD PTR [rsp+(3*32)]; add r9,rax; adc r10,rdx; adc r11,0x0; xor r12,r12; mov rax, [rsp+(1*32)]; mul QWORD PTR [rsp+(3*32)+0x10]; add r10,rax; adc r11,rdx; adc r12,r12; mov rax, [rsp+(1*32)+0x8]; mul QWORD PTR [rsp+(3*32)+0x8]; add r10,rax; adc r11,rdx; adc r12,0x0; mov rax, [rsp+(1*32)+0x10]; mul QWORD PTR [rsp+(3*32)]; add r10,rax; adc r11,rdx; adc r12,0x0; xor r13,r13; mov rax, [rsp+(1*32)]; mul QWORD PTR [rsp+(3*32)+0x18]; add r11,rax; adc r12,rdx; adc r13,r13; mov rax, [rsp+(1*32)+0x8]; mul QWORD PTR [rsp+(3*32)+0x10]; add r11,rax; adc r12,rdx; adc r13,0x0; mov rax, [rsp+(1*32)+0x10]; mul QWORD PTR [rsp+(3*32)+0x8]; add r11,rax; adc r12,rdx; adc r13,0x0; mov rax, [rsp+(1*32)+0x18]; mul QWORD PTR [rsp+(3*32)]; add r11,rax; adc r12,rdx; adc r13,0x0; xor r14,r14; mov rax, [rsp+(1*32)+0x8]; mul QWORD PTR [rsp+(3*32)+0x18]; add r12,rax; adc r13,rdx; adc r14,r14; mov rax, [rsp+(1*32)+0x10]; mul QWORD PTR [rsp+(3*32)+0x10]; add r12,rax; adc r13,rdx; adc r14,0x0; mov rax, [rsp+(1*32)+0x18]; mul QWORD PTR [rsp+(3*32)+0x8]; add r12,rax; adc r13,rdx; adc r14,0x0; xor r15,r15; mov rax, [rsp+(1*32)+0x10]; mul QWORD PTR [rsp+(3*32)+0x18]; add r13,rax; adc r14,rdx; adc r15,r15; mov rax, [rsp+(1*32)+0x18]; mul QWORD PTR [rsp+(3*32)+0x10]; add r13,rax; adc r14,rdx; adc r15,0x0; mov rax, [rsp+(1*32)+0x18]; mul QWORD PTR [rsp+(3*32)+0x18]; add r14,rax; adc r15,rdx; mov ebx,0x26; mov rax,r12; mul rbx; add r8,rax; adc r9,rdx; sbb rcx,rcx; mov rax,r13; mul rbx; sub rdx,rcx; add r9,rax; adc r10,rdx; sbb rcx,rcx; mov rax,r14; mul rbx; sub rdx,rcx; add r10,rax; adc r11,rdx; sbb rcx,rcx; mov rax,r15; mul rbx; sub rdx,rcx; xor rcx,rcx; add r11,rax; mov r12,rdx; adc r12,rcx; shld r12,r11,0x1; btr r11, 0x3f; mov edx, 0x13; imul rdx, r12; add r8, rdx; adc r9, rcx; adc r10, rcx; adc r11, rcx; mov [rdi+(2*32)], r8; mov [rdi+(2*32)+0x8], r9; mov [rdi+(2*32)+0x10], r10; mov [rdi+(2*32)+0x18], r11
        add rsp, 6*32 ; .cfi_adjust_cfa_offset -6*32
        ret ; .cfi_endproc
.size Ledwards25519_scalarmuldouble_alt_epadd, .-Ledwards25519_scalarmuldouble_alt_epadd
.type Ledwards25519_scalarmuldouble_alt_pepadd, %function
Ledwards25519_scalarmuldouble_alt_pepadd:
        .cfi_startproc
        sub rsp, 6*32 ; .cfi_adjust_cfa_offset 6*32
        mov r8, [rsi+(2*32)]; xor ecx, ecx; add r8, r8; mov r9, [rsi+(2*32)+0x8]; adc r9, r9; mov r10, [rsi+(2*32)+0x10]; adc r10, r10; mov r11, [rsi+(2*32)+0x18]; adc r11, r11; mov eax, 38; cmovnc rax, rcx; add r8, rax; adc r9, rcx; adc r10, rcx; adc r11, rcx; mov [rsp+(0*32)], r8; mov [rsp+(0*32)+0x8], r9; mov [rsp+(0*32)+0x10], r10; mov [rsp+(0*32)+0x18], r11;
        mov r8, [rsi+32]; xor ebx, ebx; sub r8, [rsi+0]; mov r9, [rsi+32 +8]; sbb r9, [rsi+0 +8]; mov ecx, 38; mov r10, [rsi+32 +16]; sbb r10, [rsi+0 +16]; mov rax, [rsi+32 +24]; sbb rax, [rsi+0 +24]; cmovnc rcx, rbx; sub r8, rcx; sbb r9, rbx; sbb r10, rbx; sbb rax, rbx; mov [rsp+(1*32)], r8; mov [rsp+(1*32)+8], r9; mov [rsp+(1*32)+16], r10; mov [rsp+(1*32)+24], rax;
        mov r8, [rsi+32]; xor ecx, ecx; add r8, [rsi+0]; mov r9, [rsi+32 +0x8]; adc r9, [rsi+0 +0x8]; mov r10, [rsi+32 +0x10]; adc r10, [rsi+0 +0x10]; mov r11, [rsi+32 +0x18]; adc r11, [rsi+0 +0x18]; mov eax, 38; cmovnc rax, rcx; add r8, rax; adc r9, rcx; adc r10, rcx; adc r11, rcx; mov [rsp+(2*32)], r8; mov [rsp+(2*32)+0x8], r9; mov [rsp+(2*32)+0x10], r10; mov [rsp+(2*32)+0x18], r11;
        mov rax, [rsi+(3*32)]; mul QWORD PTR [rbp+(2*32)]; mov r8,rax; mov r9,rdx; xor r10,r10; xor r11,r11; mov rax, [rsi+(3*32)]; mul QWORD PTR [rbp+(2*32)+0x8]; add r9,rax; adc r10,rdx; mov rax, [rsi+(3*32)+0x8]; mul QWORD PTR [rbp+(2*32)]; add r9,rax; adc r10,rdx; adc r11,0x0; xor r12,r12; mov rax, [rsi+(3*32)]; mul QWORD PTR [rbp+(2*32)+0x10]; add r10,rax; adc r11,rdx; adc r12,r12; mov rax, [rsi+(3*32)+0x8]; mul QWORD PTR [rbp+(2*32)+0x8]; add r10,rax; adc r11,rdx; adc r12,0x0; mov rax, [rsi+(3*32)+0x10]; mul QWORD PTR [rbp+(2*32)]; add r10,rax; adc r11,rdx; adc r12,0x0; xor r13,r13; mov rax, [rsi+(3*32)]; mul QWORD PTR [rbp+(2*32)+0x18]; add r11,rax; adc r12,rdx; adc r13,r13; mov rax, [rsi+(3*32)+0x8]; mul QWORD PTR [rbp+(2*32)+0x10]; add r11,rax; adc r12,rdx; adc r13,0x0; mov rax, [rsi+(3*32)+0x10]; mul QWORD PTR [rbp+(2*32)+0x8]; add r11,rax; adc r12,rdx; adc r13,0x0; mov rax, [rsi+(3*32)+0x18]; mul QWORD PTR [rbp+(2*32)]; add r11,rax; adc r12,rdx; adc r13,0x0; xor r14,r14; mov rax, [rsi+(3*32)+0x8]; mul QWORD PTR [rbp+(2*32)+0x18]; add r12,rax; adc r13,rdx; adc r14,r14; mov rax, [rsi+(3*32)+0x10]; mul QWORD PTR [rbp+(2*32)+0x10]; add r12,rax; adc r13,rdx; adc r14,0x0; mov rax, [rsi+(3*32)+0x18]; mul QWORD PTR [rbp+(2*32)+0x8]; add r12,rax; adc r13,rdx; adc r14,0x0; xor r15,r15; mov rax, [rsi+(3*32)+0x10]; mul QWORD PTR [rbp+(2*32)+0x18]; add r13,rax; adc r14,rdx; adc r15,r15; mov rax, [rsi+(3*32)+0x18]; mul QWORD PTR [rbp+(2*32)+0x10]; add r13,rax; adc r14,rdx; adc r15,0x0; mov rax, [rsi+(3*32)+0x18]; mul QWORD PTR [rbp+(2*32)+0x18]; add r14,rax; adc r15,rdx; mov ebx,0x26; mov rax,r12; mul rbx; add r8,rax; adc r9,rdx; sbb rcx,rcx; mov rax,r13; mul rbx; sub rdx,rcx; add r9,rax; adc r10,rdx; sbb rcx,rcx; mov rax,r14; mul rbx; sub rdx,rcx; add r10,rax; adc r11,rdx; sbb rcx,rcx; mov rax,r15; mul rbx; sub rdx,rcx; xor rcx,rcx; add r11,rax; mov r12,rdx; adc r12,rcx; shld r12,r11,0x1; btr r11, 0x3f; mov edx, 0x13; imul rdx, r12; add r8, rdx; adc r9, rcx; adc r10, rcx; adc r11, rcx; mov [rsp+(3*32)], r8; mov [rsp+(3*32)+0x8], r9; mov [rsp+(3*32)+0x10], r10; mov [rsp+(3*32)+0x18], r11;
        mov rax, [rsp+(1*32)]; mul QWORD PTR [rbp+0]; mov r8,rax; mov r9,rdx; xor r10,r10; xor r11,r11; mov rax, [rsp+(1*32)]; mul QWORD PTR [rbp+0 +0x8]; add r9,rax; adc r10,rdx; mov rax, [rsp+(1*32)+0x8]; mul QWORD PTR [rbp+0]; add r9,rax; adc r10,rdx; adc r11,0x0; xor r12,r12; mov rax, [rsp+(1*32)]; mul QWORD PTR [rbp+0 +0x10]; add r10,rax; adc r11,rdx; adc r12,r12; mov rax, [rsp+(1*32)+0x8]; mul QWORD PTR [rbp+0 +0x8]; add r10,rax; adc r11,rdx; adc r12,0x0; mov rax, [rsp+(1*32)+0x10]; mul QWORD PTR [rbp+0]; add r10,rax; adc r11,rdx; adc r12,0x0; xor r13,r13; mov rax, [rsp+(1*32)]; mul QWORD PTR [rbp+0 +0x18]; add r11,rax; adc r12,rdx; adc r13,r13; mov rax, [rsp+(1*32)+0x8]; mul QWORD PTR [rbp+0 +0x10]; add r11,rax; adc r12,rdx; adc r13,0x0; mov rax, [rsp+(1*32)+0x10]; mul QWORD PTR [rbp+0 +0x8]; add r11,rax; adc r12,rdx; adc r13,0x0; mov rax, [rsp+(1*32)+0x18]; mul QWORD PTR [rbp+0]; add r11,rax; adc r12,rdx; adc r13,0x0; xor r14,r14; mov rax, [rsp+(1*32)+0x8]; mul QWORD PTR [rbp+0 +0x18]; add r12,rax; adc r13,rdx; adc r14,r14; mov rax, [rsp+(1*32)+0x10]; mul QWORD PTR [rbp+0 +0x10]; add r12,rax; adc r13,rdx; adc r14,0x0; mov rax, [rsp+(1*32)+0x18]; mul QWORD PTR [rbp+0 +0x8]; add r12,rax; adc r13,rdx; adc r14,0x0; xor r15,r15; mov rax, [rsp+(1*32)+0x10]; mul QWORD PTR [rbp+0 +0x18]; add r13,rax; adc r14,rdx; adc r15,r15; mov rax, [rsp+(1*32)+0x18]; mul QWORD PTR [rbp+0 +0x10]; add r13,rax; adc r14,rdx; adc r15,0x0; mov rax, [rsp+(1*32)+0x18]; mul QWORD PTR [rbp+0 +0x18]; add r14,rax; adc r15,rdx; mov ebx,0x26; mov rax,r12; mul rbx; add r8,rax; adc r9,rdx; sbb rcx,rcx; mov rax,r13; mul rbx; sub rdx,rcx; add r9,rax; adc r10,rdx; sbb rcx,rcx; mov rax,r14; mul rbx; sub rdx,rcx; add r10,rax; adc r11,rdx; sbb rcx,rcx; mov rax,r15; mul rbx; sub rdx,rcx; xor rcx,rcx; add r11,rax; mov r12,rdx; adc r12,rcx; shld r12,r11,0x1; btr r11, 0x3f; mov edx, 0x13; imul rdx, r12; add r8, rdx; adc r9, rcx; adc r10, rcx; adc r11, rcx; mov [rsp+(1*32)], r8; mov [rsp+(1*32)+0x8], r9; mov [rsp+(1*32)+0x10], r10; mov [rsp+(1*32)+0x18], r11;
        mov rax, [rsp+(2*32)]; mul QWORD PTR [rbp+32]; mov r8,rax; mov r9,rdx; xor r10,r10; xor r11,r11; mov rax, [rsp+(2*32)]; mul QWORD PTR [rbp+32 +0x8]; add r9,rax; adc r10,rdx; mov rax, [rsp+(2*32)+0x8]; mul QWORD PTR [rbp+32]; add r9,rax; adc r10,rdx; adc r11,0x0; xor r12,r12; mov rax, [rsp+(2*32)]; mul QWORD PTR [rbp+32 +0x10]; add r10,rax; adc r11,rdx; adc r12,r12; mov rax, [rsp+(2*32)+0x8]; mul QWORD PTR [rbp+32 +0x8]; add r10,rax; adc r11,rdx; adc r12,0x0; mov rax, [rsp+(2*32)+0x10]; mul QWORD PTR [rbp+32]; add r10,rax; adc r11,rdx; adc r12,0x0; xor r13,r13; mov rax, [rsp+(2*32)]; mul QWORD PTR [rbp+32 +0x18]; add r11,rax; adc r12,rdx; adc r13,r13; mov rax, [rsp+(2*32)+0x8]; mul QWORD PTR [rbp+32 +0x10]; add r11,rax; adc r12,rdx; adc r13,0x0; mov rax, [rsp+(2*32)+0x10]; mul QWORD PTR [rbp+32 +0x8]; add r11,rax; adc r12,rdx; adc r13,0x0; mov rax, [rsp+(2*32)+0x18]; mul QWORD PTR [rbp+32]; add r11,rax; adc r12,rdx; adc r13,0x0; xor r14,r14; mov rax, [rsp+(2*32)+0x8]; mul QWORD PTR [rbp+32 +0x18]; add r12,rax; adc r13,rdx; adc r14,r14; mov rax, [rsp+(2*32)+0x10]; mul QWORD PTR [rbp+32 +0x10]; add r12,rax; adc r13,rdx; adc r14,0x0; mov rax, [rsp+(2*32)+0x18]; mul QWORD PTR [rbp+32 +0x8]; add r12,rax; adc r13,rdx; adc r14,0x0; xor r15,r15; mov rax, [rsp+(2*32)+0x10]; mul QWORD PTR [rbp+32 +0x18]; add r13,rax; adc r14,rdx; adc r15,r15; mov rax, [rsp+(2*32)+0x18]; mul QWORD PTR [rbp+32 +0x10]; add r13,rax; adc r14,rdx; adc r15,0x0; mov rax, [rsp+(2*32)+0x18]; mul QWORD PTR [rbp+32 +0x18]; add r14,rax; adc r15,rdx; mov ebx,0x26; mov rax,r12; mul rbx; add r8,rax; adc r9,rdx; sbb rcx,rcx; mov rax,r13; mul rbx; sub rdx,rcx; add r9,rax; adc r10,rdx; sbb rcx,rcx; mov rax,r14; mul rbx; sub rdx,rcx; add r10,rax; adc r11,rdx; sbb rcx,rcx; mov rax,r15; mul rbx; sub rdx,rcx; xor rcx,rcx; add r11,rax; mov r12,rdx; adc r12,rcx; shld r12,r11,0x1; btr r11, 0x3f; mov edx, 0x13; imul rdx, r12; add r8, rdx; adc r9, rcx; adc r10, rcx; adc r11, rcx; mov [rsp+(2*32)], r8; mov [rsp+(2*32)+0x8], r9; mov [rsp+(2*32)+0x10], r10; mov [rsp+(2*32)+0x18], r11;
        mov r8, [rsp+(0*32)]; xor ebx, ebx; sub r8, [rsp+(3*32)]; mov r9, [rsp+(0*32)+8]; sbb r9, [rsp+(3*32)+8]; mov ecx, 38; mov r10, [rsp+(0*32)+16]; sbb r10, [rsp+(3*32)+16]; mov rax, [rsp+(0*32)+24]; sbb rax, [rsp+(3*32)+24]; cmovnc rcx, rbx; sub r8, rcx; sbb r9, rbx; sbb r10, rbx; sbb rax, rbx; mov [rsp+(4*32)], r8; mov [rsp+(4*32)+8], r9; mov [rsp+(4*32)+16], r10; mov [rsp+(4*32)+24], rax;
        mov r8, [rsp+(0*32)]; xor ecx, ecx; add r8, [rsp+(3*32)]; mov r9, [rsp+(0*32)+0x8]; adc r9, [rsp+(3*32)+0x8]; mov r10, [rsp+(0*32)+0x10]; adc r10, [rsp+(3*32)+0x10]; mov r11, [rsp+(0*32)+0x18]; adc r11, [rsp+(3*32)+0x18]; mov eax, 38; cmovnc rax, rcx; add r8, rax; adc r9, rcx; adc r10, rcx; adc r11, rcx; mov [rsp+(0*32)], r8; mov [rsp+(0*32)+0x8], r9; mov [rsp+(0*32)+0x10], r10; mov [rsp+(0*32)+0x18], r11;
        mov r8, [rsp+(2*32)]; xor ebx, ebx; sub r8, [rsp+(1*32)]; mov r9, [rsp+(2*32)+8]; sbb r9, [rsp+(1*32)+8]; mov ecx, 38; mov r10, [rsp+(2*32)+16]; sbb r10, [rsp+(1*32)+16]; mov rax, [rsp+(2*32)+24]; sbb rax, [rsp+(1*32)+24]; cmovnc rcx, rbx; sub r8, rcx; sbb r9, rbx; sbb r10, rbx; sbb rax, rbx; mov [rsp+(5*32)], r8; mov [rsp+(5*32)+8], r9; mov [rsp+(5*32)+16], r10; mov [rsp+(5*32)+24], rax;
        mov r8, [rsp+(2*32)]; xor ecx, ecx; add r8, [rsp+(1*32)]; mov r9, [rsp+(2*32)+0x8]; adc r9, [rsp+(1*32)+0x8]; mov r10, [rsp+(2*32)+0x10]; adc r10, [rsp+(1*32)+0x10]; mov r11, [rsp+(2*32)+0x18]; adc r11, [rsp+(1*32)+0x18]; mov eax, 38; cmovnc rax, rcx; add r8, rax; adc r9, rcx; adc r10, rcx; adc r11, rcx; mov [rsp+(1*32)], r8; mov [rsp+(1*32)+0x8], r9; mov [rsp+(1*32)+0x10], r10; mov [rsp+(1*32)+0x18], r11;
        mov rax, [rsp+(4*32)]; mul QWORD PTR [rsp+(0*32)]; mov r8,rax; mov r9,rdx; xor r10,r10; xor r11,r11; mov rax, [rsp+(4*32)]; mul QWORD PTR [rsp+(0*32)+0x8]; add r9,rax; adc r10,rdx; mov rax, [rsp+(4*32)+0x8]; mul QWORD PTR [rsp+(0*32)]; add r9,rax; adc r10,rdx; adc r11,0x0; xor r12,r12; mov rax, [rsp+(4*32)]; mul QWORD PTR [rsp+(0*32)+0x10]; add r10,rax; adc r11,rdx; adc r12,r12; mov rax, [rsp+(4*32)+0x8]; mul QWORD PTR [rsp+(0*32)+0x8]; add r10,rax; adc r11,rdx; adc r12,0x0; mov rax, [rsp+(4*32)+0x10]; mul QWORD PTR [rsp+(0*32)]; add r10,rax; adc r11,rdx; adc r12,0x0; xor r13,r13; mov rax, [rsp+(4*32)]; mul QWORD PTR [rsp+(0*32)+0x18]; add r11,rax; adc r12,rdx; adc r13,r13; mov rax, [rsp+(4*32)+0x8]; mul QWORD PTR [rsp+(0*32)+0x10]; add r11,rax; adc r12,rdx; adc r13,0x0; mov rax, [rsp+(4*32)+0x10]; mul QWORD PTR [rsp+(0*32)+0x8]; add r11,rax; adc r12,rdx; adc r13,0x0; mov rax, [rsp+(4*32)+0x18]; mul QWORD PTR [rsp+(0*32)]; add r11,rax; adc r12,rdx; adc r13,0x0; xor r14,r14; mov rax, [rsp+(4*32)+0x8]; mul QWORD PTR [rsp+(0*32)+0x18]; add r12,rax; adc r13,rdx; adc r14,r14; mov rax, [rsp+(4*32)+0x10]; mul QWORD PTR [rsp+(0*32)+0x10]; add r12,rax; adc r13,rdx; adc r14,0x0; mov rax, [rsp+(4*32)+0x18]; mul QWORD PTR [rsp+(0*32)+0x8]; add r12,rax; adc r13,rdx; adc r14,0x0; xor r15,r15; mov rax, [rsp+(4*32)+0x10]; mul QWORD PTR [rsp+(0*32)+0x18]; add r13,rax; adc r14,rdx; adc r15,r15; mov rax, [rsp+(4*32)+0x18]; mul QWORD PTR [rsp+(0*32)+0x10]; add r13,rax; adc r14,rdx; adc r15,0x0; mov rax, [rsp+(4*32)+0x18]; mul QWORD PTR [rsp+(0*32)+0x18]; add r14,rax; adc r15,rdx; mov ebx,0x26; mov rax,r12; mul rbx; add r8,rax; adc r9,rdx; sbb rcx,rcx; mov rax,r13; mul rbx; sub rdx,rcx; add r9,rax; adc r10,rdx; sbb rcx,rcx; mov rax,r14; mul rbx; sub rdx,rcx; add r10,rax; adc r11,rdx; sbb rcx,rcx; mov rax,r15; mul rbx; sub rdx,rcx; xor rcx,rcx; add r11,rax; mov r12,rdx; adc r12,rcx; shld r12,r11,0x1; btr r11, 0x3f; mov edx, 0x13; imul rdx, r12; add r8, rdx; adc r9, rcx; adc r10, rcx; adc r11, rcx; mov [rdi+(2*32)], r8; mov [rdi+(2*32)+0x8], r9; mov [rdi+(2*32)+0x10], r10; mov [rdi+(2*32)+0x18], r11;
        mov rax, [rsp+(5*32)]; mul QWORD PTR [rsp+(4*32)]; mov r8,rax; mov r9,rdx; xor r10,r10; xor r11,r11; mov rax, [rsp+(5*32)]; mul QWORD PTR [rsp+(4*32)+0x8]; add r9,rax; adc r10,rdx; mov rax, [rsp+(5*32)+0x8]; mul QWORD PTR [rsp+(4*32)]; add r9,rax; adc r10,rdx; adc r11,0x0; xor r12,r12; mov rax, [rsp+(5*32)]; mul QWORD PTR [rsp+(4*32)+0x10]; add r10,rax; adc r11,rdx; adc r12,r12; mov rax, [rsp+(5*32)+0x8]; mul QWORD PTR [rsp+(4*32)+0x8]; add r10,rax; adc r11,rdx; adc r12,0x0; mov rax, [rsp+(5*32)+0x10]; mul QWORD PTR [rsp+(4*32)]; add r10,rax; adc r11,rdx; adc r12,0x0; xor r13,r13; mov rax, [rsp+(5*32)]; mul QWORD PTR [rsp+(4*32)+0x18]; add r11,rax; adc r12,rdx; adc r13,r13; mov rax, [rsp+(5*32)+0x8]; mul QWORD PTR [rsp+(4*32)+0x10]; add r11,rax; adc r12,rdx; adc r13,0x0; mov rax, [rsp+(5*32)+0x10]; mul QWORD PTR [rsp+(4*32)+0x8]; add r11,rax; adc r12,rdx; adc r13,0x0; mov rax, [rsp+(5*32)+0x18]; mul QWORD PTR [rsp+(4*32)]; add r11,rax; adc r12,rdx; adc r13,0x0; xor r14,r14; mov rax, [rsp+(5*32)+0x8]; mul QWORD PTR [rsp+(4*32)+0x18]; add r12,rax; adc r13,rdx; adc r14,r14; mov rax, [rsp+(5*32)+0x10]; mul QWORD PTR [rsp+(4*32)+0x10]; add r12,rax; adc r13,rdx; adc r14,0x0; mov rax, [rsp+(5*32)+0x18]; mul QWORD PTR [rsp+(4*32)+0x8]; add r12,rax; adc r13,rdx; adc r14,0x0; xor r15,r15; mov rax, [rsp+(5*32)+0x10]; mul QWORD PTR [rsp+(4*32)+0x18]; add r13,rax; adc r14,rdx; adc r15,r15; mov rax, [rsp+(5*32)+0x18]; mul QWORD PTR [rsp+(4*32)+0x10]; add r13,rax; adc r14,rdx; adc r15,0x0; mov rax, [rsp+(5*32)+0x18]; mul QWORD PTR [rsp+(4*32)+0x18]; add r14,rax; adc r15,rdx; mov ebx,0x26; mov rax,r12; mul rbx; add r8,rax; adc r9,rdx; sbb rcx,rcx; mov rax,r13; mul rbx; sub rdx,rcx; add r9,rax; adc r10,rdx; sbb rcx,rcx; mov rax,r14; mul rbx; sub rdx,rcx; add r10,rax; adc r11,rdx; sbb rcx,rcx; mov rax,r15; mul rbx; sub rdx,rcx; xor rcx,rcx; add r11,rax; mov r12,rdx; adc r12,rcx; shld r12,r11,0x1; btr r11, 0x3f; mov edx, 0x13; imul rdx, r12; add r8, rdx; adc r9, rcx; adc r10, rcx; adc r11, rcx; mov [rdi+0], r8; mov [rdi+0 +0x8], r9; mov [rdi+0 +0x10], r10; mov [rdi+0 +0x18], r11;
        mov rax, [rsp+(0*32)]; mul QWORD PTR [rsp+(1*32)]; mov r8,rax; mov r9,rdx; xor r10,r10; xor r11,r11; mov rax, [rsp+(0*32)]; mul QWORD PTR [rsp+(1*32)+0x8]; add r9,rax; adc r10,rdx; mov rax, [rsp+(0*32)+0x8]; mul QWORD PTR [rsp+(1*32)]; add r9,rax; adc r10,rdx; adc r11,0x0; xor r12,r12; mov rax, [rsp+(0*32)]; mul QWORD PTR [rsp+(1*32)+0x10]; add r10,rax; adc r11,rdx; adc r12,r12; mov rax, [rsp+(0*32)+0x8]; mul QWORD PTR [rsp+(1*32)+0x8]; add r10,rax; adc r11,rdx; adc r12,0x0; mov rax, [rsp+(0*32)+0x10]; mul QWORD PTR [rsp+(1*32)]; add r10,rax; adc r11,rdx; adc r12,0x0; xor r13,r13; mov rax, [rsp+(0*32)]; mul QWORD PTR [rsp+(1*32)+0x18]; add r11,rax; adc r12,rdx; adc r13,r13; mov rax, [rsp+(0*32)+0x8]; mul QWORD PTR [rsp+(1*32)+0x10]; add r11,rax; adc r12,rdx; adc r13,0x0; mov rax, [rsp+(0*32)+0x10]; mul QWORD PTR [rsp+(1*32)+0x8]; add r11,rax; adc r12,rdx; adc r13,0x0; mov rax, [rsp+(0*32)+0x18]; mul QWORD PTR [rsp+(1*32)]; add r11,rax; adc r12,rdx; adc r13,0x0; xor r14,r14; mov rax, [rsp+(0*32)+0x8]; mul QWORD PTR [rsp+(1*32)+0x18]; add r12,rax; adc r13,rdx; adc r14,r14; mov rax, [rsp+(0*32)+0x10]; mul QWORD PTR [rsp+(1*32)+0x10]; add r12,rax; adc r13,rdx; adc r14,0x0; mov rax, [rsp+(0*32)+0x18]; mul QWORD PTR [rsp+(1*32)+0x8]; add r12,rax; adc r13,rdx; adc r14,0x0; xor r15,r15; mov rax, [rsp+(0*32)+0x10]; mul QWORD PTR [rsp+(1*32)+0x18]; add r13,rax; adc r14,rdx; adc r15,r15; mov rax, [rsp+(0*32)+0x18]; mul QWORD PTR [rsp+(1*32)+0x10]; add r13,rax; adc r14,rdx; adc r15,0x0; mov rax, [rsp+(0*32)+0x18]; mul QWORD PTR [rsp+(1*32)+0x18]; add r14,rax; adc r15,rdx; mov ebx,0x26; mov rax,r12; mul rbx; add r8,rax; adc r9,rdx; sbb rcx,rcx; mov rax,r13; mul rbx; sub rdx,rcx; add r9,rax; adc r10,rdx; sbb rcx,rcx; mov rax,r14; mul rbx; sub rdx,rcx; add r10,rax; adc r11,rdx; sbb rcx,rcx; mov rax,r15; mul rbx; sub rdx,rcx; xor rcx,rcx; add r11,rax; mov r12,rdx; adc r12,rcx; shld r12,r11,0x1; btr r11, 0x3f; mov edx, 0x13; imul rdx, r12; add r8, rdx; adc r9, rcx; adc r10, rcx; adc r11, rcx; mov [rdi+32], r8; mov [rdi+32 +0x8], r9; mov [rdi+32 +0x10], r10; mov [rdi+32 +0x18], r11;
        mov rax, [rsp+(5*32)]; mul QWORD PTR [rsp+(1*32)]; mov r8,rax; mov r9,rdx; xor r10,r10; xor r11,r11; mov rax, [rsp+(5*32)]; mul QWORD PTR [rsp+(1*32)+0x8]; add r9,rax; adc r10,rdx; mov rax, [rsp+(5*32)+0x8]; mul QWORD PTR [rsp+(1*32)]; add r9,rax; adc r10,rdx; adc r11,0x0; xor r12,r12; mov rax, [rsp+(5*32)]; mul QWORD PTR [rsp+(1*32)+0x10]; add r10,rax; adc r11,rdx; adc r12,r12; mov rax, [rsp+(5*32)+0x8]; mul QWORD PTR [rsp+(1*32)+0x8]; add r10,rax; adc r11,rdx; adc r12,0x0; mov rax, [rsp+(5*32)+0x10]; mul QWORD PTR [rsp+(1*32)]; add r10,rax; adc r11,rdx; adc r12,0x0; xor r13,r13; mov rax, [rsp+(5*32)]; mul QWORD PTR [rsp+(1*32)+0x18]; add r11,rax; adc r12,rdx; adc r13,r13; mov rax, [rsp+(5*32)+0x8]; mul QWORD PTR [rsp+(1*32)+0x10]; add r11,rax; adc r12,rdx; adc r13,0x0; mov rax, [rsp+(5*32)+0x10]; mul QWORD PTR [rsp+(1*32)+0x8]; add r11,rax; adc r12,rdx; adc r13,0x0; mov rax, [rsp+(5*32)+0x18]; mul QWORD PTR [rsp+(1*32)]; add r11,rax; adc r12,rdx; adc r13,0x0; xor r14,r14; mov rax, [rsp+(5*32)+0x8]; mul QWORD PTR [rsp+(1*32)+0x18]; add r12,rax; adc r13,rdx; adc r14,r14; mov rax, [rsp+(5*32)+0x10]; mul QWORD PTR [rsp+(1*32)+0x10]; add r12,rax; adc r13,rdx; adc r14,0x0; mov rax, [rsp+(5*32)+0x18]; mul QWORD PTR [rsp+(1*32)+0x8]; add r12,rax; adc r13,rdx; adc r14,0x0; xor r15,r15; mov rax, [rsp+(5*32)+0x10]; mul QWORD PTR [rsp+(1*32)+0x18]; add r13,rax; adc r14,rdx; adc r15,r15; mov rax, [rsp+(5*32)+0x18]; mul QWORD PTR [rsp+(1*32)+0x10]; add r13,rax; adc r14,rdx; adc r15,0x0; mov rax, [rsp+(5*32)+0x18]; mul QWORD PTR [rsp+(1*32)+0x18]; add r14,rax; adc r15,rdx; mov ebx,0x26; mov rax,r12; mul rbx; add r8,rax; adc r9,rdx; sbb rcx,rcx; mov rax,r13; mul rbx; sub rdx,rcx; add r9,rax; adc r10,rdx; sbb rcx,rcx; mov rax,r14; mul rbx; sub rdx,rcx; add r10,rax; adc r11,rdx; sbb rcx,rcx; mov rax,r15; mul rbx; sub rdx,rcx; xor rcx,rcx; add r11,rax; mov r12,rdx; adc r12,rcx; shld r12,r11,0x1; btr r11, 0x3f; mov edx, 0x13; imul rdx, r12; add r8, rdx; adc r9, rcx; adc r10, rcx; adc r11, rcx; mov [rdi+(3*32)], r8; mov [rdi+(3*32)+0x8], r9; mov [rdi+(3*32)+0x10], r10; mov [rdi+(3*32)+0x18], r11;
        add rsp, 6*32 ; .cfi_adjust_cfa_offset -6*32
        ret ; .cfi_endproc
.size Ledwards25519_scalarmuldouble_alt_pepadd, .-Ledwards25519_scalarmuldouble_alt_pepadd
.size tachyon_edwards25519_scalarmuldouble_alt, .-tachyon_edwards25519_scalarmuldouble_alt
.section .rodata
.type edwards25519_scalarmuldouble_alt_constant, %object
.size edwards25519_scalarmuldouble_alt_constant, 768
edwards25519_scalarmuldouble_alt_constant:
        .quad 0x9d103905d740913e
        .quad 0xfd399f05d140beb3
        .quad 0xa5c18434688f8a09
        .quad 0x44fd2f9298f81267
        .quad 0x2fbc93c6f58c3b85
        .quad 0xcf932dc6fb8c0e19
        .quad 0x270b4898643d42c2
        .quad 0x07cf9d3a33d4ba65
        .quad 0xabc91205877aaa68
        .quad 0x26d9e823ccaac49e
        .quad 0x5a1b7dcbdd43598c
        .quad 0x6f117b689f0c65a8
        .quad 0x8a99a56042b4d5a8
        .quad 0x8f2b810c4e60acf6
        .quad 0xe09e236bb16e37aa
        .quad 0x6bb595a669c92555
        .quad 0x9224e7fc933c71d7
        .quad 0x9f469d967a0ff5b5
        .quad 0x5aa69a65e1d60702
        .quad 0x590c063fa87d2e2e
        .quad 0x43faa8b3a59b7a5f
        .quad 0x36c16bdd5d9acf78
        .quad 0x500fa0840b3d6a31
        .quad 0x701af5b13ea50b73
        .quad 0x56611fe8a4fcd265
        .quad 0x3bd353fde5c1ba7d
        .quad 0x8131f31a214bd6bd
        .quad 0x2ab91587555bda62
        .quad 0xaf25b0a84cee9730
        .quad 0x025a8430e8864b8a
        .quad 0xc11b50029f016732
        .quad 0x7a164e1b9a80f8f4
        .quad 0x14ae933f0dd0d889
        .quad 0x589423221c35da62
        .quad 0xd170e5458cf2db4c
        .quad 0x5a2826af12b9b4c6
        .quad 0x95fe050a056818bf
        .quad 0x327e89715660faa9
        .quad 0xc3e8e3cd06a05073
        .quad 0x27933f4c7445a49a
        .quad 0x287351b98efc099f
        .quad 0x6765c6f47dfd2538
        .quad 0xca348d3dfb0a9265
        .quad 0x680e910321e58727
        .quad 0x5a13fbe9c476ff09
        .quad 0x6e9e39457b5cc172
        .quad 0x5ddbdcf9102b4494
        .quad 0x7f9d0cbf63553e2b
        .quad 0x7f9182c3a447d6ba
        .quad 0xd50014d14b2729b7
        .quad 0xe33cf11cb864a087
        .quad 0x154a7e73eb1b55f3
        .quad 0xa212bc4408a5bb33
        .quad 0x8d5048c3c75eed02
        .quad 0xdd1beb0c5abfec44
        .quad 0x2945ccf146e206eb
        .quad 0xbcbbdbf1812a8285
        .quad 0x270e0807d0bdd1fc
        .quad 0xb41b670b1bbda72d
        .quad 0x43aabe696b3bb69a
        .quad 0x499806b67b7d8ca4
        .quad 0x575be28427d22739
        .quad 0xbb085ce7204553b9
        .quad 0x38b64c41ae417884
        .quad 0x3a0ceeeb77157131
        .quad 0x9b27158900c8af88
        .quad 0x8065b668da59a736
        .quad 0x51e57bb6a2cc38bd
        .quad 0x85ac326702ea4b71
        .quad 0xbe70e00341a1bb01
        .quad 0x53e4a24b083bc144
        .quad 0x10b8e91a9f0d61e3
        .quad 0xba6f2c9aaa3221b1
        .quad 0x6ca021533bba23a7
        .quad 0x9dea764f92192c3a
        .quad 0x1d6edd5d2e5317e0
        .quad 0x6b1a5cd0944ea3bf
        .quad 0x7470353ab39dc0d2
        .quad 0x71b2528228542e49
        .quad 0x461bea69283c927e
        .quad 0xf1836dc801b8b3a2
        .quad 0xb3035f47053ea49a
        .quad 0x529c41ba5877adf3
        .quad 0x7a9fbb1c6a0f90a7
        .quad 0xe2a75dedf39234d9
        .quad 0x963d7680e1b558f9
        .quad 0x2c2741ac6e3c23fb
        .quad 0x3a9024a1320e01c3
        .quad 0x59b7596604dd3e8f
        .quad 0x6cb30377e288702c
        .quad 0xb1339c665ed9c323
        .quad 0x0915e76061bce52f
        .quad 0xe7c1f5d9c9a2911a
        .quad 0xb8a371788bcca7d7
        .quad 0x636412190eb62a32
        .quad 0x26907c5c2ecc4e95
