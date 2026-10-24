# s2n-bignum x86/p384/bignum_montmul_p384.S at 330672965f9ee29eaa27df14c484806d7b8ef0bc, preprocessed by tools/vendor.sh.
# SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT-0
        .globl tachyon_bignum_montmul_p384
        .type tachyon_bignum_montmul_p384, %function
        .hidden tachyon_bignum_montmul_p384
        .text
tachyon_bignum_montmul_p384:
        .cfi_startproc
        .byte 0xf3,0x0f,0x1e,0xfa
        push rbx ; .cfi_adjust_cfa_offset 8 ; .cfi_rel_offset rbx, 0
        push rbp ; .cfi_adjust_cfa_offset 8 ; .cfi_rel_offset rbp, 0
        push r12 ; .cfi_adjust_cfa_offset 8 ; .cfi_rel_offset r12, 0
        push r13 ; .cfi_adjust_cfa_offset 8 ; .cfi_rel_offset r13, 0
        push r14 ; .cfi_adjust_cfa_offset 8 ; .cfi_rel_offset r14, 0
        push r15 ; .cfi_adjust_cfa_offset 8 ; .cfi_rel_offset r15, 0
        mov rcx, rdx
        mov rdx, [rcx]
        xor r15d, r15d
        mulx r9, r8, [rsi]
        mulx r10, rbx, [rsi+8]
        add r9, rbx
        mulx r11, rbx, [rsi+16]
        adc r10, rbx
        mulx r12, rbx, [rsi+24]
        adc r11, rbx
        mulx r13, rbx, [rsi+32]
        adc r12, rbx
        mulx r14, rbx, [rsi+40]
        adc r13, rbx
        adc r14, r15
        mov rdx, r8; shl rdx, 32; add rdx, r8; xor ebp, ebp; mov rax, 0xffffffff00000001; mulx rax, rbx, rax; mov ebx, 0x00000000ffffffff; mulx rbx, r8, rbx; adc rax, r8; adc rbx, rdx; adc ebp, ebp; sub r9, rax; sbb r10, rbx; sbb r11, rbp; sbb r12, 0; sbb r13, 0; sbb rdx, 0; add r14, rdx; adc r15, 0
        mov rdx, [rcx+8]
        xor r8d, r8d
        mulx rbx, rax, [rsi]; adcx r9, rax; adox r10, rbx
        mulx rbx, rax, [rsi+8]; adcx r10, rax; adox r11, rbx
        mulx rbx, rax, [rsi+16]; adcx r11, rax; adox r12, rbx
        mulx rbx, rax, [rsi+24]; adcx r12, rax; adox r13, rbx
        mulx rbx, rax, [rsi+32]; adcx r13, rax; adox r14, rbx
        adox r15, r8
        mulx rbx, rax, [rsi+40]
        adc r14, rax
        adc r15, rbx
        adc r8, r8
        mov rdx, r9; shl rdx, 32; add rdx, r9; xor ebp, ebp; mov rax, 0xffffffff00000001; mulx rax, rbx, rax; mov ebx, 0x00000000ffffffff; mulx rbx, r9, rbx; adc rax, r9; adc rbx, rdx; adc ebp, ebp; sub r10, rax; sbb r11, rbx; sbb r12, rbp; sbb r13, 0; sbb r14, 0; sbb rdx, 0; add r15, rdx; adc r8, 0
        mov rdx, [rcx+16]
        xor r9d, r9d
        mulx rbx, rax, [rsi]; adcx r10, rax; adox r11, rbx
        mulx rbx, rax, [rsi+8]; adcx r11, rax; adox r12, rbx
        mulx rbx, rax, [rsi+16]; adcx r12, rax; adox r13, rbx
        mulx rbx, rax, [rsi+24]; adcx r13, rax; adox r14, rbx
        mulx rbx, rax, [rsi+32]; adcx r14, rax; adox r15, rbx
        adox r8, r9
        mulx rbx, rax, [rsi+40]
        adc r15, rax
        adc r8, rbx
        adc r9, r9
        mov rdx, r10; shl rdx, 32; add rdx, r10; xor ebp, ebp; mov rax, 0xffffffff00000001; mulx rax, rbx, rax; mov ebx, 0x00000000ffffffff; mulx rbx, r10, rbx; adc rax, r10; adc rbx, rdx; adc ebp, ebp; sub r11, rax; sbb r12, rbx; sbb r13, rbp; sbb r14, 0; sbb r15, 0; sbb rdx, 0; add r8, rdx; adc r9, 0
        mov rdx, [rcx+24]
        xor r10d, r10d
        mulx rbx, rax, [rsi]; adcx r11, rax; adox r12, rbx
        mulx rbx, rax, [rsi+8]; adcx r12, rax; adox r13, rbx
        mulx rbx, rax, [rsi+16]; adcx r13, rax; adox r14, rbx
        mulx rbx, rax, [rsi+24]; adcx r14, rax; adox r15, rbx
        mulx rbx, rax, [rsi+32]; adcx r15, rax; adox r8, rbx
        adox r9, r10
        mulx rbx, rax, [rsi+40]
        adc r8, rax
        adc r9, rbx
        adc r10, r10
        mov rdx, r11; shl rdx, 32; add rdx, r11; xor ebp, ebp; mov rax, 0xffffffff00000001; mulx rax, rbx, rax; mov ebx, 0x00000000ffffffff; mulx rbx, r11, rbx; adc rax, r11; adc rbx, rdx; adc ebp, ebp; sub r12, rax; sbb r13, rbx; sbb r14, rbp; sbb r15, 0; sbb r8, 0; sbb rdx, 0; add r9, rdx; adc r10, 0
        mov rdx, [rcx+32]
        xor r11d, r11d
        mulx rbx, rax, [rsi]; adcx r12, rax; adox r13, rbx
        mulx rbx, rax, [rsi+8]; adcx r13, rax; adox r14, rbx
        mulx rbx, rax, [rsi+16]; adcx r14, rax; adox r15, rbx
        mulx rbx, rax, [rsi+24]; adcx r15, rax; adox r8, rbx
        mulx rbx, rax, [rsi+32]; adcx r8, rax; adox r9, rbx
        adox r10, r11
        mulx rbx, rax, [rsi+40]
        adc r9, rax
        adc r10, rbx
        adc r11, r11
        mov rdx, r12; shl rdx, 32; add rdx, r12; xor ebp, ebp; mov rax, 0xffffffff00000001; mulx rax, rbx, rax; mov ebx, 0x00000000ffffffff; mulx rbx, r12, rbx; adc rax, r12; adc rbx, rdx; adc ebp, ebp; sub r13, rax; sbb r14, rbx; sbb r15, rbp; sbb r8, 0; sbb r9, 0; sbb rdx, 0; add r10, rdx; adc r11, 0
        mov rdx, [rcx+40]
        xor r12d, r12d
        mulx rbx, rax, [rsi]; adcx r13, rax; adox r14, rbx
        mulx rbx, rax, [rsi+8]; adcx r14, rax; adox r15, rbx
        mulx rbx, rax, [rsi+16]; adcx r15, rax; adox r8, rbx
        mulx rbx, rax, [rsi+24]; adcx r8, rax; adox r9, rbx
        mulx rbx, rax, [rsi+32]; adcx r9, rax; adox r10, rbx
        adox r11, r12
        mulx rbx, rax, [rsi+40]
        adc r10, rax
        adc r11, rbx
        adc r12, r12
        mov rdx, r13; shl rdx, 32; add rdx, r13; xor ebp, ebp; mov rax, 0xffffffff00000001; mulx rax, rbx, rax; mov ebx, 0x00000000ffffffff; mulx rbx, r13, rbx; adc rax, r13; adc rbx, rdx; adc ebp, ebp; sub r14, rax; sbb r15, rbx; sbb r8, rbp; sbb r9, 0; sbb r10, 0; sbb rdx, 0; add r11, rdx; adc r12, 0
        xor edx, edx
        xor ebp, ebp
        xor r13d, r13d
        mov rax, 0xffffffff00000001
        add rax, r14
        mov ebx, 0x00000000ffffffff
        adc rbx, r15
        mov ecx, 0x0000000000000001
        adc rcx, r8
        adc rdx, r9
        adc rbp, r10
        adc r13, r11
        adc r12, 0
        cmovnz r14, rax
        cmovnz r15, rbx
        cmovnz r8, rcx
        cmovnz r9, rdx
        cmovnz r10, rbp
        cmovnz r11, r13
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
        pop rbp ; .cfi_adjust_cfa_offset -8 ; .cfi_restore rbp
        pop rbx ; .cfi_adjust_cfa_offset -8 ; .cfi_restore rbx
        ret ; .cfi_endproc
.size tachyon_bignum_montmul_p384, .-tachyon_bignum_montmul_p384
