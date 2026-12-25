/* mf_header_end_sse2: locate the end of an HTTP header block (the blank CRLFCRLF
 * line) with an SSE2 scan.
 *
 * ptrdiff_t mf_header_end_sse2(const char *data, size_t len)
 *   SysV ABI: rdi = data, rsi = len.  MS x64 ABI: rcx, rdx.
 *   Returns the number of bytes through the first CRLFCRLF, or -1.
 *
 * Method: per 16-byte load, CR positions C = pcmpeqb(data, 0x0d) and
 * LF positions L = pcmpeqb(data shifted one byte toward lower addresses,
 * 0x0a), so L bit j is true iff data[j-1] == 0x0a. A CRLF at load offset i
 * needs data[i] == 0x0d and data[i+1] == 0x0a, i.e. C bit i and L bit i+2:
 * M = C & (L >> 2). CRLFCRLF at i needs CRLF at i and i+2: R = M & (M >> 2).
 * Loads advance by 12 bytes so patterns spanning loads are never missed;
 * within one load only match offsets 0..11 are detectable (the CRLF at
 * offset i needs L bits i+2 and i+4 inside the 16-bit mask), and the next
 * load re-covers offsets 12..15 as 0..3. A scalar tail handles len < 16.
 */
#if defined(_WIN32)
    #define MF_DATA_REG %rcx
    #define MF_LEN_REG  %rdx
#else
    #define MF_DATA_REG %rdi
    #define MF_LEN_REG  %rsi
#endif

    .text
    .globl mf_header_end_sse2
    .type mf_header_end_sse2, @function
mf_header_end_sse2:
    mov    MF_LEN_REG, %rax
    cmp    $4, %rax
    jb     .Lnot_found
    mov    MF_DATA_REG, %r8          /* data */
    xor    %r9, %r9                  /* offset */
    mov    MF_LEN_REG, %rcx
    sub    $16, %rcx                 /* last offset a full load fits at */
    js     .Ltail                    /* len < 16: scalar scan */
    movdqa .Lcr_pattern(%rip), %xmm2
    movdqa .Llf_pattern(%rip), %xmm3
.Lloop:
    movdqu (%r8,%r9), %xmm0
    movdqa %xmm0, %xmm1
    pslldq $1, %xmm1                 /* byte k = data[k-1], byte 0 = 0 */
    movdqa %xmm0, %xmm4
    pcmpeqb %xmm2, %xmm4             /* CR positions */
    movdqa %xmm1, %xmm5
    pcmpeqb %xmm3, %xmm5             /* LF positions (shifted) */
    pmovmskb %xmm4, %eax
    pmovmskb %xmm5, %ecx
    shrl   $2, %ecx
    and    %ecx, %eax                /* M: CRLF candidates */
    mov    %eax, %ecx
    shrl   $2, %ecx
    and    %ecx, %eax                /* R: CRLFCRLF candidates */
    test   %eax, %eax
    jnz    .Lfound
    add    $12, %r9
    cmp    %rcx, %r9
    jbe    .Lloop
    /* Scalar tail: the final bytes not covered by a full load. */
.Ltail:
    mov    MF_LEN_REG, %rcx
    sub    $4, %rcx                  /* last start offset with 4 bytes ahead */
    cmp    %rcx, %r9
    ja     .Lnot_found
    cmpb   $13, (%r8,%r9)
    jne    .Ltail_next
    cmpb   $10, 1(%r8,%r9)
    jne    .Ltail_next
    cmpb   $13, 2(%r8,%r9)
    jne    .Ltail_next
    cmpb   $10, 3(%r8,%r9)
    je     .Lfound_tail
.Ltail_next:
    inc    %r9
    jmp    .Ltail
.Lfound:
    bsf    %eax, %eax
    lea    4(%r9,%rax), %rax
    ret
.Lfound_tail:
    lea    4(%r9), %rax
    ret
.Lnot_found:
    mov    $-1, %rax
    ret
    .size mf_header_end_sse2, .-mf_header_end_sse2

    .section .rodata
    .align 16
.Lcr_pattern:
    .fill 16, 1, 13
.Llf_pattern:
    .fill 16, 1, 10

#ifdef __linux__
    .section .note.GNU-stack,"",@progbits
#endif
