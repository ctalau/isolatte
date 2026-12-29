# System V AMD64. The caller supplies a valid row in edi and a key in esi.
.text
.globl dtd_final
dtd_final:
    mov %edi, %edi  # Clear unspecified high bits of the uint32_t argument.
    lea FLAGS(%rip), %rax
    movzbl (%rax,%rdi), %eax
    ret

.globl dtd_attr
dtd_attr:
    lea ATTR_OFF(%rip), %rax
    lea ATTR(%rip), %r8
    jmp .Llookup

.globl dtd_step
dtd_step:
    lea TRANS_OFF(%rip), %rax
    lea TRANS(%rip), %r8
.Llookup:
    mov %edi, %edi  # Clear unspecified high bits of the uint32_t argument.
    movzwl (%rax,%rdi,2), %ecx
    movzwl 2(%rax,%rdi,2), %edx
.Lsearch:
    # Search [ecx, edx) in sorted pairs of u16 keys and values.
    cmp %edx, %ecx
    jae .Lmiss
    lea (%rcx,%rdx), %eax
    shr %eax
    movzwl (%r8,%rax,4), %r9d
    cmp %esi, %r9d
    je .Lfound
    jb .Lright
    mov %eax, %edx
    jmp .Lsearch
.Lright:
    lea 1(%rax), %ecx
    jmp .Lsearch
.Lfound:
    movzwl 2(%r8,%rax,4), %eax
    ret
.Lmiss:
    mov $65535, %eax
    ret

.section .note.GNU-stack,"",@progbits
.section .rodata
