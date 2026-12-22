; ---------------------------------------------------------------------------
;  x64 direct-syscall trampoline for NtReadVirtualMemory.
;
;  __fastcall calling convention on x64 (Windows):
;      rcx = ssn        (our first synthetic arg)
;      rdx = process    (NTAPI arg1)
;      r8  = base_addr  (NTAPI arg2)
;      r9  = buffer     (NTAPI arg3)
;      [rsp+28h] = size (NTAPI arg4; after shadow space)
;      [rsp+30h] = bytes_read (NTAPI arg5)
;
;  Standard Windows x64 NTAPI calling convention:
;      r10 = rcx (NTAPI uses r10 to preserve syscall semantics)
;      rcx..r9 = args 1..4
;      [rsp+28h], [rsp+30h] = args 5, 6
;      eax = SSN
;      syscall
;
;  Shift: we must move our (process, base, buffer, size, bytes_read) from
;  (rdx, r8, r9, [rsp+28h], [rsp+30h]) into (rcx, rdx, r8, r9, [rsp+28h]),
;  then put SSN into eax.
; ---------------------------------------------------------------------------

PUBLIC sys_NtReadVirtualMemory_stub

.CODE

sys_NtReadVirtualMemory_stub PROC
    mov     eax, ecx                    ; SSN -> eax
    mov     rcx, rdx                    ; process
    mov     rdx, r8                     ; base_address
    mov     r8,  r9                     ; buffer
    mov     r9,  [rsp + 28h]            ; size
    mov     r10, [rsp + 30h]            ; bytes_read (temp)
    mov     [rsp + 28h], r10            ; bytes_read -> 5th slot (replacing size slot, which we already consumed)
    mov     r10, rcx                    ; r10 = rcx for NTAPI ABI
    syscall
    ret
sys_NtReadVirtualMemory_stub ENDP

END
