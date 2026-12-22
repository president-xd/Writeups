
field-agent.exe:     file format pei-x86-64


Disassembly of section .text:

00000000004b89e0 <.text+0xb79e0>:
  4b89e0:	49 3b 66 10          	cmp    rsp,QWORD PTR [r14+0x10]
  4b89e4:	76 57                	jbe    0x4b8a3d
  4b89e6:	55                   	push   rbp
  4b89e7:	48 89 e5             	mov    rbp,rsp
  4b89ea:	48 83 ec 60          	sub    rsp,0x60
  4b89ee:	48 8d 05 0b c7 00 00 	lea    rax,[rip+0xc70b]        # 0x4c5100
  4b89f5:	e8 66 42 f5 ff       	call   0x40cc60
  4b89fa:	48 89 44 24 58       	mov    QWORD PTR [rsp+0x58],rax
  4b89ff:	48 8d 1d ed d4 02 00 	lea    rbx,[rip+0x2d4ed]        # 0x4e5ef3
  4b8a06:	b9 24 00 00 00       	mov    ecx,0x24
  4b8a0b:	48 8d 44 24 38       	lea    rax,[rsp+0x38]
  4b8a10:	e8 eb 47 f9 ff       	call   0x44d200
  4b8a15:	e8 26 9f ff ff       	call   0x4b2940
  4b8a1a:	0f 10 04 24          	movups xmm0,XMMWORD PTR [rsp]
  4b8a1e:	48 8b 44 24 58       	mov    rax,QWORD PTR [rsp+0x58]
  4b8a23:	0f 11 00             	movups XMMWORD PTR [rax],xmm0
  4b8a26:	0f 10 44 24 10       	movups xmm0,XMMWORD PTR [rsp+0x10]
  4b8a2b:	0f 11 40 10          	movups XMMWORD PTR [rax+0x10],xmm0
  4b8a2f:	bb 20 00 00 00       	mov    ebx,0x20
  4b8a34:	48 89 d9             	mov    rcx,rbx
  4b8a37:	48 83 c4 60          	add    rsp,0x60
  4b8a3b:	5d                   	pop    rbp
  4b8a3c:	c3                   	ret
  4b8a3d:	0f 1f 00             	nop    DWORD PTR [rax]
  4b8a40:	e8 db 1c fb ff       	call   0x46a720
  4b8a45:	eb 99                	jmp    0x4b89e0
  4b8a47:	cc                   	int3
  4b8a48:	cc                   	int3
  4b8a49:	cc                   	int3
  4b8a4a:	cc                   	int3
  4b8a4b:	cc                   	int3
  4b8a4c:	cc                   	int3
  4b8a4d:	cc                   	int3
  4b8a4e:	cc                   	int3
  4b8a4f:	cc                   	int3
  4b8a50:	cc                   	int3
  4b8a51:	cc                   	int3
  4b8a52:	cc                   	int3
  4b8a53:	cc                   	int3
  4b8a54:	cc                   	int3
  4b8a55:	cc                   	int3
  4b8a56:	cc                   	int3
  4b8a57:	cc                   	int3
  4b8a58:	cc                   	int3
  4b8a59:	cc                   	int3
  4b8a5a:	cc                   	int3
  4b8a5b:	cc                   	int3
  4b8a5c:	cc                   	int3
  4b8a5d:	cc                   	int3
  4b8a5e:	cc                   	int3
  4b8a5f:	cc                   	int3
  4b8a60:	49 3b 66 10          	cmp    rsp,QWORD PTR [r14+0x10]
  4b8a64:	0f 86 7d 00 00 00    	jbe    0x4b8ae7
  4b8a6a:	55                   	push   rbp
  4b8a6b:	48 89 e5             	mov    rbp,rsp
  4b8a6e:	48 83 ec 30          	sub    rsp,0x30
  4b8a72:	48 89 44 24 40       	mov    QWORD PTR [rsp+0x40],rax
  4b8a77:	48 85 ff             	test   rdi,rdi
  4b8a7a:	74 65                	je     0x4b8ae1
  4b8a7c:	48 89 5c 24 48       	mov    QWORD PTR [rsp+0x48],rbx
  4b8a81:	48 89 c1             	mov    rcx,rax
  4b8a84:	48 89 d8             	mov    rax,rbx
  4b8a87:	48 99                	cqo
  4b8a89:	48 f7 ff             	idiv   rdi
  4b8a8c:	48 29 d7             	sub    rdi,rdx
  4b8a8f:	48 89 7c 24 20       	mov    QWORD PTR [rsp+0x20],rdi
  4b8a94:	48 8d 14 1f          	lea    rdx,[rdi+rbx*1]
  4b8a98:	48 89 54 24 28       	mov    QWORD PTR [rsp+0x28],rdx
  4b8a9d:	48 8d 05 1c b4 00 00 	lea    rax,[rip+0xb41c]        # 0x4c3ec0
  4b8aa4:	48 89 de             	mov    rsi,rbx
  4b8aa7:	48 89 d3             	mov    rbx,rdx
  4b8aaa:	49 89 c8             	mov    r8,rcx
  4b8aad:	48 89 f1             	mov    rcx,rsi
  4b8ab0:	4c 89 c7             	mov    rdi,r8
  4b8ab3:	e8 e8 0a f9 ff       	call   0x4495a0
  4b8ab8:	48 8b 54 24 28       	mov    rdx,QWORD PTR [rsp+0x28]
  4b8abd:	48 8b 74 24 20       	mov    rsi,QWORD PTR [rsp+0x20]
  4b8ac2:	48 8b 4c 24 48       	mov    rcx,QWORD PTR [rsp+0x48]
  4b8ac7:	eb 07                	jmp    0x4b8ad0
  4b8ac9:	40 88 34 08          	mov    BYTE PTR [rax+rcx*1],sil
  4b8acd:	48 ff c1             	inc    rcx
  4b8ad0:	48 39 d1             	cmp    rcx,rdx
  4b8ad3:	7c f4                	jl     0x4b8ac9
  4b8ad5:	48 89 d3             	mov    rbx,rdx
  4b8ad8:	48 89 d9             	mov    rcx,rbx
  4b8adb:	48 83 c4 30          	add    rsp,0x30
  4b8adf:	5d                   	pop    rbp
  4b8ae0:	c3                   	ret
  4b8ae1:	e8 ba 9f f7 ff       	call   0x432aa0
  4b8ae6:	90                   	nop
  4b8ae7:	48 89 44 24 08       	mov    QWORD PTR [rsp+0x8],rax
  4b8aec:	48 89 5c 24 10       	mov    QWORD PTR [rsp+0x10],rbx
  4b8af1:	48 89 4c 24 18       	mov    QWORD PTR [rsp+0x18],rcx
  4b8af6:	48 89 7c 24 20       	mov    QWORD PTR [rsp+0x20],rdi
  4b8afb:	0f 1f 44 00 00       	nop    DWORD PTR [rax+rax*1+0x0]
  4b8b00:	e8 1b 1c fb ff       	call   0x46a720
  4b8b05:	48 8b 44 24 08       	mov    rax,QWORD PTR [rsp+0x8]
  4b8b0a:	48 8b 5c 24 10       	mov    rbx,QWORD PTR [rsp+0x10]
  4b8b0f:	48 8b 4c 24 18       	mov    rcx,QWORD PTR [rsp+0x18]
  4b8b14:	48 8b 7c 24 20       	mov    rdi,QWORD PTR [rsp+0x20]
  4b8b19:	e9 42 ff ff ff       	jmp    0x4b8a60
  4b8b1e:	cc                   	int3
  4b8b1f:	cc                   	int3
  4b8b20:	4c 8d 64 24 f0       	lea    r12,[rsp-0x10]
  4b8b25:	4d 3b 66 10          	cmp    r12,QWORD PTR [r14+0x10]
  4b8b29:	0f 86 b4 01 00 00    	jbe    0x4b8ce3
  4b8b2f:	55                   	push   rbp
  4b8b30:	48 89 e5             	mov    rbp,rsp
  4b8b33:	48 81 ec 88 00 00 00 	sub    rsp,0x88
  4b8b3a:	48 89 84 24 98 00 00 	mov    QWORD PTR [rsp+0x98],rax
  4b8b41:	00 
  4b8b42:	48 89 8c 24 a8 00 00 	mov    QWORD PTR [rsp+0xa8],rcx
  4b8b49:	00 
  4b8b4a:	48 89 9c 24 a0 00 00 	mov    QWORD PTR [rsp+0xa0],rbx
  4b8b51:	00 
  4b8b52:	e8 89 fe ff ff       	call   0x4b89e0
  4b8b57:	e8 24 36 fc ff       	call   0x47c180
  4b8b5c:	0f 1f 40 00          	nop    DWORD PTR [rax+0x0]
  4b8b60:	48 85 c9             	test   rcx,rcx
  4b8b63:	0f 85 64 01 00 00    	jne    0x4b8ccd
  4b8b69:	48 89 5c 24 68       	mov    QWORD PTR [rsp+0x68],rbx
  4b8b6e:	48 89 44 24 48       	mov    QWORD PTR [rsp+0x48],rax
  4b8b73:	48 8d 05 46 b3 00 00 	lea    rax,[rip+0xb346]        # 0x4c3ec0
  4b8b7a:	bb 10 00 00 00       	mov    ebx,0x10
  4b8b7f:	48 89 d9             	mov    rcx,rbx
  4b8b82:	e8 19 d8 fa ff       	call   0x4663a0
  4b8b87:	48 89 84 24 80 00 00 	mov    QWORD PTR [rsp+0x80],rax
  4b8b8e:	00 
  4b8b8f:	bb 10 00 00 00       	mov    ebx,0x10
  4b8b94:	48 89 d9             	mov    rcx,rbx
  4b8b97:	e8 e4 95 ff ff       	call   0x4b2180
  4b8b9c:	0f 1f 40 00          	nop    DWORD PTR [rax+0x0]
  4b8ba0:	48 85 db             	test   rbx,rbx
  4b8ba3:	0f 85 0e 01 00 00    	jne    0x4b8cb7
  4b8ba9:	48 8b 84 24 98 00 00 	mov    rax,QWORD PTR [rsp+0x98]
  4b8bb0:	00 
  4b8bb1:	48 8b 9c 24 a0 00 00 	mov    rbx,QWORD PTR [rsp+0xa0]
  4b8bb8:	00 
  4b8bb9:	48 8b 8c 24 a8 00 00 	mov    rcx,QWORD PTR [rsp+0xa8]
  4b8bc0:	00 
  4b8bc1:	bf 10 00 00 00       	mov    edi,0x10
  4b8bc6:	e8 95 fe ff ff       	call   0x4b8a60
  4b8bcb:	48 89 44 24 60       	mov    QWORD PTR [rsp+0x60],rax
  4b8bd0:	48 89 5c 24 38       	mov    QWORD PTR [rsp+0x38],rbx
  4b8bd5:	48 89 4c 24 40       	mov    QWORD PTR [rsp+0x40],rcx
  4b8bda:	48 8d 05 df b2 00 00 	lea    rax,[rip+0xb2df]        # 0x4c3ec0
  4b8be1:	48 89 d9             	mov    rcx,rbx
  4b8be4:	e8 b7 d7 fa ff       	call   0x4663a0
  4b8be9:	48 89 44 24 78       	mov    QWORD PTR [rsp+0x78],rax
  4b8bee:	48 8b 5c 24 68       	mov    rbx,QWORD PTR [rsp+0x68]
  4b8bf3:	48 8b 8c 24 80 00 00 	mov    rcx,QWORD PTR [rsp+0x80]
  4b8bfa:	00 
  4b8bfb:	bf 10 00 00 00       	mov    edi,0x10
  4b8c00:	48 89 fe             	mov    rsi,rdi
  4b8c03:	48 8b 44 24 48       	mov    rax,QWORD PTR [rsp+0x48]
  4b8c08:	e8 73 d5 fb ff       	call   0x476180
  4b8c0d:	48 8b 50 20          	mov    rdx,QWORD PTR [rax+0x20]
  4b8c11:	48 89 d8             	mov    rax,rbx
  4b8c14:	48 8b 5c 24 78       	mov    rbx,QWORD PTR [rsp+0x78]
  4b8c19:	48 8b 4c 24 38       	mov    rcx,QWORD PTR [rsp+0x38]
  4b8c1e:	48 89 cf             	mov    rdi,rcx
  4b8c21:	48 8b 74 24 60       	mov    rsi,QWORD PTR [rsp+0x60]
  4b8c26:	49 89 c8             	mov    r8,rcx
  4b8c29:	4c 8b 4c 24 40       	mov    r9,QWORD PTR [rsp+0x40]
  4b8c2e:	ff d2                	call   rdx
  4b8c30:	48 8b 5c 24 38       	mov    rbx,QWORD PTR [rsp+0x38]
  4b8c35:	48 8d 53 10          	lea    rdx,[rbx+0x10]
  4b8c39:	48 83 fa 10          	cmp    rdx,0x10
  4b8c3d:	77 0f                	ja     0x4b8c4e
  4b8c3f:	48 8b 84 24 80 00 00 	mov    rax,QWORD PTR [rsp+0x80]
  4b8c46:	00 
  4b8c47:	b9 10 00 00 00       	mov    ecx,0x10
  4b8c4c:	eb 27                	jmp    0x4b8c75
  4b8c4e:	48 8b 84 24 80 00 00 	mov    rax,QWORD PTR [rsp+0x80]
  4b8c55:	00 
  4b8c56:	b9 10 00 00 00       	mov    ecx,0x10
  4b8c5b:	48 89 df             	mov    rdi,rbx
  4b8c5e:	48 8d 35 5b b2 00 00 	lea    rsi,[rip+0xb25b]        # 0x4c3ec0
  4b8c65:	48 89 d3             	mov    rbx,rdx
  4b8c68:	e8 13 d8 fa ff       	call   0x466480
  4b8c6d:	48 89 da             	mov    rdx,rbx
  4b8c70:	48 8b 5c 24 38       	mov    rbx,QWORD PTR [rsp+0x38]
  4b8c75:	48 89 44 24 70       	mov    QWORD PTR [rsp+0x70],rax
  4b8c7a:	48 89 54 24 58       	mov    QWORD PTR [rsp+0x58],rdx
  4b8c7f:	48 89 4c 24 50       	mov    QWORD PTR [rsp+0x50],rcx
  4b8c84:	48 8d 70 10          	lea    rsi,[rax+0x10]
  4b8c88:	48 89 f0             	mov    rax,rsi
  4b8c8b:	49 89 d8             	mov    r8,rbx
  4b8c8e:	48 8b 5c 24 78       	mov    rbx,QWORD PTR [rsp+0x78]
  4b8c93:	4c 89 c1             	mov    rcx,r8
  4b8c96:	e8 e5 46 fb ff       	call   0x46d380
  4b8c9b:	48 8b 44 24 70       	mov    rax,QWORD PTR [rsp+0x70]
  4b8ca0:	48 8b 5c 24 58       	mov    rbx,QWORD PTR [rsp+0x58]
  4b8ca5:	48 8b 4c 24 50       	mov    rcx,QWORD PTR [rsp+0x50]
  4b8caa:	31 ff                	xor    edi,edi
  4b8cac:	31 f6                	xor    esi,esi
  4b8cae:	48 81 c4 88 00 00 00 	add    rsp,0x88
  4b8cb5:	5d                   	pop    rbp
  4b8cb6:	c3                   	ret
  4b8cb7:	31 c0                	xor    eax,eax
  4b8cb9:	48 89 df             	mov    rdi,rbx
  4b8cbc:	48 89 ce             	mov    rsi,rcx
  4b8cbf:	31 db                	xor    ebx,ebx
  4b8cc1:	48 89 d9             	mov    rcx,rbx
  4b8cc4:	48 81 c4 88 00 00 00 	add    rsp,0x88
  4b8ccb:	5d                   	pop    rbp
  4b8ccc:	c3                   	ret
  4b8ccd:	31 c0                	xor    eax,eax
  4b8ccf:	31 db                	xor    ebx,ebx
  4b8cd1:	48 89 fe             	mov    rsi,rdi
  4b8cd4:	48 89 cf             	mov    rdi,rcx
  4b8cd7:	48 89 d9             	mov    rcx,rbx
  4b8cda:	48 81 c4 88 00 00 00 	add    rsp,0x88
  4b8ce1:	5d                   	pop    rbp
  4b8ce2:	c3                   	ret
  4b8ce3:	48 89 44 24 08       	mov    QWORD PTR [rsp+0x8],rax
  4b8ce8:	48 89 5c 24 10       	mov    QWORD PTR [rsp+0x10],rbx
  4b8ced:	48 89 4c 24 18       	mov    QWORD PTR [rsp+0x18],rcx
  4b8cf2:	e8 29 1a fb ff       	call   0x46a720
  4b8cf7:	48 8b 44 24 08       	mov    rax,QWORD PTR [rsp+0x8]
  4b8cfc:	48 8b 5c 24 10       	mov    rbx,QWORD PTR [rsp+0x10]
  4b8d01:	48 8b 4c 24 18       	mov    rcx,QWORD PTR [rsp+0x18]
  4b8d06:	e9 15 fe ff ff       	jmp    0x4b8b20
  4b8d0b:	cc                   	int3
  4b8d0c:	cc                   	int3
  4b8d0d:	cc                   	int3
  4b8d0e:	cc                   	int3
  4b8d0f:	cc                   	int3
  4b8d10:	cc                   	int3
  4b8d11:	cc                   	int3
  4b8d12:	cc                   	int3
  4b8d13:	cc                   	int3
  4b8d14:	cc                   	int3
  4b8d15:	cc                   	int3
  4b8d16:	cc                   	int3
  4b8d17:	cc                   	int3
  4b8d18:	cc                   	int3
  4b8d19:	cc                   	int3
  4b8d1a:	cc                   	int3
  4b8d1b:	cc                   	int3
  4b8d1c:	cc                   	int3
  4b8d1d:	cc                   	int3
  4b8d1e:	cc                   	int3
  4b8d1f:	cc                   	int3
  4b8d20:	4c 8d a4 24 50 ff ff 	lea    r12,[rsp-0xb0]
  4b8d27:	ff 
  4b8d28:	4d 3b 66 10          	cmp    r12,QWORD PTR [r14+0x10]
  4b8d2c:	0f 86 e9 02 00 00    	jbe    0x4b901b
  4b8d32:	55                   	push   rbp
  4b8d33:	48 89 e5             	mov    rbp,rsp
  4b8d36:	48 81 ec 28 01 00 00 	sub    rsp,0x128
  4b8d3d:	48 89 8c 24 48 01 00 	mov    QWORD PTR [rsp+0x148],rcx
  4b8d44:	00 
  4b8d45:	48 89 9c 24 40 01 00 	mov    QWORD PTR [rsp+0x140],rbx
  4b8d4c:	00 
  4b8d4d:	48 89 84 24 38 01 00 	mov    QWORD PTR [rsp+0x138],rax
  4b8d54:	00 
  4b8d55:	b9 c0 01 00 00       	mov    ecx,0x1c0
  4b8d5a:	e8 e1 d2 fe ff       	call   0x4a6040
  4b8d5f:	90                   	nop
  4b8d60:	48 85 c0             	test   rax,rax
  4b8d63:	75 7e                	jne    0x4b8de3
  4b8d65:	48 8b 94 24 48 01 00 	mov    rdx,QWORD PTR [rsp+0x148]
  4b8d6c:	00 
  4b8d6d:	48 85 d2             	test   rdx,rdx
  4b8d70:	74 05                	je     0x4b8d77
  4b8d72:	48 8b 32             	mov    rsi,QWORD PTR [rdx]
  4b8d75:	eb 02                	jmp    0x4b8d79
  4b8d77:	31 f6                	xor    esi,esi
  4b8d79:	48 89 74 24 48       	mov    QWORD PTR [rsp+0x48],rsi
  4b8d7e:	48 8d 05 bb b0 00 00 	lea    rax,[rip+0xb0bb]        # 0x4c3e40
  4b8d85:	31 db                	xor    ebx,ebx
  4b8d87:	48 89 f1             	mov    rcx,rsi
  4b8d8a:	e8 11 d6 fa ff       	call   0x4663a0
  4b8d8f:	48 89 84 24 a0 00 00 	mov    QWORD PTR [rsp+0xa0],rax
  4b8d96:	00 
  4b8d97:	48 8d bc 24 c8 00 00 	lea    rdi,[rsp+0xc8]
  4b8d9e:	00 
  4b8d9f:	48 8d 7f e0          	lea    rdi,[rdi-0x20]
  4b8da3:	48 89 6c 24 f0       	mov    QWORD PTR [rsp-0x10],rbp
  4b8da8:	48 8d 6c 24 f0       	lea    rbp,[rsp-0x10]
  4b8dad:	e8 f9 3e fb ff       	call   0x46ccab
  4b8db2:	48 8b 6d 00          	mov    rbp,QWORD PTR [rbp+0x0]
  4b8db6:	48 8b 9c 24 48 01 00 	mov    rbx,QWORD PTR [rsp+0x148]
  4b8dbd:	00 
  4b8dbe:	48 8d 8c 24 c8 00 00 	lea    rcx,[rsp+0xc8]
  4b8dc5:	00 
  4b8dc6:	48 8d 05 d3 f9 00 00 	lea    rax,[rip+0xf9d3]        # 0x4c87a0
  4b8dcd:	e8 4e 98 fa ff       	call   0x462620
  4b8dd2:	48 8b 44 24 48       	mov    rax,QWORD PTR [rsp+0x48]
  4b8dd7:	48 8b 8c 24 a0 00 00 	mov    rcx,QWORD PTR [rsp+0xa0]
  4b8dde:	00 
  4b8ddf:	31 d2                	xor    edx,edx
  4b8de1:	eb 31                	jmp    0x4b8e14
  4b8de3:	48 81 c4 28 01 00 00 	add    rsp,0x128
  4b8dea:	5d                   	pop    rbp
  4b8deb:	c3                   	ret
  4b8dec:	48 89 4c 24 78       	mov    QWORD PTR [rsp+0x78],rcx
  4b8df1:	48 89 14 31          	mov    QWORD PTR [rcx+rsi*1],rdx
  4b8df5:	48 8d 84 24 c8 00 00 	lea    rax,[rsp+0xc8]
  4b8dfc:	00 
  4b8dfd:	0f 1f 00             	nop    DWORD PTR [rax]
  4b8e00:	e8 3b 9a fa ff       	call   0x462840
  4b8e05:	48 8b 44 24 48       	mov    rax,QWORD PTR [rsp+0x48]
  4b8e0a:	48 8b 4c 24 78       	mov    rcx,QWORD PTR [rsp+0x78]
  4b8e0f:	48 8b 54 24 40       	mov    rdx,QWORD PTR [rsp+0x40]
  4b8e14:	4c 8b 84 24 c8 00 00 	mov    r8,QWORD PTR [rsp+0xc8]
  4b8e1b:	00 
  4b8e1c:	0f 1f 40 00          	nop    DWORD PTR [rax+0x0]
  4b8e20:	4d 85 c0             	test   r8,r8
  4b8e23:	0f 84 8c 00 00 00    	je     0x4b8eb5
  4b8e29:	48 8d 5a 01          	lea    rbx,[rdx+0x1]
  4b8e2d:	49 8b 10             	mov    rdx,QWORD PTR [r8]
  4b8e30:	4d 8b 40 08          	mov    r8,QWORD PTR [r8+0x8]
  4b8e34:	48 39 d8             	cmp    rax,rbx
  4b8e37:	73 42                	jae    0x4b8e7b
  4b8e39:	4c 89 44 24 58       	mov    QWORD PTR [rsp+0x58],r8
  4b8e3e:	48 89 94 24 88 00 00 	mov    QWORD PTR [rsp+0x88],rdx
  4b8e45:	00 
  4b8e46:	bf 01 00 00 00       	mov    edi,0x1
  4b8e4b:	48 8d 35 ee af 00 00 	lea    rsi,[rip+0xafee]        # 0x4c3e40
  4b8e52:	48 89 c2             	mov    rdx,rax
  4b8e55:	48 89 c8             	mov    rax,rcx
  4b8e58:	48 89 d1             	mov    rcx,rdx
  4b8e5b:	0f 1f 44 00 00       	nop    DWORD PTR [rax+rax*1+0x0]
  4b8e60:	e8 1b d6 fa ff       	call   0x466480
  4b8e65:	48 8b 94 24 88 00 00 	mov    rdx,QWORD PTR [rsp+0x88]
  4b8e6c:	00 
  4b8e6d:	4c 8b 44 24 58       	mov    r8,QWORD PTR [rsp+0x58]
  4b8e72:	48 89 ce             	mov    rsi,rcx
  4b8e75:	48 89 c1             	mov    rcx,rax
  4b8e78:	48 89 f0             	mov    rax,rsi
  4b8e7b:	48 89 5c 24 40       	mov    QWORD PTR [rsp+0x40],rbx
  4b8e80:	48 89 44 24 48       	mov    QWORD PTR [rsp+0x48],rax
  4b8e85:	48 8d 73 ff          	lea    rsi,[rbx-0x1]
  4b8e89:	48 c1 e6 04          	shl    rsi,0x4
  4b8e8d:	4c 89 44 31 08       	mov    QWORD PTR [rcx+rsi*1+0x8],r8
  4b8e92:	83 3d 27 f0 12 00 00 	cmp    DWORD PTR [rip+0x12f027],0x0        # 0x5e7ec0
  4b8e99:	0f 84 4d ff ff ff    	je     0x4b8dec
  4b8e9f:	90                   	nop
  4b8ea0:	e8 bb 37 fb ff       	call   0x46c660
  4b8ea5:	49 89 13             	mov    QWORD PTR [r11],rdx
  4b8ea8:	48 8b 3c 31          	mov    rdi,QWORD PTR [rcx+rsi*1]
  4b8eac:	49 89 7b 08          	mov    QWORD PTR [r11+0x8],rdi
  4b8eb0:	e9 37 ff ff ff       	jmp    0x4b8dec
  4b8eb5:	48 89 54 24 40       	mov    QWORD PTR [rsp+0x40],rdx
  4b8eba:	48 89 8c 24 98 00 00 	mov    QWORD PTR [rsp+0x98],rcx
  4b8ec1:	00 
  4b8ec2:	48 89 d3             	mov    rbx,rdx
  4b8ec5:	48 89 c2             	mov    rdx,rax
  4b8ec8:	48 89 c8             	mov    rax,rcx
  4b8ecb:	48 89 d1             	mov    rcx,rdx
  4b8ece:	e8 8d fa ff ff       	call   0x4b8960
  4b8ed3:	48 8b 94 24 98 00 00 	mov    rdx,QWORD PTR [rsp+0x98]
  4b8eda:	00 
  4b8edb:	48 8b 44 24 40       	mov    rax,QWORD PTR [rsp+0x40]
  4b8ee0:	eb 14                	jmp    0x4b8ef6
  4b8ee2:	48 8b 94 24 a0 00 00 	mov    rdx,QWORD PTR [rsp+0xa0]
  4b8ee9:	00 
  4b8eea:	48 83 c2 10          	add    rdx,0x10
  4b8eee:	48 8b 44 24 70       	mov    rax,QWORD PTR [rsp+0x70]
  4b8ef3:	48 ff c8             	dec    rax
  4b8ef6:	48 85 c0             	test   rax,rax
  4b8ef9:	0f 8e 0f 01 00 00    	jle    0x4b900e
  4b8eff:	48 89 44 24 70       	mov    QWORD PTR [rsp+0x70],rax
  4b8f04:	48 89 94 24 a0 00 00 	mov    QWORD PTR [rsp+0xa0],rdx
  4b8f0b:	00 
  4b8f0c:	48 8b 0a             	mov    rcx,QWORD PTR [rdx]
  4b8f0f:	48 89 8c 24 80 00 00 	mov    QWORD PTR [rsp+0x80],rcx
  4b8f16:	00 
  4b8f17:	48 8b 7a 08          	mov    rdi,QWORD PTR [rdx+0x8]
  4b8f1b:	48 89 7c 24 50       	mov    QWORD PTR [rsp+0x50],rdi
  4b8f20:	48 8d 05 79 f8 00 00 	lea    rax,[rip+0xf879]        # 0x4c87a0
  4b8f27:	48 8b 9c 24 48 01 00 	mov    rbx,QWORD PTR [rsp+0x148]
  4b8f2e:	00 
  4b8f2f:	e8 ec 60 f5 ff       	call   0x40f020
  4b8f34:	48 8b 10             	mov    rdx,QWORD PTR [rax]
  4b8f37:	48 8b 48 08          	mov    rcx,QWORD PTR [rax+0x8]
  4b8f3b:	48 85 d2             	test   rdx,rdx
  4b8f3e:	48 8d 05 db ec 12 00 	lea    rax,[rip+0x12ecdb]        # 0x5e7c20
  4b8f45:	48 0f 45 c2          	cmovne rax,rdx
  4b8f49:	48 89 cb             	mov    rbx,rcx
  4b8f4c:	e8 cf fb ff ff       	call   0x4b8b20
  4b8f51:	48 85 ff             	test   rdi,rdi
  4b8f54:	0f 85 a5 00 00 00    	jne    0x4b8fff
  4b8f5a:	48 89 4c 24 68       	mov    QWORD PTR [rsp+0x68],rcx
  4b8f5f:	48 89 84 24 90 00 00 	mov    QWORD PTR [rsp+0x90],rax
  4b8f66:	00 
  4b8f67:	48 89 5c 24 60       	mov    QWORD PTR [rsp+0x60],rbx
  4b8f6c:	44 0f 11 bc 24 a8 00 	movups XMMWORD PTR [rsp+0xa8],xmm15
  4b8f73:	00 00 
  4b8f75:	44 0f 11 bc 24 b8 00 	movups XMMWORD PTR [rsp+0xb8],xmm15
  4b8f7c:	00 00 
  4b8f7e:	48 8b 94 24 40 01 00 	mov    rdx,QWORD PTR [rsp+0x140]
  4b8f85:	00 
  4b8f86:	48 89 94 24 b0 00 00 	mov    QWORD PTR [rsp+0xb0],rdx
  4b8f8d:	00 
  4b8f8e:	48 8b b4 24 38 01 00 	mov    rsi,QWORD PTR [rsp+0x138]
  4b8f95:	00 
  4b8f96:	48 89 b4 24 a8 00 00 	mov    QWORD PTR [rsp+0xa8],rsi
  4b8f9d:	00 
  4b8f9e:	48 8b 7c 24 50       	mov    rdi,QWORD PTR [rsp+0x50]
  4b8fa3:	48 89 bc 24 c0 00 00 	mov    QWORD PTR [rsp+0xc0],rdi
  4b8faa:	00 
  4b8fab:	48 8b bc 24 80 00 00 	mov    rdi,QWORD PTR [rsp+0x80]
  4b8fb2:	00 
  4b8fb3:	48 89 bc 24 b8 00 00 	mov    QWORD PTR [rsp+0xb8],rdi
  4b8fba:	00 
  4b8fbb:	48 8d 84 24 a8 00 00 	lea    rax,[rsp+0xa8]
  4b8fc2:	00 
  4b8fc3:	bb 02 00 00 00       	mov    ebx,0x2
  4b8fc8:	48 89 d9             	mov    rcx,rbx
  4b8fcb:	e8 70 d7 ff ff       	call   0x4b6740
  4b8fd0:	48 8b 8c 24 90 00 00 	mov    rcx,QWORD PTR [rsp+0x90]
  4b8fd7:	00 
  4b8fd8:	48 8b 7c 24 60       	mov    rdi,QWORD PTR [rsp+0x60]
  4b8fdd:	48 8b 74 24 68       	mov    rsi,QWORD PTR [rsp+0x68]
  4b8fe2:	41 b8 80 01 00 00    	mov    r8d,0x180
  4b8fe8:	e8 93 c2 fe ff       	call   0x4a5280
  4b8fed:	48 85 c0             	test   rax,rax
  4b8ff0:	0f 84 ec fe ff ff    	je     0x4b8ee2
  4b8ff6:	48 81 c4 28 01 00 00 	add    rsp,0x128
  4b8ffd:	5d                   	pop    rbp
  4b8ffe:	c3                   	ret
  4b8fff:	48 89 f8             	mov    rax,rdi
  4b9002:	48 89 f3             	mov    rbx,rsi
  4b9005:	48 81 c4 28 01 00 00 	add    rsp,0x128
  4b900c:	5d                   	pop    rbp
  4b900d:	c3                   	ret
  4b900e:	31 c0                	xor    eax,eax
  4b9010:	31 db                	xor    ebx,ebx
  4b9012:	48 81 c4 28 01 00 00 	add    rsp,0x128
  4b9019:	5d                   	pop    rbp
  4b901a:	c3                   	ret
  4b901b:	48 89 44 24 08       	mov    QWORD PTR [rsp+0x8],rax
  4b9020:	48 89 5c 24 10       	mov    QWORD PTR [rsp+0x10],rbx
  4b9025:	48 89 4c 24 18       	mov    QWORD PTR [rsp+0x18],rcx
  4b902a:	e8 f1 16 fb ff       	call   0x46a720
  4b902f:	48 8b 44 24 08       	mov    rax,QWORD PTR [rsp+0x8]
  4b9034:	48 8b 5c 24 10       	mov    rbx,QWORD PTR [rsp+0x10]
  4b9039:	48 8b 4c 24 18       	mov    rcx,QWORD PTR [rsp+0x18]
  4b903e:	66 90                	xchg   ax,ax
  4b9040:	e9 db fc ff ff       	jmp    0x4b8d20
  4b9045:	cc                   	int3
  4b9046:	cc                   	int3
  4b9047:	cc                   	int3
  4b9048:	cc                   	int3
  4b9049:	cc                   	int3
  4b904a:	cc                   	int3
  4b904b:	cc                   	int3
  4b904c:	cc                   	int3
  4b904d:	cc                   	int3
  4b904e:	cc                   	int3
  4b904f:	cc                   	int3
  4b9050:	cc                   	int3
  4b9051:	cc                   	int3
  4b9052:	cc                   	int3
  4b9053:	cc                   	int3
  4b9054:	cc                   	int3
  4b9055:	cc                   	int3
  4b9056:	cc                   	int3
  4b9057:	cc                   	int3
  4b9058:	cc                   	int3
  4b9059:	cc                   	int3
  4b905a:	cc                   	int3
  4b905b:	cc                   	int3
  4b905c:	cc                   	int3
  4b905d:	cc                   	int3
  4b905e:	cc                   	int3
  4b905f:	cc                   	int3
  4b9060:	4c 8d a4 24 a8 fe ff 	lea    r12,[rsp-0x158]
  4b9067:	ff 
  4b9068:	4d 3b 66 10          	cmp    r12,QWORD PTR [r14+0x10]
  4b906c:	0f 86 0a 03 00 00    	jbe    0x4b937c
  4b9072:	55                   	push   rbp
  4b9073:	48 89 e5             	mov    rbp,rsp
  4b9076:	48 81 ec d0 01 00 00 	sub    rsp,0x1d0
  4b907d:	66 44 0f d6 bc 24 c8 	movq   QWORD PTR [rsp+0x1c8],xmm15
  4b9084:	01 00 00 
  4b9087:	c6 44 24 3f 00       	mov    BYTE PTR [rsp+0x3f],0x0
  4b908c:	44 0f 11 7c 24 48    	movups XMMWORD PTR [rsp+0x48],xmm15
  4b9092:	31 c0                	xor    eax,eax
  4b9094:	31 db                	xor    ebx,ebx
  4b9096:	48 8d 0d 84 8b 02 00 	lea    rcx,[rip+0x28b84]        # 0x4e1c21
  4b909d:	bf 15 00 00 00       	mov    edi,0x15
  4b90a2:	e8 19 ed fe ff       	call   0x4a7dc0
  4b90a7:	48 85 c9             	test   rcx,rcx
  4b90aa:	0f 85 9b 02 00 00    	jne    0x4b934b
  4b90b0:	48 89 5c 24 40       	mov    QWORD PTR [rsp+0x40],rbx
  4b90b5:	48 89 44 24 58       	mov    QWORD PTR [rsp+0x58],rax
  4b90ba:	48 8d 0d df 02 00 00 	lea    rcx,[rip+0x2df]        # 0x4b93a0
  4b90c1:	48 89 8c 24 b0 01 00 	mov    QWORD PTR [rsp+0x1b0],rcx
  4b90c8:	00 
  4b90c9:	48 89 9c 24 c0 01 00 	mov    QWORD PTR [rsp+0x1c0],rbx
  4b90d0:	00 
  4b90d1:	48 89 84 24 b8 01 00 	mov    QWORD PTR [rsp+0x1b8],rax
  4b90d8:	00 
  4b90d9:	48 8d 8c 24 b0 01 00 	lea    rcx,[rsp+0x1b0]
  4b90e0:	00 
  4b90e1:	48 89 8c 24 c8 01 00 	mov    QWORD PTR [rsp+0x1c8],rcx
  4b90e8:	00 
  4b90e9:	c6 44 24 3f 01       	mov    BYTE PTR [rsp+0x3f],0x1
  4b90ee:	44 0f 11 bc 24 80 01 	movups XMMWORD PTR [rsp+0x180],xmm15
  4b90f5:	00 00 
  4b90f7:	44 0f 11 bc 24 90 01 	movups XMMWORD PTR [rsp+0x190],xmm15
  4b90fe:	00 00 
  4b9100:	44 0f 11 bc 24 a0 01 	movups XMMWORD PTR [rsp+0x1a0],xmm15
  4b9107:	00 00 
  4b9109:	48 8d 7c 24 70       	lea    rdi,[rsp+0x70]
  4b910e:	48 8d 7f d0          	lea    rdi,[rdi-0x30]
  4b9112:	66 0f 1f 84 00 00 00 	nop    WORD PTR [rax+rax*1+0x0]
  4b9119:	00 00 
  4b911b:	0f 1f 44 00 00       	nop    DWORD PTR [rax+rax*1+0x0]
  4b9120:	48 89 6c 24 f0       	mov    QWORD PTR [rsp-0x10],rbp
  4b9125:	48 8d 6c 24 f0       	lea    rbp,[rsp-0x10]
  4b912a:	e8 3c 3b fb ff       	call   0x46cc6b
  4b912f:	48 8b 6d 00          	mov    rbp,QWORD PTR [rbp+0x0]
  4b9133:	48 8d 4c 24 70       	lea    rcx,[rsp+0x70]
  4b9138:	48 89 8c 24 90 01 00 	mov    QWORD PTR [rsp+0x190],rcx
  4b913f:	00 
  4b9140:	e8 bb ce f8 ff       	call   0x446000
  4b9145:	89 84 24 8c 01 00 00 	mov    DWORD PTR [rsp+0x18c],eax
  4b914c:	48 8d 05 4d f6 00 00 	lea    rax,[rip+0xf64d]        # 0x4c87a0
  4b9153:	48 8d 9c 24 80 01 00 	lea    rbx,[rsp+0x180]
  4b915a:	00 
  4b915b:	48 8d 0d 70 5d 02 00 	lea    rcx,[rip+0x25d70]        # 0x4deed2
  4b9162:	bf 09 00 00 00       	mov    edi,0x9
  4b9167:	e8 14 ad fa ff       	call   0x463e80
  4b916c:	48 c7 40 08 1b 00 00 	mov    QWORD PTR [rax+0x8],0x1b
  4b9173:	00 
  4b9174:	83 3d 45 ed 12 00 00 	cmp    DWORD PTR [rip+0x12ed45],0x0        # 0x5e7ec0
  4b917b:	74 0b                	je     0x4b9188
  4b917d:	48 8b 10             	mov    rdx,QWORD PTR [rax]
  4b9180:	e8 bb 34 fb ff       	call   0x46c640
  4b9185:	49 89 13             	mov    QWORD PTR [r11],rdx
  4b9188:	48 8d 15 0a a8 02 00 	lea    rdx,[rip+0x2a80a]        # 0x4e3999
  4b918f:	48 89 10             	mov    QWORD PTR [rax],rdx
  4b9192:	48 8b 44 24 58       	mov    rax,QWORD PTR [rsp+0x58]
  4b9197:	48 8b 5c 24 40       	mov    rbx,QWORD PTR [rsp+0x40]
  4b919c:	48 8d 8c 24 80 01 00 	lea    rcx,[rsp+0x180]
  4b91a3:	00 
  4b91a4:	e8 77 fb ff ff       	call   0x4b8d20
  4b91a9:	48 85 c0             	test   rax,rax
  4b91ac:	0f 85 6a 01 00 00    	jne    0x4b931c
  4b91b2:	48 8b 44 24 58       	mov    rax,QWORD PTR [rsp+0x58]
  4b91b7:	48 8b 5c 24 40       	mov    rbx,QWORD PTR [rsp+0x40]
  4b91bc:	0f 1f 40 00          	nop    DWORD PTR [rax+0x0]
  4b91c0:	e8 3b a0 fe ff       	call   0x4a3200
  4b91c5:	48 85 ff             	test   rdi,rdi
  4b91c8:	0f 85 1f 01 00 00    	jne    0x4b92ed
  4b91ce:	48 83 fb 01          	cmp    rbx,0x1
  4b91d2:	0f 85 be 00 00 00    	jne    0x4b9296
  4b91d8:	48 8b 08             	mov    rcx,QWORD PTR [rax]
  4b91db:	48 8b 40 08          	mov    rax,QWORD PTR [rax+0x8]
  4b91df:	48 8b 49 18          	mov    rcx,QWORD PTR [rcx+0x18]
  4b91e3:	ff d1                	call   rcx
  4b91e5:	48 85 c9             	test   rcx,rcx
  4b91e8:	74 2f                	je     0x4b9219
  4b91ea:	48 89 4c 24 48       	mov    QWORD PTR [rsp+0x48],rcx
  4b91ef:	48 89 7c 24 50       	mov    QWORD PTR [rsp+0x50],rdi
  4b91f4:	c6 44 24 3f 00       	mov    BYTE PTR [rsp+0x3f],0x0
  4b91f9:	48 8b 94 24 c8 01 00 	mov    rdx,QWORD PTR [rsp+0x1c8]
  4b9200:	00 
  4b9201:	48 8b 02             	mov    rax,QWORD PTR [rdx]
  4b9204:	ff d0                	call   rax
  4b9206:	48 8b 44 24 48       	mov    rax,QWORD PTR [rsp+0x48]
  4b920b:	48 8b 5c 24 50       	mov    rbx,QWORD PTR [rsp+0x50]
  4b9210:	48 81 c4 d0 01 00 00 	add    rsp,0x1d0
  4b9217:	5d                   	pop    rbp
  4b9218:	c3                   	ret
  4b9219:	48 8b 48 38          	mov    rcx,QWORD PTR [rax+0x38]
  4b921d:	48 89 d8             	mov    rax,rbx
  4b9220:	ff d1                	call   rcx
  4b9222:	44 0f 11 7c 24 60    	movups XMMWORD PTR [rsp+0x60],xmm15
  4b9228:	e8 d3 7d fa ff       	call   0x461000
  4b922d:	48 8d 0d cc ad 00 00 	lea    rcx,[rip+0xadcc]        # 0x4c4000
  4b9234:	48 89 4c 24 60       	mov    QWORD PTR [rsp+0x60],rcx
  4b9239:	48 89 44 24 68       	mov    QWORD PTR [rsp+0x68],rax
  4b923e:	48 8b 1d 83 95 0e 00 	mov    rbx,QWORD PTR [rip+0xe9583]        # 0x5a27c8
  4b9245:	48 8d 05 94 ff 04 00 	lea    rax,[rip+0x4ff94]        # 0x5091e0
  4b924c:	48 8d 0d b9 fd 02 00 	lea    rcx,[rip+0x2fdb9]        # 0x4e900c
  4b9253:	bf 41 00 00 00       	mov    edi,0x41
  4b9258:	48 8d 74 24 60       	lea    rsi,[rsp+0x60]
  4b925d:	41 b8 01 00 00 00    	mov    r8d,0x1
  4b9263:	4d 89 c1             	mov    r9,r8
  4b9266:	e8 55 22 ff ff       	call   0x4ab4c0
  4b926b:	44 0f 11 7c 24 48    	movups XMMWORD PTR [rsp+0x48],xmm15
  4b9271:	c6 44 24 3f 00       	mov    BYTE PTR [rsp+0x3f],0x0
  4b9276:	48 8b 94 24 c8 01 00 	mov    rdx,QWORD PTR [rsp+0x1c8]
  4b927d:	00 
  4b927e:	48 8b 0a             	mov    rcx,QWORD PTR [rdx]
  4b9281:	ff d1                	call   rcx
  4b9283:	48 8b 5c 24 50       	mov    rbx,QWORD PTR [rsp+0x50]
  4b9288:	48 8b 44 24 48       	mov    rax,QWORD PTR [rsp+0x48]
  4b928d:	48 81 c4 d0 01 00 00 	add    rsp,0x1d0
  4b9294:	5d                   	pop    rbp
  4b9295:	c3                   	ret
  4b9296:	48 8d 05 03 1c 01 00 	lea    rax,[rip+0x11c03]        # 0x4caea0
  4b929d:	0f 1f 00             	nop    DWORD PTR [rax]
  4b92a0:	e8 bb 39 f5 ff       	call   0x40cc60
  4b92a5:	48 c7 40 08 1b 00 00 	mov    QWORD PTR [rax+0x8],0x1b
  4b92ac:	00 
  4b92ad:	48 8d 0d 00 a7 02 00 	lea    rcx,[rip+0x2a700]        # 0x4e39b4
  4b92b4:	48 89 08             	mov    QWORD PTR [rax],rcx
  4b92b7:	48 8d 0d 42 ff 04 00 	lea    rcx,[rip+0x4ff42]        # 0x509200
  4b92be:	48 89 4c 24 48       	mov    QWORD PTR [rsp+0x48],rcx
  4b92c3:	48 89 44 24 50       	mov    QWORD PTR [rsp+0x50],rax
  4b92c8:	c6 44 24 3f 00       	mov    BYTE PTR [rsp+0x3f],0x0
  4b92cd:	48 8b 94 24 c8 01 00 	mov    rdx,QWORD PTR [rsp+0x1c8]
  4b92d4:	00 
  4b92d5:	48 8b 0a             	mov    rcx,QWORD PTR [rdx]
  4b92d8:	ff d1                	call   rcx
  4b92da:	48 8b 44 24 48       	mov    rax,QWORD PTR [rsp+0x48]
  4b92df:	48 8b 5c 24 50       	mov    rbx,QWORD PTR [rsp+0x50]
  4b92e4:	48 81 c4 d0 01 00 00 	add    rsp,0x1d0
  4b92eb:	5d                   	pop    rbp
  4b92ec:	c3                   	ret
  4b92ed:	48 89 7c 24 48       	mov    QWORD PTR [rsp+0x48],rdi
  4b92f2:	48 89 74 24 50       	mov    QWORD PTR [rsp+0x50],rsi
  4b92f7:	c6 44 24 3f 00       	mov    BYTE PTR [rsp+0x3f],0x0
  4b92fc:	48 8b 94 24 c8 01 00 	mov    rdx,QWORD PTR [rsp+0x1c8]
  4b9303:	00 
  4b9304:	48 8b 02             	mov    rax,QWORD PTR [rdx]
  4b9307:	ff d0                	call   rax
  4b9309:	48 8b 44 24 48       	mov    rax,QWORD PTR [rsp+0x48]
  4b930e:	48 8b 5c 24 50       	mov    rbx,QWORD PTR [rsp+0x50]
  4b9313:	48 81 c4 d0 01 00 00 	add    rsp,0x1d0
  4b931a:	5d                   	pop    rbp
  4b931b:	c3                   	ret
  4b931c:	48 89 44 24 48       	mov    QWORD PTR [rsp+0x48],rax
  4b9321:	48 89 5c 24 50       	mov    QWORD PTR [rsp+0x50],rbx
  4b9326:	c6 44 24 3f 00       	mov    BYTE PTR [rsp+0x3f],0x0
  4b932b:	48 8b 94 24 c8 01 00 	mov    rdx,QWORD PTR [rsp+0x1c8]
  4b9332:	00 
  4b9333:	48 8b 02             	mov    rax,QWORD PTR [rdx]
  4b9336:	ff d0                	call   rax
  4b9338:	48 8b 44 24 48       	mov    rax,QWORD PTR [rsp+0x48]
  4b933d:	48 8b 5c 24 50       	mov    rbx,QWORD PTR [rsp+0x50]
  4b9342:	48 81 c4 d0 01 00 00 	add    rsp,0x1d0
  4b9349:	5d                   	pop    rbp
  4b934a:	c3                   	ret
  4b934b:	48 89 4c 24 48       	mov    QWORD PTR [rsp+0x48],rcx
  4b9350:	48 89 7c 24 50       	mov    QWORD PTR [rsp+0x50],rdi
  4b9355:	48 89 c8             	mov    rax,rcx
  4b9358:	48 89 fb             	mov    rbx,rdi
  4b935b:	48 81 c4 d0 01 00 00 	add    rsp,0x1d0
  4b9362:	5d                   	pop    rbp
  4b9363:	c3                   	ret
  4b9364:	e8 f7 9b f7 ff       	call   0x432f60
  4b9369:	48 8b 44 24 48       	mov    rax,QWORD PTR [rsp+0x48]
  4b936e:	48 8b 5c 24 50       	mov    rbx,QWORD PTR [rsp+0x50]
  4b9373:	48 81 c4 d0 01 00 00 	add    rsp,0x1d0
  4b937a:	5d                   	pop    rbp
  4b937b:	c3                   	ret
  4b937c:	0f 1f 40 00          	nop    DWORD PTR [rax+0x0]
  4b9380:	e8 9b 13 fb ff       	call   0x46a720
  4b9385:	e9 d6 fc ff ff       	jmp    0x4b9060
  4b938a:	cc                   	int3
  4b938b:	cc                   	int3
  4b938c:	cc                   	int3
  4b938d:	cc                   	int3
  4b938e:	cc                   	int3
  4b938f:	cc                   	int3
  4b9390:	cc                   	int3
  4b9391:	cc                   	int3
  4b9392:	cc                   	int3
  4b9393:	cc                   	int3
  4b9394:	cc                   	int3
  4b9395:	cc                   	int3
  4b9396:	cc                   	int3
  4b9397:	cc                   	int3
  4b9398:	cc                   	int3
  4b9399:	cc                   	int3
  4b939a:	cc                   	int3
  4b939b:	cc                   	int3
  4b939c:	cc                   	int3
  4b939d:	cc                   	int3
  4b939e:	cc                   	int3
  4b939f:	cc                   	int3
  4b93a0:	49 3b 66 10          	cmp    rsp,QWORD PTR [r14+0x10]
  4b93a4:	76 25                	jbe    0x4b93cb
  4b93a6:	55                   	push   rbp
  4b93a7:	48 89 e5             	mov    rbp,rsp
  4b93aa:	48 83 ec 10          	sub    rsp,0x10
  4b93ae:	4d 8b 66 20          	mov    r12,QWORD PTR [r14+0x20]
  4b93b2:	4d 85 e4             	test   r12,r12
  4b93b5:	75 1b                	jne    0x4b93d2
  4b93b7:	48 8b 42 08          	mov    rax,QWORD PTR [rdx+0x8]
  4b93bb:	48 8b 5a 10          	mov    rbx,QWORD PTR [rdx+0x10]
  4b93bf:	90                   	nop
  4b93c0:	e8 9b d3 fe ff       	call   0x4a6760
  4b93c5:	48 83 c4 10          	add    rsp,0x10
  4b93c9:	5d                   	pop    rbp
  4b93ca:	c3                   	ret
  4b93cb:	e8 d0 12 fb ff       	call   0x46a6a0
  4b93d0:	eb ce                	jmp    0x4b93a0
  4b93d2:	4c 8d 6c 24 20       	lea    r13,[rsp+0x20]
  4b93d7:	4d 39 2c 24          	cmp    QWORD PTR [r12],r13
  4b93db:	75 da                	jne    0x4b93b7
  4b93dd:	49 89 24 24          	mov    QWORD PTR [r12],rsp
  4b93e1:	eb d4                	jmp    0x4b93b7
  4b93e3:	cc                   	int3
  4b93e4:	cc                   	int3
  4b93e5:	cc                   	int3
  4b93e6:	cc                   	int3
  4b93e7:	cc                   	int3
  4b93e8:	cc                   	int3
  4b93e9:	cc                   	int3
  4b93ea:	cc                   	int3
  4b93eb:	cc                   	int3
  4b93ec:	cc                   	int3
  4b93ed:	cc                   	int3
  4b93ee:	cc                   	int3
  4b93ef:	cc                   	int3
  4b93f0:	cc                   	int3
  4b93f1:	cc                   	int3
  4b93f2:	cc                   	int3
  4b93f3:	cc                   	int3
  4b93f4:	cc                   	int3
  4b93f5:	cc                   	int3
  4b93f6:	cc                   	int3
  4b93f7:	cc                   	int3
  4b93f8:	cc                   	int3
  4b93f9:	cc                   	int3
  4b93fa:	cc                   	int3
  4b93fb:	cc                   	int3
  4b93fc:	cc                   	int3
  4b93fd:	cc                   	int3
  4b93fe:	cc                   	int3
  4b93ff:	cc                   	int3
  4b9400:	49 3b 66 10          	cmp    rsp,QWORD PTR [r14+0x10]
  4b9404:	0f 86 a1 01 00 00    	jbe    0x4b95ab
  4b940a:	55                   	push   rbp
  4b940b:	48 89 e5             	mov    rbp,rsp
  4b940e:	48 83 ec 68          	sub    rsp,0x68
  4b9412:	48 8b 15 bf 97 0e 00 	mov    rdx,QWORD PTR [rip+0xe97bf]        # 0x5a2bd8
  4b9419:	0f 1f 80 00 00 00 00 	nop    DWORD PTR [rax+0x0]
  4b9420:	48 83 fa 01          	cmp    rdx,0x1
  4b9424:	0f 8e 0b 01 00 00    	jle    0x4b9535
  4b942a:	4c 8b 05 9f 97 0e 00 	mov    r8,QWORD PTR [rip+0xe979f]        # 0x5a2bd0
  4b9431:	4d 8b 48 10          	mov    r9,QWORD PTR [r8+0x10]
  4b9435:	49 83 78 18 07       	cmp    QWORD PTR [r8+0x18],0x7
  4b943a:	75 7b                	jne    0x4b94b7
  4b943c:	41 81 39 2d 2d 61 62 	cmp    DWORD PTR [r9],0x62612d2d
  4b9443:	75 6c                	jne    0x4b94b1
  4b9445:	66 41 81 79 04 6f 75 	cmp    WORD PTR [r9+0x4],0x756f
  4b944c:	75 5d                	jne    0x4b94ab
  4b944e:	41 80 79 06 74       	cmp    BYTE PTR [r9+0x6],0x74
  4b9453:	74 06                	je     0x4b945b
  4b9455:	48 83 fa 01          	cmp    rdx,0x1
  4b9459:	eb 60                	jmp    0x4b94bb
  4b945b:	44 0f 11 7c 24 48    	movups XMMWORD PTR [rsp+0x48],xmm15
  4b9461:	48 8b 05 38 18 0e 00 	mov    rax,QWORD PTR [rip+0xe1838]        # 0x59aca0
  4b9468:	48 8b 1d 39 18 0e 00 	mov    rbx,QWORD PTR [rip+0xe1839]        # 0x59aca8
  4b946f:	e8 0c 7c fa ff       	call   0x461080
  4b9474:	48 8d 0d c5 a9 00 00 	lea    rcx,[rip+0xa9c5]        # 0x4c3e40
  4b947b:	48 89 4c 24 48       	mov    QWORD PTR [rsp+0x48],rcx
  4b9480:	48 89 44 24 50       	mov    QWORD PTR [rsp+0x50],rax
  4b9485:	48 8b 1d 3c 93 0e 00 	mov    rbx,QWORD PTR [rip+0xe933c]        # 0x5a27c8
  4b948c:	48 8d 05 4d fd 04 00 	lea    rax,[rip+0x4fd4d]        # 0x5091e0
  4b9493:	48 8d 4c 24 48       	lea    rcx,[rsp+0x48]
  4b9498:	bf 01 00 00 00       	mov    edi,0x1
  4b949d:	48 89 fe             	mov    rsi,rdi
  4b94a0:	e8 3b 21 ff ff       	call   0x4ab5e0
  4b94a5:	48 83 c4 68          	add    rsp,0x68
  4b94a9:	5d                   	pop    rbp
  4b94aa:	c3                   	ret
  4b94ab:	48 83 fa 01          	cmp    rdx,0x1
  4b94af:	eb 0a                	jmp    0x4b94bb
  4b94b1:	48 83 fa 01          	cmp    rdx,0x1
  4b94b5:	eb 04                	jmp    0x4b94bb
  4b94b7:	48 83 fa 01          	cmp    rdx,0x1
  4b94bb:	7e 78                	jle    0x4b9535
  4b94bd:	49 83 78 18 0b       	cmp    QWORD PTR [r8+0x18],0xb
  4b94c2:	75 71                	jne    0x4b9535
  4b94c4:	48 ba 2d 2d 73 65 6c 	movabs rdx,0x742d666c65732d2d
  4b94cb:	66 2d 74 
  4b94ce:	49 39 11             	cmp    QWORD PTR [r9],rdx
  4b94d1:	75 62                	jne    0x4b9535
  4b94d3:	66 41 81 79 08 65 73 	cmp    WORD PTR [r9+0x8],0x7365
  4b94da:	75 59                	jne    0x4b9535
  4b94dc:	41 80 79 0a 74       	cmp    BYTE PTR [r9+0xa],0x74
  4b94e1:	75 52                	jne    0x4b9535
  4b94e3:	e8 78 fb ff ff       	call   0x4b9060
  4b94e8:	48 85 c0             	test   rax,rax
  4b94eb:	74 42                	je     0x4b952f
  4b94ed:	44 0f 11 7c 24 58    	movups XMMWORD PTR [rsp+0x58],xmm15
  4b94f3:	74 04                	je     0x4b94f9
  4b94f5:	48 8b 40 08          	mov    rax,QWORD PTR [rax+0x8]
  4b94f9:	48 89 44 24 58       	mov    QWORD PTR [rsp+0x58],rax
  4b94fe:	48 89 5c 24 60       	mov    QWORD PTR [rsp+0x60],rbx
  4b9503:	48 8b 1d c6 92 0e 00 	mov    rbx,QWORD PTR [rip+0xe92c6]        # 0x5a27d0
  4b950a:	48 8d 05 cf fc 04 00 	lea    rax,[rip+0x4fccf]        # 0x5091e0
  4b9511:	48 8d 4c 24 58       	lea    rcx,[rsp+0x58]
  4b9516:	bf 01 00 00 00       	mov    edi,0x1
  4b951b:	48 89 fe             	mov    rsi,rdi
  4b951e:	66 90                	xchg   ax,ax
  4b9520:	e8 9b 21 ff ff       	call   0x4ab6c0
  4b9525:	b8 01 00 00 00       	mov    eax,0x1
  4b952a:	e8 b1 d1 fe ff       	call   0x4a66e0
  4b952f:	48 83 c4 68          	add    rsp,0x68
  4b9533:	5d                   	pop    rbp
  4b9534:	c3                   	ret
  4b9535:	48 8d 15 04 a9 00 00 	lea    rdx,[rip+0xa904]        # 0x4c3e40
  4b953c:	48 89 54 24 38       	mov    QWORD PTR [rsp+0x38],rdx
  4b9541:	4c 8d 05 f8 f3 04 00 	lea    r8,[rip+0x4f3f8]        # 0x508940
  4b9548:	4c 89 44 24 40       	mov    QWORD PTR [rsp+0x40],r8
  4b954d:	48 8b 1d 74 92 0e 00 	mov    rbx,QWORD PTR [rip+0xe9274]        # 0x5a27c8
  4b9554:	48 8d 05 85 fc 04 00 	lea    rax,[rip+0x4fc85]        # 0x5091e0
  4b955b:	48 8d 4c 24 38       	lea    rcx,[rsp+0x38]
  4b9560:	bf 01 00 00 00       	mov    edi,0x1
  4b9565:	48 89 fe             	mov    rsi,rdi
  4b9568:	e8 53 21 ff ff       	call   0x4ab6c0
  4b956d:	48 8d 15 cc a8 00 00 	lea    rdx,[rip+0xa8cc]        # 0x4c3e40
  4b9574:	48 89 54 24 28       	mov    QWORD PTR [rsp+0x28],rdx
  4b9579:	48 8d 15 d0 f3 04 00 	lea    rdx,[rip+0x4f3d0]        # 0x508950
  4b9580:	48 89 54 24 30       	mov    QWORD PTR [rsp+0x30],rdx
  4b9585:	48 8b 1d 3c 92 0e 00 	mov    rbx,QWORD PTR [rip+0xe923c]        # 0x5a27c8
  4b958c:	48 8d 05 4d fc 04 00 	lea    rax,[rip+0x4fc4d]        # 0x5091e0
  4b9593:	48 8d 4c 24 28       	lea    rcx,[rsp+0x28]
  4b9598:	bf 01 00 00 00       	mov    edi,0x1
  4b959d:	48 89 fe             	mov    rsi,rdi
  4b95a0:	e8 1b 21 ff ff       	call   0x4ab6c0
  4b95a5:	48 83 c4 68          	add    rsp,0x68
  4b95a9:	5d                   	pop    rbp
  4b95aa:	c3                   	ret
  4b95ab:	e8 70 11 fb ff       	call   0x46a720
  4b95b0:	e9 4b fe ff ff       	jmp    0x4b9400
