
# 1. Basic Reverse

***

Chương trình của chúng ta như sau:

```c
int __fastcall main(int argc, const char **argv, const char **envp)
{
  FILE *v3; // rax
  char Buffer[112]; // [rsp+20h] [rbp-70h] BYREF

  sub_140001720(argc, argv, envp);
  sub_140002910("Input: ");
  v3 = __acrt_iob_func(0);
  fgets(Buffer, 100, v3);
  Buffer[strcspn(Buffer, "\n")] = 0;
  if ( sub_140001490(Buffer) )
    puts("Correct!");
  else
    puts("Wrong!");
  return 0;
}
```

Bài này chỉ có một hàm chính là `sub_140001490`, ta chỉ cần phân tích nó là làm được:

```c
_BOOL8 __fastcall sub_140001490(char *inp)
{
  char `anh nho em nhieu lam`[28]; // [rsp+20h] [rbp-20h] BYREF
  int i; // [rsp+3Ch] [rbp-4h]

  strcpy(`anh nho em nhieu lam`, "anh nho em nhieu lam");
  if ( strlen(inp) != 77 )
    return false;
  for ( i = 0; i <= 76; ++i )
    inp[i] ^= `anh nho em nhieu lam`[i % 20];
  return memcmp(inp, &Buf2_, 77u) == 0;
}
```

Hàm này bản chất chỉ là xor cơ bản với `key` là **`anh nho em nhieu lam`** được xor 77 lần và sau đó `cmp` với `Buf2` 

<p align="center"><img src="IMG/Pasted%20image%2020261221094224.png" alt="Pasted image 20261221094224.png"></p>

Vì `Buf2` nằm trong section `.bss` nên ta cần dump bằng cách `dynamic analysis` (hoặc có thể bấm X vào để xem hàm gán các giá trị cho nó)

<p align="center"><img src="IMG/Pasted%20image%2020261221104741.png" alt="Pasted image 20261221104741.png"></p>

Script solve:

```python
a = "anh nho em nhieu lam"

flag = bytearray()

enc = [42, 45, 59, 99, 21, 28, 14, 73, 69, 30, 65, 1, 72, 14, 12, 26, 0, 13, 15, 5, 65, 3, 7, 73, 78, 10, 6, 69, 17, 77, 65, 0, 0, 73, 22, 20, 73, 83, 65, 30, 0, 1, 72, 71, 7, 7, 79, 65, 11, 5, 0, 3, 7, 0, 69, 13, 69, 1, 65, 8, 12, 78, 4, 65, 78, 9, 1, 72, 69, 15, 65, 0, 72, 4, 4, 28, 93]

for i in range(77):

    flag.append(enc[i] ^ ord(a[i % 20]))

print(flag.decode())

# KCSC{tai sao gio anh moi biet anh sai? sao gio anh moi xem em la anh ban mai}

```

***

# 2. AntidisasE8mbly

Ban đầu em thực hiện đọc mã giả của bài này để xem sao:

<p align="center"><img src="IMG/Pasted%20image%2020261221100444.png" alt="Pasted image 20261221100444.png"></p>

Đọc sơ qua thì thấy đây đơn giản chỉ là check pass và khi đúng nó sẽ khôi phục lại ảnh, nhảy vào hàm check pass thì ta thấy:

<p align="center"><img src="IMG/Pasted%20image%2020261221100642.png" alt="Pasted image 20261221100642.png"></p>

- Chương trình bị break pseudo và không F5 lại được, nhận ra ngay đây là kĩ thuật `Junk bytes`, tạo ra các bytes rác như `E8`, `E9` ... nằm giữa 2 lệnh nhảy. 
- Bản chất `E8` là `CALL rel32` , cho nên nó sẽ lấy 4 bytes tiếp theo để làm địa chỉ nhảy, tác giả cố tình nhét lệnh này để làm rối disassembler:

Ta có thể bật xem opcode trong IDA để xem rõ hơn:

<p align="center"><img src="IMG/Pasted%20image%2020261221101427.png" alt="Pasted image 20261221101427.png"></p>

<p align="center"><img src="IMG/Pasted%20image%2020261221101456.png" alt="Pasted image 20261221101456.png"></p>

Muốn patch cũng đơn giản, ta chỉ cần `nop` nó sau đó bấm `U` để Undefine, rồi `C` để Make code lại, sau đó trỏ lên lại đầu hàm và ấn `P` để Make Function, sau khi patch, ta có được:

<p align="center"><img src="IMG/Pasted%20image%2020261221102703.png" alt="Pasted image 20261221102703.png"></p>

Trace theo hàm `sub_140001490`:

<p align="center"><img src="IMG/Pasted%20image%2020261221104955.png" alt="Pasted image 20261221104955.png"></p>

Hàm này đơn giản chỉ là gọi RC4 (`BCryptDecrypt` với `BCRYPT_RC4_ALGORITHM`) bằng key tại `0x140047130` (**`keyRC4`**)

<p align="center"><img src="IMG/Pasted%20image%2020261221105131.png" alt="Pasted image 20261221105131.png"></p>

Vì RC4 là mã đối xứng, mật khẩu cần nhập chính là RC4 decrypt của blob trên với key `keyRC4`:

<p align="center"><img src="IMG/Pasted%20image%2020261221105228.png" alt="Pasted image 20261221105228.png"></p>

Ném vào CyberChef ta có được `recruiment2027` là password. Tiến hành nhập password vào chall ta có:

<p align="center"><img src="IMG/Pasted%20image%2020261221105331.png" alt="Pasted image 20261221105331.png"></p>

**`KCSC{now_U_can_NOP_junk_bytes_and_use_CyberChef}`**

(Lúc này MacOS lỏ không xử lý được WinAPI nên em mượn máy của một anh trong BTC để lấy ảnh submit flag :v)

***

# 3. Simple patch me

Đây là một challenge với những kỹ thuật antidebug cơ bản, đầu tiên ngó thấy có `TLSCallback` nên mở lên xem sao:

<p align="center"><img src="IMG/Pasted%20image%2020261222130846.png" alt="Pasted image 20261222130846.png"></p>

TLS là gì:

- **TLS (Thread-local storage):** kỹ thuật cho phép mỗi `thread` có bản sao riêng của một biến, nên các `thread` đọc/ghi độc lập mà không ảnh hưởng lẫn nhau.
- **TLS callback:** hàm được gọi khi `thread` bắt đầu hoặc kết thúc, dùng để khởi tạo biến local cho `thread` đó.
- Debugger thông thường hay bắt đầu ở `entry point` hoặc `main`. **TLS callback** được thực thi trước **entry point** của chương trình, điều này có nghĩa là **nó có thể chạy trước khi debugger can thiệp** theo mặc định nếu không đặt breakpoint hoặc không bật tùy chọn bắt TLS, lúc đó debugger sẽ bỏ qua TLS callback và code ở đó thì đã chạy xong.

Cụ thể trong bài này, **`TLS Callback`** sẽ kiểm tra xem chương trình có đang được debug hay không, nếu có sẽ in ra `"Phat hien hacker roi nha!"` và `exit`, muốn patch thì khá đơn giản, ta chỉ cần `NOP` nó hoặc đặt breakpoint xong `Set IP` qua chỗ khác.

Tiếp theo đi đến hàm main:

<p align="center"><img src="IMG/Pasted%20image%2020261222131829.png" alt="Pasted image 20261222131829.png"></p>

Ta cần chú ý rõ **format string** ở đây:

<p align="center"><img src="IMG/Pasted%20image%2020261222131903.png" alt="Pasted image 20261222131903.png"></p>

Hàm nhận `input` vào `Str1` với tối đa **8 kí tự `char`**, và sau đó lại so sánh với chuỗi **9 ký tự `helloKCSC`**. Nếu sai sẽ trả về `wrong`.

Ta có thể patch phần này bằng `dynamic debugging`, cụ thể:

<p align="center"><img src="IMG/Pasted%20image%2020261222132328.png" alt="Pasted image 20261222132328.png"></p>

- `%8s` có giá trị là

`25 38 73 00 49 6E 70 75 74 20 65 72 72 6F 72 21`

- Khi ta muốn nó luôn nhận `s` mà không dính bất kì ràng buộc nào, ta có thể đơn giản xoá số 8 đi, bằng cách dịch byte đó và set bằng `0`
- Và vì `0x73` = `s` và `0x38` = `8`, nên ta có thể dịch `'s'` về bên trái đè lên số `8` (hoặc có thể thay `38` bằng `39` tức là kí tự `9`).

<p align="center"><img src="IMG/Pasted%20image%2020261222133316.png" alt="Pasted image 20261222133316.png"></p>

Khi này em nghĩ đã ngon ăn nên F9 cho chạy ra flag luôn, và nhận về fake flag :v

Phân tích kỹ hơn thì thấy:

Sau đó chương trình in thông báo `Dung roiii, gio ban da co' kho'a generate flag!` và chuyển sang hàm generate. 

<p align="center"><img src="IMG/Pasted%20image%2020261222134825.png" alt="Pasted image 20261222134825.png"></p>

Bấm vô từng hàm thì thấy thủ phạm ở ngay trong hàm **`sub_140001E40`**

<p align="center"><img src="IMG/Pasted%20image%2020261222135004.png" alt="Pasted image 20261222135004.png"></p>

- Ngay đầu hàm nó gọi API `IsDebuggerPresent()`.
- Nếu giá trị trả về khác 0, chương trình lấy 32 byte bắt đầu từ RVA `0x141E0`, XOR từng byte với `0x5A`, in kết quả rồi sleep 3 giây và thoát. Hai dãy byte đó sau khi giải thì ra:

**`KCSC{sus_sus_amongus_fake_phake}`**

- Lúc này nhìn tưởng dụ em cho không dám nhập flag nên cũng ráng nhập cái đó vô :V
- Thật ra đây là nhánh dành cho lúc debugger còn attach. F9 chỉ tiếp tục chạy chương trình, không detach debugger, nên `IsDebuggerPresent()` vẫn trả về `1` và em cứ nhận đúng fake flag này. Muốn đi nhánh thật thì patch `format string`, lưu file rồi chạy file đó bình thường bên ngoài debugger. Nếu vẫn debug thì có thể ép nhánh `IsDebuggerPresent()` trả về 0, nhưng chạy ngoài debugger đơn giản hơn. Và trong thi em thấy lỡ rồi nên dùng debug ép nhánh đó về 0 luôn (đó là quyết định sai lầm vì tốn thời gian cho một thứ không đáng :v)

<p align="center"><img src="IMG/Pasted%20image%2020261222135423.png" alt="Pasted image 20261222135423.png"></p>

Sau khi patch xong hết, thì lấy flag thôi:

<p align="center"><img src="IMG/Pasted%20image%2020261222140740.png" alt="Pasted image 20261222140740.png"></p>

Nhìn padding `=` thì đoán đây là chuỗi `base64` nên ném lên CyberChef thôi (macOS lỏ nên nó hiện cái lên rồi mất nên khi thi em phải lấy điện thoại ra rồi chụp lại xong viết tay lại:V)

<p align="center"><img src="IMG/Pasted%20image%2020261222140944.png" alt="Pasted image 20261222140944.png"></p>

**`KCSC{ai_l0v3_yoU_p4tch_patch_paCpAC_m0ahmo4h<3333}`**

***

# BONUS: 4. Made in heaven

Ban đầu em chọn bài này vì muốn claim bounty, nhưng tiếc đã lỡ hẹn với nó vì đọc không nổi asm.

Khi scout thì thấy chương trình khá đơn giản:

<p align="center"><img src="IMG/Pasted%20image%2020261221162432.png" alt="Pasted image 20261221162432.png"></p>

Thấy hàm `unk_401040` lạ lạ nên mở lên xem thử thì thấy nó lạ thật:

<p align="center"><img src="IMG/Pasted%20image%2020261221162634.png" alt="Pasted image 20261221162634.png"></p>

Khi đó em thấy `push 33h` và `retf` làm cho chương trình lỗi nên research thì biết đây là kỹ thuật **`Heaven's gate`**

<p align="center"><img src="IMG/Pasted%20image%2020261221163122.png" alt="Pasted image 20261221163122.png"></p>

File chall chạy trên 32-bit, nhưng bên trong nó giấu đoạn code 64-bit chính nhờ kỹ thuật đó.

Giải thích đơn giản:

 CPU x86-64 có 2 chế độ chạy code 32-bit và 64-bit.

- Chế độ nào được quyết định bởi thanh ghi **CS (code segment)**.
- Trên Windows x64:

CS = 0x23 -> đang chạy 32-bit

CS = 0x33 -> đang chạy 64-bit

Lệnh **retf** (far return) là lệnh **"nhảy xa"**: nó lấy từ stack ra địa chỉ đích và giá trị CS mới. Đoạn code này:

```
00401050: 6a 33
	push 0x33
00401052: 50
	push eax
00401053: cb
	retf
```

→ Từ 32-bit, nó nhảy sang chạy code 64-bit. Đây chính là **"heaven's gate"**

(References : https://sachiel-archangel.medium.com/analysis-of-heavens-gate-part-1-62cca0ace6f0, https://blog.vincss.net/vi/re015-heavens-gate-mot-ki-thuat-cu-nhung-hieu-qua-2/,...)

Ban đầu khá ngây thơ vì em nghĩ chỉ cần patch `0x33` thành `0x23` cho nó về lại 32-bit là chạy như bình thường.

<p align="center"><img src="IMG/Pasted%20image%2020261221163952.png" alt="Pasted image 20261221163952.png"></p>

Nhưng chỗ em patch. Đó lại là chỗ để đi vào 64-bit. Đổi nó thành 0x23 thì CPU vẫn nhảy tới shellcode đó nhưng lại chạy ở 32-bit, mà shellcode lại viết cho 64-bit -> CPU giải sai và crash.

Mò thêm thì biết shellcode không bao giờ quay về 32-bit được cả. Nó kết thúc bằng một lệnh syscall kill luôn process (phân tích assembly ở dưới). Nên patch đằng nào cũng không được.

Sau đó khi em tham khảo thêm thì thấy người ta lấy shellcode ra ngoài để phân tích (ref: https://crackmes.one/crackme/63b15b5333c5d43ab4ecf226), shellcode thì được khởi tạo bằng `VirtualAlloc`  nên có thể được dump ra từ mảng `unk_4021E0` lúc thấy nó copy vào.

<p align="center"><img src="IMG/Pasted%20image%2020261221164821.png" alt="Pasted image 20261221164821.png"></p>

Và khi dùng https://defuse.ca/online-x86-assembler.htm#disassembly2 để giải mã:

```assembly
0:  89 db                   mov    ebx,ebx  
2:  89 c9                   mov    ecx,ecx  
4:  89 d2                   mov    edx,edx  
6:  4c 8d 2d b1 00 00 00    lea    r13,[rip+0xb1]        # 0xbe  
d:  45 31 e4                xor    r12d,r12d  
10: 41 83 fc 1a             cmp    r12d,0x1a  
14: 7d 51                   jge    0x67  
16: 42 0f b6 04 23          movzx  eax,BYTE PTR [rbx+r12*1]  
1b: 47 0f b6 74 25 00       movzx  r14d,BYTE PTR [r13+r12*1+0x0]  
21: 83 f8 61                cmp    eax,0x61  
24: 7c 18                   jl     0x3e  
26: 83 f8 7a                cmp    eax,0x7a  
29: 7f 2e                   jg     0x59  
2b: 83 e8 61                sub    eax,0x61  
2e: 44 01 f0                add    eax,r14d  
31: 83 f8 1a                cmp    eax,0x1a  
34: 7c 03                   jl     0x39  
36: 83 e8 1a                sub    eax,0x1a  
39: 83 c0 61                add    eax,0x61  
3c: eb 1b                   jmp    0x59  
3e: 83 f8 41                cmp    eax,0x41  
41: 7c 16                   jl     0x59  
43: 83 f8 5a                cmp    eax,0x5a  
46: 7f 11                   jg     0x59  
48: 83 e8 41                sub    eax,0x41  
4b: 44 01 f0                add    eax,r14d  
4e: 83 f8 1a                cmp    eax,0x1a  
51: 7c 03                   jl     0x56  
53: 83 e8 1a                sub    eax,0x1a  
56: 83 c0 41                add    eax,0x41  
59: 42 0f b6 3c 21          movzx  edi,BYTE PTR [rcx+r12*1]  
5e: 39 f8                   cmp    eax,edi  
60: 75 48                   jne    0xaa  
62: 41 ff c4                inc    r12d  
65: eb a9                   jmp    0x10  
67: 45 31 e4                xor    r12d,r12d  
6a: 41 83 fc 1a             cmp    r12d,0x1a  
6e: 7d 29                   jge    0x99  
70: 44 89 e0                mov    eax,r12d  
73: 83 f8 19                cmp    eax,0x19  
76: 7c 03                   jl     0x7b  
78: 83 e8 19                sub    eax,0x19  
7b: 83 c0 1a                add    eax,0x1a  
7e: 0f b6 3c 03             movzx  edi,BYTE PTR [rbx+rax*1]  
82: 46 0f b6 3c 21          movzx  r15d,BYTE PTR [rcx+r12*1]  
87: 41 31 ff                xor    r15d,edi  
8a: 42 0f b6 04 22          movzx  eax,BYTE PTR [rdx+r12*1]  
8f: 41 39 c7                cmp    r15d,eax  
92: 75 16                   jne    0xaa  
94: 41 ff c4                inc    r12d  
97: eb d1                   jmp    0x6a  
99: 49 c7 c2 ff ff ff ff    mov    r10,0xffffffffffffffff  
a0: 31 d2                   xor    edx,edx  
a2: b8 2c 00 00 00          mov    eax,0x2c  
a7: 0f 05                   syscall  
a9: cc                      int3  
aa: 49 c7 c2 ff ff ff ff    mov    r10,0xffffffffffffffff  
b1: ba 01 00 00 00          mov    edx,0x1  
b6: b8 2c 00 00 00          mov    eax,0x2c  
bb: 0f 05                   syscall  
bd: cc                      int3  
be: 00 02                   add    BYTE PTR [rdx],al  
c0: 02 04 0b                add    al,BYTE PTR [rbx+rcx*1]  
c3: 04 11                   add    al,0x11  
c5: 00 13                   add    BYTE PTR [rbx],dl  
c7: 08 0d 06 00 00 02       or     BYTE PTR [rip+0x2000006],cl        # 0x20000d3  
cd: 02 04 0b                add    al,BYTE PTR [rbx+rcx*1]  
d0: 04 11                   add    al,0x11  
d2: 00 13                   add    BYTE PTR [rbx],dl  
d4: 08                      .byte 0x8  
d5: 0d                      .byte 0xd  
d6: 06                      (bad)  
d7: 00                      .byte 0
```

Thật sự là khi on site em rất nản vì một phần lúc đó đã mệt và ngại đọc assembly, nên tới đoạn này em stuck luôn. 

Okay giờ thì phân tích coi đoạn shellcode này làm gì nhé:

### A. Khởi tạo

Đầu tiên, chương trình đã nạp sẵn một số giá trị thanh ghi trước khi thực hiện shellcode đó:

<p align="center"><img src="IMG/Pasted%20image%2020261221170012.png" alt="Pasted image 20261221170012.png"></p>

Bản thân nó chỉ nhận 4 giá trị trên stack, nạp vào eax/ebx/ecx/edx để chuẩn bị dữ liệu cho đoạn **shellcode 64-bit**, rồi `retf`.

### B. Setup

<p align="center"><img src="IMG/Pasted%20image%2020261221171009.png" alt="Pasted image 20261221171009.png"></p>

- Ở ba lệnh đầu, khi mode **64-bit**, nó luôn ghi đè toàn bộ thanh ghi **64-bit:** tức là phần cao **32-bit** tự động về 0. Code **32-bit** chỉ truyền con trỏ **32-bit** trong **ebx/ecx/edx**, nên phải làm sạch để có con trỏ **64-bit** hợp lệ (cơ bản về thanh ghi :v)
- `lea r13, [rip + 0xb1]`: tính địa chỉ. Trong x86-64, rip khi thực thi lệnh này trỏ tới lệnh kế tiếp. Lệnh dài 7 byte, bắt đầu 0x06, nên `rip` kế tiếp = 0x0d. Vậy:

**r13 = 0x0d + 0xb1 = 0xbe**

### C. Loop 1

<p align="center"><img src="IMG/Pasted%20image%2020261221171021.png" alt="Pasted image 20261221171021.png"></p>

##### 1. Khởi tạo

- Đoạn này chủ yếu là khởi tạo loop với 26 lần lặp.

##### 2. Lấy data

<p align="center"><img src="IMG/Pasted%20image%2020261221171311.png" alt="Pasted image 20261221171311.png"></p>

- `movzx dest, byte ptr [mem]`: đọc 1 byte từ bộ nhớ, mở rộng thành 32-bit bằng cách thêm 0 ở trên, bỏ vào thanh ghi đích. Khi đó eax chỉ chứa giá trị 0..255.
- `[rbx + r12] = input[i]; [r13 + r12] = shift[i].`

Ở đây ví dụ như mọi ký tự là 1 byte.

Thì ta có:

**a. Nhánh chữ thường:**

<p align="center"><img src="IMG/Pasted%20image%2020261221171513.png" alt="Pasted image 20261221171513.png"></p>

Tương đương : `if ('a' <= c && c <= 'z')`

Và nếu true thì:

<p align="center"><img src="IMG/Pasted%20image%2020261221171639.png" alt="Pasted image 20261221171639.png"></p>

Lúc này khá rối nhưng nói đơn giản là % 26 được compiler tối ưu :v

**b. Nhánh chữ hoa**:

<p align="center"><img src="IMG/Pasted%20image%2020261221171754.png" alt="Pasted image 20261221171754.png"></p>

Ta có thể thấy giống y hệt như cái ở trên nhưng lần này là dùng **'A'** - **'Z'**

Và nếu không phải chữ cái thì đều `jump` tới `0x59`.

##### 3. So sánh

<p align="center"><img src="IMG/Pasted%20image%2020261221171957.png" alt="Pasted image 20261221171957.png"></p>

Nếu khác thì nhảy tới `0xaa`. Nếu bằng thì tăng i và quay lại `0x10`.

### D. Loop 2

##### 1. Khởi tạo

<p align="center"><img src="IMG/Pasted%20image%2020261221172133.png" alt="Pasted image 20261221172133.png"></p>

- `xor r12d, r12d` dùng để gán `r12d = 0`. Sau đó chương trình so sánh `r12d` với `0x1a` (26): nếu `r12d >= 26` thì `jge 0x99` để thoát loop. Vậy đây là bước khởi tạo bộ đếm `i = 0` cho Loop 2, chạy từ `0` đến `25`.

##### 2. Loop

<p align="center"><img src="IMG/Pasted%20image%2020261221172224.png" alt="Pasted image 20261221172224.png"></p>

Đoạn này code đọc `val[26 + i]` cho `i = 0..24` còn khi `i = 25` thì lại đọc `val[26]`. Chỗ này em cũng chưa hiểu lắm vì nhìn như đang định viết `(i + 26) % 26` hay sao đó :v

##### 3. Xor loop

<p align="center"><img src="IMG/Pasted%20image%2020261221172601.png" alt="Pasted image 20261221172601.png"></p>

- Về đoạn này loop 25 vòng để xor `byte ptr [rbx + rax]` với `byte ptr [rbx + r12]`, nếu không đúng bảng `table` thì sẽ `jmp` tới fail. Lúc này lờ mờ đoán ra là `input` của mình sẽ xor với mảng `key` nào đấy.

### E. End

Nếu chạy hết loop 2 mà giá trị đúng:

<p align="center"><img src="IMG/Pasted%20image%2020261221172929.png" alt="Pasted image 20261221172929.png"></p>

Nếu chạy hết loop 2 mà giá trị sai:

<p align="center"><img src="IMG/Pasted%20image%2020261221172958.png" alt="Pasted image 20261221172958.png"></p>

Lúc này em research lại về `syscall` trên x64 thì có thêm vài insights:

- Số hiệu `syscall` nằm ở `eax`; `0x2c` = **NtTerminateProcess** (ở build hiện tại).
- **Tham số 1 (handle process)** nằm ở `r10`, -1 là **pseudo-handle của "process hiện tại".**
- **Tham số 2 (exit status)** nằm ở `rdx`, 0 = thành công, 1 = thất bại.
- **syscall** chuyển vào kernel, kernel kết thúc process, không trả về.

(Reference : https://j00ru.vexillium.org/syscalls/nt/64/, https://en.wikipedia.org/wiki/System_call)

Và đây cũng chính là lý do process bị kill ngay ở 64-bit mode :v

<p align="center"><img src="IMG/Pasted%20image%2020261221173910.png" alt="Pasted image 20261221173910.png"></p>

Tiếp theo disassembler vẫn dịch 26 bytes tiếp theo, đọc thấy rất ảo nhưng xem lại thì thấy đây thực chất là mảng `data` nào đó, vì 

<p align="center"><img src="IMG/Pasted%20image%2020261221174041.png" alt="Pasted image 20261221174041.png"></p>

- `lea` này nó trỏ đúng vào `0xbe`, mà 26 bytes này từ `0xbe` tới `0xd7`
- `0xbe + 26 = 0xd8 = 216,` vừa hết shellcode. Gọi đây là bảng `a[0..25]`.
- `Bảng table (ở 0x4021c0)` và `key (ở 0x4022b8)` không nằm trong 216 byte, nó ở trong `.rdata` và được truyền qua `rdx, rcx`.

<p align="center"><img src="IMG/Pasted%20image%2020261221174814.png" alt="Pasted image 20261221174814.png"></p>

Lúc đó ta chỉ việc dump nó ra để viết solve.

Khi đó ta ghép tất cả lại, được pseudo như sau:

```c
uint8_t a[26] = {
        0,2,2,4,11,4,17,0,19,8,13,6,0,
        0,2,2,4,11,4,17,0,19,8,13,6,0
    };

    // Loop 1:
    for (int i = 0; i < 26; i++) {
        int c = input[i];
        if ('a' <= c && c <= 'z')
            c = (c - 'a' + a[i]) % 26 + 'a';
        else if ('A' <= c && c <= 'Z')
            c = (c - 'A' + a[i]) % 26 + 'A';
        if (c != key[i])
            NtTerminateProcess(-1, 1);
    }

    // Loop 2:
    for (int i = 0; i < 26; i++) {
        int j = (i < 25) ? i + 26 : 26;
        if ((input[j] ^ key[i]) != table[i])
            NtTerminateProcess(-1, 1);
    }

    NtTerminateProcess(-1, 0);
```

### F. Solve

Giờ thì dump 3 mảng cần dùng ra rồi đưa thẳng vào Python. `a` là 26 byte cuối của shellcode, `key` nằm ở `0x4022b8`, còn `table` nằm ở `0x4021c0`:

```python
a = [
    0x00, 0x02, 0x02, 0x04, 0x0B, 0x04, 0x11, 0x00, 0x13,
    0x08, 0x0D, 0x06, 0x00, 0x00, 0x02, 0x02, 0x04, 0x0B,
    0x04, 0x11, 0x00, 0x13, 0x08, 0x0D, 0x06, 0x00,
]

key = b"U_jegi_lxieted_jilzvn_onze"
table = [
    0x0A, 0x3E, 0x04, 0x01, 0x38, 0x1E, 0x3A, 0x00, 0x1B,
    0x06, 0x08, 0x11, 0x3A, 0x10, 0x30, 0x35, 0x22, 0x2F,
    0x29, 0x35, 0x31, 0x6E, 0x5C, 0x5D, 0x4D, 0x3A,
]
```

Loop 1 mã hóa từng chữ cái, nên chỉ cần đảo phép cộng trừ `a[i]` khỏi `key[i]`.

Loop 2 hơi dễ nhầm ở vòng cuối. Với `i = 0..24`, nó kiểm tra `input[26 + i] ^ key[i] == table[i]`, vậy 25 byte tiếp theo là `key[i] ^ table[i]`. Riêng `i = 25`, code lại đọc `input[26]`, tức byte đầu của đoạn này lần thứ hai.

```python
a = [
0x00, 0x02, 0x02, 0x04, 0x0B, 0x04, 0x11, 0x00, 0x13,
0x08, 0x0D, 0x06, 0x00, 0x00, 0x02, 0x02, 0x04, 0x0B,
0x04, 0x11, 0x00, 0x13, 0x08, 0x0D, 0x06, 0x00,
]

key = b"U_jegi_lxieted_jilzvn_onze"
table = [
0x0A, 0x3E, 0x04, 0x01, 0x38, 0x1E, 0x3A, 0x00, 0x1B,
0x06, 0x08, 0x11, 0x3A, 0x10, 0x30, 0x35, 0x22, 0x2F,
0x29, 0x35, 0x31, 0x6E, 0x5C, 0x5D, 0x4D, 0x3A,
]

fi = bytearray()
for u, v in zip(key, a):
	if ord("a") <= u <= ord("z"):
		u = (u - ord("a") - v) % 26 + ord("a")
	elif ord("A") <= u <= ord("Z"):
		u = (u - ord("A") - v) % 26 + ord("A")
	fi.append(u)

se = bytes(key[i] ^ table[i] for i in range(25))

assert se[0] ^ key[25] == table[25]

flag = b"KCSC{" + fi + se + b"}"

print(flag.decode())

# KCSC{U_have_learned_heaven_gate_and_welcome_to_KCSC_1337}
```

Rất tiếc nếu đủ bình tĩnh và tỉnh táo thì đã có thể solve bài này...

***

# BONUS: 5. RC

Bài này em chọn vì thấy tag EZ (lúc sau mới biết là trôn :V).

Đầu tiên, chall này cung cấp ta 2 files đó là **`RC.exe`**, và **`RC.dll`**.

<p align="center"><img src="IMG/Pasted%20image%2020261222142601.png" alt="Pasted image 20261222142601.png"></p>

Mở **`RC.exe`** lên thấy nó đang dùng command lạ nên ngó qua **`Import`** xem ra sao thì thấy nó import file `.dll`.

<p align="center"><img src="IMG/Pasted%20image%2020261222142650.png" alt="Pasted image 20261222142650.png"></p>

Cho nên em bỏ cái này và chuyển qua phân tích file `.dll` luôn.

Mở lên thì thấy một section lạ là `.flag` và dường như cũng là gợi ý chỗ để tìm **flag**:

<p align="center"><img src="IMG/Pasted%20image%2020261222142816.png" alt="Pasted image 20261222142816.png"></p>

Bấm vô để xem thử:

<p align="center"><img src="IMG/Pasted%20image%2020261222142853.png" alt="Pasted image 20261222142853.png"></p>

Nó có một `entry point`, và một lệnh jump rất lạ tới `0x1005401B`.

Sau khi research thì biết được đây là **Entry Point Redirection** (ref: https://toddcullumresearch.com/2017/03/25/entry-point-redirection-used-in-a-keylogger/, https://log.vexation.ca/2019/08/dont-be-suspicious/):

Tác giả challenge đã sửa giá trị **`AddressOfEntryPoint`** của DLL từ RVA `0x222C0` sang RVA `0x54000` (nằm trong section `.flag`).

Với `Base = 0x10000000`, địa chỉ entry point tương ứng đã thay đổi từ `0x100222C0` sang `0x10054000`.

<p align="center"><img src="IMG/Pasted%20image%2020261222154135.png" alt="Pasted image 20261222154135.png"></p>

Vì vậy khi **Windows** load **DLL**, nó gọi `0x10054000` trước. Đoạn này:

<p align="center"><img src="IMG/Pasted%20image%2020261222153311.png" alt="Pasted image 20261222153311.png"></p>

1. **`pushal + pushfd`** để lưu **thanh ghi/flag.**
2. Lấy 3 tham số (**`hinstDLL, fdwReason, lpvReserved`**) từ stack đưa vào **`eax/ecx/edx`**.
3. Call **0x100542B4**.
4. **`popfd + popal`** để khôi phục trạng thái cũ.
5. `jmp` **0x100222C0** -> nhảy sang **DllMainCRTStartup** gốc để DLL vẫn khởi tạo bình thường.

Tiếp theo mở `sub_100542B4` lên xem sao và đập vào mắt là một đống pseudo:

```c
void __cdecl sub_100542B4(int base, int fdwReason)
{
  struct _PEB_LDR_DATA *Ldr; // eax
  struct _LIST_ENTRY *n38_1; // edx
  struct _LIST_ENTRY *Flink; // edi
  unsigned int v5; // ecx
  unsigned __int16 v6; // ax
  int (__stdcall *v7)(int); // esi
  int v8; // edi
  int v9; // esi
  unsigned int n38a_1; // ecx
  int v11; // edx
  int n38; // [esp+50h] [ebp-78h]
  unsigned int len; // [esp+50h] [ebp-78h]
  int v14; // [esp+54h] [ebp-74h]
  __int16 v15; // [esp+58h] [ebp-70h]
  int (__stdcall *v16)(int, char *, int, int *, _DWORD); // [esp+58h] [ebp-70h]
  int v17; // [esp+5Ch] [ebp-6Ch]
  void (__stdcall *v18)(int, int, int, char *, _DWORD); // [esp+5Ch] [ebp-6Ch]
  char n10; // [esp+67h] [ebp-61h] BYREF
  char v20[4]; // [esp+68h] [ebp-60h] BYREF
  int v21; // [esp+6Ch] [ebp-5Ch] BYREF
  _BYTE v22[88]; // [esp+70h] [ebp-58h] BYREF

  if ( fdwReason == 1 )
  {
    Ldr = NtCurrentPeb()->Ldr;
    n38_1 = Ldr->InMemoryOrderModuleList.Flink;
    n38 = &Ldr->InMemoryOrderModuleList;
    while ( n38 != n38_1 )
    {
      Flink = n38_1[5].Flink;
      v17 = n38_1[2].Flink;
      if ( v17 != 0 && Flink != nullptr )
      {
        v5 = 0;
        v6 = LOWORD(n38_1[4].Blink) >> 1;
        while ( v5 < v6 )
        {
          v15 = *(base + 2 * v5 + 0x54058);
          if ( v15 == 0 || (*(&Flink->Flink + v5) | 0x20) != v15 )
            goto LABEL_13;
          ++v5;
        }
        if ( v6 == v5 && *(base + 0x54058 + 2 * v6) == 0 )
        {
          v7 = sub_10054217(v17, base + 0x54091);
          v16 = sub_10054217(v17, base + 0x5409E);
          v18 = sub_10054217(v17, base + 0x540A7);
          if ( v16 != nullptr && v7 != nullptr && v18 != nullptr )
          {
            v8 = v7(-10);
            v9 = v7(-11);
            if ( (v8 - 1) <= 0xFFFFFFFD && (v9 - 1) <= 0xFFFFFFFD )
            {
              v18(v9, base + 0x54072, 12, v20, 0);
              n38a_1 = 0;
              v11 = 0;
              while ( 1 )
              {
                len = n38a_1;
                v14 = v11;
                v21 = 0;
                if ( v16(v8, &n10, 1, &v21, 0) == 0 )
                  break;
                v11 = v14;
                n38a_1 = len;
                if ( v21 == 0 || n10 == 10 )
                {
                  if ( v14 == 0 && main(base + 0x54020, v22, len) != 0 )// 10000000
                  {
                    v18(v9, base + 0x5407F, 9, v20, 0);
                    return;
                  }
                  break;
                }
                if ( n10 != 13 )
                {
                  if ( len > 63 )
                  {
                    v11 = 1;
                  }
                  else
                  {
                    v22[len] = n10;
                    n38a_1 = len + 1;
                  }
                }
              }
              v18(v9, base + 0x54089, 7, v20, 0);
            }
          }
          return;
        }
      }
LABEL_13:
      n38_1 = n38_1->Flink;
    }
  }
}
```

Tổng quan em phân tích được đoạn này chỉ chạy khi **`fdwReason = 1`**, và dường như có một hàm `checker`, bấm vào để phân tích tiếp:

```c
int __usercall main@<eax>(int a1@<eax>, int a2@<edx>, int lenn@<ecx>)
{
  int len; // eax
  int i; // ebx
  unsigned __int8 *cmp2; // ebx
  unsigned __int8 *cmp1; // edi
  unsigned int xor_ans_1; // esi
  int v9; // esi
  unsigned __int8 *ans; // [esp-60h] [ebp-60h]
  int v0; // [esp-5Ch] [ebp-5Ch] BYREF
  int v1; // [esp-58h] [ebp-58h]
  _BYTE key[16]; // [esp-54h] [ebp-54h] BYREF
  _BYTE target[68]; // [esp-44h] [ebp-44h] BYREF

  if ( lenn != 38 )
    return 0;
  len = 0;
  memset(target, 0, 40u);
  do
  {
    target[len] = *(a2 + len);
    ++len;
  }
  while ( len != 38 );
  for ( i = 0; i != 16; i += 4 )
    *&key[i] = r((i + a1));
  cmp2 = target;
  ans = (a1 + 56);
  cmp1 = (a1 + 16);
  while ( 1 )
  {
    v0 = r(cmp2);
    v1 = r(cmp2 + 4);
    xtea(&v0, key);
    xor_ans_1 = v0;
    if ( xor_ans_1 != r(cmp1) )
      break;
    v9 = v1;
    if ( v9 != r(cmp1 + 4) )
      break;
    cmp1 += 8;
    cmp2 += 8;
    if ( cmp1 == ans )
      return 1;
  }
  return 0;
}
```

Sau khi rename cho dễ nhìn thì ta nhận thấy:

- Trước hết chương trình nhận tham số `a1` ở địa chỉ `base + 0x54020` (với `base` trong chall này là `10000000`), tức là mảng ngay sau lệnh `jmp` ban nãy:

<p align="center"><img src="IMG/Pasted%20image%2020261222144819.png" alt="Pasted image 20261222144819.png"></p>

- Vì bảng chứa rất nhiều bytes, nên từ `a1` ta có thể suy ra vài thứ nhờ pseudo sau:
- Mảng `key` tổng cộng `16 bytes` xuất phát từ `0x54020` (offset + 0).
- Mảng `Cipher` chứa `40 bytes` xuất phát từ `0x54030` (offset + 0x10).

Sở dĩ biết `Cipher` chứa `40 bytes` vì **ans = (a1 + 56) mà cmp1 = (a1 + 16)**;

Mỗi vòng cmp1 và cmp2 đều tăng **8**, dừng khi `cmp1 == ans`

-> `(56 - 16) / 8 = 5 block`.

- Và `offset + 0x38`, chính là chuỗi text **`kernel32.dll`** (bắt đầu bằng **6B 00 65 00 72 00** ...).
- Và phần còn lại không phải là bytes rác mà là rất nhiều ký tự `ASCII` khác nhau như:

`0x54072` -> `"Enter flag: \0"`

`0x5407F` -> `"correct\r\n\0"`

...

Nếu mở bảng ra và bấm `U` thì sẽ dễ nhìn hơn:

<p align="center"><img src="IMG/Pasted%20image%2020261222155126.png" alt="Pasted image 20261222155126.png"></p>

- Đây cũng là lý do ta không thấy một strings nào cả và cũng là chỗ khiến em stuck vì không thể hiểu nổi cái bảng này dù ngồi khá lâu.

Tiếp đến là hàm:

<p align="center"><img src="IMG/Pasted%20image%2020261222145853.png" alt="Pasted image 20261222145853.png"></p>

Lúc đầu nhìn sơ thì em tưởng là phép `dịch bit rồi OR` để làm gì đó, nhưng thực chất đây là cách ghép **4 bytes rời** thành một số nguyên **32-bit**.

Vậy

```c
for (i = 0; i != 16; i += 4)
    key[i] = r(i + a1);
```

Bản chất là đọc 16 byte từ `0x54020`, và convert thành 4 giá trị `32-bit`.

Tới phần quan trọng nhất đó chính là loop:

```c
cmp2 = target;       // con trỏ tới input
cmp1 = a1 + 16;      // con trỏ tới ciphertext tại 0x54030
ans  = a1 + 56;      // 0x54058

while (1) {
    xor_ans = read_u32(cmp2);       // v0: 4 byte đầu của block
    v13     = read_u32(cmp2 + 4);   // v1: 4 byte sau của block

    tea(&xor_ans, key);            // mã hóa từng block với tea custom

    if (xor_ans != read_u32(cmp1))       return 0;
    if (v13     != read_u32(cmp1 + 4))   return 0;

    cmp1 += 8;
    cmp2 += 8;
    if (cmp1 == ans)
        return 1;
}
```

Nó lấy từng `block` ra để mã hoá `tea custom` bằng `key` đã khởi tạo phía trên , sở dĩ nói là `tea custom` vì:

```c
__int64 __usercall tea@<edx:eax>(unsigned int *p_xor_ans@<eax>, int key@<edx>)
{
  unsigned int s1; // ebx
  unsigned int sum; // eax
  unsigned int v6; // edx
  __int64 s2; // [esp+0h] [ebp-14h]

  s1 = *p_xor_ans;
  HIDWORD(s2) = p_xor_ans[1];
  sum = 0;
  do
  {
    v6 = sum + *(key + 4 * (sum & 3));
    sum -= 0x61C88647;
    s1 += v6 ^ (HIDWORD(s2) + ((HIDWORD(s2) >> 5) ^ (16 * HIDWORD(s2))));
    LODWORD(s2) = sum + *(key + 4 * ((sum >> 11) & 3));
    HIDWORD(s2) += s2 ^ (s1 + ((s1 >> 5) ^ (16 * s1)));
  }
  while ( sum != 0xC6EF3720 );
  *p_xor_ans = s1;
  p_xor_ans[1] = HIDWORD(s2);
  return s2;
}
```

Điểm cần chú ý và rất rối là `sum` ở giữa hai vòng, một nửa dùng `sum` cũ với biến tạm là `v6`, một nửa lại dùng `sum` mới. Và loop end khi 

```c
sum == 0xC6EF3720 = delta * 32 (mod 2^32)
```

Nếu muốn scripting reverse lại thì cũng khá rối nhưng ý tưởng cơ bản là ta bắt đầu từ `sum = 0xC6EF3720`và lặp 32 lần với:

```c
v1 = v1 - (temp(v0) XOR (sum + K[(sum >> 11) & 3]))
sum = sum - delta
v0 = v0 - (temp(v1) XOR (sum + K[sum & 3]))
```

Tới đây thì ta cũng đã đủ hết dữ kiện, dump mảng đó ra để lấy `key` và `cipher` để viết script thôi.

```python
from pwn import *

M = 0xffffffff
D = 0x9e3779b9

key = [0x942bcf71, 0x360e85a1, 0xbb02d97c, 0x6819e450]

ct = bytes.fromhex(
	"ee3492a705429cfa"
	"0a27a6efccebe5de"
	"8ff6e2df8f1ebe49"
	"c48d3d2ea1735ad6"
	"ce18306e77ad3bd8"
)

mix = lambda x:(((x << 4) ^ (x >> 5)) + x) & M

def dec(b):
	v0, v1 = u32(b[:4]), u32(b[4:])
	s = (D * 32) & M

	for _ in range(32):
		v1 = (v1 - (mix(v0) ^ ((s + key[(s >> 11) & 3]) & M))) & M
		s = (s - D) & M
		v0 = (v0 - (mix(v1) ^ ((s + key[s & 3]) & M))) & M

	return p32(v0) + p32(v1)

flag = bytearray()  

for i in range(0, len(ct), 8):
	flag += dec(ct[i : i + 8])

print(flag.decode())

# FLAG : KCSC{1ccab9b9bf72273da35f0e2e335043d3}

```
