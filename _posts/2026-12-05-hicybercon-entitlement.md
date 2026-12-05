---
title: "Entitlement: a VM, an anomalous curve and four time-locks"
date: 2026-12-05 12:00:00 +0600
series: "Challenges I wrote"
platform: "HI Cyber Con 2026 CTF"
summary: "The author's writeup of my reverse engineering challenge for the HI Cyber Con 2026 CTF: a UPX stub with its magic changed, a bytecode VM that runs a different program under a debugger, a 13th power in GF(2^64), an anomalous elliptic curve and four time-locks that only look sequential. Plus what broke in earlier builds."
description: "The author's writeup of my reverse engineering challenge for the HI Cyber Con 2026 CTF: a UPX stub with its magic changed, a bytecode VM that runs a different program under a debugger, a 13th power in GF(2^64), an anomalous elliptic curve and four time-locks that only look sequential. Plus what broke in earlier builds."
tags: ["rev", "crypto"]
teaser: "A keygenme in three gates: a VM computing a 13th power in GF(2^64), an anomalous elliptic curve, and four time-locks that only look sequential."
---

<details class="toc" markdown="1">
<summary>Contents</summary>

* TOC
{:toc}

</details>

{% raw %}
**Challenge:** Entitlement · rev · medium · HI Cyber Con 2026 CTF, run by Hidden Investigations (30 Oct to 1 Nov 2026). I wrote it. This is the intended solution, followed by the parts of the build history that shaped the design.

> Recovered a licence checker from a vendor who takes their intellectual property very seriously. I believe I have the key but why isn't it working?

The download is one 15 KB ELF. It asks for a serial, then for an activation code, then goes quiet for over an hour before it prints the flag. Each of those steps is a gate, and each has an obvious approach that doesn't work and a less obvious one that takes seconds:

| Gate | Input | What it really is | Obvious move | What works |
|---|---|---|---|---|
| Serial | 16 hex characters | a bytecode VM computing a 13th power in GF(2^64) | linear algebra over GF(2), or Z3 | invert the exponent |
| Activation code | 25 hex characters | a discrete log on a 100-bit elliptic curve | Sage's `Q.log(G)` | check the group order, then Smart's attack |
| The silence | none | four RSW time-lock puzzles, run one after another | wait 80 minutes | run the four lanes in parallel: 14 minutes |

Around the gates sit three layers that only punish dynamic shortcuts: a UPX stub with its magic changed, a process that makes itself undumpable, and a VM whose bytecode is keyed on a checksum that changes when a debugger is attached. Everything below works from the file on disk.

## Unpacking a UPX stub that won't admit it

```
$ file Entitlement
Entitlement: ELF 64-bit LSB executable, x86-64, version 1 (SYSV),
           for GNU/Linux 3.2.0, statically linked, no section header
```

A statically linked binary of 15 KB with no section headers is not a compiled program. The program headers confirm it: two `PT_LOAD` segments that both map file offset 0, the entry point in the second, and the first one's `MemSiz` about seven times its `FileSiz`, which is room to decompress into. `strings` shows the prompts broken into fragments such as `ion code`, `! Th` and `flag is %s`. That is what an LZ stream looks like: literals survive, cut wherever the compressor emitted a back-reference. Compressed, not encrypted.

No packer names itself, but the shape does. A pair of RCS-style `$Info:` and `$Id:` tags at the end of a loader stub, and a `memfd_create`, `O_TMPFILE`, `/dev/shm` fallback chain, are UPX habits. `upx -d` still refuses with `NotPackedException`, because UPX recognises its own output by the 4-byte magic `UPX!`, and that has been changed. Compare against a reference:

```bash
cp /bin/true ref && upx --best ref
grep -aob 'UPX!' ref            # 448, 16436, 16444   (file is 16480 bytes)
grep -aob 'HI4!' Entitlement    # 412, 15066, 15076   (file is 15112 bytes)
```

Three hits each, in the same structural places. Put the magic back and unpack:

```bash
python -c "d=open('Entitlement','rb').read(); open('u','wb').write(d.replace(b'HI4!',b'UPX!'))"
upx -d u -o Entitlement.unpacked
```

Dumping the process after the stub jumps to the real entry point would normally work too. Here it doesn't, for a reason the imports give away.

## The imports give the anti-debugging away

The unpacked binary is dynamically linked, so stripping left the dynamic symbols in place. `puts`, `printf`, `scanf`, `strlen` and `fflush` fit a program that prints a prompt and reads a string. `open`, `read` and `strncmp` don't, because the program reads no files. Its strings explain them: `/proc/self/status` and `TracerPid:`, the line where the kernel reports which process, if any, is tracing this one. Note it and keep going.

`.init_array` also holds a small constructor that runs before `main`: `prctl(PR_SET_DUMPABLE, 0)`, then a loop that closes file descriptors 3 to 255. After that, nothing short of `CAP_SYS_PTRACE` can read the process's memory from outside. Unpack statically.

## main: two prompts and a long silence

IDA finds `main` from the pointer passed to `__libc_start_main`. Trimmed:

```c
printf("Serial > ");
scanf("%63s", buf);
if (strlen(buf) != 16) goto fail;
// hex parse -> key (64-bit)
if (!done) unpack_code();
if (vm_run(key) != 0x30CEFBEC2E4BC466) goto fail;

printf("Activation code > ");
scanf("%63s", buf);
if (strlen(buf) != 25) goto fail;
// hex parse -> act (128-bit)
if (act > 0x8C817B4A4C0F170CD5AAB18CE) goto fail;   // act must be below the curve's prime
Q = ec_scalar_mul(act, G);
if (Q.x != 0x622D01F78EBAD9C83DD402304 || Q.y != 0x387932A13C1EF33F165880B6) goto fail;

flag_keystream(key, act, ks, 64);                    // the long, silent part
for (i = 0; i < 64; i++) out[i] = flag_ct[i] ^ ks[i];
if (byte_sum(out) != 0x133D) goto fail;
printf("Correct! The flag is %s\n", out);
```

Three things fall out. The serial has to make `vm_run` return `0x30CEFBEC2E4BC466`. The activation code is a scalar that has to multiply a fixed point `G` into a fixed point `Q`. And the flag is XORed with a keystream derived from both inputs in full, so neither the serial alone nor a patched jump gets you anywhere. The keystream function is where the hour goes.

## The VM's key is a checksum of the VM

`unpack_code` runs once and decrypts the VM's 396-byte program. The compiler inlined its helper into it, but split back apart it reads:

```c
uint64_t code_sum(void) {
    uint64_t h = 0x80A86C0CBA674B51;
    for (p = vm_run_start; p < vm_run_end; p++) {
        h = 0x4AB4302C37AA6CBD * (*p ^ h);
        h ^= h >> 31;
    }
    if (tracer_attached())             // TracerPid != 0 in /proc/self/status
        h ^= 0xA66DE8DF3249DFE4;
    return h;
}

void unpack_code(void) {
    keystream(code_sum(), ks, 396);    // xorshift64 variant: >>10, <<24, >>11
    for (i = 0; i < 396; i++) vm_code[i] ^= ks[i];
}
```

Two traps share one output. The hash covers the bytes of `vm_run` itself, so patching the interpreter to add tracing changes the key, and the program decrypts to something else. And an attached tracer XORs a second constant into the same hash, so under gdb, strace or ltrace the VM runs a different program and the correct serial fails without a word. It takes thirty seconds to confirm with the correct input. Untraced, it goes on to the long wait. Traced, it fails at once:

```
$ gdb --batch -ex 'run < in.txt' -ex quit ./Entitlement
Serial > Incorrect...
```

You could force `tracer_attached` to return 0, but there's no need. Reimplement the hash over `vm_run`'s bytes from the file, seed the xorshift with it and decrypt the program yourself.

## The VM

`vm_run` is a classic dispatch loop: 4-byte instructions `op, a, b, c`, eight 64-bit registers zeroed on entry, a constant pool and a step limit. IDA first types the program as an array of dwords; retype it as bytes and the cases give the instruction set:

| op | effect | name |
|---|---|---|
| `01` | `R[a] = POOL[b]` | LDK |
| `02` | `R[a] = key` | LDIN |
| `03` | `R[a] = R[b]` | MOV |
| `04`, `05` | `R[a] ^= R[b]`, `R[a] ^= POOL[b]` | XOR, XORK |
| `06` | `R[a] = ~R[a]` | NOT |
| `07`, `08` | rotate `R[a]` left, right by `c` | ROL, ROR |
| `09`, `0A` | shift `R[a]` left, right by `c` (0 if `c > 63`) | SHL, SHR |
| `0B`, `0C` | `R[a] += R[b]`, `R[a] -= c` | ADD, SUBI |
| `0D`, `0E` | jump to byte offset `b + 256*c` if `R[a] != 0`, always | JNZ, JMP |
| `0F` | `R[a] = POOL[R[b] & 63]` | LDKI |
| `10` | return `R[a]` | OUT |

Two details give wrong answers without errors if you miss them: shift counts come from byte `c`, not `b`, and jump targets are byte offsets, not instruction numbers.

Decrypted, the program is 99 instructions: a two-instruction prologue, five 19-instruction blocks and a two-instruction epilogue. The blocks come in two shapes that alternate, with the scratch registers rotated so that no two are byte-identical. The prologue, the first block and the epilogue:

```
0000:  LDIN  R7, key
0004:  XORK  R7, POOL[11]       ; v = serial ^ 0xD1705C3B2E33689B
                                ; block 1, top bit first: R6 = R7 * R7
0008:  MOV   R0, R7             ; a = v
000c:  MOV   R1, R7             ; b = v
0010:  LDK   R2, POOL[8]        ; acc = 0
0014:  LDK   R4, POOL[10]       ; count = 64
0018:  MOV   R3, R2             ; loop:
001c:  SHR   R3, 63             ;   top bit of acc
0020:  SHL   R2, 1              ;   acc <<= 1
0024:  JNZ   R3, 0x02c
0028:  JMP   0x030
002c:  XORK  R2, POOL[12]       ;   acc ^= POOL[12] if a bit fell off
0030:  MOV   R3, R1
0034:  SHR   R3, 63             ;   top bit of b
0038:  SHL   R1, 1              ;   b <<= 1
003c:  JNZ   R3, 0x044
0040:  JMP   0x048
0044:  XOR   R2, R0             ;   acc ^= a if that bit was set
0048:  SUBI  R4, 1
004c:  JNZ   R4, 0x018          ; 64 passes
0050:  MOV   R6, R2
  ...                           ; blocks 2 to 5
0184:  XORK  R6, POOL[13]       ; ^ 0xBA6B1F3CB925C25A
0188:  OUT   R6
```

Following the `MOV`s at the top of each block gives `R6 = v·v`, then `R6·v`, `R6·R6`, `R6·R6` and `R6·v`.

## No carries is not the same as linear

The data path uses only `XOR`, `XORK`, `SHL` and `SHR`: no `ADD`, no `AND`, no multiply. A XOR-and-shift program usually means linear algebra over GF(2): run it 65 times and solve the system. Test that before relying on it:

```python
digest(a ^ b) == digest(a) ^ digest(b) ^ digest(0)    # False on essentially every pair
```

The nonlinearity is in the control flow: whether `acc ^= a` happens depends on a bit of the input. So read the two loop shapes as algorithms instead. Both are shift-and-add multiplication of polynomials over GF(2), one low bit first and one top bit first (Horner's rule), reducing by `POOL[12] = 0x2B395C2099596D9F` whenever a bit falls off the top. That is multiplication in

```
GF(2^64) = GF(2)[t] / (t^64 + c),   c = 0x2B395C2099596D9F
```

with a dense modulus instead of the textbook `t^4 + t^3 + t + 1`. It is irreducible, which Sage confirms in one line. The sequence of products is left-to-right square-and-multiply for `13 = 0b1101`:

```
digest(x) = (x ^ K1)^13 ^ K2      in GF(2^64)
```

Check that against your emulator on random inputs before going further. Raising to the 13th power permutes the field because `gcd(13, 2^64 - 1) = 1`, so raising to `d = 13^-1 mod (2^64 - 1)` undoes it:

```python
MASK = (1 << 64) - 1
POLY = 0x2B395C2099596D9F                        # POOL[12]
K1, K2 = 0xD1705C3B2E33689B, 0xBA6B1F3CB925C25A  # POOL[11], POOL[13]
TARGET = 0x30CEFBEC2E4BC466

def gmul(a, b):
    acc = 0
    for _ in range(64):
        if b & 1:
            acc ^= a
        b >>= 1
        top = a >> 63
        a = (a << 1) & MASK
        if top:
            a ^= POLY
    return acc

def gpow(a, e):
    r = 1
    while e:
        if e & 1:
            r = gmul(r, a)
        a = gmul(a, a)
        e >>= 1
    return r

d = pow(13, -1, MASK)                            # 0x7627627627627627
serial = gpow(TARGET ^ K2, d) ^ K1               # 0x8f7db18bd70e193b
```

Z3 doesn't get there: five bit-blasted 64-step field multiplications come back `unknown`. Recognising the field is what solves it, in milliseconds.

## The activation code: check the curve before you search it

The code between the two prompts is heavy in a different way: a 128×128→256-bit multiply with manual carries, a 256-bit reduction by binary long division, a Fermat inverse built on top of those, and a double-and-add loop over pairs of 128-bit coordinates with an "is infinity" flag. That is elliptic-curve scalar multiplication over a field wider than a machine word. The constants are `movabs` pairs in the field routines and in `main`, plus two 16-byte values in `.rodata` loaded just before the loop:

```
p = 695750960437370813140792187087      (100 bits)
a = 501793375665427698818627753177
G = (60068919836815174124270603791, 240655984995818970705327944912)
Q = (0x622d01f78ebad9c83dd402304, 0x387932a13c1ef33f165880b6)
```

`act * G == Q` is a discrete log. At 100 bits the generic algorithms, Pollard's rho, baby-step giant-step and Sage's `Q.log(G)`, need around `sqrt(p) ≈ 1e15` steps. Before reaching for any of them, run the standard checks on the curve. `b` isn't in the binary because the group law never uses it, but the curve through `G` with this `a` is the right one:

```python
# sage
F = GF(p)
b = F(Gy)^2 - F(Gx)^3 - a*F(Gx)
E = EllipticCurve(F, [a, b])
n = E.order()          # SEA point counting, instant at 100 bits
n == p                 # True: anomalous
n.is_prime()           # True: no Pohlig-Hellman
```

A smooth order would fall to Pohlig-Hellman, which Sage applies by itself, so you'd never notice. A small embedding degree would fall to MOV. An order equal to the field prime is the anomalous case, which `.log()` does not exploit and Smart's attack solves outright: lift both points to the p-adic numbers, multiply each by `p` to land in the kernel of reduction, and take the ratio of their formal logarithms.

```python
def smart_attack(P, Q, p):
    E = P.curve()
    Eqp = EllipticCurve(Qp(p, 2), [ZZ(t) + randint(0, p) * p for t in E.a_invariants()])
    for P_Qp in Eqp.lift_x(ZZ(P.xy()[0]), all=True):
        if GF(p)(P_Qp.xy()[1]) == P.xy()[1]:
            break
    for Q_Qp in Eqp.lift_x(ZZ(Q.xy()[0]), all=True):
        if GF(p)(Q_Qp.xy()[1]) == Q.xy()[1]:
            break
    xP, yP = (p * P_Qp).xy()
    xQ, yQ = (p * Q_Qp).xy()
    return ZZ((-(xQ / yQ)) / (-(xP / yP)))

act = smart_attack(E(Gx, Gy), E(Qx, Qy), p)    # about 30 ms
print(f"{int(act):025x}")                      # 2977e17b118de75b3b4e921a4
```

The randomised `a`-invariants keep the lifted curve from being degenerate, and the `lift_x` loops pick the root that reduces to the real point. `act + p` gives the same point and still fits in 25 digits, but `main` rejects anything at or above `p`, and the flag key hashes the typed value anyway, so exactly one code works.

## Four time-locks that only look sequential

With both codes right, the binary prints nothing for about 80 minutes. The silence is itself a signal, because wrong input gets `Incorrect...` at once. But read what it's doing before deciding to wait.

`flag_keystream` is a loop of four passes. Each pass makes eight SHA-256 calls (the round constants `0x428a2f98, 0x71374491, ...` give them away), then runs two nested counters, 60,000 × 10,000 = 600,000,000, around one large routine: a 32-pass loop over a long straight-line run of 64×64→128-bit multiply-adds. That is Montgomery multiplication over 32 limbs, a 2048-bit modulus `N`, and the counters drive `x = x² mod N`. Each pass is a Rivest-Shamir-Wagner time-lock puzzle, `y = x^(2^T) mod N`. Without the factors of `N` there's nothing to do but square, `T` times, in order. One chain can't be split across cores, and a GPU doesn't help.

But the four chains don't depend on each other. Lane `l` reads only the 24-byte seed built from the two codes and its own lane number, and writes only its own 256-byte result. Nothing one lane computes is read by another until a final SHA-256 hashes all four into the flag key. The binary runs them one after another because that's how it was written, not because it has to:

| Route, timed on a Ryzen 7 4800H | Time |
|---|---|
| Run the binary and wait | about 80 min, well over 2 h on slower machines |
| C and GMP, lanes one at a time (1.24 µs a step) | about 50 min |
| C and GMP, four lanes side by side (1.35 µs a step each) | about 14 min |
| Plain Python integers, one process per lane | about 1.5 h |

Rebuilding the lanes means getting their inputs exactly right. Lane `l`'s `x` is the first 255 bytes of `SHA256(seed || 8l) .. SHA256(seed || 8l+7)`, where `seed` is the serial and the activation code's low and high 64 bits, each as 8 little-endian bytes, and the counter is a single byte. Then `K = SHA256(seed || y0 || y1 || y2 || y3)`, and keystream block `i` is `SHA256(K || i)[:8]`. Keep the four `y` values once you have them: a mistake in the last step costs milliseconds to fix, a mistake in an `x` costs another run.

Merging the lanes doesn't help either. They share `N`, so one chain on `x0·x1·x2·x3` gives you `y0·y1·y2·y3`, but the key hashes each `y` separately, and the product can't be split back up without `phi(N)`.

## Flag

```
$ printf '8f7db18bd70e193b\n2977e17b118de75b3b4e921a4\n' | ./Entitlement
Serial > Activation code >
        (about eighty minutes of silence)
Correct! The flag is hiCTF{>o<_C0ngrats_Her3_1s_Y0ur_HI4_Subscript1on_^_^}
```

Or decrypt it yourself from the four `y` values: about 14 minutes from the zip on four cores, nearly all of it the wait.

## How it got here

Almost every part of this challenge replaced an earlier version that somebody broke. That history shaped the design more than anything I planned up front.

**The serial used to be linear.** The first stage-one program was eight rounds of XOR, shift, rotate and NOT over a 128-bit state: affine over GF(2), and solvable with 65 emulator runs and Gaussian elimination. That's a textbook technique, so it went. A power map in a finite field keeps the "no carries anywhere" look but fails the affinity test, so the solve becomes a recognition instead of a procedure. Every release build now asserts that the digest is not affine and runs Z3 against it for 60 seconds, with a deliberately weak function as a positive control so the check can actually fail.

**The activation code was a race I couldn't win.** The first design was a small nonlinear feedback shift register, posed as a Gröbner-basis problem. Z3 solved it as a SAT instance in 10 ms, and growing the register didn't help: in a short, low-fanout feedback chain, a solver pins almost every bit by propagation alone. So I moved to an elliptic-curve discrete log and tried to set the difficulty by size:

| Curve | Sage's generic `.log()` | What happened |
|---|---|---|
| 48-bit | about 3 s | fine for testing the design |
| 61-bit | about 29 min | broken in about 70 s with Pollard's rho, Montgomery arithmetic and batched inversion |
| 64-bit | over 30 min | broken in about 9 s with distinguished points on top |
| 100-bit | decades, extrapolated | out of reach for everyone, the intended solver included |

The problem is structural. The intended solver and a dedicated one run the same algorithm, and a tuned rho is orders of magnitude faster than Sage's generic one. Any size that costs a person half an hour costs the tuned solver seconds, and any size that stops the tuned solver stops the person too. The fix was to stop trying to out-compute anyone: keep the curve at 100 bits so the generic route is hopeless, and give it one well-known, checkable weakness, so the intended route is about asking the right question. The honest trade-off is that the gate falls to anyone who runs the ECDLP checklist.

**The flag key was broken twice without touching the curve.** The first construction XOR-folded the activation code into the same linear xorshift generator that decrypts the bytecode. Because the flag is ASCII, every byte's top bit is a known zero: 64 linear equations in 64 unknowns, solved instantly, and all the work on the curve was irrelevant. The fix swapped in MurmurHash3's 64-bit finalizer in counter mode. That is non-linear (the affine identity failed on all 2,000 random pairs tested), but it is also a published, deliberately invertible bijection, and the flag was zero-padded, so the last block's keystream was known outright. One inversion of the finalizer gave the whole keystream. I reproduced both breaks against the shipped ciphertext before fixing them. The key now goes through SHA-256, and the lesson is the one I'd put first: non-linearity and one-wayness are different properties, and "it depends on a hard problem's output" says nothing about either.

**The wait was one chain, then it was hidden, then it was four.** The time-lock started as a single chain of a few hundred million squarings, there to cost every solver the same wall-clock time. An outside test run read it correctly and quickly: the binary printed `Validating entitlement...` after the second prompt, and the loop read plainly as hundreds of millions of 2048-bit squarings. So the message went, the inner loops were unrolled (unrolling the outer loop as well made it 58% slower, probably from instruction-cache pressure), and the count became two nested counters instead of one large constant. The final version splits the work into four independent lanes, so the stage asks a real question: what does each iteration actually depend on? A solver who just backgrounds the binary waits 80 minutes; one who reads the loop waits 14.

## Takeaways

- Test linearity before reaching for Gaussian elimination. When the test fails, read the loops as algorithms.
- Before any discrete log, ask what the group is: smooth order, order equal to `p`, small embedding degree. It's three lines of Sage.
- Before waiting on a long computation, list what each part reads and writes. The wait is the longest dependency chain, not the length of the program.
- From the author's side: hardness that comes from size can always be bought down by a faster implementation. Hardness that comes from recognition can't, but it only holds against people who don't recognise it.
{% endraw %}
