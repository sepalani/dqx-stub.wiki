# Reverse Engineering

## Memory Dump
The memory was dumped after the `RecvFrom` function finished. The `PC` is `0x80cfa94c`, the `read buffer` is at `0x90a636f0`. The following hex stream was sent:
```
66 07 7c 20 b6 53 92 9b  ae 5f 89 91 92 2d 3f 00
19 b3 5d 95 23 d9 d6 d0  fc 51 99 14 fa 3b c7 06
19 00 00 00 ff 29 0f ae  b2 35 bd 6a 4b 3b da 31
43 b7 85 da f6 ba e2 46  10 dc 97 e4 7b 21 9b 1d
c7 2e b3 4f
```
 - (Address: 0x80000000) [RAM dump](https://github.com/sepalani/dqx-stub/files/1866487/pc.80cfa94c.recv.90a636f0.-ram.zip)
 - (Address: 0x90000000) [ARAM dump](https://github.com/sepalani/dqx-stub/files/1866486/pc.80cfa94c.recv.90a636f0.-aram.zip)

## Symbol Map
This symbol map is only valid after the login screen has been reached due to relocated DOL/files. Symbols beginning with `do_` or ending with `?` were added by me and shouldn't be considered as accurate. The one starting with `zz_` are unknown ones, I replaced some of them with `zz_va_` when they're saving the FPR context since some logging functions use `va_arg` and they might be worth noticing.
 - [Symbol Map](https://github.com/sepalani/dqx-stub/files/1935051/S4MJGD.map.zip)

The `extension2.dol` loaded with the entry point set at `0x80004050` has the following segment properties:

| Name  |  Address   |    Size    |
|-------|------------|------------|
| text0 | 0x80004000 | 0x00002720 |
| text1 | 0x80006E20 | 0x00D572E0 |
| data0 | 0x80006720 | 0x000003E0 |
| data1 | 0x80006B00 | 0x00000320 |
| data2 | 0x80D5E100 | 0x00000740 |
| data3 | 0x80D5E840 | 0x00000020 |
| data4 | 0x80D5E880 | 0x00028B00 |
| data5 | 0x80D87380 | 0x000CE580 |
| data6 | 0x80E55900 | 0x00003A80 |
| data7 | 0x80E5B800 | 0x00009B20 |
| bss   | 0x80E59380 | 0x0012CF38 |

The following snippet of code can be used with IDA to load the symbol map
```python
from collections import namedtuple


DolphinMap = namedtuple("DolphinMap", [
    "section", "addr", "size", "vaddr", "align", "name"
])


def parse_lines(lines):
    section = ""
    symbol_map = []
    for line in lines:
        line = line.strip()
        t = line.split(" ", 4)
        if len(t) == 3 and t[1] == "section" and t[2] == "layout":
            section = t[0]
            continue
        if not section or len(t) != 5:
            continue
        symbol_map.append(DolphinMap(section, *t))
    return symbol_map


def ida_main():
    import idc

    fname = idc.AskFile(0, "*.map", "Load a Dolphin emulator symbol map")
    with open(fname, "r") as f:
        lines = f.readlines()
    symbol_map = parse_lines(lines)
    for symbol in symbol_map:
        flags = idc.SN_NOCHECK | idc.SN_PUBLIC
        if symbol.name.startswith("zz_"):
            flags |= idc.SN_AUTO | idc.SN_WEAK
        else:
            flags |= idc.SN_NON_AUTO
        idc.MakeNameEx(int(symbol.vaddr, 16), symbol.name, flags)


if __name__ == "__main__":
    ida_main()
```

## Encryption
The `blowfish_init?` function seems to mess with the [hex digit of pi](https://www.schneier.com/code/constants.txt). The `do_blowfish2_decrypt_sub??` seems to have the decrypted content as parameter _(the example isn't based on the memory dump)_:
 - `r30 = r3  (0x93380160)`
 - `r31 = r4  (0x90abfeb0)` decrypted buffer?
 - `r29 = r5  (0x00000015)` decrypted buffer size?

## Keys Transformation
### Encrypted Keys
 - **Key 1**:  `66077c20 b653929b ae5f8991 922d3f00`
 - **Key 2**:  `19b35d95 23d9d6d0 fc519914 fa3bc706`
 - **0x90a636f0**:  `RecvFrom` Buffer 
 - **0x90ac2910**:  Copied `RecvFrom` buffer (used in `do_blowfish`?)

### Decrypt Key 
```C
// @0x80d0895c:  do_blowfish_decrypt_key(this?, encrypted_key?, size?)
// In do_blowfish: @0x80d0f260
// encrypted_key = 003f2d92 91895fae 9b9253b6 207c0766
do_blowfish_decrypt_key(0x934efb20, 0x80fa5dd8, 0x0000000f)
```
```C
// In do_blowfish: @0x80d0f69c
// encrypted_key = 06c73bfa 149951fc d0d6d923 955db319
do_blowfish_decrypt_key(0x934efb20, 0x80fa5d58, 0x0000000f)
```

### Blowfish Init
```C
// @0x80d36308:  blowfish_init(this?, transformed_key?, size?)
// In do_blowfish:  @0x80d0f3e4
blowfish_init(0x909eb7a0, 0x80fa5c90 /*8d083f55 5fe86cc0 77cfcaf3 f9d1cb00*/, 0x10)
```
```C
// In do_blowfish:  @0x80d0f820
blowfish_init(0x909ea758, 0x80fa5c70 /*7d314574 2fd4bafe 878c5656 82307100*/, 0x10)
```

### Memory states
#### do_blowfish
 - [Registers](https://user-images.githubusercontent.com/7890055/39089521-f5dc8ca6-45d9-11e8-8e71-9e6f3d337cf2.png)
 - [RAM dump](https://github.com/sepalani/dqx-stub/files/1935070/do_blowfish.ram.zip) (Address: 0x80000000)
 - [ARAM dump](https://github.com/sepalani/dqx-stub/files/1935069/do_blowfish.aram.zip) (Address: 0x90000000)
 - [Dolphin 5.0-6948 savestate](https://github.com/sepalani/dqx-stub/files/1935071/do_blowfish.zip)

#### do_blowfish_decrypt_key
 - [Registers](https://user-images.githubusercontent.com/7890055/39089522-f6e4668c-45d9-11e8-9f99-6ebadb9e215e.png)
 - [RAM dump](https://github.com/sepalani/dqx-stub/files/1935073/do_blowfish_decrypt_key.ram.zip) (Address: 0x80000000)
 - [ARAM dump](https://github.com/sepalani/dqx-stub/files/1935072/do_blowfish_decrypt_key.aram.zip) (Address: 0x90000000)
 - [Dolphin 5.0-6948 savestate](https://github.com/sepalani/dqx-stub/files/1935074/do_blowfish_decrypt_key.zip)
