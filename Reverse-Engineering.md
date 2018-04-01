# Reverse Engineering

## Memory Dump
The memory was dumped after the `RecvFrom` finished. The PC is 0x80cfa94c, the read buffer is at 0x90a636f0. The following hex stream was sent:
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
This symbol map is only valid after the login screen has been reached due to relocated DOL/files. Symbols beginning with "do_" or ending with "?" were added by me and shouldn't be considered as accurate
 - [Symbol Map](https://github.com/sepalani/dqx-stub/files/1866488/S4MJGD.map.zip)

## Encryption
The `blowfish_init?` function seems to mess with the [hex digit of pi](https://www.schneier.com/code/constants.txt). The `do_blowfish2_decrypt_sub??` seems to have the decrypted content as parameter _(the example isn't based on the memory dump)_:
 - `r30 = r3  (0x93380160)`
 - `r31 = r4  (0x90abfeb0)` decrypted buffer?
 - `r29 = r5  (0x00000015)` decrypted buffer size?
