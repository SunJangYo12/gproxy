# run fuzzer
```
- Guest:
$ ./gdbserver.i686 --attach 192.168.0.100:443 `pidof mproxy`

- Host:
$ gdb ./mproxy
(gdb) cmdtracefunc gen-block 0x804fca4,0x804f67c,0x804f600,0x804f436
============== NOTE ===============
edit /tmp/funcs.txt menyesuaikan targat yang diminati
juga tambahkan address close
============== NOTE ===============

(gdb) cmdtracefunc coverage
(gdb) continue

di terminal lain
$ python fuzz_driver.py
Type: 1
```

# run reproduce testcase
```
- Guest:
$ ./gdbserver.i686 --attach 192.168.0.100:443 `pidof mproxy`

- Host:
$ gdb ./mproxy
(gdb) cmdtracefunc coverage-repro
(gdb) continue

di terminal lain
$ python fuzz_driver.py
Type: 2

NOTE: gdb otomatis pakai breakpoint dari corpus_bp json
```
