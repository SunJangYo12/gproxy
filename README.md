Bridge gdb, binaryninja and angr for binary analyses

![](Screenshot_2025-12-04_08-46-50.png)

Youtube Demo 1
[![Demo 1](https://img.youtube.com/vi/GSqoDsAwt-Y/maxresdefault.jpg)](https://m.youtube.com/watch?v=GSqoDsAwt-Y)

Youtube Demo 2 (real target)
[![Demo 2](https://img.youtube.com/vi/qLTcykEyN0I/maxresdefault.jpg)](https://m.youtube.com/watch?v=qLTcykEyN0I)

Buffer tracing
![](image/xc.png)

# Requirenment
```
binaryninja 2.0...
gdb 9
angr 9.2.102
```

# Usage
```
1). copy this directory in binaryninja plugin path
2). gdb ./a.out
    (gdb) source /gproxy/gdbinit.py
3). start server in binaryninja: Tools > gproxy > start server

mencocokan alamat gdb ke binaryninja
(gdb) b main
(gdb) run
(gdb) info proc mappings 
          Start Addr           End Addr       Size     Offset objfile
      0x555555554000 

4). binaryninja: file > rebase > 0x555555554000


# Tips visualisasi semua proses linux
Untuk refresh visual proses linux, klik simbol di sidebar dan
lihat juga di sidebar function list berapa kali hook load_elf_binary di HIT
yang menandakan jumlah proses baru saat os baru boot.


# Tips dynamic hook (monitoring data) analysis
Jika alamat target misal lokasi struktur ada di tengah fungsi
anda bisa set alamat di /tmp/funcs.txt alias merubah offset symbol addr.
otomatis jika klik kanan di function list dia pakai alamat ini.

Saat pakai tombol pause lalu play, harus manual alias continue di gdb langsung
untuk melanjutkan.
NOTE: Untuk dump structure hanya update saat ini bukan berasal dari history register.

# dump value variable local
1). dump seluruh frame:
x/64gx $rsp
x/64gx $rbp-0x100


# Utilitis for mikrotik helper
Open console binaryninja and paste this, this script by https://github.com/tenable/routeros

1). find handlers
```python
from gproxy.helpers import Mikrotik
aa = Mikrotik()
aa.target = "/media/jin/4abb279b-6d65-4663-97c2-26987f64673a/home/yuna/Lab/DockerImage-mikrotik/modif/npk-routeros/bak/6.42.11/nova/bin/"
aa.find_handlers()

```
output, copy all to csv file filter with [1/79] user... etc
NOTE: this is very slow because bn analysis all. and fix it hex result from int
```
[0/79] kidcontrol
kidcontrol,0,0,0
[1/79] user
user,0,0,0,0,0,0,0,0
[2/79] ping
[3/79] convertbr
[4/79] keyman
[5/79] modprobed
modprobed,1
[6/79] telser
[7/79] licupgr
```

# GDB & binja mikrotik binary IPC sniffing protocol (M2) + VISUALIZE
Saat binary mikrotik berkomunikasi melalui ipc, alat ini bisa sniffing
protocol M2 dan extrack datanya lalu divisualisasikan ke binaryninja 
```
1.) open nova/bin/loader in binja
    - Tools > Gproxy > start service
2.) attach
    $ ./rw/disk/gdbserver.i686 --attach 192.168.43.1:443 `pidof loader`
3.) remote attach
    $ gdb ./loader
    (gdb) cmdtracefunc generate => edit /tmp/funcs.txt sisakan recvmsg atau jika alamat adalah lazy pakai gdb p recvmsg > copy ke /tmp/funcs.txt
    (gdb) target remote 192.168.43.1:8243
    (gdb) cmdtracefunc run-mikrotik
4.) ini memicu window baru "Gdb mikroti.." yang memiliki opsi visual external(python)
5.) Untuk visualisasi pakai ui external
    $ python target/mikrotik/external_window/server2.py
    tunggu semua nova binary di load.

NOTE:
- window gdb mikrotik:
  list data 
    
- port 443 asal pakai karena ngangur di pengaturan qemu dan bisa
  diakses diluar jaringan dengan port 8243.
- kita bisa mencocokan data dengan dump hex dari klik kanan > Dump hex

```

# Warnain jejak eksekusi dengan GDB & binja (PASIF)
```
1. open bn > plugin > gproxy > start service
2. (gdb) cmdtracefunc gen-block <addr fungsi, target func block>
3. edit di /tmp/funcs.txt jika perlu
4. (gdb) cmdtracefunc run-cc
5. (gdb) cc
6. akan tersimpan di /dev/shm/gdb-hit-cc.jsonl
7. untuk menampilkan di binja
    - buka bn lalu cursor di posisi fungsi yang akan dianalisis blocknya
    - plugins > gproxy > color block
```

# Debug buffer di fungsi trace hit GDB & binja(PASIF)
```
1. cari fungsi menarik di binja dan paste ke /tmp/funcs.txt misal recvmsg
2. (gdb) cmdtracefunc run-cc-buffer lalu continue
    ini akan otomatis menyimpan buffer ke /dev/shm/outbuffer
3. open bn > plugin > gproxy > compare hex

NOTE: situasi ini sangat cocok saat rekam paket wireshark lalu apakah byte
paket identik di wireshark dan fungsi target yang di debug buffer-nya
```


# Trace function basic block
```
1. open bn > view > block list

2. (gdb) cmdtracefunc generate
   (gdb) cmdtracefunc run-bn
   (gdb) c

3. right click in function list > generate block
         wait breakpoint
   (gdb) cmdtracefunc run-bn-block
   (gdb) c

NOTE: for update view, double click in function list

View desc:
[4/18] sub_xxx
    3 0x123 => start-block
    7 0x777 => end-block

[hit/count_hit]
    3 => berapa kali dipanggil   
```

# Trace function ringan 
```
(gdb) cmdtracefunc generate
(gdb) cmdtracefunc dprintf
(gdb) c

ui binja: klik kanan di function list dprintf> gen registers
NOTE: untuk awalan window register belum muncul, solusinya klik kanan lagi
di fungsi yang sama.
```


# Frida function trace
```
$ python fridainit.py
>> Select target? Linux/Android (l/a): a
>> remote ip: 192.168.43.1
>> Chose pid? (1234): 9144
>> em
>> et
```

Cheatshet frida patch
```
# enumerate JNI function (ident with "Java_")
$ frida-trace -i "Java_*" com.android.tes

# enumerate all function by module
$ frida-trace -I "openssl_mybank.so" com.android.tes
```

example case:
```
	=====================
	 Fuzzer proxy v2.0.0
	=====================

>> Select target? Linux/Android (l/a): a
>> Chose pid? (1234): 5843

[+] Inject Agent successfully

==============
 List Command:
==============
1. shell/reverse_shell_java (s/js)
2. enum_module/enum_symbol/enum_thread (em/es/et)
3. trace (tr)> (all/<symbol>/back)> (all/mnemonic(ret,jne)/<enter-none>)
4. stalker (stl)> (back/<id>/window/intruksi/stoplivethread/startlivethread)
           (intruksi)> <func_addr>
5. exit

>> tr
[+] Getting modules...
[+] Send to binja...
[+] Done.

>> Module> png_read
[+] Getting symbols to hook...

>> png_read> symbol> parse_png_file

>> png_read> parse_png_file> Stalking filter> ret
[+] hook: parse_png_file intruction filter: ret
[+] Setup hook: parse_png_file with stalking: ret
[+] Done.

>> exit
NOTE: >1 filter di pencarian hanya fungsi ter hit

```

# Tips hook addr dengan base dan offset dari binja (striped binary)
```
$ python
>> 0x7ff2232323 + 0x510 #base_module+offset

$ python fridainit.py
>> png_read> symbol> 0x630f5d4db0

>> png_read> 0x630f5d4db0> Stalking filter> 
[+] Agent @ Setup hook: unkown 

NOTE: jika addr HIT akan ada fungsi baru yaitu: unkwon
```

# Trace with basic block color in binaryninja
NOTE: set filter modules with edited in rpc_scrips.js: var whitelist = ["all"];
```
>> tr
[+] Agent @ Getting modules...
[+] Send to binja...
[+] Done.

# first rebase in binaryninja with:
# 1). double click in module> base> auto copy
# 2). file > rebase> paste
# 3). wait function is hit
# 4). righ click function> color block
# NOTE: using color reset for reload block color orig

>> Module> png_read
[+] Agent @ Getting symbols to hook...

>> png_read> symbol> parse_png_file
>> png_read> parse_png_file> Stalking filter> block

```


# Contoh penggunaan stalker
```
>> stl
>> by thread/module? t/m: t

>> Stalker(0)> 30405
>> call-count/call-tree (cc/ct)> cc
[+] Agent @ Setup Stalker...

>> Stalker(30405)> 

NOTE: isi edit text dengan field data untuk filter
```

# Contoh penggunaan stalker call-tree
```
1.) saat window stalker muncul kilk kanan> Clean
2.) jalanakan program target
3.) di window stalker klik kanan> Refresh
4.) ulangi

NOTE: perbedaan call-count dan call-tree, call-count urutuan panggilan acak tapi dengan
informasi call count, sedangkan call-tree urutan panggilan original dan tidak disertai call count.
```
# New fitur stalker call-tree(ct)
Lebih ringan karena semua hasil stalker masuk ke file alih-alih memori ram sekaligus
menampilkan hanya 20 baris terbaru dari file /tmp/stalker-ct.json.
```
	=====================
	 Fuzzer proxy v2.0.0
	=====================

>> Select target? Linux/HostIP/USB (l/h/u): h
>> Chose pid? (1234): 2803
>> Script type package? y/n: 

[+] Inject Agent successfully

==============
 List Command:
==============
1. shell/reverse_shell_java (s/sj)
2. enum_module/enum_symbol/enum_thread (em/es/et)
3. trace (tr)> (all/all-tree/<symbol>/0x11,0x22.../back)> (block/back/mnemonic(all,ret,jne)/<enter=none-fast)
4. trace-java (tr-java)> (all/package-class/back) (full-info)> (className)
6. stalker (stl)> (back/<id-thread>/window/intruksi/stoplivethread/startlivethread)> 
           (intruksi)> (func_addr/back)> (filter)> (mnemonic:ret,jne,enter:all/back)
exit

>> stl
>> by thread/module? t/m: t

>> Stalker(0)> 2803
>> call-count/call-tree (cc/ct)> ct
[+] Agent @ Setup Stalker...

>> Stalker(2803)>
```
```
NOTE:
1. di window stalker klik kanan > refresh dan ini akan update ui berisi data trace
2. di window stalker > isi input text > klik kanan > refresh ini akan mencari 
   string di semua field json /tmp/stalker-ct.json
```


# trace java class android
```
>> tr-java
>> Class> com.facebook
atau
>> Class> com.
```


# Unity game trace
```
1). view > Gproxy show frida list
2). extrack template in fridautils/frida-zombeast-old.tar.gz to /home/ or set code in line Script type package "path"
3). patch target with path-gadget.py or frida-server
4). python fridainit.py
>> Select target? Linux/Android (l/a): a
>> Chose pid? (1234): 27362
>> Script type package? y/n: y

[+] Inject Agent successfully

==============
 List Command:
==============
1. trace-unity (tr-unity)> (<assembly-name>/dump-asm)>
exit

>> tr-unity

>> Assembly> Assembly-CSharp
>> Tracking with param? y/n: y #rawan crash dan lambat
[+] Agent: start hooking... #tunggu sampai hook complete
...
[+] Agent: hook complete. 

```
# frida stalker by module and all thread
```
>> stl
>> by thread/module? t/m: m
[+] Agent @ Getting modules...
[+] Send to binja...
[+] Done.
>> module name (png_read,libc.so): thread_sim
[+] Agent @ stalking => thread_sim

NOTE: in frida window stalker double click in thread id to show function call tree
dan jika di frida target cpu 100% click kanan dan clean fridaserver.
```

# trace tree

```

	=====================
	 Fuzzer proxy v2.0.0
	=====================

>> Select target? Linux/HostIP/USB (l/h/u): u
>> Chose package? (com.abc): com.whatsapp
>> Script type package? y/n: 

[+] Inject Agent successfully

==============
 List Command:
==============
1. shell/reverse_shell_java (s/sj)
2. enum_module/enum_symbol/enum_thread (em/es/et)
3. trace (tr)> (all/all-tree/<symbol>/0x11,0x22.../back)> (block/back/mnemonic(all,ret,jne)/<enter=none-fast)
4. trace-java (tr-java)> (all/package-class/back) (full-info)> (className)
6. stalker (stl)> (back/<id-thread>/window/intruksi/stoplivethread/startlivethread)> 
           (intruksi)> (func_addr/back)> (filter)> (mnemonic:ret,jne,enter:all/back)
exit

>> tr
[+] Agent @ Getting modules...
[+] Send to binja...
[+] Done.

>> Module> libcurve25519.so

>> Dump symbol address? frida/bn/r2: > r2
[+] Using radare2 symbol.
[+] r2 -e scr.color=0 -A -q -c 'afl' lib.so | awk '{print $1, $4}' > funcs.txt

>> Path funcs.txt default: (/tmp/funcs.txt) 
>> Base lib: 0x7f5e6fa000

>> libcurve25519.so> symbol> all-tree
[+] Agent @ Setup hook-tree UI: sym.imp.memset
Error: unable to intercept function at 0x7f5e710a30; please file a bug
[+] Agent @ Setup hook-tree UI: entry0
[+] Agent @ Setup hook-tree UI: sym.Java_org_whispersystems_curve25519_NativeCurve25519Provider_generatePublicKey
[+] Agent @ Setup hook-tree UI: fcn.00007cd8
[+] Agent @ Setup hook-tree UI: fcn.00008d68
[+] Agent @ Setup hook-tree UI: fcn.00008f28
[+] Agent @ Setup hook-tree UI: fcn.00008fb8
[+] Agent @ Setup hook-tree UI: fcn.00009048
[+] Agent @ Setup hook-tree UI: fcn.00009644
[+] Agent @ Setup hook-tree UI: fcn.000096e4
[+] Agent @ Setup hook-tree UI: fcn.0000986c
[+] Agent @ Setup hook-tree UI: fcn.00008cd8
[+] Agent @ Setup hook-tree UI: fcn.00009aa8

...
Thread 18847
└─sym.Java_org_whispersystems_curve25519_NativeCurve25519Provider_smokeCheck
└─sym.Java_org_whispersystems_curve25519_NativeCurve25519Provider_verifySignature
   └─fcn.00009be4
      └─fcn.0000d760
      └─fcn.0000a0f8
         └─fcn.0000ea88
         └─fcn.0000d6f4
         └─fcn.0000d908
            └─fcn.0000e5cc
            └─fcn.0000dddc
         └─fcn.0000dddc
      └─fcn.0000eab0
      └─fcn.0000cf6c
         └─fcn.0000f274
            └─fcn.0000d760
            └─fcn.0000e5cc
            └─fcn.0000dddc
            └─fcn.0000ea88
            └─fcn.0000d6f4
            └─fcn.0000e1e4
               └─fcn.0000e5cc
               └─fcn.0000dddc

```
**TIPS
update trace tree in ui binja
```
1. buka apk saat idle
2. lalu trace
3. klik kanan> Coloring All
4. buka fitur apknya, misal di tab message
5. amati yang tidak berwarna berarti itu fungsi yang menangani message
```
trace lebih dari satu module di dalam folder
```
$ ls /tes/lib
libwhatsapp.so
libabc.so
...
$ bash r2-generate.sh
$ cp -R /tes/lib/zout /tmp

>> tr
[+] Agent @ Getting modules...
[+] Send to binja...
[+] Done.

>> Module> zzzzz

>> Dump symbol address? frida/bn/r2: > r2
[+] Using radare2 symbol.
[+] r2 -e scr.color=0 -A -q -c 'afl' libname.so | awk '{print $1, libname.so!$4}' > funcs.txt

>> Single/path-recursive? s/<path>: /tmp/zout
[+] Processing: 0x7f5e36b000 (libar-bundle3.so.txt)
[+] Processing: -1 (libar-bundle4.so.txt)
[+] Fail
[+] Processing: 0x7f57e7e000 (libaom.so.txt)
[+] Processing: 0x7f5dfe1000 (libar-bundle2.so.txt)
[+] Processing: -1 (libandroidx.graphics.path.so.txt)
[+] Fail
[!] big Symbol, nothing for show.

>> zzzzz> symbol> all-tree
```
# monitor thread
```
>> et
TIPS: untuk mengetahui thread baru yang muncul klik kanan> coloring Al, lalu (et)
dan list yang tidak terwarnai adalah thread baru
```

# Buffer tracing
```
>> tr
[+] Agent @ Getting modules...
[+] Send to binja...
[+] Done.

>> Module> zzz

>> Dump symbol address? frida/bn/r2:> frida
[+] Using frida symbol.
>> Symbol/Import/Export? s/i/e: s 
[+] Agent @ Getting symbols to hook...

>> zzz> symbol> all-binput
>> Range module (png_read,libc.so/all): libmonochrome.so,libc.s

#NOTE
1. untuk Module tidak wajib, berguna jika tracing cepat hanya buffer terkait
   jika ditambahkan maka skor akan muncul yang menandai fungsi tertentu banyak
   memakai strcmp, memcmp, dll misal mencari fungsi parser.
2. untuk update antara ui binja pertama triger fitur program target alias
   hook mulai mengumpulkan data tekan ENTER di console ini dan window
   binja "trace buffer" akan muncul lalu ENTER lagi untuk menampilkan data di UI.

#TIPS
1. saat debug fread pakai gdb dan mencari isi buffer, pertama breakpoint sebelum
   fread dan "set $buf = $rdi" lalu pasang breakpoint setelah fread, setelah
   continue $buf sudah terisi data.

```

# Func candidate for fuzzing score
```
1.) Tools > gproxy > Start analyses
```
