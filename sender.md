┌──(mani㉿kali)-[~/Desktop/research]
└─$ sudo ./tcp_auth_sender  
[sudo] password for mani: 

=== PAYLOAD ===
Hello Secure TCP!

=== Session Key (len=32) ===
1e 53 82 25 4c e4 59 c8 62 13 29 99 50 32 ad 6d 
da 0e e3 61 1f ad d0 f2 74 5b 99 0d 2c 8c b9 de 

===========================

SEQ (host): 123456789
SEQ (net) : 365779719
ACK (host): 0
ACK (net) : 0
FLAGS     : 0x18
HMAC Input:

=== HMAC Buf (len=26) ===
48 65 6c 6c 6f 20 53 65 63 75 72 65 20 54 43 50 
21 07 5b cd 15 00 00 00 00 18 
===========================


=== Full HMAC (32 bytes) (len=32) ===
54 be 02 b4 82 c7 c2 3d ea 26 72 5c 82 62 57 ef 
d2 54 d6 77 e4 9f c4 5a 5d 85 4e 5b e9 fe d7 dd 

===========================


=== Truncated AuthTag (16 bytes) (len=16) ===
54 be 02 b4 82 c7 c2 3d ea 26 72 5c 82 62 57 ef 

===========================


=== IP HEADER ===
Source IP : 127.0.0.1
Dest   IP : 127.0.0.1

=== TCP HEADER ===
Source Port: 54321
Dest   Port: 8080
DataOffset : 44 bytes

=== TCP Options (len=24) ===
fe 12 54 be 02 b4 82 c7 c2 3d ea 26 72 5c 82 62 
57 ef 01 01 01 01 01 01 
===========================

IP Checksum: 0x445e

=== Pseudo-header (len=12) ===
7f 00 00 01 7f 00 00 01 00 06 00 3d 
===========================


=== TCP Checksum Buffer (len=73) ===
7f 00 00 01 7f 00 00 01 00 06 00 3d d4 31 1f 90 
07 5b cd 15 00 00 00 00 b0 18 fa f0 00 00 00 00 
fe 12 54 be 02 b4 82 c7 c2 3d ea 26 72 5c 82 62 
57 ef 01 01 01 01 01 01 48 65 6c 6c 6f 20 53 65 
63 75 72 65 20 54 43 50 21 
===========================

TCP Checksum: 0x43e8

=== FINAL PACKET (len=81) ===
45 00 00 51 1e 61 00 00 40 06 5e 44 7f 00 00 01 
7f 00 00 01 d4 31 1f 90 07 5b cd 15 00 00 00 00 
b0 18 fa f0 e8 43 00 00 fe 12 54 be 02 b4 82 c7 
c2 3d ea 26 72 5c 82 62 57 ef 01 01 01 01 01 01 
48 65 6c 6c 6f 20 53 65 63 75 72 65 20 54 43 50 
21 
===========================


=== SENDING PACKET (81 bytes) ===
Packet sent!
                                                                                                                                                                                                
┌──(mani㉿kali)-[~/Desktop/research]
└─$ 