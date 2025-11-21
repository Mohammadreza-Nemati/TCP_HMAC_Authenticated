# TCP Authenticated Packet Sender/Receiver

This project implements a **custom TCP packet sender and receiver** using raw sockets in C, with **HMAC-based authentication** for integrity verification. It demonstrates low-level TCP packet crafting with authentication tags embedded in TCP options.

---

## Files

1. **tcp_auth_sender.c** — Debug version; constructs TCP packets with payload, HMAC-based auth tag, and raw socket sending.
2. **tcp_auth_receiver.c** — Minimal output receiver; captures raw packets, extracts authentication tag, and validates payload integrity.

---

## Dependencies

* Linux OS with root privileges (raw sockets require root)
* GCC compiler
* OpenSSL libraries for HMAC and SHA256

**Compile:**

```bash
gcc -o tcp_auth_sender tcp_auth_sender.c -lcrypto
gcc -o tcp_auth_receiver tcp_auth_receiver.c -lcrypto
```

**Run as root:**

```bash
sudo ./tcp_auth_sender
sudo ./tcp_auth_receiver
```

---

## Overview of Functionality

### 1. `tcp_auth_sender.c`

This program constructs a TCP packet manually and embeds an **HMAC-based authentication tag** in TCP options.

#### Key Steps:

1. **Payload & Session Key**

   * Payload: `Hello Secure TCP!` (example)
   * Master key → Session key derived via HMAC with static salt.

2. **Compute Auth Tag**

   * Concatenate: `payload | seq | ack | flags`
   * Compute **SHA-256 HMAC**.
   * Truncate to **16 bytes** for TCP option.

3. **IP Header**

   * IPv4 header constructed manually.
   * Checksum calculated via `checksum()`.

4. **TCP Header**

   * Source/destination ports, seq/ack numbers, flags.
   * TCP options: first byte `254`, length `18`, followed by 16-byte auth tag.
   * TCP checksum includes pseudo-header + TCP segment.

5. **Packet Assembly**

   * IP header + TCP header + options + payload.
   * Raw socket (`AF_INET, SOCK_RAW`) is used to send the packet.

6. **Debug Output**

   * Hex dumps for payload, HMAC input/output, TCP options, final packet.
   * IP and TCP checksums printed.

---

### 2. `tcp_auth_receiver.c`

This program listens for incoming TCP packets on raw sockets, extracts the HMAC authentication tag from TCP options, and verifies payload integrity.

#### Key Steps:

1. **Session Key**

   * Derived from the same master key + static salt (must match sender).

2. **Packet Capture**

   * Socket: `AF_PACKET, SOCK_RAW, ETH_P_ALL`.
   * Captures entire Ethernet frames.
   * Filters for IPv4 TCP packets.

3. **TCP Option Parsing**

   * Searches for option `kind=254` (length=18).
   * Extracts 16-byte authentication tag.

4. **Auth Tag Verification**

   * Recompute expected tag: `payload | seq | ack | flags`.
   * Compare with received tag.
   * Auth success → display payload.

5. **Output**

   * Minimal output:

     * Source/Destination IP and port
     * Sequence & ACK numbers, TCP flags
     * Payload length
     * Authentication status (OK/FAIL)
     * Payload (if auth passes)

---

## Functions

### Checksum Calculation

```c
unsigned short checksum(void *data, int len);
```

* Computes Internet checksum for IP or TCP headers.
* Used for both IP header and TCP pseudo-header + segment.

### Hex Dump Utility (Sender Only)

```c
void hex_dump(const char *title, const unsigned char *buf, int len);
```

* Prints buffer in hex format.
* Used for debugging HMAC, options, and final packet.

### Compute Auth Tag

```c
void compute_auth_tag(const unsigned char *key, int keylen,
                      const unsigned char *payload, size_t plen,
                      uint32_t seq_net, uint32_t ack_net, uint8_t flags,
                      unsigned char tag[16]);
```

* Input: session key, payload, TCP seq/ack, flags
* Output: 16-byte truncated SHA-256 HMAC

### TCP Checksum (Receiver Only)

```c
unsigned short compute_tcp_checksum(struct iphdr *ip, unsigned char *tcp_segment, int tcp_len);
```

* Computes TCP checksum using pseudo-header + TCP segment.
* Ensures integrity at transport layer.

---

## TCP Options Structure (AuthTag)

* **Kind:** 254
* **Length:** 18
* **Data:** 16-byte truncated HMAC
* Placed immediately after TCP header.

```text
+--------+--------+----------------+
| Kind=254 | Len=18 | 16-byte HMAC |
+--------+--------+----------------+
```

---

## Security Notes

* Uses HMAC-SHA256 for authentication.
* Only 16 bytes of HMAC are transmitted → truncated.
* Provides **payload integrity**, but **not confidentiality**.
* Relies on **shared session key** derived from master key + static salt.
* Vulnerable if raw key material is exposed.

---

## Usage Flow

1. Start receiver first (to capture packets):

```bash
sudo ./tcp_auth_receiver
```

2. Send packet from sender:

```bash
sudo ./tcp_auth_sender
```

3. Receiver prints minimal output with payload if authentication succeeds.

---

## Debugging Tips (Sender)

* Use `hex_dump()` to verify payload, auth tag, and packet structure.
* Verify IP and TCP checksums match calculated values.
* Ensure raw socket permissions (must be root).

---

## Potential Improvements

* Dynamic session keys (per-connection).
* Full TCP stack integration (currently manually sets flags).
* Support multiple payloads and retransmissions.
* Add encryption for payload confidentiality.
* Error handling for fragmented or out-of-order packets.

