## 1. Sender Output (`tcp_auth_sender`)

* **Payload:** `"Hello Secure TCP!"` (17 bytes)
* **Session Key (32 bytes)** was derived via HMAC-SHA256 from the master key and static salt.
* **HMAC Input:** constructed from `payload | seq | ack | flags`

  * Length = 26 bytes (17 payload + 4 seq + 4 ack + 1 flags)
* **AuthTag:** first 16 bytes of SHA-256 HMAC
* **IP Header:**

  * Source/Destination IP: `127.0.0.1`
  * TTL = 64
  * Protocol = TCP
* **TCP Header:**

  * Source port: 54321, Destination port: 8080
  * Flags: PSH + ACK (0x18)
  * DataOffset: 44 bytes (20 TCP header + 24 options)
* **TCP Options:** includes your 16-byte AuthTag
* **Checksums:**

  * IP Checksum = 0x445e
  * TCP Checksum = 0x43e8
* **Packet Length:** 81 bytes
* **Sending:** Packet successfully transmitted over raw socket.

---

## 2. Receiver Output (`tcp_auth_receiver`)

* Captures the packet using raw socket.
* Parses TCP options, finds AuthTag (kind=254, len=18).
* Recomputes expected AuthTag using the same session key.
* **Auth Check:** Passed (AUTH = OK)
* Displays payload: `"Hello Secure TCP!"`
* Duplicate output indicates multiple captures—common on loopback or because the NIC may generate multiple frames.

---

## ✅ Key Takeaways

1. **Authentication Works**

   * Receiver successfully validates the packet integrity using the truncated HMAC tag.
   * Shows that the session key derivation and HMAC computation match exactly.

2. **Payload Integrity Confirmed**

   * Any tampering with payload, seq, ack, or flags would fail authentication.

3. **Debug Features Useful**

   * Hex dumps of HMAC input, options, and packet confirm exact bytes transmitted.
   * TCP and IP checksums match computed values → valid packet.

4. **Loopback Duplication**

   * Seeing the same packet twice is normal on `127.0.0.1` because loopback interface often delivers copies for each direction.
   * On a real network interface, you would usually see it once.

---

## Optional Improvements

* Filter duplicate packets in receiver (track seq+ack).
* Add logging timestamps for better traceability.
* Optionally, encrypt payload for confidentiality, not just integrity.
* Support multiple packet payloads for longer transmissions.

