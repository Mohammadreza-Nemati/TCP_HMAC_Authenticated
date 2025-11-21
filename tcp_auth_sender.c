// tcp_auth_sender.c (DEBUG VERSION)
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <stdint.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <openssl/hmac.h>
#include <openssl/sha.h>

unsigned short checksum(void *data, int len) {
    unsigned long sum = 0;
    unsigned short *ptr = (unsigned short*)data;

    while (len > 1) {
        sum += *ptr++;
        len -= 2;
    }
    if (len == 1) {
        sum += *(unsigned char*)ptr;
    }

    sum = (sum >> 16) + (sum & 0xFFFF);
    sum += (sum >> 16);
    return (unsigned short)(~sum);
}

void hex_dump(const char *title, const unsigned char *buf, int len) {
    printf("\n=== %s (len=%d) ===\n", title, len);
    for (int i = 0; i < len; i++) {
        printf("%02x ", buf[i]);
        if ((i+1)%16 == 0) printf("\n");
    }
    printf("\n===========================\n\n");
}

void compute_auth_tag(const unsigned char *key, int keylen,
                      const unsigned char *payload, size_t plen,
                      uint32_t seq_net, uint32_t ack_net, uint8_t flags,
                      unsigned char tag[16]) {

    unsigned char buf[4096];
    size_t pos = 0;

    memcpy(buf + pos, payload, plen); pos += plen;
    memcpy(buf + pos, &seq_net, 4);   pos += 4;
    memcpy(buf + pos, &ack_net, 4);   pos += 4;
    buf[pos++] = flags;

    printf("HMAC Input:\n");
    hex_dump("HMAC Buf", buf, pos);

    unsigned char fullmac[EVP_MAX_MD_SIZE];
    unsigned int outlen = 0;

    HMAC(EVP_sha256(), key, keylen, buf, pos, fullmac, &outlen);

    memcpy(tag, fullmac, 16);

    hex_dump("Full HMAC (32 bytes)", fullmac, outlen);
    hex_dump("Truncated AuthTag (16 bytes)", tag, 16);
}

int main(void) {
    const char *src_ip = "127.0.0.1";
    const char *dst_ip = "127.0.0.1";
    uint16_t src_port = 54321;
    uint16_t dst_port = 8080;

    uint32_t seq = 123456789;
    uint32_t ack = 0;
    uint8_t flags = 0x18; // PSH+ACK
    const char *payload = "Hello Secure TCP!";
    size_t plen = strlen(payload);

    printf("\n=== PAYLOAD ===\n%s\n", payload);

    unsigned char master_key[32] = "12345678901234567890123456789012";
    unsigned char session_key[32];
    unsigned int tmp = 0;

    HMAC(EVP_sha256(), master_key, sizeof(master_key),
         (unsigned char*)"static-salt", 11,
         session_key, &tmp);

    hex_dump("Session Key", session_key, 32);

    unsigned char auth_tag[16];
    uint32_t seq_net = htonl(seq);
    uint32_t ack_net = htonl(ack);

    printf("SEQ (host): %u\n", seq);
    printf("SEQ (net) : %u\n", seq_net);
    printf("ACK (host): %u\n", ack);
    printf("ACK (net) : %u\n", ack_net);
    printf("FLAGS     : 0x%02x\n", flags);

    compute_auth_tag(session_key, 32,
                     (unsigned char*)payload, plen,
                     seq_net, ack_net, flags, auth_tag);

    int s = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
    if (s < 0) { perror("socket"); return 1; }

    int one = 1;
    setsockopt(s, IPPROTO_IP, IP_HDRINCL, &one, sizeof(one));

    struct iphdr ip;
    memset(&ip, 0, sizeof(ip));

    ip.ihl = 5;
    ip.version = 4;
    ip.tot_len = htons(sizeof(struct iphdr) + sizeof(struct tcphdr) + 24 + plen);
    ip.id = htons(7777);
    ip.ttl = 64;
    ip.protocol = IPPROTO_TCP;
    ip.saddr = inet_addr(src_ip);
    ip.daddr = inet_addr(dst_ip);

    printf("\n=== IP HEADER ===\n");
    printf("Source IP : %s\n", src_ip);
    printf("Dest   IP : %s\n", dst_ip);

    struct tcphdr tcp;
    memset(&tcp, 0, sizeof(tcp));

    tcp.source  = htons(src_port);
    tcp.dest    = htons(dst_port);
    tcp.seq     = seq_net;
    tcp.ack_seq = ack_net;
    tcp.doff    = (20 + 24) / 4;
    tcp.psh     = 1;
    tcp.ack     = 1;
    tcp.window  = htons(64240);

    printf("\n=== TCP HEADER ===\n");
    printf("Source Port: %u\n", src_port);
    printf("Dest   Port: %u\n", dst_port);
    printf("DataOffset : %u bytes\n", tcp.doff * 4);

    unsigned char options[24];
    memset(options, 1, sizeof(options));

    options[0] = 254;
    options[1] = 18;
    memcpy(options + 2, auth_tag, 16);

    hex_dump("TCP Options", options, 24);

    int pkt_len = sizeof(ip) + sizeof(tcp) + 24 + plen;
    unsigned char *packet = malloc(pkt_len);
    memset(packet, 0, pkt_len);

    memcpy(packet, &ip, sizeof(ip));
    memcpy(packet + sizeof(ip), &tcp, sizeof(tcp));
    memcpy(packet + sizeof(ip) + sizeof(tcp), options, 24);
    memcpy(packet + sizeof(ip) + sizeof(tcp) + 24, payload, plen);

    ((struct iphdr*)packet)->check = checksum(packet, ip.ihl * 4);

    printf("IP Checksum: 0x%04x\n", ((struct iphdr*)packet)->check);

    struct {
        uint32_t saddr, daddr;
        uint8_t zero, proto;
        uint16_t len;
    } pseudo;

    pseudo.saddr = ip.saddr;
    pseudo.daddr = ip.daddr;
    pseudo.zero  = 0;
    pseudo.proto = IPPROTO_TCP;
    pseudo.len   = htons(pkt_len - sizeof(ip));

    hex_dump("Pseudo-header", (unsigned char*)&pseudo, sizeof(pseudo));

    int csum_len = sizeof(pseudo) + pkt_len - sizeof(ip);
    unsigned char *csum_buf = malloc(csum_len);

    memcpy(csum_buf, &pseudo, sizeof(pseudo));
    memcpy(csum_buf + sizeof(pseudo),
           packet + sizeof(ip),
           pkt_len - sizeof(ip));

    hex_dump("TCP Checksum Buffer", csum_buf, csum_len);

    ((struct tcphdr*)(packet + sizeof(ip)))->check = checksum(csum_buf, csum_len);

    printf("TCP Checksum: 0x%04x\n",
           ((struct tcphdr*)(packet + sizeof(ip)))->check);

    hex_dump("FINAL PACKET", packet, pkt_len);

    struct sockaddr_in dst;
    dst.sin_family = AF_INET;
    dst.sin_addr.s_addr = ip.daddr;

    printf("\n=== SENDING PACKET (%d bytes) ===\n", pkt_len);

    if (sendto(s, packet, pkt_len, 0, (struct sockaddr*)&dst, sizeof(dst)) < 0)
        perror("sendto");
    else
        printf("Packet sent!\n");

    free(csum_buf);
    free(packet);
    close(s);
    return 0;
}
