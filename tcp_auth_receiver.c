// tcp_auth_receiver.c (MINIMAL OUTPUT VERSION)
// Compile: gcc -o tcp_auth_receiver tcp_auth_receiver.c -lcrypto
// Requires root (raw sockets)

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <stdint.h>
#include <errno.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <openssl/hmac.h>
#include <openssl/sha.h>
#include <netinet/if_ether.h>
#include <linux/if_packet.h>
#include <time.h>

/* -------------------------- CHECKSUM -------------------------- */

unsigned short checksum(void *data, int len) {
    unsigned long sum = 0;
    unsigned short *ptr = (unsigned short*)data;

    while (len > 1) {
        sum += *ptr++;
        len -= 2;
    }
    if (len == 1) sum += *(unsigned char*)ptr;

    sum = (sum >> 16) + (sum & 0xFFFF);
    sum += (sum >> 16);
    return (unsigned short)(~sum);
}

/* -------------------------- AUTH TAG -------------------------- */

void compute_auth_tag(const unsigned char *key, int keylen,
                      const unsigned char *payload, size_t plen,
                      uint32_t seq_net, uint32_t ack_net, uint8_t flags,
                      unsigned char tag[16]) {

    unsigned char buf[8192];
    size_t pos = 0;

    if (plen > sizeof(buf) - 12) plen = sizeof(buf) - 12;

    memcpy(buf + pos, payload, plen); pos += plen;
    memcpy(buf + pos, &seq_net, 4); pos += 4;
    memcpy(buf + pos, &ack_net, 4); pos += 4;
    buf[pos++] = flags;

    unsigned char fullmac[EVP_MAX_MD_SIZE];
    unsigned int outlen = 0;

    HMAC(EVP_sha256(), key, keylen, buf, pos, fullmac, &outlen);
    memcpy(tag, fullmac, 16);
}

/* -------------------------- TCP CHECKSUM -------------------------- */

unsigned short compute_tcp_checksum(struct iphdr *ip, unsigned char *tcp_segment, int tcp_len) {
    struct {
        uint32_t saddr;
        uint32_t daddr;
        uint8_t zero;
        uint8_t proto;
        uint16_t len;
    } pseudo;

    pseudo.saddr = ip->saddr;
    pseudo.daddr = ip->daddr;
    pseudo.zero  = 0;
    pseudo.proto = IPPROTO_TCP;
    pseudo.len   = htons((uint16_t)tcp_len);

    int buf_len = sizeof(pseudo) + tcp_len;
    unsigned char *buf = malloc(buf_len);
    if (!buf) return 0;

    memcpy(buf, &pseudo, sizeof(pseudo));
    memcpy(buf + sizeof(pseudo), tcp_segment, tcp_len);

    struct tcphdr *t = (struct tcphdr *)(buf + sizeof(pseudo));
    t->check = 0;

    unsigned short sum = checksum(buf, buf_len);
    free(buf);
    return sum;
}

/* -------------------------- CLEAN OUTPUT -------------------------- */

void print_packet_short(struct iphdr *ip, struct tcphdr *tcp,
                        int payload_len, int auth_ok) {

    char src_ip[INET_ADDRSTRLEN], dst_ip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &ip->saddr, src_ip, sizeof(src_ip));
    inet_ntop(AF_INET, &ip->daddr, dst_ip, sizeof(dst_ip));

    uint16_t src_port = ntohs(tcp->source);
    uint16_t dst_port = ntohs(tcp->dest);

    uint32_t seq = ntohl(tcp->seq);
    uint32_t ack = ntohl(tcp->ack_seq);

    uint8_t flags = *((unsigned char*)tcp + 13);

    printf("\n=== PACKET ===\n");
    printf("SRC %s:%u → DST %s:%u\n", src_ip, src_port, dst_ip, dst_port);
    printf("SEQ=%u  ACK=%u  FLAGS=0x%02x\n", seq, ack, flags);
    printf("Payload=%d bytes\n", payload_len);
    printf("AUTH = %s\n", auth_ok ? "OK" : "FAIL");
    printf("==============\n");
}

/* -------------------------- MAIN LOOP -------------------------- */

int main(void) {
    unsigned char master_key[32] = "12345678901234567890123456789012";
    unsigned char session_key[32];
    unsigned int tmp_out = 0;

    HMAC(EVP_sha256(), master_key, 32,
         (unsigned char *)"static-salt", strlen("static-salt"),
         session_key, &tmp_out);

    int sock = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (sock < 0) {
        perror("socket");
        return 1;
    }

    printf("Receiver started: minimal output mode...\n");

    unsigned char buf[65536];

    while (1) {
        ssize_t len = recv(sock, buf, sizeof(buf), 0);
        if (len <= 0) {
            if (errno == EINTR) continue;
            perror("recv");
            break;
        }

        int offset = 0;

        /* Ethernet header */
        if (len >= (int)sizeof(struct ethhdr)) {
            struct ethhdr *eth = (struct ethhdr *)buf;
            if (ntohs(eth->h_proto) != ETH_P_IP)
                continue;
            offset = sizeof(struct ethhdr);
        }

        if (len < offset + sizeof(struct iphdr)) continue;

        struct iphdr *ip = (struct iphdr *)(buf + offset);
        if (ip->protocol != IPPROTO_TCP) continue;

        int ip_hlen = ip->ihl * 4;
        if (len < offset + ip_hlen + sizeof(struct tcphdr)) continue;

        struct tcphdr *tcp = (struct tcphdr *)(buf + offset + ip_hlen);
        int tcp_hlen = tcp->doff * 4;

        if (len < offset + ip_hlen + tcp_hlen) continue;

        /* Parse options to find AuthTag */
        unsigned char *opts = (unsigned char*)tcp + sizeof(struct tcphdr);
        int opt_len = tcp_hlen - sizeof(struct tcphdr);

        unsigned char received_tag[16];
        int found = 0;

        for (int i = 0; i < opt_len;) {
            unsigned char kind = opts[i];

            if (kind == 0) break;        // End
            if (kind == 1) { i++; continue; } // NOP

            if (i + 1 >= opt_len) break;

            unsigned char olen = opts[i+1];
            if (olen < 2 || i + olen > opt_len) break;

            if (kind == 254 && olen == 18) {
                memcpy(received_tag, opts + i + 2, 16);
                found = 1;
                break;
            }

            i += olen;
        }

        if (!found) continue;

        /* Payload */
        unsigned char *payload = (unsigned char*)tcp + tcp_hlen;
        int payload_len = ntohs(ip->tot_len) - ip_hlen - tcp_hlen;
        if (payload_len < 0) payload_len = 0;

        /* Compute expected tag */
        unsigned char expected_tag[16];
        uint8_t flags = *(((uint8_t*)tcp) + 13);

        compute_auth_tag(session_key, 32,
                         payload, payload_len,
                         tcp->seq, tcp->ack_seq, flags,
                         expected_tag);

        int auth_ok = (memcmp(expected_tag, received_tag, 16) == 0);

        print_packet_short(ip, tcp, payload_len, auth_ok);

        if (auth_ok && payload_len > 0) {
            printf("Payload: %.*s\n", payload_len, (char*)payload);
        }
    }

    close(sock);
    return 0;
}
