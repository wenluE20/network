#include "ip.h"

#include "arp.h"
#include "ethernet.h"
#include "icmp.h"
#include "net.h"

#include <stdint.h>

uint16_t net_ip_id = 0;
ip_hdr_t last_ip_hdr;


/**
 * @brief 处理一个收到的数据包
 *
 * @param buf 要处理的数据包
 * @param src_mac 源mac地址
 */
void ip_in(buf_t *buf, uint8_t *src_mac) {
    (void)src_mac; // 当前实现中用不到，防止未使用参数告警

    // Step1：检查数据包长度是否至少有一个完整 IP 头
    if (buf->len < sizeof(ip_hdr_t)) {
        return;
    }

    ip_hdr_t *hdr = (ip_hdr_t *)buf->data;

    // Step2：基本报头检测
    // 版本必须是 IPv4，首部长度固定为 20 字节（本实验不支持 IP 选项）
    if (hdr->version != 4 || hdr->hdr_len != sizeof(ip_hdr_t) / 4) {
        return;
    }

    uint16_t total_len = swap16(hdr->total_len16);
    if (total_len > buf->len) {
        // IP 头声明的长度比实际收到的还大，丢弃
        return;
    }

    // Step3：校验头部校验和
    uint16_t old_cksum = hdr->hdr_checksum16;
    hdr->hdr_checksum16 = 0;

    uint16_t calc = checksum16((uint16_t *)hdr, sizeof(ip_hdr_t));

    if (swap16(old_cksum) != calc) {
        return;  // 校验失败
    }

    // 恢复原值（可选）
    hdr->hdr_checksum16 = old_cksum;


    // Step5：去除多余的填充字段（如果有）
    if (buf->len > total_len) {
        buf_remove_padding(buf, buf->len - total_len);
    }

    // 关键：保存原始 IP 头，用于后续 ICMP 差错报文（unreachable）
    memcpy(&last_ip_hdr, hdr, sizeof(ip_hdr_t));

    // 先把源 IP 和上层协议保存出来，去头之后 hdr 指针就失效了
    uint8_t src_ip[NET_IP_LEN];
    for (int i = 0; i < NET_IP_LEN; i++) {
        src_ip[i] = hdr->src_ip[i];
    }
    net_protocol_t protocol = hdr->protocol;

    // 去掉 IP 头，把剩余负载交给上层 / 作为 ICMP 差错中引用的数据
    buf_remove_header(buf, sizeof(ip_hdr_t));

    // Step6 & Step7：
    // 这里只支持把 ICMP / UDP 向上交付；
    // 如果是其它协议则返回“协议不可达”的 ICMP。
    if (protocol != NET_PROTOCOL_ICMP && protocol != NET_PROTOCOL_UDP) {
        // 协议不可达：构造 ICMP 差错报文
        icmp_unreachable(buf, src_ip, ICMP_CODE_PROTOCOL_UNREACH);
    } else {
        // 支持的协议：交给上层
        net_in(buf, protocol, src_ip);
    }
}

/**
 * @brief 处理一个要发送的ip分片
 *
 * @param buf 要发送的分片
 * @param ip 目标ip地址
 * @param protocol 上层协议
 * @param id 数据包id
 * @param offset 分片offset，必须被8整除
 * @param mf 分片mf标志，是否有下一个分片
 */
void ip_fragment_out(buf_t *buf, uint8_t *ip, net_protocol_t protocol,
                     int id, uint16_t offset, int mf) {
    // Step1：在前面预留 IP 头部空间
    buf_add_header(buf, sizeof(ip_hdr_t));

    // 现在 buf->data 指向 IP 头部
    ip_hdr_t *hdr = (ip_hdr_t *)buf->data;

    // Step2：填写 IP 头部字段
    hdr->version = 4;                     // IPv4
    hdr->hdr_len = sizeof(ip_hdr_t) / 4;  // 以 4 字节为单位，这里没有选项，一般就是 5
    hdr->tos = 0;                         // 区分服务，置 0

    // 总长度 = 头部 + 负载（当前 buf->len 已经包含 IP 头部）
    hdr->total_len16 = swap16((uint16_t)buf->len);

    // 标识符
    hdr->id16 = swap16((uint16_t)id);

    // 标志位 + 分片偏移（高 3 位是 flags，低 13 位是 offset，以 8 字节为单位）
    uint16_t flags_offset = 0;
    if (mf) {
        // MF = 1 表示后面还有分片，对应 flags 的 More Fragments 位
        flags_offset |= (1u << 13);
    }
    flags_offset |= (offset & 0x1FFF);        // 低 13 位为分片偏移
    hdr->flags_fragment16 = swap16(flags_offset);

    // TTL
    hdr->ttl = IP_DEFALUT_TTL;

    // 上层协议
    hdr->protocol = protocol;

    // 源 IP：本机 IP
    for (int i = 0; i < NET_IP_LEN; i++) {
        hdr->src_ip[i] = net_if_ip[i];
    }

    // 目的 IP：参数 ip
    for (int i = 0; i < NET_IP_LEN; i++) {
        hdr->dst_ip[i] = ip[i];
    }

    // Step3：计算并填写首部校验和
    hdr->hdr_checksum16 = 0;
    uint16_t cksum = checksum16((uint16_t *)hdr, sizeof(ip_hdr_t));
    // 按项目约定，16bit 字段在包内使用网络字节序
    hdr->hdr_checksum16 = swap16(cksum);

    // Step4：通过 ARP 模块发出去
    arp_out(buf, ip);
}


/**
 * @brief 处理一个要发送的ip数据包
 *
 * @param buf 要处理的包
 * @param ip 目标ip地址
 * @param protocol 上层协议
 */
// 全局 IP 标识符（如果你还没定义，可以放在 ip.c 顶部）
// uint16_t net_ip_id = 0;

// 全局 IP 标识符（如果你还没定义，可以放在 ip.c 顶部）
// uint16_t net_ip_id = 0;

void ip_out(buf_t *buf, uint8_t *ip, net_protocol_t protocol) {
    // Step1：检查数据报包长是否超过 MTU - IP header
    const int IP_HDR_SIZE = sizeof(ip_hdr_t);
    const int IP_PAYLOAD_MAX = ETHERNET_MAX_TRANSPORT_UNIT - IP_HDR_SIZE;  // 1500 - 20 = 1480

    int total_len = (int)buf->len;

    // 如果没有超过最大负载，直接封装成一个 IP 包发送（Step3）
    if (total_len <= IP_PAYLOAD_MAX) {
        ip_fragment_out(buf, ip, protocol, net_ip_id, 0, 0);
        net_ip_id++;
        return;
    }

    // Step2：需要分片
    int id = net_ip_id++;
    int offset_bytes = 0;

    // 每个分片的最大负载（要求按 8 字节对齐）
    int frag_payload = IP_PAYLOAD_MAX;
    int frag_payload_aligned = (frag_payload / 8) * 8;  // 通常 1480 本身就是 8 的倍数

    // 先发除最后一片以外的所有整片
    while (total_len - offset_bytes > frag_payload) {
        buf_t frag_buf;
        buf_init(&frag_buf, frag_payload_aligned);

        memcpy(frag_buf.data,
               buf->data + offset_bytes,
               (size_t)frag_payload_aligned);

        // mf = 1，表示还有后续分片
        ip_fragment_out(&frag_buf, ip, protocol,
                        id,
                        (uint16_t)(offset_bytes / 8),
                        1);

        offset_bytes += frag_payload_aligned;
    }

    // 最后一片，长度可能小于或等于 IP_PAYLOAD_MAX
    int last_size = total_len - offset_bytes;
    if (last_size > 0) {
        buf_t last_buf;
        buf_init(&last_buf, (size_t)last_size);

        memcpy(last_buf.data,
               buf->data + offset_bytes,
               (size_t)last_size);

        // mf = 0，表示这是最后一个分片
        ip_fragment_out(&last_buf, ip, protocol,
                        id,
                        (uint16_t)(offset_bytes / 8),
                        0);
    }
}


/**
 * @brief 初始化ip协议
 *
 */
void ip_init() {
    net_add_protocol(NET_PROTOCOL_IP, ip_in);
}