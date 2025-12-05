#include "udp.h"

#include "icmp.h"
#include "ip.h"
#include "utils.h"
#include "buf.h"
#include "net.h"

/**
 * @brief udp处理程序表
 *
 */
map_t udp_table;

/**
 * @brief 处理一个收到的udp数据包
 *
 * @param buf 要处理的包（此时 buf->data 指向 UDP 头，IP 头已在 ip_in 中去掉）
 * @param src_ip 源ip地址
 */
void udp_in(buf_t *buf, uint8_t *src_ip) {
    // Step1: 包检查 —— 长度至少要有一个 UDP 头
    if (buf->len < sizeof(udp_hdr_t)) {
        return;
    }

    // 解析 UDP 头
    udp_hdr_t *udp_hdr = (udp_hdr_t *)buf->data;
    uint16_t src_port  = swap16(udp_hdr->src_port16);
    uint16_t dst_port  = swap16(udp_hdr->dst_port16);
    uint16_t total_len = swap16(udp_hdr->total_len16);

    // 长度字段本身不能小于 UDP 头，且接收的实际长度要够长
    if (total_len < sizeof(udp_hdr_t) || buf->len < total_len) {
        return;
    }

    // Step2: 重新计算校验和
    // 先把首部的校验和字段保存起来（网络序），以便后面恢复用于 ICMP 引用
    uint16_t hdr_checksum16 = udp_hdr->checksum16;
    uint16_t old_checksum   = swap16(hdr_checksum16);  // 转成主机序的原始校验和

    // 按 UDP 规范：如果收到的 checksum 字段为 0，表示“不使用校验和”，可以直接接受
    if (old_checksum != 0) {
        // 将该字段填充为 0，然后重新计算校验和
        udp_hdr->checksum16 = 0;
        uint16_t new_checksum =
            transport_checksum(NET_PROTOCOL_UDP, buf, src_ip, net_if_ip);

        // 计算完成后恢复原来的字段内容，保证 ICMP 引用的数据是原始报文
        udp_hdr->checksum16 = hdr_checksum16;

        // 校验不通过就直接丢弃
        if (new_checksum != old_checksum) {
            return;
        }
    }

    // Step3: 查询处理函数
    udp_handler_t *handler =
        (udp_handler_t *)map_get(&udp_table, &dst_port);

    // Step4: 未找到处理函数 -> 发送端口不可达 ICMP 差错报文
    if (handler == NULL) {
        // 这里 buf 里是“原始 UDP 头 + UDP 数据”，IP 头已经在 ip_in 中通过 last_ip_hdr 保存，
        // icmp_unreachable 会自动构造 ICMP + IP 头 + 前 8 字节传输层首部
        icmp_unreachable(buf, src_ip, ICMP_CODE_PORT_UNREACH);
        return;
    }

    // Step5: 找到了处理函数，去掉 UDP 头，把纯数据交给上层
    buf_remove_header(buf, sizeof(udp_hdr_t));
    (*handler)(buf->data, buf->len, src_ip, src_port);
}


/**
 * @brief UDP发送
 * 
 * @param buf 要发送的UDP数据（此时 buf 里只有“应用数据”）
 * @param src_port 源端口号
 * @param dst_ip 目的IP地址
 * @param dst_port 目的端口号
 */
void udp_out(buf_t *buf, uint16_t src_port, uint8_t *dst_ip, uint16_t dst_port) {
    // Step1：保存当前数据长度（纯 UDP 负载长度）
    uint16_t data_len = buf->len;

    // Step2：添加 UDP 头部
    if (buf_add_header(buf, sizeof(udp_hdr_t)) != 0) {
        return; // 添加头部失败就直接返回
    }

    // Step3：填写 UDP 首部字段
    udp_hdr_t *udp_hdr = (udp_hdr_t *)buf->data;
    udp_hdr->src_port16  = swap16(src_port);
    udp_hdr->dst_port16  = swap16(dst_port);
    udp_hdr->total_len16 = swap16(sizeof(udp_hdr_t) + data_len);
    udp_hdr->checksum16  = 0;   // 先清零，为计算校验和做准备

    // Step4：计算 UDP 校验和（伪首部 + UDP 头 + 数据）
    uint16_t checksum = transport_checksum(
        NET_PROTOCOL_UDP,
        buf,
        net_if_ip,  // 源 IP：本机
        dst_ip      // 目的 IP
    );

    // 按惯例，如果结果为 0，则写入 0xFFFF
    if (checksum == 0) {
        checksum = 0xFFFF;
    }

    // checksum 字段要按网络序写入
    udp_hdr->checksum16 = swap16(checksum);

    // Step5：通过 IP 层发出去
    ip_out(buf, dst_ip, NET_PROTOCOL_UDP);
}


/**
 * @brief 初始化udp协议
 *
 */
void udp_init() {
    map_init(&udp_table, sizeof(uint16_t), sizeof(udp_handler_t), 0, 0, NULL, NULL);
    net_add_protocol(NET_PROTOCOL_UDP, udp_in);
}

/**
 * @brief 打开一个udp端口并注册处理程序
 *
 * @param port 端口号
 * @param handler 处理程序
 * @return int 成功为0，失败为-1
 */
int udp_open(uint16_t port, udp_handler_t handler) {
    return map_set(&udp_table, &port, &handler);
}

/**
 * @brief 关闭一个udp端口
 *
 * @param port 端口号
 */
void udp_close(uint16_t port) {
    map_delete(&udp_table, &port);
}

/**
 * @brief 发送一个udp包
 *
 * @param data 要发送的数据
 * @param len 数据长度
 * @param src_port 源端口号
 * @param dst_ip 目的ip地址
 * @param dst_port 目的端口号
 */
void udp_send(uint8_t *data, uint16_t len, uint16_t src_port, uint8_t *dst_ip, uint16_t dst_port) {
    buf_init(&txbuf, len);
    memcpy(txbuf.data, data, len);
    udp_out(&txbuf, src_port, dst_ip, dst_port);
}
