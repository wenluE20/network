#include "icmp.h"

#include "ip.h"
#include "net.h"

/**
 * @brief 发送icmp响应
 *
 * @param req_buf 收到的icmp请求包
 * @param src_ip 源ip地址
 */
static void icmp_resp(buf_t *req_buf, uint8_t *src_ip) {
    // Step1：初始化并封装数据
    // -------------------------------------------
    // 回显应答报文长度与请求报文长度一致
    buf_init(&txbuf, req_buf->len);

    // 填写 ICMP 报头
    txbuf.data[0] = 0;                // type: Echo Reply = 0
    txbuf.data[1] = 0;                // code = 0
    txbuf.data[2] = 0;                // 校验和先填 0，后面计算
    txbuf.data[3] = 0;

    // 拷贝 identifier + sequence number + data（从偏移 4 开始）
    // 注意：req_buf->len >= 8 已经在 icmp_in() 中检查过
    memcpy(txbuf.data + 4, req_buf->data + 4, req_buf->len - 4);

    // Step2：填写校验和
    // -------------------------------------------
    uint16_t cksum = checksum16((uint16_t *)txbuf.data, txbuf.len);
    txbuf.data[2] = (cksum >> 8) & 0xFF;
    txbuf.data[3] = cksum & 0xFF;

    // Step3：发送数据报
    // -------------------------------------------
    ip_out(&txbuf, src_ip, NET_PROTOCOL_ICMP);
}

/**
 * @brief 处理一个收到的数据包
 *
 * @param buf 要处理的数据包
 * @param src_ip 源ip地址
 */
void icmp_in(buf_t *buf, uint8_t *src_ip) {
    // Step1：报头检测——最少也得有 8 字节的 ICMP 头部
    if (buf->len < 8) {
        // 数据不完整，直接丢弃
        return;
    }

    // Step2：查看 ICMP 类型
    // ICMP 头部第 1 个字节就是 type
    uint8_t type = buf->data[0];

    // Step3：如果是回显请求（Echo Request，类型号 8），则回送回显应答
    if (type == 8) {          // 8 = Echo Request
        icmp_resp(buf, src_ip);
    }

    // 其他类型的 ICMP 报文本实验不处理，直接丢弃即可
}

/**
 * @brief 发送icmp不可达
 *
 * @param recv_buf 收到的ip数据包
 * @param src_ip 源ip地址
 * @param code icmp code，协议不可达或端口不可达
 */
void icmp_unreachable(buf_t *recv_buf, uint8_t *src_ip, icmp_code_t code) {
    // 原 IP 头已经在 ip_in() 中保存为 last_ip_hdr
    extern ip_hdr_t last_ip_hdr;

    // 填入：ICMP header(8) + 原IP头(20) + 原payload前8字节
    int copy_len = recv_buf->len > 8 ? 8 : recv_buf->len;
    int total_len = 8 + 20 + copy_len;

    buf_init(&txbuf, total_len);

    // ICMP header
    txbuf.data[0] = 3;          // type: destination unreachable
    txbuf.data[1] = code;       // code: protocol/port unreachable
    txbuf.data[2] = 0;          // checksum
    txbuf.data[3] = 0;
    memset(txbuf.data + 4, 0, 4);   // unused 4 bytes

    // copy original IP header
    memcpy(txbuf.data + 8, &last_ip_hdr, 20);

    // copy first 8 bytes of payload
    memcpy(txbuf.data + 28, recv_buf->data, copy_len);

    // checksum
    uint16_t cksum = checksum16((uint16_t*)txbuf.data, txbuf.len);
    txbuf.data[2] = cksum >> 8;
    txbuf.data[3] = cksum & 0xff;

    // send
    ip_out(&txbuf, src_ip, NET_PROTOCOL_ICMP);
}




/**
 * @brief 初始化icmp协议
 *
 */
void icmp_init() {
    net_add_protocol(NET_PROTOCOL_ICMP, icmp_in);
}