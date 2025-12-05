#include "utils.h"

#include "net.h"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
/**
 * @brief ip转字符串
 *
 * @param ip ip地址
 * @return char* 生成的字符串
 */
char *iptos(uint8_t *ip) {
    static char output[3 * 4 + 3 + 1];
    sprintf(output, "%d.%d.%d.%d", ip[0], ip[1], ip[2], ip[3]);
    return output;
}

/**
 * @brief mac转字符串
 *
 * @param mac mac地址
 * @return char* 生成的字符串
 */
char *mactos(uint8_t *mac) {
    static char output[2 * 6 + 5 + 1];
    sprintf(output, "%02X-%02X-%02X-%02X-%02X-%02X", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    return output;
}

/**
 * @brief 时间戳转字符串
 *
 * @param timestamp 时间戳
 * @return char* 生成的字符串
 */
char *timetos(time_t timestamp) {
    static char output[20];
    struct tm *utc_time = gmtime(&timestamp);
    sprintf(output, "%04d-%02d-%02d %02d:%02d:%02d", utc_time->tm_year + 1900, utc_time->tm_mon + 1, utc_time->tm_mday, utc_time->tm_hour, utc_time->tm_min, utc_time->tm_sec);
    return output;
}

/**
 * @brief ip前缀匹配
 *
 * @param ipa 第一个ip
 * @param ipb 第二个ip
 * @return uint8_t 两个ip相同的前缀长度
 */
uint8_t ip_prefix_match(uint8_t *ipa, uint8_t *ipb) {
    uint8_t count = 0;
    for (size_t i = 0; i < 4; i++) {
        uint8_t flag = ipa[i] ^ ipb[i];
        for (size_t j = 0; j < 8; j++) {
            if (flag & (1 << 7))
                return count;
            else
                count++, flag <<= 1;
        }
    }
    return count;
}

/**
 * @brief 计算16位校验和
 *
 * @param buf 要计算的数据包
 * @param len 要计算的长度
 * @return uint16_t 校验和
 */
uint16_t checksum16(uint16_t *data, size_t len) {
    uint32_t sum = 0;
    uint8_t *bytes = (uint8_t *)data;

    // Step1 & Step2: 以 16bit 分组相加，最后可能剩 8bit
    size_t i = 0;
    while (i + 1 < len) {
        uint16_t word = (uint16_t)((bytes[i] << 8) | bytes[i + 1]); // 大端视角
        sum += word;
        i += 2;
    }

    // 剩余 8bit（奇数字节数）也要加上
    if (i < len) {
        uint16_t word = (uint16_t)(bytes[i] << 8);
        sum += word;
    }

    // Step3: 循环把高 16 位折叠到低 16 位
    while (sum >> 16) {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }

    // Step4: 取反得到校验和
    return (uint16_t)(~sum);
}


#pragma pack(1)
typedef struct pseudo_hdr {
    uint8_t src_ip[4];     // 源IP地址
    uint8_t dst_ip[4];     // 目的IP地址
    uint8_t placeholder;   // 必须置0,用于填充对齐
    uint8_t protocol;      // 协议号
    uint16_t total_len16;  // 整个数据包的长度
} pseudo_hdr_t;
#pragma pack()

/**
 * @brief 计算传输层协议（如TCP/UDP）的校验和
 *
 * @param protocol  传输层协议号（如NET_PROTOCOL_UDP、NET_PROTOCOL_TCP）
 * @param buf       待计算的数据包缓冲区
 * @param src_ip    源IP地址
 * @param dst_ip    目的IP地址
 * @return uint16_t 计算得到的16位校验和
 */
uint16_t transport_checksum(uint8_t protocol, buf_t *buf,
                            uint8_t *src_ip, uint8_t *dst_ip) {
    // 1. 构造伪首部 (12 字节)
    uint8_t pseudo[12];

    // 源 IP
    pseudo[0] = src_ip[0];
    pseudo[1] = src_ip[1];
    pseudo[2] = src_ip[2];
    pseudo[3] = src_ip[3];

    // 目的 IP
    pseudo[4] = dst_ip[0];
    pseudo[5] = dst_ip[1];
    pseudo[6] = dst_ip[2];
    pseudo[7] = dst_ip[3];

    // 保留字段 0
    pseudo[8] = 0;

    // 协议号（UDP = 17）
    pseudo[9] = protocol;

    // UDP/TCP 长度（网络序）
    uint16_t udp_len = buf->len;
    pseudo[10] = (uint8_t)(udp_len >> 8);
    pseudo[11] = (uint8_t)(udp_len & 0xFF);

    // 2. 累加伪首部
    uint32_t sum = 0;
    for (int i = 0; i < 12; i += 2) {
        uint16_t w = ((uint16_t)pseudo[i] << 8) | pseudo[i + 1];
        sum += w;
    }

    // 3. 累加 UDP 头 + 数据
    uint8_t *data = buf->data;
    int len = buf->len;
    int i = 0;

    while (i + 1 < len) {
        uint16_t w = ((uint16_t)data[i] << 8) | data[i + 1];
        sum += w;
        i += 2;
    }

    // 若长度为奇数，加最后一个字节（高位，低位补0）
    if (i < len) {
        uint16_t w = ((uint16_t)data[i] << 8);
        sum += w;
    }

    // 4. 折叠高 16 bits
    while (sum >> 16) {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }

    // 5. 取反
    uint16_t result = (uint16_t)(~sum);

    // 按 RFC：若结果为 0，写 0xFFFF
    if (result == 0) {
        result = 0xFFFF;
    }

    return result;
}
