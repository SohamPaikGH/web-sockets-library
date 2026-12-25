#ifndef WS_H
#define WS_H

/* Globally unique ID used by WebSocket Protocol, per RFC 6455 */
#define GUID "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

/* WebSocket Opcodes */
#define WS_OPCODE_CF 0x00
#define WS_OPCODE_TXT 0x01
#define WS_OPCODE_BIN 0x02
#define WS_OPCODE_CLOSE 0x8
#define WS_OPCODE_PING 0x9
#define WS_OPCODE_PONG 0xA

/* WebSocket FIN bit */
#define FIN 0x80

/* Status Codes */
#define NORMAL_CLOSURE 0x03E8
#define ENDPOINT_GOING_AWAY 0x03E9
#define PROTOCOL_ERROR 0x03EA
#define BAD_DATA 0x03EB
#define RESERVED 0x3EC
#define NO_STATUS_CODE 0x3ED
#define ABNORMAL_CLOSURE 0x3EE
#define DATA_TYPE_MISMATCH 0x3EF
#define POLICY_VIOLATION 0x3F0
#define MESSAGE_TOO_BIG 0x3F1
#define NO_NEGOTIATION 0x3F2
#define UNEXPECTED_CONDITION 0x3F3
#define TLS_HANDSHAKE_FAILURE 0x3F7

/* WebSocket Frame */
typedef struct {
  uint8_t fin;
  uint8_t opcode;
  uint8_t mask;
  uint64_t payload_len;
  char masking_key[4];
  char payload[1024];
} ws_frame_t;

#endif
