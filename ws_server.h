#ifndef WS_SERVER_H
#define WS_SERVER_H

/* Size of Buffer Array */
#define BUFFER_SIZE 1024

/* Globally Unique ID used by WebSocket protocol, as defined in RFC 6455 */
#define GUID "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

/* Opcodes used by WebSockets protocol, as defined in RFC 6455 */
#define FIN 0x80
#define WS_OPCODE_CF 0x00
#define WS_OPCODE_TXT 0x01
#define WS_OPCODE_BIN 0x02
#define WS_OPCODE_CLOSE 0x8
#define WS_OPCODE_PING 0x9
#define WS_OPCODE_PONG 0xA
#define WS_FIN 0x80

/* Status Codes used by WebSocket protocol, as defined in RFC 6455 */
#define NORMAL_CLOSURE 0x03E8
#define ENDPOINT_GOING_AWAY 0x03E9
#define PROTOCOL_ERROR 0x03EA
#define BAD_DATA 0x03EB

/* Timeout value for poll() to ensure non-blocking IO */
#define TIMEOUT 0
#define MAX_SESSIONS 64

/* Enum type and structure for tracking client session info */
typedef enum {
  STATE_OPENING,
  STATE_STREAMING,
  STATE_CLOSING
} connection_state_t;

typedef struct {
  int fd;
  connection_state_t state;
} client_session_t;

/* WebSocket frame struct */
typedef struct {
  uint8_t fin;
  uint8_t opcode;
  uint8_t mask;
  uint64_t payload_len;
  char masking_key[4];
  char payload[1024];
} ws_frame_t;

#endif
