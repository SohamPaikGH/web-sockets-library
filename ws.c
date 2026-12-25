/* ws.c - read_frame, write_frame, send_opening_handshake, send_opening_handshake_error,
 *    send_closing_handshake, generate_server_key, extract_field_from_request, decode_payload,
 *    print_payload
 */

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <float.h>
#include <openssl/evp.h>
#include <openssl/sha.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <netinet/in.h>
#include <netdb.h>
#include <unistd.h>

#include "ws.h"

int read_frame(int fd, ws_frame_t *frame) {
  size_t sz = 0;
  int ret;
  unsigned char buf[1024] = {0};

  /* Read the first 6 bytes, which contain header, opcode,
   * payload length, and masking key
   */
  ret = read(fd, buf, 6);
  if (ret == -1) {
    fprintf(stderr, "Could not read 6 bytes of frame\n");
    return -1;
  }

  /* Update size */
  sz += ret;

  /* Extract FIN bit, opcode, MASK bit, and payload length */
  frame->fin = buf[0] >> 7;
  frame->opcode = buf[0] & 0x0F;
  frame->mask = buf[1] & 0x80;
  frame->payload_len = buf[1] & ~(1U << 7);
  memcpy(frame->masking_key, buf + 2, 12);

  /* Read the payload */
  ret = read(fd, buf + 6, frame->payload_len);
  if (ret == -1) {
    return -1;
  }
  sz += ret;

  memcpy(frame->payload, buf + 6, frame->payload_len);
  return sz;
}

void write_frame(int fd, ws_frame_t response_frame) {
  unsigned char frame[1024] = {0};
  size_t sz = 0;

  frame[0] = (response_frame.fin << 7) | (response_frame.opcode & 0x0F);
  frame[1] = (response_frame.mask << 7) | response_frame.payload_len;

  if (response_frame.mask) {
    memcpy(frame + 2, response_frame.masking_key, 4);
    memcpy(frame + 6, response_frame.payload, response_frame.payload_len);
  }
  else {
    memcpy(frame + 2, response_frame.payload, response_frame.payload_len);
  }

  sz = 6 + response_frame.payload_len;

  send(fd, frame, sz, MSG_DONTWAIT);
}

void extract_field_from_request(char *field, const char *haystack, const char *needle) {

  /* Retrieve the location of the needle in the haystack */
  char *ptr = strstr(haystack, needle);

  /* If the needle is not found, return an error */
  if (ptr == NULL) {
    fprintf(stderr, "Error: Could not find field \"%s\" in HTTP request\n", needle);
    return;
  }

  size_t needle_len = strlen(needle);
  size_t length = 0;
  ptr += needle_len;
  while (*ptr == ' ') ptr++;

  while (*ptr != '\r' && *ptr != '\n') {
    field[length++] = *ptr;
    ptr++;
  }

  field[length] = '\0';
}

void generate_server_key(const char *client_ws_key, const char *output) {
  /* Declare and initialize WebSocket key, copy client key into buffer, and append GUID */
  char server_ws_key[128] = {0};
  size_t client_ws_key_len = strlen(client_ws_key);
  strncpy(server_ws_key, client_ws_key, client_ws_key_len);
  strcat(server_ws_key, GUID);

  /* Generate SHA-1 hash of server web socket key */
  unsigned char hash[SHA_DIGEST_LENGTH];
  SHA1((const unsigned char *) server_ws_key, strlen(server_ws_key), hash);

  /* Encode hash in base 64 per the official IETF spec */
  // fprintf(stdout, "Hash: %s\n", hash);
  EVP_EncodeBlock((unsigned char *) output, hash, sizeof(hash));
  // fprintf(stdout, "Encoded: %s\n", output);
}

void server_side_handshake(const char *client_ws_key, int fd) {
  // fprintf(stderr, "Client Key: %s\n", client_ws_key);
  char server_ws_key[64] = {0};

  /* Generate the server WebSocket key */
  generate_server_key(client_ws_key, server_ws_key);

  fprintf(stderr, "Server Web Socket Key: %s\n", server_ws_key);
  char server_resp[256] = {0};

  /* Generate the server's HTTP response */
  snprintf(server_resp, sizeof(server_resp), 
  "HTTP/1.1 101 Switching Protocols\r\n"
  "Host: server.example.com\r\n"
  "Upgrade: websocket\r\n"
  "Connection: Upgrade\r\n"
  "Sec-WebSocket-Accept: %s\r\n"
  "\r\n",
  server_ws_key);

  fprintf(stderr, "Server Response:\n\n%s\n", server_resp);

  /* Transmit the HTTP response to the client */
  send(fd, server_resp, strlen(server_resp), 0);
}

void send_opening_handshake_error(int fd, const char *content_type) {
  write(fd, "HTTP/1.1 400 Bad Request\r\n", 26);
  write(fd, "Server: Durbhash\r\n", 18);
  write(fd, "Content-type: ", 14);
  write(fd, content_type, strlen(content_type));
  write(fd, "\r\n\r\n", 4);
}

void send_closing_handshake(int fd) {
  ws_frame_t close_frame = {0};

  close_frame.fin = 1;
  close_frame.opcode = WS_OPCODE_CLOSE;
  close_frame.mask = 0;
  close_frame.payload_len = 2;
  close_frame.payload[0] = NORMAL_CLOSURE;
  write_frame(fd, close_frame);
}

void decode_payload(const char *buf, const char *masking_key, size_t buf_len, char *decoded_payload) {
  int i, j;
  for (i = 0, j = 0; i < buf_len; i++, j = (j + 1) % 4) {
    decoded_payload[i] = buf[i] ^ masking_key[j];
  }
  decoded_payload[i++] = 0;
  fprintf(stdout, "Decoded payload: %s\n", decoded_payload);
}

void print_payload(const char *buf, const char *masking_key, size_t buf_len) {
  fprintf(stdout, "Printing payload\n");

  for (int i = 0, j = 0; i < buf_len; i++, j = (j + 1) % 4) {
    fprintf(stdout, "%c", buf[i] ^ masking_key[j]);
  }
  putchar('\n');
}
