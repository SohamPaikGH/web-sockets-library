#include <arpa/inet.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <netinet/in.h>
#include <netdb.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <float.h>
#include <openssl/evp.h>
#include <openssl/sha.h>
#include <poll.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <time.h>

#include "ws_server.h"


#define FREE(p) { free(p); p = NULL; }
client_session_t *sessions = NULL;
int nsessions = 0;

/* Structure for tracking all active connections
 * NOTE: First element is reserved for server socket
 */
struct pollfd *fds;

/* Write HTTP 400 message if error occurs during opening handshake */
void write400(int fd, const char *content_type) {
  write(fd, "HTTP/1.1 400 Bad Request\r\n", 26);
  write(fd, "Server: Durbhash\r\n", 18);
  write(fd, "Content-type: ", 14);
  write(fd, content_type, strlen(content_type));
  write(fd, "\r\n\r\n", 4);
}

/* Print number in little-endian form */
void print_dec(uint8_t num) {
  for (int i = 7; i >= 0; i--) {
    printf("%d", (num >> i) & 1);
  }
  putchar('\n');
}

/* Generate the server's WebSocket key in response to client HTTP opening handshake */
void generate_server_ws_key(const char *client_ws_key, const char *output) {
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

/* Send server side handshake in response to opening handshake from client */
void server_side_handshake(const char *client_ws_key, int fd) {
  // fprintf(stderr, "Client Key: %s\n", client_ws_key);
  char server_ws_key[64] = {0};

  /* Generate the server WebSocket key */
  generate_server_ws_key(client_ws_key, server_ws_key);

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

/* Send generic frame */
void send_frame(int fd, ws_frame_t response_frame) {
  fprintf(stdout, "Sending frame\n");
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

  for (int i = 0; i < sz; i++) {
    fprintf(stdout, "%c", frame[i]);
  }
  putchar('\n');

  send(fd, frame, sz, MSG_DONTWAIT);
  fprintf(stdout, "Frame sent: %s\n", frame);
}

/* Send close frame in order to close WebSocket connection */
void send_close_frame(int fd) {
  /* Initialize frame to 0 */
  unsigned char frame[4] = {0};
  size_t payload_len = 2;

  frame[0] = 0x80 | WS_OPCODE_CLOSE;
  frame[1] = payload_len;
  frame[2] = (NORMAL_CLOSURE >> 8) & 0xFF;
  frame[3] = NORMAL_CLOSURE & 0xFF;

  send(fd, frame, sizeof(frame), MSG_DONTWAIT);
}

/* Extract substring from large string */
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

/* Handles HTTP requests
 * Used for HTTP Opening Handshake
 */
void handleHTTPRequest(int fd) {
  char buffer[BUFFER_SIZE + 1] = {0};
  int length = 0;
  struct timespec start, end;

  // Characters
  unsigned char newChar;

  char client_key[128] = {0};

  bool gotGet = false;
  bool gotHost = false;
  bool gotUpgrade = false;
  bool gotConnection = false;
  bool gotKey = false;
  bool gotVersion = false;
  bool gotExtensions = false;
  bool gotCRLF = false;


  // Read the HTTP request from the client
  size_t bytes_read;

  /* Start timer */
  timespec_get(&start, TIME_UTC);
  while ((bytes_read = read(fd, &newChar, 1))) {
    /* If the buffer has been filled, stop reading */
    if (length >= BUFFER_SIZE) {
      fprintf(stderr, "ERROR: Packet too large\n");
      exit(-1); 
      break;
    }

    /* Write character to buffer */
    buffer[length++] = newChar;
    fprintf(stdout, "%c", newChar);

    /* Stop reading if you reach end of HTTP packet */
    if (length >= 4 && buffer[length - 1] == '\n' && buffer[length - 2] == '\r'
      && buffer[length - 3] == '\n' && buffer[length - 4] == '\r') {
      break;
    }
  }

  /* Stop timer */
  timespec_get(&end, TIME_UTC);

  /* Calculate time elapsed */
  long double time_elapsed = (long double) (end.tv_sec - start.tv_sec) + (end.tv_nsec - start.tv_nsec) / 1000000000.0;
  fprintf(stderr, "Total Time Taken: %Lf\n", time_elapsed);

  puts("END REACHED");
  // fprintf(stdout, "Buffer: %s", buffer);
  
  /* GET request found */
  if (strstr(buffer, "GET")) {
    gotGet = true;
  }

  /* Host name received */
  if (strstr(buffer, "Host:")) {
    gotHost = true;
  }

  /* Upgrade field received */
  if (strstr(buffer, "Upgrade:")) {
    gotUpgrade = true;
  }

  /* Connection type received */
  if (strstr(buffer, "Connection:")) {
    gotConnection = true;
  }

  /* WebSocket key received */
  if (strstr(buffer, "Sec-WebSocket-Key:")) {
    gotKey = true;
  }

  /* WebSocket version received */
  if (strstr(buffer, "Sec-WebSocket-Version:")) {
    gotVersion = true;
  }

  /* WebSocket Extensions field received */
  if (strstr(buffer, "Sec-WebSocket-Extensions:")) {
    gotExtensions = true;
  }

  /*
   * If you got the host name, 
   * upgrade field,
   * connection type,
   * WebSocket key,
   * WebSocket version,
   * and WebSocket extensions field,
   * extract the WebSocket key from the HTTP packet and initiate the
   * server side handshake 
   */
  if (gotHost && gotUpgrade && gotConnection && gotKey && gotVersion && gotExtensions) {
    fprintf(stderr, "Got all fields\n");
    extract_field_from_request(client_key, buffer, "Sec-WebSocket-Key:");
    fprintf(stderr, "Client Key: %s\n", client_key);
    server_side_handshake(client_key, fd);
  }

  fprintf(stderr, "Handshake completed\n");
}


/* Print out the payload by XORing each byte of the masking key with each byte of the payload and
 * then printing out the result
 */
void print_payload(const char *buf, const char *masking_key, size_t buf_len) {
  fprintf(stdout, "Printing payload\n");

  for (int i = 0, j = 0; i < buf_len; i++, j = (j + 1) % 4) {
    fprintf(stdout, "%c", buf[i] ^ masking_key[j]);
  }
  putchar('\n');
}

void decode_payload(const char *buf, const char *masking_key, size_t buf_len, char *decoded_payload) {
  int i, j;
  for (i = 0, j = 0; i < buf_len; i++, j = (j + 1) % 4) {
    decoded_payload[i] = buf[i] ^ masking_key[j];
  }
  decoded_payload[i++] = 0;
  fprintf(stdout, "Decoded payload: %s\n", decoded_payload);
}

/* Read the incoming WebSocket frame */
int read_frame(int fd, ws_frame_t *frame) {
  fprintf(stdout, "Reading frame...\n");
  size_t sz = 0;
  int ret;
  unsigned char newChar;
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

  fprintf(stdout, "Payload length: %llu\n", frame->payload_len);

  /* Read the payload */
  ret = read(fd, buf + 6, frame->payload_len);
  if (ret == -1) {
    fprintf(stderr, "Could not read %llu bytes\n", frame->payload_len);
    return -1;
  }
  sz += ret;

  memcpy(frame->payload, buf + 6, frame->payload_len);
  fprintf(stdout, "Finished reading frame...\n");
  return sz;
}

/* Handles WebSocket frames */
void handleWSFrame(int fd) {
  char buffer[BUFFER_SIZE + 1] = {0};

  size_t bytes_read;
  unsigned char newChar;
  ws_frame_t frame = {0};

  /* Read frames indefinitely */
  while ((bytes_read = read_frame(fd, &frame))) {
    if (bytes_read > 1024) {
      fprintf(stderr, "ERROR: Exceeded buffer size\n");
      exit(-1);
      break;
    }
    else if (bytes_read < 0) {
      fprintf(stderr, "ERROR: Could not read a byte\n");
      exit(-1);
      break;
    }

    /* Print the payload of the received frame */
    print_payload(frame.payload, frame.masking_key, frame.payload_len);

    /* Check opcode */
    ws_frame_t response_frame = {0};
    char decoded_payload[1024];
    switch (frame.opcode) {
      case WS_OPCODE_TXT:
        /* Send response back */
        fprintf(stdout, "Text Frame\n");
        memset(decoded_payload, 0, 1024);
        decode_payload(frame.payload, frame.masking_key, frame.payload_len, decoded_payload);
        response_frame.fin = 1;
        response_frame.opcode = WS_OPCODE_TXT;
        response_frame.mask = 0;
        response_frame.payload_len = frame.payload_len;
        strncpy(response_frame.payload, decoded_payload, frame.payload_len);
        fprintf(stdout, "Decoded payload: %s\n", response_frame.payload);
        send_frame(fd, response_frame);
        return;
        break;
      case WS_OPCODE_BIN:
        fprintf(stdout, "Binary Frame\n");
        break;
      case WS_OPCODE_CLOSE:
        fprintf(stdout, "Close Frame\n");
        return;
        break;
      case WS_OPCODE_PING:
        fprintf(stdout, "Ping Frame\n");
        break;
      case WS_OPCODE_PONG:
        fprintf(stdout, "Pong Frame\n");
        memset(decoded_payload, 0, 1024);
        decode_payload(frame.payload, frame.masking_key, frame.payload_len, decoded_payload);
        response_frame.fin = 1;
        response_frame.opcode = WS_OPCODE_PONG;
        response_frame.mask = 0;
        response_frame.payload_len = frame.payload_len;
        strncpy(response_frame.payload, decoded_payload, frame.payload_len);
        fprintf(stdout, "Decoded payload: %s\n", response_frame.payload);
        send_frame(fd, response_frame);
        break;
      default:
        fprintf(stderr, "Invalid opcode\n");
        exit(-1);
        break;
    }
  }

  fprintf(stdout, "Got %zu bytes\n", bytes_read);
  if (!bytes_read) return;

}

/* Get the session information for socket connection passed in */
client_session_t *get_session(int fd) {
  client_session_t *session = NULL;
  for (int i = 0; i < nsessions; i++) {
    if (sessions[i].fd == fd) {
      session = &sessions[i];
      break;
    }
  }

  /* Return error if session was not found */
  if (!session) {
    perror("FATAL: No session found\n");
    exit(-1);
  }

  return session;
}

int main() {
  /* Allocate heap memory for global arrays for storing session information and client sockets */
  sessions = (client_session_t *) malloc(sizeof(client_session_t) * MAX_SESSIONS);
  fds = (struct pollfd *) malloc(sizeof(struct pollfd) * MAX_SESSIONS);

  /* Initialize fds array */
  for (int i = 0; i < MAX_SESSIONS; i++) {
    fds[i].fd = -1;
    fds[i].events = 0;
    fds[i].revents = 0;
  }

  /* Set server port, queue length, and TCP/IP connection */
  int port = 1025;
  int queue_length = 5;
  struct sockaddr_in serverIPAddress;
  memset(&serverIPAddress, 0, sizeof(serverIPAddress));
  serverIPAddress.sin_family = AF_INET;
  serverIPAddress.sin_addr.s_addr = INADDR_ANY;
  serverIPAddress.sin_port = htons((u_short) port);

  /* Initialize socket */
  int masterSocket = socket(PF_INET, SOCK_STREAM, 0);
  if (masterSocket < 0) {
    perror("socket");
    exit(-1);
  }

  /* Set socket to bind to local IP address and port that are already in use */
  int optval = 1;
  int err = setsockopt(masterSocket, SOL_SOCKET, SO_REUSEADDR,
                       (char *) &optval, sizeof(int));
  if (err) {
    perror("setsockopt");
    exit(-1);
  }

  /* Assign address specified by serverIPAddress to a socket */
  int error = bind(masterSocket, (struct sockaddr *) &serverIPAddress,
                   sizeof(serverIPAddress));
  if (error) {
    perror("bind");
    exit(-1);
  }

  /* Marks the socket as a passive socket and defines the maximum length of pending connections */
  error = listen(masterSocket, queue_length);
  if (error) {
    perror("listen");
    exit(-1);
  }

  /*
   * Set the first pollfd entry to the server socket such that
   * the OS is notified when the socket becomes readable with
   * no output parameters
   */
  fds[0].fd = masterSocket;
  fds[0].events = POLLIN;
  fds[0].revents = 0;

  while (1) {
    /* Check if any socket connections have incoming data */
    int ready = poll(fds, MAX_SESSIONS, TIMEOUT);
    //if (ready) fprintf(stderr, "%d file descriptor(s) ready\n", ready);

    /* Check all session information and react to any sockets with any incoming data */
    for (int i = 0; i < MAX_SESSIONS; i++) {
      /* If the current session's file descriptor has data to read, its recipient has closed
       * the connection, or an error occurs, handle it */
      if (!(fds[i].revents & (POLLIN | POLLHUP | POLLERR))) {
        continue;
      }

      int slaveSocket = -1;
      // puts("GOT SOMETHING");
      if (fds[i].fd == masterSocket) {
        /* Run this if the current socket is the server socket */
        /* If there is a pending connection, accept it */
        struct sockaddr_in clientAddress;
        char clientAddress_string[INET_ADDRSTRLEN];
        int addr_len = sizeof(clientAddress);
        slaveSocket = accept(masterSocket, (struct sockaddr *) &clientAddress,
                                 (socklen_t *) &addr_len);

        /* Save the client's IP address in printable form */
        if (!inet_ntop(AF_INET, &clientAddress.sin_addr, clientAddress_string, sizeof(clientAddress_string))) {
          fprintf(stderr, "Could not print client address\n");
          close(slaveSocket);
          continue;
        }

        /* Print error if slaveSocket was not found */
        if (slaveSocket < 0) {
          perror("accept");
          close(slaveSocket);
          continue;
        }

        fprintf(stdout, "Accept new connection from %s\n", clientAddress_string);
        fprintf(stderr, "New connection fd: %d\n", slaveSocket);

        /* Check if number of sessions has been exceeded */
        if (nsessions == MAX_SESSIONS - 1) {
          fprintf(stderr, "Max session limit reached\n");
          close(slaveSocket);
          continue;
        }

        /* Allocate new entry in the fds and sessions arrays */
        int j;
        for (j = 0; j < MAX_SESSIONS; j++) {
          if (fds[j].fd == -1) {
            fds[j].fd = slaveSocket;
            fds[j].events = POLLIN;
            fds[j].revents = 0;
            sessions[nsessions].fd = slaveSocket;
            sessions[nsessions].state = STATE_OPENING;
            fprintf(stderr, "Created new session, sessions[%d].fd=%d, sessions[%d].state=%d\n", nsessions, sessions[nsessions].fd, nsessions, sessions[nsessions].state);
            nsessions++;
            fprintf(stderr, "Placed file descriptor %d at fds[%d]\n", slaveSocket, j);
            break;
          }
        }
      }
      else {
        /* Get the current socket's corresponding session information */
        client_session_t *session = get_session(fds[i].fd);
        if (session->state == STATE_OPENING) {
          /* Print current timestamp */
          time_t now;
          time(&now);
          fprintf(stderr, "Started handling opening handshake at: %s\n", ctime(&now));

          /* Handle the opening handshake */
          handleHTTPRequest(fds[i].fd);
          session->state = STATE_STREAMING;
        }
        else if (session->state == STATE_CLOSING) {
          /* Print current timestamp */
          time_t now;
          time(&now);
          fprintf(stderr, "Started handling closing handshake at: %s\n", ctime(&now));

          /* Send close frame to client */
          send_close_frame(fds[i].fd);

          /* Close the client connection */
          shutdown(fds[i].fd, SHUT_RDWR);
          close(fds[i].fd);

          /* Remove client's information and corresponding session information */
          fds[i].fd = -1;
          nsessions--;
        }
        else {
          handleWSFrame(fds[i].fd);
          session->state = STATE_CLOSING;
        }
      }
    }
  }

  /* Free up memory for information about sessions */
  FREE(sessions);

  return 0;
}
