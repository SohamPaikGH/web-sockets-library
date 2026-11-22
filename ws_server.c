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


#define FREE(p) { free(p); p = NULL; }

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

void handleWSFrame(int fd) {
  char buffer[BUFFER_SIZE + 1] = {0};
  int length = 0;

  size_t bytes_read;
  unsigned char newChar;

  while ((bytes_read = read(fd, &newChar, 1))) {
    if (length >= BUFFER_SIZE) {
      fprintf(stderr, "ERROR: Exceeded buffer size\n");
      exit(-1);
      break;
    }
    buffer[length++] = newChar;
    fprintf(stdout, "%c", newChar);
  }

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
    if (ready) fprintf(stderr, "%d file descriptor(s) ready\n", ready);

    /* Check all session information and react to any sockets with any incoming data */
    for (int i = 0; i < MAX_SESSIONS; i++) {
      /* If the current session's file descriptor has data to read, its recipient has closed
       * the connection, or an error occurs, handle it */
      if (!(fds[i].revents & (POLLIN | POLLHUP | POLLERR))) {
        continue;
      }

      int slaveSocket = -1;
      puts("GOT SOMETHING");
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
          session->state = STATE_CLOSING;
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
      }
    }
  }

  /* Free up memory for information about sessions */
  free(sessions);

  return 0;
}
