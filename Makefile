CC=gcc
FLAGS=-Wall -Wextra -I/opt/homebrew/opt/openssl@3/include -L/opt/homebrew/opt/openssl@3/lib -lssl -lcrypto -g -O3 -ffast-math

SERVER=ws_server
LIBRARY=ws_lib.dylib

all: $(SERVER) $(LIBRARY)

$(SERVER): ws_server.c
	$(CC) $(FLAGS) -o $(SERVER) ws_server.c

ws_lib.o: ws.c ws.h
	$(CC) $(FLAGS) -c -fPIC ws.c -o ws_lib.o

$(LIBRARY): ws_lib.o
	$(CC) $(FLAGS) -shared -o $(LIBRARY) ws_lib.o

run:
	./ws_server

clean:
	rm -rf $(SERVER)
	rm -rf $(LIBRARY)
