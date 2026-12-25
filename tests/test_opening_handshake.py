from websockets.asyncio.client import connect
from websockets.exceptions import ConnectionClosedOK
import asyncio
import logging
import pytest
import sys

logging.basicConfig(
    format="%(asctime)s %(message)s",
    level=logging.DEBUG
)

async def test_opening_handshake():
    async with connect("ws://localhost:1025") as ws:
        print("Opening handshake sent...")
        #response = await ws.recv()
        #print("Received: ", response, file=sys.stdout)
        assert ws.response.status_code == 101
        assert ws.response.headers["Upgrade"].lower() == "websocket"
