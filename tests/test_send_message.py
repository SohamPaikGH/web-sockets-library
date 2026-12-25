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

@pytest.mark.asyncio
async def test_send_message():
    async with connect("ws://localhost:1025") as ws:
        message = "Hello World!"
        print(f"Sending {message}")
        await ws.send(message)
        response = await ws.recv()
        print(f"Received: {response}", file=sys.stdout)
        assert response == "Hello World!"
