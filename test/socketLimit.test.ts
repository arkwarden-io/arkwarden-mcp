import assert from "node:assert/strict";
import { createServer } from "node:http";
import { type AddressInfo, connect, type Socket } from "node:net";
import { test } from "node:test";
import { limitSocketsPerAddress } from "../src/socketLimit.ts";

/** Open a socket and report whether the server dropped it within a short wait. */
function open(port: number): Promise<{ socket: Socket; dropped: boolean }> {
  return new Promise((resolve) => {
    const socket = connect(port, "127.0.0.1");
    let dropped = false;
    socket.on("close", () => {
      dropped = true;
    });
    socket.on("error", () => {});
    socket.on("connect", () => setTimeout(() => resolve({ socket, dropped }), 150));
  });
}

test("one address may hold only so many open sockets, and gets a slot back when one closes", async () => {
  const server = createServer((_req, res) => res.end("ok"));
  limitSocketsPerAddress(server, 2);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address() as AddressInfo;
  try {
    const first = await open(port);
    const second = await open(port);
    const third = await open(port);
    assert.equal(first.dropped, false);
    assert.equal(second.dropped, false);
    assert.equal(third.dropped, true, "the socket past the cap is closed");

    first.socket.destroy();
    await new Promise((resolve) => setTimeout(resolve, 50));
    const fourth = await open(port);
    assert.equal(fourth.dropped, false, "a closed socket frees its slot");
    second.socket.destroy();
    fourth.socket.destroy();
  } finally {
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});
