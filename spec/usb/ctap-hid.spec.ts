import assert from "node:assert/strict";
import { test } from "node:test";
import { CtapHid } from "../../src/usb/ctap-hid";

function initial(channel: number, command: number, size: number): Buffer {
  const packet = Buffer.alloc(64, 0x55);
  packet.writeUInt32BE(channel);
  packet[4] = command;
  packet.writeUInt16BE(size, 5);
  return packet;
}

function allocate(hid: CtapHid): number {
  const request = initial(0xffffffff, 0x86, 8);
  const [response] = hid.receive(request);
  assert.equal(response.readUInt32BE(), 0xffffffff);
  assert.equal(response[4], 0x86);
  assert.equal(response.readUInt16BE(5), 17);
  assert.deepEqual(response.subarray(7, 15), request.subarray(7, 15));
  assert.equal(response[19], 2);
  assert.equal(response[23], 0x0c);
  return response.readUInt32BE(15);
}

test("fragmented HID ping survives a competing channel and preserves packet boundaries", () => {
  const hid = new CtapHid(() => assert.fail("unexpected CBOR command"));
  const channel = allocate(hid);
  const other = allocate(hid);
  assert.notEqual(channel, other);
  const first = initial(channel, 0x81, 118);
  assert.deepEqual(hid.receive(first), []);
  assert.equal(hid.receive(initial(other, 0x81, 0))[0][7], 6);
  const continuation = Buffer.alloc(64, 0x66);
  continuation.writeUInt32BE(channel);
  continuation[4] = 0;
  assert.deepEqual(hid.receive(continuation), []);
  const last = Buffer.from(continuation);
  last[4] = 1;
  const response = hid.receive(last);
  assert.deepEqual(response.slice(0, 2), [first, continuation]);
  assert.deepEqual(response[2].subarray(0, 7), last.subarray(0, 7));
  assert.deepEqual(response[2].subarray(7), Buffer.alloc(57));
});

test("invalid sequences, timeout and same-channel INIT release an incomplete transaction", () => {
  const hid = new CtapHid(() => assert.fail("unexpected CBOR command"));
  const channel = allocate(hid);
  const start = initial(channel, 0x90, 100);
  const invalid = initial(channel, 0x01, 0);
  assert.deepEqual(hid.receive(invalid), []);
  assert.deepEqual(hid.receive(start), []);
  assert.equal(hid.receive(invalid)[0][7], 4);
  assert.deepEqual(hid.receive(start, 10), []);
  assert.deepEqual(hid.expire(3009), []);
  assert.equal(hid.expire(3010)[0][7], 5);
  assert.deepEqual(hid.receive(start), []);
  assert.equal(hid.receive(initial(channel, 0x86, 8))[0].readUInt32BE(15), channel);
  assert.equal(hid.receive(initial(channel, 0x81, 0))[0][4], 0x81);
  assert.equal(hid.receive(initial(0, 0x81, 0))[0][7], 0x0b);
  assert.equal(hid.receive(initial(channel, 0x81, 7610))[0][7], 3);
  assert.deepEqual(hid.receive(initial(channel, 0x91, 0)), []);
});
