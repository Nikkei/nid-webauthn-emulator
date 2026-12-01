import { closeSync, constants, openSync, readSync, writeSync } from "node:fs";
import { endianness } from "node:os";
import { setTimeout } from "node:timers/promises";
import { CtapHid, REPORT_SIZE } from "./ctap-hid";
import { UsbAuthenticator } from "./usb-authenticator";

// Packed structs from <linux/uhid.h>. The kernel zero-extends short event writes.
const LE = endianness() === "LE";
const DATA_MAX = 4096;
const DESCRIPTOR_OFFSET = 280;
const OUTPUT = 6;
const GET_REPORT = 9;
const GET_REPORT_REPLY = 10;
const CREATE2 = 11;
const INPUT2 = 12;
const SET_REPORT = 13;
const SET_REPORT_REPLY = 14;
const OUTPUT_REPORT = 1;
const byteReport = [0x15, 0x00, 0x26, 0xff, 0x00, 0x75, 8, 0x95, REPORT_SIZE];
const descriptor = Buffer.from([
  ...[0x06, 0xd0, 0xf1, 0x09, 0x01, 0xa1, 0x01], // FIDO usage page, CTAPHID application
  ...[0x09, 0x20, ...byteReport, 0x81, 0x02], // Data In
  ...[0x09, 0x21, ...byteReport, 0x91, 0x02], // Data Out
  0xc0,
]);

function event(type: number, size: number): DataView<ArrayBuffer> {
  const view = new DataView(new ArrayBuffer(size));
  view.setUint32(0, type, LE);
  return view;
}

function createDevice(): DataView<ArrayBuffer> {
  const view = event(CREATE2, DESCRIPTOR_OFFSET + descriptor.length);
  const data = Buffer.from(view.buffer);
  data.write("NID WebAuthn Test Authenticator", 4);
  data.write(`nid-webauthn/${process.pid}`, 132); // phys
  view.setUint16(260, descriptor.length, LE);
  view.setUint16(262, 0x03, LE); // BUS_USB
  data.set(descriptor, DESCRIPTOR_OFFSET);
  return view;
}

function inputReport(report: Buffer): DataView<ArrayBuffer> {
  const view = event(INPUT2, 6 + REPORT_SIZE);
  view.setUint16(4, REPORT_SIZE, LE);
  Buffer.from(view.buffer).set(report, 6);
  return view;
}

function controlReply(type: number, id: number, errno: number): DataView<ArrayBuffer> {
  const view = event(type, 10);
  view.setUint32(4, id, LE);
  view.setUint16(8, errno, LE);
  return view;
}

function handleEvent(hid: CtapHid, data: Buffer): DataView<ArrayBuffer>[] {
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  const type = view.getUint32(0, LE);
  if (type === GET_REPORT) return [controlReply(GET_REPORT_REPLY, view.getUint32(4, LE), 95)]; // EOPNOTSUPP
  if (type !== OUTPUT && type !== SET_REPORT) return [];
  const isControl = type === SET_REPORT;
  const size = view.getUint16(isControl ? 10 : 4 + DATA_MAX, LE);
  const reportType = view.getUint8(isControl ? 9 : 6 + DATA_MAX);
  const start = isControl ? 12 : 4;
  const raw = data.subarray(start, start + size);
  const report = raw.length === REPORT_SIZE + 1 && raw[0] === 0 ? raw.subarray(1) : raw;
  const valid = reportType === OUTPUT_REPORT && report.length === REPORT_SIZE;
  const replies = isControl ? [controlReply(SET_REPORT_REPLY, view.getUint32(4, LE), valid ? 0 : 95)] : [];
  if (valid) replies.push(...hid.receive(report).map(inputReport));
  return replies;
}

/**
 * Serve an in-memory CTAP2 test key on the local Linux host.
 * User presence and verification are simulated. Credentials expire when the device closes.
 * Requires read/write access to /dev/uhid. Abort the signal to disconnect the device.
 */
export async function runLinuxUsbAuthenticator(signal?: AbortSignal): Promise<void> {
  if (signal !== undefined && !(signal instanceof AbortSignal)) throw new TypeError("Expected an AbortSignal");
  if (signal?.aborted) return;
  if (process.platform !== "linux") throw new Error("The USB authenticator requires Linux /dev/uhid");
  const authenticator = new UsbAuthenticator();
  const hid = new CtapHid((payload, channel) => authenticator.command(payload, channel));
  const fd = openSync("/dev/uhid", constants.O_RDWR | constants.O_NONBLOCK);
  const input = Buffer.alloc(DESCRIPTOR_OFFSET + DATA_MAX);
  try {
    writeSync(fd, createDevice());
    while (!signal?.aborted) {
      for (const report of hid.expire()) writeSync(fd, inputReport(report));
      let size: number;
      try {
        size = readSync(fd, input);
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code !== "EAGAIN") throw err;
        await setTimeout(10);
        continue;
      }
      if (!size) break;
      for (const reply of handleEvent(hid, input.subarray(0, size))) writeSync(fd, reply);
    }
  } finally {
    closeSync(fd); // The kernel unregisters the device on close, including on process exit.
  }
}
