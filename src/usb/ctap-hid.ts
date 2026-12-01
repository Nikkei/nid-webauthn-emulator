// FIDO CTAP USB HID uses 64-byte reports with a 7-byte initial or 5-byte continuation header.
export const REPORT_SIZE = 64;
const MAX_MESSAGE = 57 + 128 * 59;
const BROADCAST = 0xffffffff;

const PING = 0x81;
const INIT = 0x86;
const CBOR = 0x90;
const CANCEL = 0x91;
const ERROR = 0xbf;

function reports(channel: number, command: number, data: Buffer): Buffer[] {
  const first = Buffer.alloc(REPORT_SIZE);
  first.writeUInt32BE(channel);
  first[4] = command;
  first.writeUInt16BE(data.length, 5);
  data.copy(first, 7);
  const result = [first];
  for (let offset = 57; offset < data.length; offset += 59) {
    const next = Buffer.alloc(REPORT_SIZE);
    next.writeUInt32BE(channel);
    next[4] = result.length - 1;
    data.copy(next, 5, offset);
    result.push(next);
  }
  return result;
}

function error(channel: number, code: number): Buffer[] {
  return reports(channel, ERROR, Buffer.from([code]));
}

interface Transaction {
  channel: number;
  command: number;
  data: Buffer;
  offset: number;
  sequence: number;
  deadline: number;
}

export class CtapHid {
  private lastChannel = 0;
  private pending?: Transaction;

  constructor(private readonly handleCbor: (payload: Buffer, channel: number) => Buffer) {}

  expire(now = performance.now()): Buffer[] {
    if (!this.pending || now < this.pending.deadline) return [];
    const { channel } = this.pending;
    this.pending = undefined;
    return error(channel, 0x05); // ERR_MSG_TIMEOUT
  }

  receive(report: Buffer, now = performance.now()): Buffer[] {
    if (report.length !== REPORT_SIZE) return [];
    const channel = report.readUInt32BE();
    const command = report[4];
    const pending = this.pending;
    // CBOR commands complete synchronously. There is no outstanding operation to cancel.
    if (command === CANCEL) return [];
    if (command < 0x80 && pending?.channel !== channel) return [];
    if (channel === 0 || (channel > this.lastChannel && !(channel === BROADCAST && command === INIT))) {
      return error(channel, 0x0b); // ERR_INVALID_CHANNEL
    }
    if (pending && channel !== pending.channel) return error(channel, 0x06); // ERR_CHANNEL_BUSY
    if (command === INIT) {
      this.pending = undefined;
      if (report.readUInt16BE(5) !== 8) return error(channel, 0x03);
      const response = Buffer.alloc(17);
      report.copy(response, 0, 7, 15); // Echo the client's nonce.
      if (channel === BROADCAST && this.lastChannel === BROADCAST - 1) return error(channel, 0x06);
      response.writeUInt32BE(channel === BROADCAST ? ++this.lastChannel : channel, 8);
      response[12] = 2; // CTAPHID protocol version
      response[16] = 0x0c; // CBOR, no CTAP1/MSG
      return reports(channel, INIT, response);
    }

    if (pending) {
      if (command !== pending.sequence) {
        this.pending = undefined;
        return error(channel, 0x04); // ERR_INVALID_SEQ
      }
      pending.offset += report.copy(pending.data, pending.offset, 5);
      pending.sequence++;
      pending.deadline = now + 3000;
      if (pending.offset < pending.data.length) return [];
      this.pending = undefined;
      return this.respond(channel, pending.command, pending.data);
    }

    const length = report.readUInt16BE(5);
    if (command !== CBOR && command !== PING) return error(channel, 0x01);
    if (length > MAX_MESSAGE || (command === CBOR && length === 0)) return error(channel, 0x03);
    const data = Buffer.alloc(length);
    const offset = report.copy(data, 0, 7);
    if (offset === length) return this.respond(channel, command, data);
    this.pending = { channel, command, data, offset, sequence: 0, deadline: now + 3000 };
    return [];
  }

  private respond(channel: number, command: number, data: Buffer): Buffer[] {
    const response = command === CBOR ? this.handleCbor(data, channel) : data;
    if (response.length > MAX_MESSAGE) return error(channel, 0x03);
    return reports(channel, command, response);
  }
}
