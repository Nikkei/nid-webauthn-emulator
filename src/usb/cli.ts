#!/usr/bin/env node
import { runLinuxUsbAuthenticator } from "./linux-uhid";

const args = process.argv.slice(2);
if (args.length !== 1 || !args[0].trim()) {
  console.error("Usage: nid-webauthn-usb <rp-id>");
  process.exitCode = 2;
} else {
  runLinuxUsbAuthenticator(args[0]).catch((err: Error) => {
    console.error(err.message);
    process.exitCode = 1;
  });
}
