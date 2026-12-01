#!/usr/bin/env node
import { runLinuxUsbAuthenticator } from "./linux-uhid";

if (process.argv.length > 2) {
  console.error("Usage: nid-webauthn-usb");
  process.exitCode = 2;
} else {
  runLinuxUsbAuthenticator().catch((err: Error) => {
    console.error(err.message);
    process.exitCode = 1;
  });
}
