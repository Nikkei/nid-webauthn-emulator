import { AuthenticatorEmulator } from "../authenticator/authenticator-emulator";
import {
  AuthenticationEmulatorError,
  type AuthenticatorGetAssertionRequest,
  type AuthenticatorMakeCredentialRequest,
  CTAP_COMMAND,
  CTAP_STATUS_CODE,
  unpackRequest,
} from "../authenticator/ctap-model";
import { encodeCbor } from "../libs/cbor";
import { PasskeysCredentialsMemoryRepository } from "../repository/credentials-memory-repository";

function success(fields: Record<number, unknown>): Buffer {
  return Buffer.concat([Buffer.from([CTAP_STATUS_CODE.CTAP2_OK]), encodeCbor(fields)]);
}

interface RemainingAssertions {
  channel: number;
  request: AuthenticatorGetAssertionRequest;
  descriptors: PublicKeyCredentialDescriptor[];
  deadline: number;
}

// Only the wire-level CTAP2 features advertised by this test device are exposed over USB.
export class UsbAuthenticator {
  private readonly repository = new PasskeysCredentialsMemoryRepository();
  private readonly authenticator = new AuthenticatorEmulator({
    credentialsRepository: this.repository,
    backupEligibility: false,
    backupState: false,
    userMakeCredentialInteraction: (_user, options) => ({ options: { up: true, uv: options?.uv ?? false } }),
    userGetAssertionInteraction: (_user, options) => ({
      options: { up: options?.up ?? true, uv: options?.uv ?? false },
    }),
  });
  private remaining?: RemainingAssertions;

  constructor(private readonly rpId: string) {
    if (!rpId.trim()) throw new TypeError("An RP ID is required");
  }

  command(payload: Buffer, channel: number): Buffer {
    const command = payload[0];
    try {
      if (command === CTAP_COMMAND.authenticatorGetNextAssertion) {
        if (payload.length !== 1) return Buffer.from([CTAP_STATUS_CODE.CTAP1_ERR_INVALID_PARAMETER]);
        return this.nextAssertion(channel);
      }
      this.remaining = undefined;
      if (command === CTAP_COMMAND.authenticatorGetInfo) {
        if (payload.length !== 1) return Buffer.from([CTAP_STATUS_CODE.CTAP1_ERR_INVALID_PARAMETER]);
        const { versions, aaguid } = this.authenticator.authenticatorGetInfo();
        return success({ 1: versions, 2: [], 3: aaguid, 4: { rk: true, up: true, uv: true } });
      }
      if (command !== CTAP_COMMAND.authenticatorMakeCredential && command !== CTAP_COMMAND.authenticatorGetAssertion) {
        return Buffer.from([CTAP_STATUS_CODE.CTAP1_ERR_INVALID_COMMAND]);
      }
      const { request } = unpackRequest({ command, data: new Uint8Array(payload.subarray(1)) });
      const options = request as AuthenticatorMakeCredentialRequest | AuthenticatorGetAssertionRequest;
      if (options.clientDataHash.length !== 32) return Buffer.from([CTAP_STATUS_CODE.CTAP1_ERR_INVALID_PARAMETER]);
      if (options.pinAuth || options.pinProtocol !== undefined) return Buffer.from([0x33]); // PIN_AUTH_INVALID
      if (command === CTAP_COMMAND.authenticatorMakeCredential) {
        const make = request as AuthenticatorMakeCredentialRequest;
        if (make.rp.id !== this.rpId) return Buffer.from([CTAP_STATUS_CODE.CTAP2_ERR_OPERATION_DENIED]);
        if (!(make.user.id instanceof Uint8Array) || !make.user.id.length || make.user.id.length > 64) {
          return Buffer.from([CTAP_STATUS_CODE.CTAP1_ERR_INVALID_PARAMETER]);
        }
        const { fmt, authData, attStmt } = this.authenticator.authenticatorMakeCredential(make);
        return success({ 1: fmt, 2: authData, 3: attStmt });
      }
      return this.getAssertion(request as AuthenticatorGetAssertionRequest, channel);
    } catch (err) {
      return Buffer.from([
        err instanceof AuthenticationEmulatorError ? err.status : CTAP_STATUS_CODE.CTAP2_ERR_INVALID_CBOR,
      ]);
    }
  }

  private getAssertion(request: AuthenticatorGetAssertionRequest, channel: number): Buffer {
    if (request.rpId !== this.rpId) return Buffer.from([CTAP_STATUS_CODE.CTAP2_ERR_NO_CREDENTIALS]);
    if (request.allowList?.length) return this.assertion(request);
    const descriptors = this.repository.loadCredentials().map((credential) => credential.publicKeyCredentialDescriptor);
    const count = descriptors.length;
    const first = descriptors.pop();
    if (!first) return Buffer.from([CTAP_STATUS_CODE.CTAP2_ERR_NO_CREDENTIALS]);
    const response = this.assertion(request, first, count);
    if (descriptors.length) {
      this.remaining = { channel, request, descriptors, deadline: performance.now() + 30000 };
    }
    return response;
  }

  private nextAssertion(channel: number): Buffer {
    const next = this.remaining;
    if (!next || next.channel !== channel || performance.now() >= next.deadline) {
      return Buffer.from([CTAP_STATUS_CODE.CTAP2_ERR_NOT_ALLOWED]);
    }
    const descriptor = next.descriptors.pop();
    if (!descriptor) return Buffer.from([CTAP_STATUS_CODE.CTAP2_ERR_NOT_ALLOWED]);
    if (!next.descriptors.length) this.remaining = undefined;
    next.deadline = performance.now() + 30000;
    return this.assertion(next.request, descriptor);
  }

  private assertion(
    request: AuthenticatorGetAssertionRequest,
    selected?: PublicKeyCredentialDescriptor,
    count = 1,
  ): Buffer {
    const { credential, authData, signature, user } = this.authenticator.authenticatorGetAssertion(
      selected ? { ...request, allowList: [selected] } : request,
    );
    const descriptor = selected ?? credential ?? request.allowList?.[0];
    // Emit optional members only when present and use CTAP canonical key order.
    return success({
      ...(descriptor && { 1: { id: descriptor.id, type: descriptor.type } }),
      2: authData,
      3: signature,
      ...(selected &&
        user && {
          4: {
            id: user.id,
            ...(request.options?.uv && user.name !== undefined && { name: user.name }),
            ...(request.options?.uv && user.displayName !== undefined && { displayName: user.displayName }),
          },
        }),
      ...(count > 1 && { 5: count }),
    });
  }
}
