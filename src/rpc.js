// An error with a JSON-RPC code. handleMessage turns it into an error reply.
export class RpcError extends Error {
  constructor(code, message, data) {
    super(message);
    this.code = code;
    this.data = data;
  }
}

export const badParams = (message, data) => new RpcError(-32602, `Invalid params: ${message}`, data);
