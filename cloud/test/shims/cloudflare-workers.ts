/**
 * Test-only shim for `cloudflare:workers` used exclusively by Vitest in Node.
 * Production builds bundle against the genuine Workers runtime module.
 */
export class DurableObject<Env = unknown> {
  protected readonly ctx: DurableObjectState;
  protected readonly env: Env;

  constructor(ctx: DurableObjectState, env: Env) {
    this.ctx = ctx;
    this.env = env;
  }

  fetch(_request: Request): Response | Promise<Response> {
    return new Response("Not implemented", { status: 501 });
  }
}

export class WorkerEntrypoint<Env = unknown, Props = unknown> {
  protected readonly ctx: ExecutionContext<Props>;
  protected readonly env: Env;

  constructor(ctx: ExecutionContext<Props>, env: Env) {
    this.ctx = ctx;
    this.env = env;
  }
}

export class RpcTarget {}
