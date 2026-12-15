// The few parts of node:http the types use, so the check needs no @types/node. A project that has @types/node
// gets the real declarations, and index.d.ts adds `account` to them the same way.
declare module 'node:http' {
  export class IncomingMessage {
    url?: string;
    method?: string;
    headers: Record<string, string | string[] | undefined>;
  }
  export class ServerResponse {
    end(chunk?: string): this;
    appendHeader(name: string, value: string | readonly string[]): this;
  }
  export class Server {
    listen(port: number, host: string): this;
  }
  export function createServer(handler: (req: IncomingMessage, res: ServerResponse) => void): Server;
}
