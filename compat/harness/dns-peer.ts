import { createSocket, type RemoteInfo, type Socket } from "node:dgram";

export type DnsTxtRecord = string | string[];

export type DnsQuery = {
  name: string;
  type: number;
  held: boolean;
};

export type DnsHold = {
  started: Promise<void>;
  release(): void;
};

type HeldResponse = {
  name: string;
  query: Buffer;
  rinfo: RemoteInfo;
};

type HoldState = {
  name: string;
  pending: HeldResponse[];
  resolveStarted: () => void;
  started: Promise<void>;
  released: boolean;
};

export type DnsPeer = {
  address: string;
  host: string;
  port: number;
  setTxt(name: string, records: DnsTxtRecord[]): void;
  clear(name?: string): void;
  holdNext(name: string): DnsHold;
  readonly queries: DnsQuery[];
  clearQueries(): void;
  close(): Promise<void>;
};

function normalizeName(name: string): string {
  return name.trim().toLowerCase().replace(/\.+$/, "");
}

function decodeQueryName(
  message: Buffer,
  offset: number,
): { name: string; nextOffset: number } | null {
  const labels: string[] = [];
  let cursor = offset;
  let total = 0;
  while (cursor < message.length) {
    const length = message[cursor]!;
    cursor += 1;
    if (length === 0) {
      return { name: labels.join("."), nextOffset: cursor };
    }
    if (length > 63 || cursor + length > message.length) return null;
    total += length + 1;
    if (total > 255) return null;
    labels.push(message.subarray(cursor, cursor + length).toString("ascii"));
    cursor += length;
  }
  return null;
}

function txtSegments(record: DnsTxtRecord): Buffer[] {
  const segments = Array.isArray(record) ? record : [record];
  const chunks: Buffer[] = [];
  for (const segment of segments) {
    const bytes = Buffer.from(segment, "utf8");
    if (bytes.length <= 255) {
      chunks.push(bytes);
      continue;
    }
    for (let offset = 0; offset < bytes.length; offset += 255) {
      chunks.push(bytes.subarray(offset, offset + 255));
    }
  }
  if (chunks.length === 0) chunks.push(Buffer.alloc(0));
  return chunks;
}

function buildResponse(
  query: Buffer,
  questionEnd: number,
  records: DnsTxtRecord[] | undefined,
): Buffer {
  const id = query.subarray(0, 2);
  const question = query.subarray(12, questionEnd);
  if (!records || records.length === 0) {
    const header = Buffer.alloc(12);
    id.copy(header, 0);
    header.writeUInt16BE(0x8183, 2); // NXDOMAIN
    header.writeUInt16BE(1, 4);
    header.writeUInt16BE(0, 6);
    header.writeUInt16BE(0, 8);
    header.writeUInt16BE(0, 10);
    return Buffer.concat([header, question]);
  }
  const answers: Buffer[] = [];
  for (const record of records) {
    const segments = txtSegments(record);
    const rdataParts: Buffer[] = [];
    for (const segment of segments) {
      rdataParts.push(Buffer.from([segment.length]), segment);
    }
    const rdata = Buffer.concat(rdataParts);
    const answer = Buffer.alloc(12);
    answer.writeUInt16BE(0xc00c, 0);
    answer.writeUInt16BE(16, 2); // TXT
    answer.writeUInt16BE(1, 4); // IN
    answer.writeUInt32BE(60, 6);
    answer.writeUInt16BE(rdata.length, 10);
    answers.push(answer, rdata);
  }
  const header = Buffer.alloc(12);
  id.copy(header, 0);
  header.writeUInt16BE(0x8180, 2); // standard response, no error
  header.writeUInt16BE(1, 4);
  header.writeUInt16BE(records.length, 6);
  header.writeUInt16BE(0, 8);
  header.writeUInt16BE(0, 10);
  return Buffer.concat([header, question, ...answers]);
}

export async function startDnsPeer(): Promise<DnsPeer> {
  const records = new Map<string, DnsTxtRecord[]>();
  const holds = new Map<string, HoldState[]>();
  const queries: DnsQuery[] = [];
  const socket: Socket = createSocket("udp4");

  const sendResponse = (
    name: string,
    query: Buffer,
    questionEnd: number,
    rinfo: RemoteInfo,
  ): void => {
    const response = buildResponse(query, questionEnd, records.get(name));
    try {
      socket.send(response, rinfo.port, rinfo.address);
    } catch {
      // Peer shutdown race; ignore.
    }
  };

  socket.on("message", (message: Buffer, rinfo: RemoteInfo) => {
    if (message.length < 12) return;
    const qdcount = message.readUInt16BE(4);
    if (qdcount < 1) return;
    const decoded = decodeQueryName(message, 12);
    if (!decoded) return;
    const questionEnd = decoded.nextOffset + 4;
    if (questionEnd > message.length) return;
    const type = message.readUInt16BE(decoded.nextOffset);
    const name = normalizeName(decoded.name);
    const queue = holds.get(name);
    const hold = queue && queue.length > 0 ? queue[0]! : undefined;
    queries.push({ name, type, held: hold !== undefined });
    if (hold) {
      hold.pending.push({ name, query: Buffer.from(message), rinfo });
      hold.resolveStarted();
      return;
    }
    if (type !== 16) {
      // Only TXT is served; respond NXDOMAIN for other types.
      const response = buildResponse(message, questionEnd, undefined);
      try {
        socket.send(response, rinfo.port, rinfo.address);
      } catch {
        // ignore
      }
      return;
    }
    sendResponse(name, message, questionEnd, rinfo);
  });

  await new Promise<void>((resolveListen, rejectListen) => {
    socket.once("error", rejectListen);
    socket.bind(0, "127.0.0.1", () => resolveListen());
  });
  const addressInfo = socket.address();
  if (typeof addressInfo === "string") {
    socket.close();
    throw new Error("DNS peer did not bind to a UDP port");
  }
  const host = "127.0.0.1";
  const port = addressInfo.port;
  return {
    address: `${host}:${port}`,
    host,
    port,
    setTxt(name: string, next: DnsTxtRecord[]): void {
      records.set(normalizeName(name), next.map((entry) => entry));
    },
    clear(name?: string): void {
      if (name === undefined) records.clear();
      else records.delete(normalizeName(name));
    },
    holdNext(name: string): DnsHold {
      const key = normalizeName(name);
      let resolveStarted!: () => void;
      const started = new Promise<void>((resolve) => {
        resolveStarted = resolve;
      });
      const state: HoldState = {
        name: key,
        pending: [],
        resolveStarted,
        started,
        released: false,
      };
      const queue = holds.get(key) ?? [];
      queue.push(state);
      holds.set(key, queue);
      return {
        started,
        release(): void {
          if (state.released) return;
          state.released = true;
          const current = holds.get(key);
          if (current) {
            const index = current.indexOf(state);
            if (index >= 0) current.splice(index, 1);
            if (current.length === 0) holds.delete(key);
          }
          for (const pending of state.pending.splice(0)) {
            const decoded = decodeQueryName(pending.query, 12);
            const questionEnd = decoded ? decoded.nextOffset + 4 : 16;
            sendResponse(
              pending.name,
              pending.query,
              questionEnd,
              pending.rinfo,
            );
          }
        },
      };
    },
    get queries(): DnsQuery[] {
      return queries;
    },
    clearQueries(): void {
      queries.length = 0;
    },
    async close(): Promise<void> {
      for (const state of [...holds.values()].flat()) {
        state.released = true;
      }
      holds.clear();
      await new Promise<void>((resolveClose) => {
        try {
          socket.close(() => resolveClose());
        } catch {
          resolveClose();
        }
      });
    },
  };
}
