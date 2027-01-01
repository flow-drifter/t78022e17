// DNS messages as Core keeps and shows them: the bytes, the records as text, and decoded.
import type { Schemas } from "../../routes";

type Decoded = Schemas["DecodedMessage"];
type DnsRecord = Schemas["DecodedRecord"];

const TYPES: Record<string, number> = { A: 1, CNAME: 5, AAAA: 28 };
const RCODES: Record<string, number> = { NOERROR: 0, SERVFAIL: 2, NXDOMAIN: 3, REFUSED: 5 };

const short = (n: number) => [n >> 8, n & 255];
const nameBytes = (name: string) =>
  [...name.replace(/\.$/, "").split(".").flatMap((label) => [label.length, ...new TextEncoder().encode(label)]), 0];

/** The 16 bytes of an IPv6 address. */
function addressBytes(address: string): number[] {
  const groups = (part: string) => part.split(":").filter(Boolean).flatMap((g) => short(Number.parseInt(g, 16)));
  const [head = "", tail = ""] = address.split("::");
  const [before, after] = [groups(head), groups(tail)];
  return [...before, ...new Array<number>(16 - before.length - after.length).fill(0), ...after];
}

function dataBytes({ type, data }: DnsRecord): number[] {
  if (type === "CNAME") return nameBytes(data);
  return type === "AAAA" ? addressBytes(data) : data.split(".").map(Number);
}

const base64 = (bytes: number[]) => btoa(String.fromCodePoint(...bytes));

export const answerRecord = (name: string, type: string, ttl: number, data: string): DnsRecord =>
  ({ name, type, class: "IN", ttl, data: type === "CNAME" ? `${data}.` : data });

/** A reply to one question. */
export function message(name: string, type: string, rcode: string, answer: DnsRecord[], { id = 0, tc = false } = {}): { wire: string; records: string[]; decoded: Decoded } {
  const question = [...nameBytes(name), ...short(TYPES[type] ?? 1), ...short(1)];
  const body = answer.flatMap((r) => {
    const data = dataBytes(r);
    return [...nameBytes(r.name), ...short(TYPES[r.type] ?? 1), ...short(1), ...short(r.ttl >> 16), ...short(r.ttl & 0xffff), ...short(data.length), ...data];
  });
  const header = [...short(id), tc ? 0x83 : 0x81, 0x80 | (RCODES[rcode] ?? 0), ...short(1), ...short(answer.length), ...short(0), ...short(0)];
  return {
    wire: base64([...header, ...question, ...body]),
    records: [`;${name} IN ${type}`, ...answer.map((r) => `${r.name} ${r.ttl} IN ${r.type} ${r.data}`)],
    decoded: {
      id, rcode, flags: ["qr", ...(tc ? ["tc"] : []), "rd", "ra"], question: [{ name, type, class: "IN" }],
      answer, authority: [], additional: [], complete: true,
    },
  };
}
