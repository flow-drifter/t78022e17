import { Note } from "../../console/primitives";
import { fmt } from "../../console/routes";

/** Says that Picket lists fewer clients than UniFi has (`site.clients_left_out`), which is no fault. */
export function ClientsLeftOutNote({ count }: Readonly<{ count: number }>) {
  if (count <= 0) return null;
  return (
    <Note title="Some offline clients aren't listed">
      <p>
        At the last complete read, UniFi had {fmt(count)} more offline {count === 1 ? "client" : "clients"} than Picket
        lists. Every connected client and every member of a client group is listed, and of the others the ones seen last.
        This doesn&apos;t affect DNS: when one that isn&apos;t listed connects, its network&apos;s DNS policy applies, and the
        next complete read lists it.
      </p>
    </Note>
  );
}
