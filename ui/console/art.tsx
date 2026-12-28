import { useId, useState, type ReactNode } from "react";
import { API_BASE } from "../src/api/http";
type DeviceAppearance = { name: string; model?: string | null; type?: string; is_gateway?: boolean };

export function Brand() {
  return (
    <svg viewBox="0 0 32 34" width="29" height="31" aria-hidden="true">
      <path fill="var(--blue)" d="M2 6 16 1l14 5v10c0 8-7 14-14 17C9 30 2 24 2 16z" />
      <path
        fill="#fff"
        d="M8 12l2.2-2.4 2.1 2.4v10l-2.1-1-2.2-2zm6-3 2.1-2.5 2.1 2.5v16l-2.1 1.5L14 25zm6 3 2.1-2.4 2.1 2.4v7l-2.1 2-2.1 1z"
      />
    </svg>
  );
}

const NAME_KINDS: readonly [match: (name: string) => boolean, label: string][] = [
  [(name) => name.includes("tablet"), "Tablet"],
  [(name) => name.includes("console"), "Console"],
  [(name) => name.includes("laptop"), "Laptop"],
  [(name) => name.endsWith("tv"), "Television"],
  [(name) => name.includes("vm"), "Virtual machine"],
  [(name) => name.includes("sensor"), "Sensor"],
  [(name) => name.includes("weather"), "Weather station"],
];

export function deviceKind(d: DeviceAppearance) {
  if (d.is_gateway || "standalone" in d) return "Gateway";
  if (d.model) return d.model;
  if ("adoption" in d) return "Unknown";
  const name = d.name.toLowerCase();
  return NAME_KINDS.find(([match]) => match(name))?.[1] ?? "Workstation";
}

// UniFi's type of a device. A console that isn't the network's gateway works as an access point.
const TYPE_DRAWINGS = new Map([
  ["usw", "Switch"],
  ["uap", "Access point"],
  ["udm", "Access point"],
]);

/** The drawing of a device: a UniFi model code says nothing of its shape, its type does. */
function drawingKind(d: DeviceAppearance) {
  const kind = deviceKind(d);
  return kind === "Gateway" ? kind : (TYPE_DRAWINGS.get(d.type ?? "") ?? kind);
}

const SCREEN_PALETTES: Record<string, readonly [string, string, string]> = {
  Television: ["#ffa552", "#fb4573", "#7024b6"],
  Tablet: ["#8df0ef", "#2979ff", "#5015c4"],
  Laptop: ["#c7b4ff", "#7857fa", "#252977"],
};
const DEFAULT_PALETTE: readonly [string, string, string] = ["#87d4ff", "#328ff7", "#144bd0"];

type ArtContext = {
  id: string;
  metal: string;
  front: string;
  glass: string;
  palette: readonly [string, string, string];
};

function DeviceScreen({ ctx, x, y, w, h, r = 2 }: Readonly<{ ctx: ArtContext; x: number; y: number; w: number; h: number; r?: number }>) {
  const [a, , c] = ctx.palette;
  return (
    <g>
      <rect x={x - 3} y={y - 3} width={w + 6} height={h + 6} rx={r + 2} fill="#131923" stroke="#929eae" strokeWidth="1.6" />
      <clipPath id={ctx.id + "frame"}>
        <rect x={x} y={y} width={w} height={h} rx={r} />
      </clipPath>
      <g clipPath={"url(#" + ctx.id + "frame)"}>
        <svg x={x} y={y} width={w} height={h} viewBox="0 0 100 100" preserveAspectRatio="none">
          <rect width="100" height="100" fill={ctx.glass} />
          <path d="M-10 70 C25 100 60 -10 112 7 L112 120H-10" fill={c} opacity=".74" />
          <path d="M-10 90 C45 97 58 2 110 11 C68 12 90 116 0 117" fill={ctx.glass} />
          <path d="M0 10Q30 50 70 -1H0M10 107Q77 76 104 30V108" fill="#fff" opacity=".18" />
          <path d="M-2 47Q30 69 68 15 Q51 60 -2 70" fill={a} opacity=".74" />
        </svg>
      </g>
    </g>
  );
}

function DeviceBody({ kind, ctx }: Readonly<{ kind: string; ctx: ArtContext }>) {
  const { metal, front } = ctx;
  if (kind === "Tablet") {
    return <g transform="rotate(9 44 44)"><DeviceScreen ctx={ctx} x={21} y={10} w={46} h={68} r={5} /></g>;
  }
  if (kind === "Laptop") {
    return (
      <>
        <DeviceScreen ctx={ctx} x={11} y={17} w={66} h={44} />
        <path d="M8 63H80L87 70Q87 74 80 74H8Q1 74 1 70Z" fill={metal} />
        <path d="M1 70H87" stroke="#6d7788" strokeWidth="1.8" />
        <rect x="35" y="66" width="18" height="4" rx="1" fill="#8d94a4" />
      </>
    );
  }
  if (kind === "Workstation" || kind === "Television") {
    return (
      <>
        <path
          d={kind === "Workstation" ? "M37 63h14l2 12h10v3H25v-3h10Z" : "M14 60 8 72h5l6-12m53 0 6 12h-5l-6-12"}
          fill={metal}
        />
        <DeviceScreen ctx={ctx} x={6} y={16} w={76} h={45} />
        {kind === "Workstation" && <rect x="3" y="61" width="82" height="6" rx="2" fill={front} />}
      </>
    );
  }
  if (kind === "Console") {
    return (
      <g transform="rotate(-5 44 44)">
        <path
          d="M3 60Q5 20 23 20L34 23H54L65 20Q83 20 85 60Q86 83 68 67L57 56H31L20 67Q2 83 3 60"
          fill={metal}
          stroke="#9aa4b2"
          strokeWidth="2"
        />
        <path d="M22 53Q44 28 66 53L57 59H31Z" fill="#323846" />
        <circle cx="33" cy="49" r="8" fill="#131725" />
        <circle cx="55" cy="49" r="8" fill="#131725" />
        <path d="M21 28v14m-7-7h14" stroke="#242b37" strokeWidth="5" />
        {[
          [66, 28],
          [59, 35],
          [73, 35],
          [66, 42],
        ].map(([x, y]) => (
          <circle key={`${x}:${y}`} cx={x} cy={y} r="3" fill="#373e4b" />
        ))}
        <path d="M32 25H56L52 35H36Z" fill="#535d70" />
      </g>
    );
  }
  return <NetworkOrSensorBody kind={kind} metal={metal} front={front} />;
}

function NetworkOrSensorBody({ kind, metal, front }: Readonly<{ kind: string; metal: string; front: string }>) {
  if (kind === "Virtual machine") {
    return (
      <>
        {[6, 0].map((n, i) => (
          <g key={n} transform={`translate(${-n} ${n})`}>
            <rect
              x="17"
              y="14"
              width="62"
              height="51"
              rx="6"
              fill={i ? "#45577d" : "#6d82a6"}
              stroke="#b6ccf3"
              strokeWidth="2.5"
            />
            <rect x="20" y="23" width="56" height="39" rx="3" fill="#1a2843" />
            <path d="m29 34 8 8-8 8m14 0h13" fill="none" stroke="#78d4ff" strokeWidth="4" />
          </g>
        ))}
      </>
    );
  }
  if (kind === "Gateway" || kind === "Switch") {
    return (
      <>
        <path d="M4 34 18 20h52l14 14Z" fill={metal} />
        <rect x="4" y="33" width="80" height="27" rx="4" fill={front} stroke="#939ead" />
        <rect x="9" y="39" width="13" height="14" rx="3" fill="#20354c" />
        <circle cx="15.5" cy="46" r="3.5" fill="#42c8ff" />
        {Array.from({ length: kind === "Gateway" ? 3 : 6 }, (_, i) => (
          <g key={i} transform={`translate(${71 - 9 * i} 42)`}>
            <rect width="7" height="8" fill="#233147" />
            <rect width="4" height="2" fill="#27c996" />
          </g>
        ))}
      </>
    );
  }
  if (kind === "Access point") {
    return (
      <>
        <ellipse cx="44" cy="47" rx="39" ry="31" fill={metal} />
        <ellipse cx="44" cy="42" rx="39" ry="29" fill={front} />
        <ellipse cx="44" cy="41" rx="21" ry="15" fill={metal} stroke="#0995ff" strokeWidth="4" />
      </>
    );
  }
  return (
    <>
      <rect x="20" y="9" width="48" height="70" rx="12" fill={front} stroke="#8c99ac" strokeWidth="2" />
      <rect x="26" y="17" width="36" height="31" rx="6" fill="#314560" />
      <path d="M32 36h5l5-10 6 14 4-7h5" stroke="#62e8db" strokeWidth="3" fill="none" />
      <circle cx="44" cy="65" r="4" fill="#547295" />
    </>
  );
}

// Only the content hash of an image Core cached selects a thumbnail. The controller may report an
// external image URL; the page never loads one.
const CACHED_THUMBNAIL = /^[a-f0-9]{64}$/;

// Original device thumbnails. Keep the silhouette recognisable at table size and use
// the same illustration at full size in the inspector. `thumbnail` is the record's cached image
// hash; without a valid one, or when the image fails to load, `fallback` or else the generic
// illustration stays.
export function DeviceArt({
  device: d,
  size = 32,
  thumbnail,
  fallback,
}: Readonly<{ device: DeviceAppearance; size?: number; thumbnail?: string | null; fallback?: ReactNode }>) {
  const id = useId().replaceAll(":", "");
  const [failed, setFailed] = useState<string>();
  if (thumbnail && thumbnail !== failed && CACHED_THUMBNAIL.test(thumbnail)) {
    return (
      <img
        key={thumbnail}
        alt=""
        className="device-art"
        width={size}
        height={size}
        loading="lazy"
        decoding="async"
        referrerPolicy="no-referrer"
        src={`${API_BASE}/unifi/icons/${thumbnail}`}
        onError={() => setFailed(thumbnail)}
      />
    );
  }
  if (fallback !== undefined) return fallback;
  const kind = drawingKind(d);
  const palette = SCREEN_PALETTES[kind] ?? DEFAULT_PALETTE;
  const [a, b, c] = palette;
  const ctx: ArtContext = {
    id,
    metal: "url(#" + id + "metal)",
    front: "url(#" + id + "front)",
    glass: "url(#" + id + "glass)",
    palette,
  };
  return (
    <svg aria-hidden="true" className="device-art" width={size} height={size} viewBox="0 0 88 88">
      <defs>
        <linearGradient id={id + "metal"} x2="0" y2="1">
          <stop stopColor="#fafbfd" />
          <stop offset="1" stopColor="#939fae" />
        </linearGradient>
        <linearGradient id={id + "front"} x2="1" y2=".2">
          <stop stopColor="#909aa9" />
          <stop offset=".55" stopColor="#edf1f6" />
          <stop offset="1" stopColor="#b9c0ca" />
        </linearGradient>
        <linearGradient id={id + "glass"} x2=".85" y2="1">
          <stop stopColor={a} />
          <stop offset=".55" stopColor={b} />
          <stop offset="1" stopColor={c} />
        </linearGradient>
      </defs>
      <DeviceBody kind={kind} ctx={ctx} />
    </svg>
  );
}
