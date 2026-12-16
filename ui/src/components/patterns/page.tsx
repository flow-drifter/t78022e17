import * as React from "react";
import { Link, type LinkProps } from "@tanstack/react-router";
import { ChevronRightIcon, InfoIcon } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { cn } from "@/lib/utils";

export interface Crumb {
  label: React.ReactNode;
  to?: LinkProps["to"];
  params?: Record<string, string>;
  /** The crumb's URL state: the tab or filter the reader came through (Clients is `?tab=clients`). */
  search?: Record<string, unknown>;
}

/** The text of a title given as a string or as nodes around strings (for the browser tab). */
function plainText(node: React.ReactNode): string {
  if (typeof node === "string" || typeof node === "number") return String(node);
  if (Array.isArray(node)) return node.map(plainText).join("");
  if (React.isValidElement<{ children?: React.ReactNode }>(node)) return plainText(node.props.children);
  return "";
}

/**
 * Names the browser tab after the page ("Queries · Picket"), so tabs, history and bookmarks say
 * where they lead (DESIGN §3). `PageHeader` calls it; a page without one calls it itself.
 */
export function useDocumentTitle(title: string | null | undefined) {
  React.useEffect(() => {
    if (!title) return;
    const before = document.title;
    document.title = `${title} · Picket`;
    return () => {
      document.title = before;
    };
  }, [title]);
}

/**
 * A page's head (DESIGN §3): where it is, what it is, one sentence on the concept, and its
 * primary actions. `badges` are the object's defining facts as paired badges, on the line of its name.
 */
export function PageHeader({
  title,
  description,
  about,
  crumbs,
  badges,
  actions,
  children,
  documentTitle,
}: {
  title: React.ReactNode;
  /** The browser tab's name, when `title` holds more than text. */
  documentTitle?: string;
  /** One or two sentences in user wording. On a collection page this explains the concept. */
  description?: React.ReactNode;
  /** On an object's page, what its kind is: behind a button beside the name, since the page is about this one. */
  about?: React.ReactNode;
  crumbs?: Crumb[];
  badges?: React.ReactNode;
  actions?: React.ReactNode;
  children?: React.ReactNode;
}) {
  useDocumentTitle(documentTitle ?? plainText(title));
  return (
    <header className="mb-4 space-y-2">
      {crumbs && crumbs.length > 0 && (
        <nav aria-label="Breadcrumb">
          <ol className="flex flex-wrap items-center gap-1 text-small text-muted-foreground">
            {crumbs.map((c, i) => (
              <li key={i} className="flex items-center gap-1">
                {i > 0 && <ChevronRightIcon className="size-3.5" aria-hidden />}
                {c.to ? (
                  <Link to={c.to} params={c.params as never} search={c.search as never} className="hover:text-foreground hover:underline">
                    {c.label}
                  </Link>
                ) : (
                  <span>{c.label}</span>
                )}
              </li>
            ))}
          </ol>
        </nav>
      )}
      <div className="flex flex-col gap-3 sm:flex-row sm:flex-wrap sm:items-start sm:justify-between">
        <div className="min-w-0 space-y-1.5 sm:flex-[1_1_18rem]">
          <div className="flex min-w-0 flex-wrap items-center gap-x-3 gap-y-1.5">
            <div className="flex min-w-0 items-center gap-1.5">
              <h1 className="min-w-0 text-title font-semibold tracking-tight break-words">{title}</h1>
              {about && (
                <Popover>
                  <PopoverTrigger asChild>
                    <Button type="button" variant="ghost" size="icon-sm" aria-label="What this is" className="text-muted-foreground">
                      <InfoIcon />
                    </Button>
                  </PopoverTrigger>
                  <PopoverContent align="start" className="w-80 max-w-[calc(100vw-2rem)] text-body">
                    {about}
                  </PopoverContent>
                </Popover>
              )}
            </div>
            {badges}
          </div>
          {description && <p className="max-w-3xl text-body text-muted-foreground">{description}</p>}
          {children}
        </div>
        {actions && <div className="flex max-w-full min-w-0 flex-wrap items-center gap-2">{actions}</div>}
      </div>
    </header>
  );
}

/** A titled part of a page: a card with a heading, an optional description and actions. */
export function Panel({
  title,
  description,
  actions,
  children,
  className,
  id,
  headingLevel = 2,
}: {
  title?: React.ReactNode;
  description?: React.ReactNode;
  actions?: React.ReactNode;
  children: React.ReactNode;
  className?: string;
  id?: string;
  headingLevel?: 2 | 3;
}) {
  const Heading = headingLevel === 3 ? "h3" : "h2";
  const headingId = React.useId();
  return (
    <section id={id} aria-labelledby={title ? headingId : undefined} className={cn("min-w-0 rounded-lg border bg-card", className)}>
      {(title || actions || description) && (
        <div className="flex flex-wrap items-start justify-between gap-x-3 gap-y-2 px-4 pt-3.5 pb-2">
          <div className="min-w-0 space-y-0.5">
            {title && (
              <Heading id={headingId} className="text-section font-semibold">
                {title}
              </Heading>
            )}
            {description && <p className="max-w-3xl text-small text-muted-foreground">{description}</p>}
          </div>
          {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
        </div>
      )}
      <div className="panel-body min-w-0">{children}</div>
    </section>
  );
}

/**
 * Label–value facts. Two columns from tablet width; stacked pairs on a phone, keeping the same
 * order (DESIGN §7 "Density and layout").
 */
export function Facts({ items, className }: { items: [label: React.ReactNode, value: React.ReactNode][]; className?: string }) {
  return (
    <dl className={cn("grid grid-cols-1 gap-x-4 gap-y-2 text-body sm:grid-cols-[minmax(9rem,max-content)_1fr] sm:gap-y-1.5", className)}>
      {items.map(([k, v], i) => (
        <div key={i} className="contents">
          <dt className="text-small text-muted-foreground sm:text-body">{k}</dt>
          <dd className="-mt-1.5 min-w-0 break-words sm:mt-0">{v}</dd>
        </div>
      ))}
    </dl>
  );
}

/** A headline figure: what it counts, the figure (a `Value`), and what it covers. */
export function Figure({ label, value, hint, className }: { label: React.ReactNode; value: React.ReactNode; hint?: React.ReactNode; className?: string }) {
  return (
    <div className={cn("min-w-0 rounded-lg border bg-card px-4 py-3", className)}>
      <div className="text-caption font-medium text-muted-foreground">{label}</div>
      <div className="mt-0.5 text-title font-semibold tabular-nums">{value}</div>
      {hint && <div className="mt-0.5 text-caption text-muted-foreground">{hint}</div>}
    </div>
  );
}

/** A state with nothing to list: says what would be here and what to do to get it. */
export function Empty({ title, children, action, className }: { title: string; children?: React.ReactNode; action?: React.ReactNode; className?: string }) {
  return (
    <div className={cn("rounded-md border border-dashed px-4 py-8 text-center", className)}>
      <p className="text-body font-medium">{title}</p>
      {children && <p className="mx-auto mt-1 max-w-prose text-small text-muted-foreground">{children}</p>}
      {action && <div className="mt-3 flex justify-center gap-2">{action}</div>}
    </div>
  );
}

/** A sentence that explains a concept in place, where a tooltip would hide it. */
/** What is true and worth reading once, but not each time the page is open: closed until asked for. */
export function Details({ items }: Readonly<{ items: readonly React.ReactNode[] }>) {
  return (
    <details className="max-w-3xl text-small text-muted-foreground" data-slot="details">
      <summary className="w-fit cursor-pointer underline underline-offset-2 hover:text-foreground">Details</summary>
      <ul className="mt-1.5 list-disc space-y-1 pl-5">
        {items.map((x, i) => (
          <li key={i}>{x}</li>
        ))}
      </ul>
    </details>
  );
}

export function Explain({ children, className }: { children: React.ReactNode; className?: string }) {
  return <p className={cn("max-w-3xl text-small text-muted-foreground", className)}>{children}</p>;
}
