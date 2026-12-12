import * as React from "react";
import { Select as BaseSelect } from "@base-ui/react/select";
import { CheckIcon, ChevronDownIcon } from "lucide-react";
import { Select as RadixSelect } from "radix-ui";
import { InModal } from "./modal-context";
import { cn } from "@/lib/utils";

interface ItemProps {
  value: string;
  children: React.ReactNode;
  disabled?: boolean;
}

export function Select({ value, onValueChange, disabled, children }: {
  value: string;
  onValueChange: (value: string) => void;
  disabled?: boolean;
  children: [trigger: React.ReactElement, content: React.ReactElement<React.PropsWithChildren>];
}) {
  if (React.useContext(InModal)) {
    return <RadixSelect.Root value={value} onValueChange={onValueChange} disabled={disabled}>{children}</RadixSelect.Root>;
  }

  // The popup is unmounted while closed. Give the trigger the same labels as the options.
  const [, content] = children;
  const items = React.Children.map(content.props.children, item =>
    React.isValidElement<ItemProps>(item) ? { value: item.props.value, label: item.props.children } : null,
  );
  return (
    <BaseSelect.Root
      modal={false}
      items={items ?? []}
      value={value || null}
      onValueChange={next => { if (next !== null) onValueChange(next); }}
      disabled={disabled}
    >
      {children}
    </BaseSelect.Root>
  );
}

export function SelectValue(props: { placeholder?: string }) {
  const Value = React.useContext(InModal) ? RadixSelect.Value : BaseSelect.Value;
  return <Value data-slot="select-value" {...props} />;
}

export function SelectTrigger({
  className,
  children,
  size = "default",
  ...props
}: React.ComponentProps<"button"> & { size?: "sm" | "default" }) {
  const Trigger = React.useContext(InModal) ? RadixSelect.Trigger : BaseSelect.Trigger;
  return (
    <Trigger
      data-size={size}
      className={cn(
        "flex w-fit max-w-full min-w-32 items-center justify-between gap-2 rounded-md border border-input bg-transparent px-3 py-2 text-sm whitespace-nowrap shadow-xs outline-none focus-visible:border-ring focus-visible:ring-[3px] focus-visible:ring-ring/50 disabled:cursor-not-allowed disabled:opacity-50 aria-invalid:border-destructive data-[placeholder]:text-muted-foreground data-[size=default]:h-9 data-[size=sm]:h-8 **:data-[slot=select-value]:min-w-0 **:data-[slot=select-value]:truncate dark:bg-input/30 [&_svg]:pointer-events-none [&_svg]:shrink-0 [&_svg:not([class*='size-'])]:size-4",
        className,
      )}
      {...props}
    >
      {children}
      <ChevronDownIcon aria-hidden className="size-4 opacity-50" />
    </Trigger>
  );
}

export function SelectContent({ children }: React.PropsWithChildren) {
  if (React.useContext(InModal)) {
    return (
      <RadixSelect.Portal>
        <RadixSelect.Content position="popper" sideOffset={4} className="z-50 max-h-(--radix-select-content-available-height) min-w-(--radix-select-trigger-width) max-w-(--radix-select-content-available-width) overflow-x-hidden overflow-y-auto rounded-md border bg-popover text-popover-foreground shadow-md">
          <RadixSelect.Viewport className="h-[var(--radix-select-trigger-height)] w-full min-w-(--radix-select-trigger-width) p-1 scroll-my-1">{children}</RadixSelect.Viewport>
        </RadixSelect.Content>
      </RadixSelect.Portal>
    );
  }
  return (
    <BaseSelect.Portal>
      {/* Aligning the value over the trigger also locks scrolling, even on a non-modal select. */}
      <BaseSelect.Positioner alignItemWithTrigger={false} align="start" sideOffset={4} className="z-50">
        <BaseSelect.Popup className="max-h-(--available-height) min-w-(--anchor-width) max-w-(--available-width) overflow-y-auto rounded-md border bg-popover p-1 text-popover-foreground shadow-md outline-none">
          {children}
        </BaseSelect.Popup>
      </BaseSelect.Positioner>
    </BaseSelect.Portal>
  );
}

export function SelectItem({ children, ...props }: ItemProps) {
  const modal = React.useContext(InModal);
  const Item = modal ? RadixSelect.Item : BaseSelect.Item;
  const ItemText = modal ? RadixSelect.ItemText : BaseSelect.ItemText;
  const ItemIndicator = modal ? RadixSelect.ItemIndicator : BaseSelect.ItemIndicator;
  return (
    <Item
      className="relative flex w-full items-center gap-2 rounded-sm py-1.5 pr-8 pl-2 text-sm [overflow-wrap:anywhere] outline-hidden select-none data-[highlighted]:bg-accent data-[highlighted]:text-accent-foreground data-[disabled]:pointer-events-none data-[disabled]:opacity-50"
      {...props}
    >
      <ItemIndicator className="absolute right-2">
        <CheckIcon className="size-4" />
      </ItemIndicator>
      <ItemText>{children}</ItemText>
    </Item>
  );
}
