// A profile's colour as a dropdown of swatches: the colour and its name, and the palette when it is
// opened. The palette is core's list, not any colour, so a profile's name is readable on it in both
// themes and none is taken for a state.
import * as React from "react";
import { CheckIcon, ChevronDownIcon } from "lucide-react";
import type { ControlProps } from "@/components/patterns/field";
import { Button } from "@/components/ui/button";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { PROFILE_COLOUR } from "@/lib/terms";
import { COLOURS, type ProfileColour } from "./model";

export function ColourPicker({ value, onChange, control }: Readonly<{ value: ProfileColour; onChange: (c: ProfileColour) => void; control: ControlProps }>) {
  const [open, setOpen] = React.useState(false);
  return (
    <Popover open={open} onOpenChange={setOpen}>
      <PopoverTrigger asChild>
        <Button {...control} type="button" variant="outline" aria-label={`Colour: ${PROFILE_COLOUR[value].label}`} className="w-44 justify-start gap-2 font-normal">
          <span data-profile-colour={value} data-swatch className="size-4 rounded" aria-hidden />
          {PROFILE_COLOUR[value].label}
          <ChevronDownIcon className="ml-auto opacity-60" />
        </Button>
      </PopoverTrigger>
      <PopoverContent align="start" className="w-auto p-2">
        <div role="radiogroup" aria-label="Colour" className="grid grid-cols-4 gap-1.5 sm:grid-cols-8">
          {COLOURS.map((c) => (
            <label
              key={c}
              title={PROFILE_COLOUR[c].label}
              data-profile-colour={c}
              data-swatch
              className="relative flex size-8 items-center justify-center rounded-md has-focus-visible:ring-[3px] has-focus-visible:ring-ring"
            >
              <input
                type="radio"
                name={`${control.id}-colour`}
                aria-label={PROFILE_COLOUR[c].label}
                checked={c === value}
                onChange={() => onChange(c)}
                // A choice with the mouse closes the palette; the arrow keys move through it and leave it open.
                onClick={(e) => e.detail > 0 && setOpen(false)}
                className="absolute inset-0 cursor-pointer opacity-0"
              />
              {c === value && <CheckIcon className="size-4" aria-hidden />}
            </label>
          ))}
        </div>
      </PopoverContent>
    </Popover>
  );
}
