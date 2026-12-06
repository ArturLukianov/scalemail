"use client"

import type * as React from "react"
import { Menu as MenuPrimitive } from "@base-ui/react/menu"
import { Popover as PopoverPrimitive } from "@base-ui/react/popover"
import { CheckIcon } from "lucide-react"
import { cn } from "cn"

const popupClass =
  "z-50 min-w-44 origin-(--transform-origin) rounded-md border bg-popover p-1 text-sm text-popover-foreground shadow-[0_10px_30px_rgba(0,0,0,0.25)] outline-none data-open:animate-in data-open:fade-in-0 data-open:zoom-in-95 data-closed:animate-out data-closed:fade-out-0"

const Menu = MenuPrimitive.Root
const MenuTrigger = MenuPrimitive.Trigger

function MenuContent({
  className,
  align = "start",
  side = "bottom",
  sideOffset = 6,
  ...props
}: MenuPrimitive.Popup.Props & Pick<MenuPrimitive.Positioner.Props, "align" | "side" | "sideOffset">) {
  return (
    <MenuPrimitive.Portal>
      <MenuPrimitive.Positioner align={align} side={side} sideOffset={sideOffset} className="isolate z-50 outline-none">
        <MenuPrimitive.Popup className={cn(popupClass, className)} {...props} />
      </MenuPrimitive.Positioner>
    </MenuPrimitive.Portal>
  )
}

function MenuLabel({ className, ...props }: React.ComponentProps<"div">) {
  return (
    <div
      className={cn("px-2 pt-1.5 pb-1 text-[11px] font-medium tracking-wide text-muted-foreground uppercase", className)}
      {...props}
    />
  )
}

const MenuRadioGroup = MenuPrimitive.RadioGroup

function MenuRadioItem({ className, children, ...props }: MenuPrimitive.RadioItem.Props) {
  return (
    <MenuPrimitive.RadioItem
      className={cn(
        "grid cursor-default grid-cols-[1rem_1fr] items-center gap-2 rounded px-2 py-1.5 outline-none select-none data-highlighted:bg-accent",
        className
      )}
      {...props}
    >
      <MenuPrimitive.RadioItemIndicator className="col-start-1 text-active">
        <CheckIcon className="size-4" />
      </MenuPrimitive.RadioItemIndicator>
      <span className="col-start-2 flex items-center gap-2">{children}</span>
    </MenuPrimitive.RadioItem>
  )
}

function MenuItem({ className, ...props }: MenuPrimitive.Item.Props) {
  return (
    <MenuPrimitive.Item
      className={cn(
        "flex cursor-default items-center gap-2 rounded px-2 py-1.5 outline-none select-none data-highlighted:bg-accent [&_svg]:size-4",
        className
      )}
      {...props}
    />
  )
}

function MenuSeparator({ className }: { className?: string }) {
  return <MenuPrimitive.Separator className={cn("-mx-1 my-1 h-px bg-border", className)} />
}

const Popover = PopoverPrimitive.Root
const PopoverTrigger = PopoverPrimitive.Trigger

function PopoverContent({
  className,
  align = "start",
  side = "bottom",
  sideOffset = 6,
  ...props
}: PopoverPrimitive.Popup.Props & Pick<PopoverPrimitive.Positioner.Props, "align" | "side" | "sideOffset">) {
  return (
    <PopoverPrimitive.Portal>
      <PopoverPrimitive.Positioner align={align} side={side} sideOffset={sideOffset} className="isolate z-50">
        <PopoverPrimitive.Popup className={cn(popupClass, "p-3", className)} {...props} />
      </PopoverPrimitive.Positioner>
    </PopoverPrimitive.Portal>
  )
}

export {
  Menu,
  MenuTrigger,
  MenuContent,
  MenuLabel,
  MenuRadioGroup,
  MenuRadioItem,
  MenuItem,
  MenuSeparator,
  Popover,
  PopoverTrigger,
  PopoverContent,
}
