import type * as React from "react"
import {
  BotIcon,
  CalendarIcon,
  CopyIcon,
  CornerUpRightIcon,
  FileArchiveIcon,
  FileCode2Icon,
  FileCogIcon,
  FileTextIcon,
  GlobeIcon,
  KeyRoundIcon,
  PhoneIcon,
  QrCodeIcon,
  RssIcon,
  ShieldAlertIcon,
  ShieldCheckIcon,
  ShieldXIcon,
  SparklesIcon,
  TerminalIcon,
  TextCursorInputIcon,
  UserRoundXIcon,
} from "lucide-react"

import type { Technique } from "@/api/client"
import type { Tone } from "@/lib/tones"

type Icon = React.ComponentType<{ className?: string }>

/** How each delivery technique is shown (icon and tone; the label is technique.<id> in the resources), in the server's display order. */
export const TECHNIQUES: Record<Technique, { icon: Icon; tone: Tone }> = {
  qr_code: { icon: QrCodeIcon, tone: "purple" },
  pdf_link: { icon: FileTextIcon, tone: "purple" },
  html_attachment: { icon: FileCode2Icon, tone: "red" },
  archive: { icon: FileArchiveIcon, tone: "amber" },
  executable: { icon: FileCogIcon, tone: "red" },
  paste_and_run: { icon: TerminalIcon, tone: "red" },
  device_code: { icon: KeyRoundIcon, tone: "red" },
  oauth_consent: { icon: ShieldCheckIcon, tone: "red" },
  callback_phone: { icon: PhoneIcon, tone: "amber" },
  calendar_lure: { icon: CalendarIcon, tone: "amber" },
  html_form: { icon: TextCursorInputIcon, tone: "amber" },
  redirect: { icon: CornerUpRightIcon, tone: "gray" },
  lookalike: { icon: CopyIcon, tone: "red" },
  display_name_spoof: { icon: UserRoundXIcon, tone: "amber" },
  new_domain: { icon: SparklesIcon, tone: "amber" },
  dmarc_fail: { icon: ShieldXIcon, tone: "gray" },
  spf_fail: { icon: ShieldAlertIcon, tone: "gray" },
  ioc_feed: { icon: RssIcon, tone: "red" },
  page_check: { icon: GlobeIcon, tone: "red" },
  prompt_injection: { icon: BotIcon, tone: "red" },
}

export const TECHNIQUE_ORDER = Object.keys(TECHNIQUES) as Technique[]
