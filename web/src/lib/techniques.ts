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

/** How each delivery technique is shown, in the server's display order. */
export const TECHNIQUES: Record<Technique, { label: string; icon: Icon; tone: Tone }> = {
  qr_code: { label: "QR code", icon: QrCodeIcon, tone: "purple" },
  pdf_link: { label: "PDF link", icon: FileTextIcon, tone: "purple" },
  html_attachment: { label: "HTML attachment", icon: FileCode2Icon, tone: "red" },
  archive: { label: "Archive", icon: FileArchiveIcon, tone: "amber" },
  executable: { label: "Executable", icon: FileCogIcon, tone: "red" },
  paste_and_run: { label: "Paste and run", icon: TerminalIcon, tone: "red" },
  device_code: { label: "Device code", icon: KeyRoundIcon, tone: "red" },
  oauth_consent: { label: "App consent", icon: ShieldCheckIcon, tone: "red" },
  callback_phone: { label: "Callback phone", icon: PhoneIcon, tone: "amber" },
  calendar_lure: { label: "Calendar", icon: CalendarIcon, tone: "amber" },
  html_form: { label: "Form", icon: TextCursorInputIcon, tone: "amber" },
  redirect: { label: "Redirect", icon: CornerUpRightIcon, tone: "gray" },
  lookalike: { label: "Look-alike", icon: CopyIcon, tone: "red" },
  display_name_spoof: { label: "Name spoof", icon: UserRoundXIcon, tone: "amber" },
  new_domain: { label: "New domain", icon: SparklesIcon, tone: "amber" },
  dmarc_fail: { label: "DMARC fail", icon: ShieldXIcon, tone: "gray" },
  spf_fail: { label: "SPF fail", icon: ShieldAlertIcon, tone: "gray" },
  ioc_feed: { label: "Feed hit", icon: RssIcon, tone: "red" },
  page_check: { label: "Phishing page", icon: GlobeIcon, tone: "red" },
  prompt_injection: { label: "Prompt injection", icon: BotIcon, tone: "red" },
}

export const TECHNIQUE_ORDER = Object.keys(TECHNIQUES) as Technique[]
