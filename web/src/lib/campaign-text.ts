import type { TFunction } from "i18next"

import type { Campaign, Technique } from "@/api/client"
import en from "@/i18n/locales/en"

// The campaign sentence, built in the console's language from the
// campaign's fields, in the same order of facts as the server's English
// sentence (internal/campaigns Describe). Sender addresses and domains are
// attacker-controlled: they go in as text and are rendered as text.

type Topic = keyof typeof en.campaignText.topic
type Where = keyof typeof en.campaignText.where
type Noun = keyof typeof en.campaignText.noun

const isTopic = (s: string): s is Topic => s in en.campaignText.topic
const isWhere = (s: Technique): s is Where => s in en.campaignText.where
const isNoun = (s: Technique): s is Noun => s in en.campaignText.noun

/** The fields the sentence needs; an older server may not send all of them. */
function complete(c: Partial<Campaign>): boolean {
  return (
    Array.isArray(c.senders) &&
    Array.isArray(c.sender_domains) &&
    Array.isArray(c.techniques) &&
    Array.isArray(c.account_topics) &&
    Array.isArray(c.lookalikes) &&
    typeof c.senders_total === "number" &&
    typeof c.messages === "number" &&
    typeof c.recipients === "number" &&
    typeof c.got_through === "number" &&
    typeof c.counts?.tagged === "number"
  )
}

/** One sentence about the campaign; the server's English one when a field is missing. */
export function describeCampaign(c: Campaign, t: TFunction): string {
  if (!complete(c)) return c.description ?? ""

  let who: string
  if (c.senders.length) {
    const others = c.senders_total - 1
    who = others > 0 ? t("campaignText.others", { sender: c.senders[0], count: others }) : c.senders[0]
  } else if (c.sender_domains.length) {
    who = c.sender_domains[0]
  } else {
    who = t("campaignText.unknown")
  }

  let lure = ""
  const topic = c.account_topics.find(isTopic)
  if (topic) {
    const where = c.techniques.find(isWhere)
    const phrase = t(`campaignText.topic.${topic}`)
    lure = where ? t("campaignText.topicWhere", { topic: phrase, where: t(`campaignText.where.${where}`) }) : phrase
  } else {
    const noun = c.techniques.find(isNoun)
    if (noun) lure = t(`campaignText.noun.${noun}`)
  }

  const outcome =
    c.got_through === 0
      ? t("campaignText.none")
      : c.got_through === c.messages && c.messages > 1
        ? t("campaignText.all")
        : t("campaignText.delivered", { count: c.got_through })

  return t("campaignText.sentence", {
    who,
    messages: t("campaignText.messages", { count: c.messages }),
    recipients: t("campaignText.recipients", { count: c.recipients }),
    lure: lure ? t("campaignText.lure", { lure }) : "",
    imitating: c.lookalikes.length ? t("campaignText.imitating", { domain: c.lookalikes[0].imitates }) : "",
    outcome,
    tagged: c.counts.tagged > 0 && c.got_through > 0 ? t("campaignText.tagged", { count: c.counts.tagged }) : "",
  })
}
