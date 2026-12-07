import type { Campaign } from "@/api/client"
import i18n from "@/i18n"
import { describeCampaign } from "@/lib/campaign-text"

const base: Campaign = {
  id: "c1",
  description: "server sentence",
  messages: 7,
  recipients: 4,
  first_seen: "2026-12-07T08:00:00Z",
  last_seen: "2026-12-07T10:00:00Z",
  counts: { rejected: 1, quarantined: 4, tagged: 1, delivered: 1 },
  got_through: 2,
  held: 3,
  senders: ["it@c0rp.test", "x@evil.test"],
  senders_total: 2,
  sender_domains: ["c0rp.test"],
  link_domains: [],
  link_domains_total: 0,
  techniques: ["qr_code", "lookalike"],
  lookalikes: [{ domain: "c0rp.test", imitates: "corp.test" }],
  rules: [],
  account_topics: ["reset"],
  subjects: [],
  grouped_by: ["sender"],
}

const one: Campaign = {
  ...base,
  messages: 1,
  recipients: 1,
  got_through: 0,
  counts: { rejected: 1, quarantined: 0, tagged: 0, delivered: 0 },
  senders: ["billing@evil.test"],
  senders_total: 1,
  techniques: ["callback_phone"],
  account_topics: [],
  lookalikes: [],
}

const en = i18n.getFixedT("en")
const ru = i18n.getFixedT("ru")

describe("campaign sentence", () => {
  it("is the server's sentence in English", () => {
    expect(describeCampaign(base, en)).toBe(
      "it@c0rp.test and 1 other sender sent 7 messages to 4 recipients with a fake password reset in a QR code, imitating corp.test; 2 were delivered (1 tagged)"
    )
    expect(describeCampaign(one, en)).toBe("billing@evil.test sent 1 message to 1 recipient with a phone number to call; none got through")
    expect(describeCampaign({ ...one, senders: [], got_through: 1, messages: 1 }, en)).toBe(
      "c0rp.test sent 1 message to 1 recipient with a phone number to call; 1 was delivered"
    )
  })

  it("is built in Russian", () => {
    expect(describeCampaign(base, ru)).toBe(
      "it@c0rp.test и ещё 1 отправитель: 7 писем для 4 получателей, поддельный сброс пароля в QR-коде, под видом corp.test; доставлено 2 (помечено 1)"
    )
    expect(describeCampaign(one, ru)).toBe("billing@evil.test: 1 письмо для 1 получателя, номер телефона для звонка; ни одно не прошло")
    expect(describeCampaign({ ...base, senders_total: 6, messages: 21, recipients: 21, got_through: 21, counts: { ...base.counts, tagged: 0 } }, ru)).toBe(
      "it@c0rp.test и ещё 5 отправителей: 21 письмо для 21 получателя, поддельный сброс пароля в QR-коде, под видом corp.test; доставлены все"
    )
  })

  it("falls back to the server's sentence when a field is missing", () => {
    const old = { ...base, account_topics: undefined } as unknown as Campaign
    expect(describeCampaign(old, ru)).toBe("server sentence")
  })
})
